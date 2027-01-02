package nftables

import (
	"fmt"
	"net"
	"strings"

	mn "github.com/metal-stack/metal-lib/pkg/net"
)

type snatRule struct {
	sourceNetworks string
	oifname        string
	to             string
	random         bool
	comment        string
}

func (s *snatRule) String() string {
	to := s.to
	if s.random {
		to += " random"
	}
	return fmt.Sprintf(`ip saddr { %s } oifname "%s" counter snat %s comment "%s"`, s.sourceNetworks, s.oifname, to, s.comment)
}

// snatRules generates the nftables rules for SNAT based on the firewall spec
func snatRules(f *Nftables) (nftablesRules, error) {
	if f.primaryPrivateNet == nil {
		return nil, fmt.Errorf("no primary private network found")
	}
	// only IPv4 is translated, IPv6 prefixes must not be part of the rules as nftables rejects sets with mixed address families
	ipv4Prefixes := []string{}
	for _, prefix := range f.primaryPrivateNet.Prefixes {
		ip, _, err := net.ParseCIDR(prefix)
		if err != nil {
			return nil, fmt.Errorf("could not parse cidr %s", prefix)
		}
		if ip.To4() != nil {
			ipv4Prefixes = append(ipv4Prefixes, prefix)
		}
	}
	if len(ipv4Prefixes) == 0 {
		if len(f.firewall.Spec.EgressRules) > 0 {
			f.log.Info("skipping egress rules because the primary private network has no ipv4 prefix")
		}
		return nftablesRules{}, nil
	}
	sourceNetworks := strings.Join(ipv4Prefixes, ", ")

	rules := nftablesRules{}
	for _, s := range f.firewall.Spec.EgressRules {
		n, there := f.networkMap[s.NetworkID]
		if !there {
			return nil, fmt.Errorf("network not found")
		}

		if n.NetworkType == nil || *n.NetworkType != mn.External {
			continue
		}

		if len(s.IPs) == 0 {
			return nil, fmt.Errorf("need to specify at least one address for SNAT")
		}

		ips := []string{}
		for _, i := range s.IPs {
			ip := net.ParseIP(i)
			if ip == nil {
				return nil, fmt.Errorf("could not parse ip %s", i)
			}

			innets := false
			for _, prefix := range n.Prefixes {
				_, cidr, err := net.ParseCIDR(prefix)
				if err != nil {
					return nil, fmt.Errorf("could not parse cidr %s", prefix)
				}

				if cidr.Contains(ip) {
					innets = true
					break
				}
			}

			if !innets {
				return nil, fmt.Errorf("ip %s is not in any prefix of network %s", i, s.NetworkID)
			}
			if ip.To4() == nil {
				f.log.Info("skipping ipv6 address in egress rule, only ipv4 is supported", "network", s.NetworkID, "address", i)
				continue
			}
			ips = append(ips, ip.String())
		}

		if len(ips) == 0 {
			continue
		}

		to := ips[0]
		if len(ips) > 1 {
			hmap := []string{}
			for k, ip := range ips {
				hmap = append(hmap, fmt.Sprintf("%d : %s", k, ip))
			}
			hash := fmt.Sprintf("jhash ip daddr . tcp sport mod %d", len(ips))
			if hasStandby(f) {
				// Without a fixed seed, every firewall uses its own one and the standby would choose another IP for the
				// same connection. As the source port is preserved, the node has to be part of the hash. Otherwise,
				// nodes that use the same port for the same backend would also get the same IP.
				hash = fmt.Sprintf("jhash ip saddr . ip daddr . tcp sport mod %d seed 0x1", len(ips))
			}
			to = fmt.Sprintf("to %s map { %s }", hash, strings.Join(hmap, ", "))
		}

		snatRule := snatRule{
			comment:        fmt.Sprintf("snat for %s", s.NetworkID),
			sourceNetworks: sourceNetworks,
			oifname:        fmt.Sprintf("vlan%d", *n.Vrf),
			to:             to,
			// Random source ports prevent that many nodes reuse the same port for the same backend too early, see #180.
			// With a standby, the port has to be preserved instead. Otherwise, the standby cannot adopt the connection.
			random: !hasStandby(f),
		}
		rules = append(rules, snatRule.String())
	}

	enableDNS := len(f.clusterwideNetworkPolicies.GetFQDNs()) > 0
	if enableDNS {
		escapeDNSRules := []string{
			fmt.Sprintf(`ip saddr { %s } tcp dport { 53 } accept comment "escape snat for dns proxy tcp"`, sourceNetworks),
			fmt.Sprintf(`ip saddr { %s } udp dport { 53 } accept comment "escape snat for dns proxy udp"`, sourceNetworks),
		}
		return append(escapeDNSRules, uniqueSorted(rules)...), nil
	}

	return uniqueSorted(rules), nil
}

// hasStandby returns true if another firewall of the cluster takes over in case of a failure.
func hasStandby(f *Nftables) bool {
	return f.firewall.Replicas > 1
}

// resetRules generates rules for outgoing connections that were established over another firewall with another IP.
//
// They cannot survive a failover, because the remote side does not know the new IP. Without the rules, they hang if the
// remote side silently drops unknown packets. The rules must only match the node networks. Otherwise, they would also
// reset incoming connections if a service sends the first packet after the failover.
//
// With egress rules, connections only survive if there is a standby, because otherwise the source ports are random.
// IPv6 is not translated, so these connections always survive.
func resetRules(f *Nftables) nftablesRules {
	if f.primaryPrivateNet == nil {
		return nil
	}

	var sources []string
	for _, prefix := range f.primaryPrivateNet.Prefixes {
		if ip, _, err := net.ParseCIDR(prefix); err == nil && ip.To4() != nil {
			sources = append(sources, prefix)
		}
	}
	if len(sources) == 0 {
		return nil
	}

	sharedIPs := map[string]bool{}
	for _, rule := range f.firewall.Spec.EgressRules {
		for _, i := range rule.IPs {
			if ip := net.ParseIP(i); ip != nil && ip.To4() != nil {
				sharedIPs[rule.NetworkID] = true
			}
		}
	}

	var rules nftablesRules
	for id, n := range f.networkMap {
		if n.NetworkType == nil || *n.NetworkType != mn.External || n.Vrf == nil || n.Nat == nil || !*n.Nat {
			continue
		}
		if sharedIPs[id] && hasStandby(f) {
			continue
		}

		rules = append(rules, fmt.Sprintf(
			`ip saddr { %s } oifname "vlan%d" tcp flags & (syn | rst) == 0x0 ct state new counter reject with tcp reset comment "reset unknown connections to %s"`,
			strings.Join(sources, ", "), *n.Vrf, id,
		))
	}

	return uniqueSorted(rules)
}
