package distance

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
)

const (
	ipForwardPath = "/proc/sys/net/ipv4/ip_forward"

	// the table and chain written by the firewall-controller, see pkg/nftables
	firewallTable = "firewall"
	forwardChain  = "forward"
)

// Check verifies that the firewall is able to forward traffic.
// It must be cheap as it runs every second.
func Check() error {
	return errors.Join(
		checkForwarding(),
		checkRules(),
		checkVRFs(),
	)
}

func checkForwarding() error {
	content, err := os.ReadFile(ipForwardPath)
	if err != nil {
		return err
	}

	if strings.TrimSpace(string(content)) != "1" {
		return errors.New("ip forwarding is disabled")
	}

	return nil
}

func checkRules() error {
	chains, err := (&nftables.Conn{}).ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("unable to list nftables chains: %w", err)
	}

	for _, chain := range chains {
		if chain.Table != nil && chain.Table.Name == firewallTable && chain.Name == forwardChain {
			return nil
		}
	}

	return errors.New("rules of the firewall-controller are not loaded")
}

// checkVRFs verifies that the interfaces of all VRFs are up and that at least one of the VRFs has a default route.
func checkVRFs() error {
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("unable to list links: %w", err)
	}

	var (
		errs         []error
		vrfs         int
		defaultRoute bool
	)

	for _, link := range links {
		attrs := link.Attrs()

		// physical interfaces are redundant, their loss is detected by the routing
		vrf, isVRF := link.(*netlink.Vrf)
		if _, isVXLAN := link.(*netlink.Vxlan); !isVRF && !isVXLAN && !strings.HasPrefix(attrs.Name, "vlan") {
			continue
		}

		if attrs.Flags&net.FlagUp == 0 {
			errs = append(errs, fmt.Errorf("interface %s is down", attrs.Name))
		}

		if !isVRF {
			continue
		}

		vrfs++

		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: int(vrf.Table)}, netlink.RT_FILTER_TABLE)
		if err != nil {
			errs = append(errs, fmt.Errorf("unable to list routes of %s: %w", attrs.Name, err))
			continue
		}

		for _, route := range routes {
			if isDefaultRoute(&route) {
				defaultRoute = true
				break
			}
		}
	}

	if vrfs == 0 {
		errs = append(errs, errors.New("there are no vrfs"))
	} else if !defaultRoute {
		errs = append(errs, errors.New("there is no default route"))
	}

	return errors.Join(errs...)
}

func isDefaultRoute(route *netlink.Route) bool {
	if route.Type != 0 && route.Type != 1 { // unicast, a VRF may have an unreachable default route
		return false
	}

	if route.Dst == nil {
		return true
	}

	ones, _ := route.Dst.Mask.Size()

	return ones == 0
}
