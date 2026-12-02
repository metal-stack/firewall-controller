package nftables

import (
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func Test_equal(t *testing.T) {

	tests := []struct {
		name   string
		source string
		target string
		want   bool
	}{
		{
			name:   "two small files",
			source: "A\nB\nC\n",
			target: "C\nB\nA\n",
			want:   true,
		},
		{
			name: "two bigger files",
			source: `
table ip firewall {
	# internal prefixes, which are not leaving the partition or the partition interconnect
	set internal_prefixes {
		type ipv4_addr
		flags interval
		auto-merge

		elements = { 1.2.3.4 }

	}

	# Prefixes in the cluster, typically 10.x.x.x
	# FIXME Should be filled with nodeCidr
	set cluster_prefixes {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 10.0.0.0/8 }
	}

	# counters
	counter internal_in { }
	counter internal_out { }
	counter external_in { }
	counter external_out { }
	counter drop_total { }
	counter drop_ratelimit { }

	chain forward {
		type filter hook forward priority 1; policy drop;

		# network traffic accounting for internal traffic
		ip saddr @internal_prefixes oifname {"vlan42", "vrf42"} counter name internal_in comment "count internal traffic incoming"
		ip daddr @internal_prefixes iifname {"vlan42", "vrf42"} counter name internal_out comment "count internal traffic outgoing"

		# network traffic accounting for external traffic
		ip saddr != @internal_prefixes oifname {"vlan42", "vrf42"} counter name external_in comment "count external traffic incoming"
		ip daddr != @internal_prefixes iifname {"vlan42", "vrf42"} counter name external_out comment "count external traffic outgoing"

		# rate limits
		meta iifname "eth0" limit rate over 10 mbytes/second counter name drop_ratelimit drop

		# state dependent rules
		ct state established,related counter accept comment "accept established connections"
		ct state invalid counter drop comment "drop packets with invalid ct state"

		# icmp
		ip protocol icmp icmp type echo-request limit rate over 10/second burst 4 packets counter drop comment "drop ping floods"
		ip protocol icmp icmp type { destination-unreachable, router-solicitation, router-advertisement, time-exceeded, parameter-problem } counter log prefix "nftables-firewall-accepted: " accept comment "accept icmp"

		# dynamic ingress rules
		ingress rule

		# dynamic egress rules
		egress rule

		counter comment "count and log dropped packets"
		limit rate 10/second counter name drop_total log prefix "nftables-firewall-dropped: "
	}
}
`,
			target: `
table ip firewall {
	# internal prefixes, which are not leaving the partition or the partition interconnect
	set internal_prefixes {
		type ipv4_addr
		flags interval
		auto-merge

		elements = { 1.2.3.4 }

	}

	# Prefixes in the cluster, typically 10.x.x.x
	# FIXME Should be filled with nodeCidr
	set cluster_prefixes {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 10.0.0.0/8 }
	}

	# counters
	counter internal_in { }
	counter internal_out { }
	counter external_in { }
	counter external_out { }
	counter drop_total { }
	counter drop_ratelimit { }

	chain forward {
		type filter hook forward priority 1; policy drop;

		# network traffic accounting for external traffic
		ip saddr != @internal_prefixes oifname {"vlan42", "vrf42"} counter name external_in comment "count external traffic incoming"
		ip daddr != @internal_prefixes iifname {"vlan42", "vrf42"} counter name external_out comment "count external traffic outgoing"

		# network traffic accounting for internal traffic
		ip saddr @internal_prefixes oifname {"vlan42", "vrf42"} counter name internal_in comment "count internal traffic incoming"
		ip daddr @internal_prefixes iifname {"vlan42", "vrf42"} counter name internal_out comment "count internal traffic outgoing"

		# rate limits
		meta iifname "eth0" limit rate over 10 mbytes/second counter name drop_ratelimit drop

		# state dependent rules
		ct state established,related counter accept comment "accept established connections"
		ct state invalid counter drop comment "drop packets with invalid ct state"

		# icmp
		ip protocol icmp icmp type echo-request limit rate over 10/second burst 4 packets counter drop comment "drop ping floods"
		ip protocol icmp icmp type { destination-unreachable, router-solicitation, router-advertisement, time-exceeded, parameter-problem } counter log prefix "nftables-firewall-accepted: " accept comment "accept icmp"

		# dynamic ingress rules
		ingress rule

		# dynamic egress rules
		egress rule

		counter comment "count and log dropped packets"
		limit rate 10/second counter name drop_total log prefix "nftables-firewall-dropped: "
	}
}
`, want: true,
		},
	}
	for _, tt := range tests {
		s, err := os.CreateTemp("/tmp", "source")
		if err != nil {
			t.Fail()
		}
		dest, err := os.CreateTemp("/tmp", "target")
		if err != nil {
			t.Fail()
		}
		err = os.WriteFile(s.Name(), []byte(tt.source), 0600)
		if err != nil {
			t.Fail()
		}
		err = os.WriteFile(dest.Name(), []byte(tt.target), 0600)
		if err != nil {
			t.Fail()
		}

		t.Run(tt.name, func(t *testing.T) {
			if got := equal(s.Name(), dest.Name()); got != tt.want {
				t.Errorf("equal() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_truncateComment(t *testing.T) {
	tests := []struct {
		name    string
		comment string
		want    string
	}{
		{
			name:    "comment within the limit is not changed",
			comment: "accept traffic for np test tcp, fqdn: test.com",
			want:    "accept traffic for np test tcp, fqdn: test.com",
		},
		{
			name:    "comment with exactly the maximum length is not changed",
			comment: strings.Repeat("a", nftablesCommentMaxLength),
			want:    strings.Repeat("a", nftablesCommentMaxLength),
		},
		{
			name:    "too long comment is shortened",
			comment: "accept traffic for np allow-to-external-registries-new tcp, fqdn: prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.amazonaws.com",
			want:    "accept traffic for np allow-to-external-registries-new tcp, fqdn: prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.ama...",
		},
		{
			name:    "too long comment without fqdn is shortened",
			comment: "accept traffic for k8s service default/very-long-service-name-which-is-used-for-something-important-and-makes-the-comment-too-long",
			want:    "accept traffic for k8s service default/very-long-service-name-which-is-used-for-something-important-and-makes-the-comment-too...",
		},
		{
			name:    "too long comment with long policy name is shortened",
			comment: "accept traffic for np " + strings.Repeat("n", 130) + ", fqdn: test.com",
			want:    "accept traffic for np " + strings.Repeat("n", 103) + "...",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncateComment(tt.comment)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("truncateComment() diff = %s", diff)
			}
			if len(got) > nftablesCommentMaxLength {
				t.Errorf("truncateComment() length = %d, want <= %d", len(got), nftablesCommentMaxLength)
			}
		})
	}
}

func Test_assembleDestinationPortRule(t *testing.T) {
	tests := []struct {
		name    string
		comment string
		want    string
	}{
		{
			name:    "short comment",
			comment: "accept traffic for np allow-to-internet tcp",
			want:    `ip saddr == @cluster_prefixes tcp dport { 443 } counter accept comment "accept traffic for np allow-to-internet tcp"`,
		},
		{
			name:    "comment is truncated to the nftables limit",
			comment: "accept traffic for np allow-to-external-registries-new tcp, fqdn: prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.amazonaws.com",
			want:    `ip saddr == @cluster_prefixes tcp dport { 443 } counter accept comment "accept traffic for np allow-to-external-registries-new tcp, fqdn: prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.ama..."`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := assembleDestinationPortRule([]string{"ip saddr == @cluster_prefixes"}, "tcp", []string{"443"}, false, tt.comment)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("assembleDestinationPortRule() diff = %s", diff)
			}
		})
	}
}

func Test_splitRules(t *testing.T) {
	tests := []struct {
		name     string
		rawRules []string
		want     []string
	}{
		{
			name: "split multiline string into separate strings",
			rawRules: []string{
				"ip saddr != { 1.1.0.1 } ip saddr { 1.1.0.0/24 } tcp dport { 80, 443-448 } log prefix \"nftables-firewall-accepted: \" limit rate 10/second\nip saddr != { 1.1.0.1 } ip saddr { 1.1.0.0/24 } tcp dport { 80, 443-448 } counter accept comment \"accept traffic for k8s network policy tcp\"",
			},
			want: []string{
				"ip saddr != { 1.1.0.1 } ip saddr { 1.1.0.0/24 } tcp dport { 80, 443-448 } log prefix \"nftables-firewall-accepted: \" limit rate 10/second",
				"ip saddr != { 1.1.0.1 } ip saddr { 1.1.0.0/24 } tcp dport { 80, 443-448 } counter accept comment \"accept traffic for k8s network policy tcp\"",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := splitRules(tt.rawRules)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("splitRules() diff = %s", diff)
			}
		})
	}
}
