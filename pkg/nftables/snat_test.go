package nftables

import (
	"errors"
	"testing"

	"github.com/go-logr/logr"
	"github.com/google/go-cmp/cmp"
	mn "github.com/metal-stack/metal-lib/pkg/net"
	corev1 "k8s.io/api/core/v1"

	firewallv2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	firewallv1 "github.com/metal-stack/firewall-controller/v2/api/v1"
)

func TestSnatRules(t *testing.T) {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	private := "private"
	internet := "internet"
	mpls := "mpls"
	underlay := "underlay"
	vrf1 := int64(1)
	vrf2 := int64(2)
	privatePrimary := mn.PrivatePrimaryShared
	external := mn.External
	underlayNet := mn.Underlay
	tests := []struct {
		name    string
		input   firewallv2.Firewall
		cwnps   firewallv1.ClusterwideNetworkPolicyList
		want    nftablesRules
		wantErr bool
		err     error
	}{
		{
			name: "snat for multiple networks",
			input: firewallv2.Firewall{
				Spec: firewallv2.FirewallSpec{
					EgressRules: []firewallv2.EgressRuleSNAT{
						{
							NetworkID: "internet",
							IPs:       []string{"185.0.0.2", "185.0.0.3"},
						}, {
							NetworkID: "mpls",
							IPs:       []string{"100.0.0.2"},
						},
					},
				},
				Status: firewallv2.FirewallStatus{
					FirewallNetworks: []firewallv2.FirewallNetwork{
						{
							NetworkID:   &private,
							Prefixes:    []string{"10.0.1.0/24"},
							IPs:         []string{"10.0.1.1"},
							NetworkType: &privatePrimary,
						},
						{
							NetworkID:   &internet,
							Prefixes:    []string{"185.0.0.0/24"},
							IPs:         []string{"185.0.0.1"},
							Vrf:         &vrf1,
							NetworkType: &external,
						},
						{
							NetworkID:   &mpls,
							Prefixes:    []string{"100.0.0.0/24"},
							IPs:         []string{"100.0.0.1"},
							Vrf:         &vrf2,
							NetworkType: &external,
						},
					},
				},
			},
			cwnps: firewallv1.ClusterwideNetworkPolicyList{},
			want: nftablesRules{
				`ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat to jhash ip daddr . tcp sport mod 2 map { 0 : 185.0.0.2, 1 : 185.0.0.3 } random comment "snat for internet"`,
				`ip saddr { 10.0.1.0/24 } oifname "vlan2" counter snat 100.0.0.2 random comment "snat for mpls"`,
			},
		},
		{
			name: "escape DNS for dns-based CWNPs",
			input: firewallv2.Firewall{
				Spec: firewallv2.FirewallSpec{
					EgressRules: []firewallv2.EgressRuleSNAT{
						{
							NetworkID: "internet",
							IPs:       []string{"185.0.0.2", "185.0.0.3"},
						}, {
							NetworkID: "mpls",
							IPs:       []string{"100.0.0.2"},
						},
					},
				},
				Status: firewallv2.FirewallStatus{
					FirewallNetworks: []firewallv2.FirewallNetwork{
						{
							NetworkID:   &private,
							Prefixes:    []string{"10.0.1.0/24"},
							IPs:         []string{"10.0.1.1"},
							NetworkType: &privatePrimary,
						},
						{
							NetworkID:   &internet,
							Prefixes:    []string{"185.0.0.0/24"},
							IPs:         []string{"185.0.0.1"},
							Vrf:         &vrf1,
							NetworkType: &external,
						},
						{
							NetworkID:   &mpls,
							Prefixes:    []string{"100.0.0.0/24"},
							IPs:         []string{"100.0.0.1"},
							Vrf:         &vrf2,
							NetworkType: &external,
						},
					},
				},
			},
			cwnps: firewallv1.ClusterwideNetworkPolicyList{
				Items: []firewallv1.ClusterwideNetworkPolicy{
					{
						Spec: firewallv1.PolicySpec{
							Egress: []firewallv1.EgressRule{
								{
									ToFQDNs: []firewallv1.FQDNSelector{
										{
											MatchName: "test.com",
										},
										{
											MatchPattern: "*.test.com",
										},
									},
									Ports: []firewallv1.NetworkPolicyPort{
										{
											Protocol: &tcp,
											Port:     int32(53),
										},
										{
											Protocol: &udp,
											Port:     int32(53),
										},
									},
								},
							},
						},
					},
				},
			},
			want: nftablesRules{
				`ip saddr { 10.0.1.0/24 } tcp dport { 53 } accept comment "escape snat for dns proxy tcp"`,
				`ip saddr { 10.0.1.0/24 } udp dport { 53 } accept comment "escape snat for dns proxy udp"`,
				`ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat to jhash ip daddr . tcp sport mod 2 map { 0 : 185.0.0.2, 1 : 185.0.0.3 } random comment "snat for internet"`,
				`ip saddr { 10.0.1.0/24 } oifname "vlan2" counter snat 100.0.0.2 random comment "snat for mpls"`,
			},
		},
		{
			name: "dual-stack node network",
			input: firewallv2.Firewall{
				Spec: firewallv2.FirewallSpec{
					EgressRules: []firewallv2.EgressRuleSNAT{
						{
							NetworkID: "internet",
							IPs:       []string{"2001:db8:1::2", "185.0.0.2", "185.0.0.3"},
						}, {
							NetworkID: "mpls",
							IPs:       []string{"2001:db8:2::2"},
						},
					},
				},
				Status: firewallv2.FirewallStatus{
					FirewallNetworks: []firewallv2.FirewallNetwork{
						{
							NetworkID:   &private,
							Prefixes:    []string{"10.0.1.0/24", "2001:db8::/96"},
							IPs:         []string{"10.0.1.1", "2001:db8::1"},
							NetworkType: &privatePrimary,
						},
						{
							NetworkID:   &internet,
							Prefixes:    []string{"185.0.0.0/24", "2001:db8:1::/64"},
							IPs:         []string{"185.0.0.1"},
							Vrf:         &vrf1,
							NetworkType: &external,
						},
						{
							NetworkID:   &mpls,
							Prefixes:    []string{"100.0.0.0/24", "2001:db8:2::/64"},
							IPs:         []string{"100.0.0.1"},
							Vrf:         &vrf2,
							NetworkType: &external,
						},
					},
				},
			},
			cwnps: firewallv1.ClusterwideNetworkPolicyList{
				Items: []firewallv1.ClusterwideNetworkPolicy{
					{
						Spec: firewallv1.PolicySpec{
							Egress: []firewallv1.EgressRule{
								{
									ToFQDNs: []firewallv1.FQDNSelector{{MatchName: "test.com"}},
								},
							},
						},
					},
				},
			},
			want: nftablesRules{
				`ip saddr { 10.0.1.0/24 } tcp dport { 53 } accept comment "escape snat for dns proxy tcp"`,
				`ip saddr { 10.0.1.0/24 } udp dport { 53 } accept comment "escape snat for dns proxy udp"`,
				`ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat to jhash ip daddr . tcp sport mod 2 map { 0 : 185.0.0.2, 1 : 185.0.0.3 } random comment "snat for internet"`,
			},
		},
		{
			name: "ipv6-only node network",
			input: firewallv2.Firewall{
				Spec: firewallv2.FirewallSpec{
					EgressRules: []firewallv2.EgressRuleSNAT{
						{
							NetworkID: "internet",
							IPs:       []string{"185.0.0.2"},
						},
					},
				},
				Status: firewallv2.FirewallStatus{
					FirewallNetworks: []firewallv2.FirewallNetwork{
						{
							NetworkID:   &private,
							Prefixes:    []string{"2001:db8::/96"},
							IPs:         []string{"2001:db8::1"},
							NetworkType: &privatePrimary,
						},
						{
							NetworkID:   &internet,
							Prefixes:    []string{"185.0.0.0/24"},
							IPs:         []string{"185.0.0.1"},
							Vrf:         &vrf1,
							NetworkType: &external,
						},
					},
				},
			},
			cwnps: firewallv1.ClusterwideNetworkPolicyList{},
			want:  nftablesRules{},
		},
		{
			name: "empty snat rules",
			input: firewallv2.Firewall{
				Spec: firewallv2.FirewallSpec{
					EgressRules: []firewallv2.EgressRuleSNAT{},
				},
				Status: firewallv2.FirewallStatus{
					FirewallNetworks: []firewallv2.FirewallNetwork{
						{
							NetworkID:   &private,
							Prefixes:    []string{"10.0.1.0/24"},
							IPs:         []string{"10.0.1.1"},
							NetworkType: &privatePrimary,
							Vrf:         &vrf1,
						},
					},
				},
			},
			cwnps: firewallv1.ClusterwideNetworkPolicyList{},
			want:  nftablesRules{},
		},
		{
			name: "no primary network",
			input: firewallv2.Firewall{
				Status: firewallv2.FirewallStatus{
					FirewallNetworks: []firewallv2.FirewallNetwork{
						{
							NetworkID:   &underlay,
							Prefixes:    []string{"10.0.1.0/24"},
							IPs:         []string{"10.0.1.1"},
							NetworkType: &underlayNet,
						},
					},
				},
			},
			cwnps:   firewallv1.ClusterwideNetworkPolicyList{},
			wantErr: true,
			err:     errors.New("no primary private network found"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := New(&firewallv2.Firewall{Spec: tt.input.Spec, Status: tt.input.Status}, &tt.cwnps, nil, nil, logr.Discard(), nil, nil)
			got, err := snatRules(f)
			if (err != nil) != tt.wantErr {
				t.Errorf("snatRules() error = %v, wantErr %v", err, tt.err)
				return
			}

			if tt.wantErr && !cmp.Equal(err.Error(), tt.err.Error()) {
				t.Errorf("snatRules() diff: %v", cmp.Diff(err.Error(), tt.err.Error()))
				return
			}

			if !cmp.Equal(got, tt.want) {
				t.Errorf("snatRules() diff: %v", cmp.Diff(got, tt.want))
			}
		})
	}
}

func TestSnatRule_standby(t *testing.T) {
	const multiple = `ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat to jhash `

	for _, tt := range []struct {
		replicas int
		ips      []string
		want     string
	}{
		{0, []string{"185.0.0.2"}, `ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat 185.0.0.2 random comment "snat for internet"`},
		{1, []string{"185.0.0.2"}, `ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat 185.0.0.2 random comment "snat for internet"`},
		{2, []string{"185.0.0.2"}, `ip saddr { 10.0.1.0/24 } oifname "vlan1" counter snat 185.0.0.2 comment "snat for internet"`},
		{1, []string{"185.0.0.2", "185.0.0.3"}, multiple + `ip daddr . tcp sport mod 2 map { 0 : 185.0.0.2, 1 : 185.0.0.3 } random comment "snat for internet"`},
		// both firewalls have to choose the same ip for a connection
		{2, []string{"185.0.0.2", "185.0.0.3"}, multiple + `ip saddr . ip daddr . tcp sport mod 2 seed 0x1 map { 0 : 185.0.0.2, 1 : 185.0.0.3 } comment "snat for internet"`},
	} {
		var (
			private, internet       = "private", "internet"
			privateType, publicType = mn.PrivatePrimaryUnshared, mn.External
			vrf                     = int64(1)
		)
		fw := &firewallv2.Firewall{
			Replicas: tt.replicas,
			Spec: firewallv2.FirewallSpec{
				EgressRules: []firewallv2.EgressRuleSNAT{{NetworkID: internet, IPs: tt.ips}},
			},
			Status: firewallv2.FirewallStatus{
				FirewallNetworks: []firewallv2.FirewallNetwork{
					{NetworkID: &private, NetworkType: &privateType, Prefixes: []string{"10.0.1.0/24"}},
					{NetworkID: &internet, NetworkType: &publicType, Prefixes: []string{"185.0.0.0/24"}, Vrf: &vrf},
				},
			},
		}

		got, err := snatRules(New(fw, &firewallv1.ClusterwideNetworkPolicyList{}, &corev1.ServiceList{}, nil, logr.Discard(), nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(nftablesRules{tt.want}, got); diff != "" {
			t.Errorf("%d replicas, %d ips: %v", tt.replicas, len(tt.ips), diff)
		}
	}
}

func TestResetRules(t *testing.T) {
	network := func(id, networkType string, vrf int64, nat bool, prefixes ...string) firewallv2.FirewallNetwork {
		return firewallv2.FirewallNetwork{NetworkID: &id, NetworkType: &networkType, Vrf: &vrf, Nat: &nat, Prefixes: prefixes}
	}

	fw := &firewallv2.Firewall{
		Replicas: 2,
		Spec: firewallv2.FirewallSpec{
			EgressRules: []firewallv2.EgressRuleSNAT{{NetworkID: "static", IPs: []string{"100.0.0.2"}}},
		},
		Status: firewallv2.FirewallStatus{
			FirewallNetworks: []firewallv2.FirewallNetwork{
				network("private", mn.PrivatePrimaryUnshared, 1, false, "10.0.1.0/24", "2001:db8::/64"),
				network("internet", mn.External, 2, true, "185.0.0.0/24"),
				network("static", mn.External, 3, true, "100.0.0.0/24"),
				network("no-nat", mn.External, 4, false, "100.1.0.0/24"),
				network("underlay", mn.Underlay, 0, false, "10.1.0.0/24"),
			},
		},
	}

	got := resetRules(New(fw, &firewallv1.ClusterwideNetworkPolicyList{}, &corev1.ServiceList{}, nil, logr.Discard(), nil, nil))
	want := nftablesRules{
		`ip saddr { 10.0.1.0/24 } oifname "vlan2" tcp flags & (syn | rst) == 0x0 ct state new counter reject with tcp reset comment "reset unknown connections to internet"`,
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("resetRules() diff: %v", diff)
	}

	// without a standby, the source ports are random, so connections with a static ip do not survive either
	fw.Replicas = 1
	got = resetRules(New(fw, &firewallv1.ClusterwideNetworkPolicyList{}, &corev1.ServiceList{}, nil, logr.Discard(), nil, nil))
	want = uniqueSorted(append(want, `ip saddr { 10.0.1.0/24 } oifname "vlan3" tcp flags & (syn | rst) == 0x0 ct state new counter reject with tcp reset comment "reset unknown connections to static"`))

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("resetRules() without standby diff: %v", diff)
	}
}
