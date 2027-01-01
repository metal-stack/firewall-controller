package distance

import (
	"testing"

	"github.com/stretchr/testify/require"

	firewallv2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/metal-stack/os-installer/pkg/frr"
)

func TestHops(t *testing.T) {
	tests := []struct {
		distance firewallv2.FirewallDistance
		step     uint8
		want     uint8
	}{
		{distance: 0, step: 5, want: 0},
		{distance: 1, step: 1, want: 1},
		{distance: 1, step: 5, want: 5},
		{distance: 4, step: 9, want: 36},
		{distance: 1, step: 0, want: 5},
		{distance: 8, step: 1, want: 45},
		{distance: 8, step: 0, want: 45},
		{distance: 7, step: 255, want: 45},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, Hops(tt.distance, tt.step), "distance %d, step %d", tt.distance, tt.step)
	}

	// A firewall that has just booted must never be preferred to one with an assigned distance. With two replicas, this is
	// at most 4, for the standby of a new set. From the third replica on, 5 x 9 hops equal the longest distance, which
	// does not matter because these firewalls are never next in line.
	for step := firewallv2.FirewallMinDistanceStep; step <= firewallv2.FirewallMaxDistanceStep; step++ {
		require.Less(t, Hops(4, step), frr.LongestDistance)
	}
}
