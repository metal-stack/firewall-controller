package distance

import (
	firewallv2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/metal-stack/os-installer/pkg/frr"
)

// Hops returns by how many hops the AS path has to be extended for the given distance.
//
// The step is the amount of hops per distance, which depends on the topology of the partition. The longest distance does
// not depend on it, because the firewall already uses it at boot, when the step is not known yet.
func Hops(distance firewallv2.FirewallDistance, step uint8) uint8 {
	if distance >= firewallv2.FirewallLongestDistance {
		return frr.LongestDistance
	}

	if step == 0 {
		// the firewall-controller-manager does not know the step yet
		step = firewallv2.FirewallDefaultDistanceStep
	}

	return uint8(min(int(distance)*int(step), int(frr.LongestDistance))) // nolint:gosec
}
