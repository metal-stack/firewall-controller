package distance

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"

	firewallv2 "github.com/metal-stack/firewall-controller-manager/api/v2"
)

func TestManager(t *testing.T) {
	var (
		checkErr, applyErr error
		configured         firewallv2.FirewallDistance
		config             = "installed"
		firstApply         = true

		m     = New(logr.Discard(), func() error { return checkErr }, func() string { return config })
		apply = func(_ context.Context, d firewallv2.FirewallDistance, force bool) error {
			if applyErr == nil {
				require.Equal(t, d != configured || firstApply, force)
				firstApply = false
				configured = d
				config = fmt.Sprintf("distance %d", d)
			}
			return applyErr
		}
		run = func(n int) {
			for range n {
				m.runCheck(t.Context())
			}
		}
		requireApplied = func(want firewallv2.FirewallDistance) {
			t.Helper()
			got, ok := m.Applied()
			require.True(t, ok)
			require.Equal(t, want, got)
			require.Equal(t, want, configured)
		}
	)

	run(1)
	_, ok := m.Applied()
	require.False(t, ok, "distance must be unknown before the first assignment")

	// the firewall has booted and does not have any rules yet
	checkErr = errors.New("no rules")
	require.NoError(t, m.Assign(t.Context(), 0, apply))
	requireApplied(8)

	// a single failure does not matter, but the firewall has to recover for a while
	checkErr = nil
	run(healthyThreshold - 1)
	requireApplied(8)
	run(1)
	requireApplied(0)

	checkErr = errors.New("table is missing")
	run(unhealthyThreshold - 1)
	requireApplied(0)
	run(1)
	requireApplied(8)

	// an assignment must not override the health
	require.NoError(t, m.Assign(t.Context(), 1, apply))
	requireApplied(8)

	// failed attempts are retried and not reported
	checkErr = nil
	applyErr = errors.New("frr reload failed")
	run(healthyThreshold + 5)
	got, _ := m.Applied()
	require.Equal(t, firewallv2.FirewallLongestDistance, got)
	applyErr = nil
	run(1)
	requireApplied(1)

	// frr was restarted with its boot configuration, the healthy firewall must not keep the distance forever
	config, configured, firstApply = "boot", firewallv2.FirewallLongestDistance, true
	run(1)
	requireApplied(8)
	run(healthyThreshold - 2)
	requireApplied(8)
	run(1)
	requireApplied(1)

	// a failed reload after writing the configuration is no restart
	applyErr = errors.New("frr reload failed")
	require.Error(t, m.Assign(t.Context(), 0, func(context.Context, firewallv2.FirewallDistance, bool) error {
		config = "written, but not reloaded"
		return applyErr
	}))
	m.apply, applyErr = apply, nil
	run(1)
	requireApplied(0)
}

func TestManager_RetryWithSameDistance(t *testing.T) {
	var (
		forced   []bool
		applyErr error
		m        = New(logr.Discard(), func() error { return nil }, func() string { return "" })
		apply    = func(_ context.Context, _ firewallv2.FirewallDistance, force bool) error {
			forced = append(forced, force)
			return applyErr
		}
	)

	require.NoError(t, m.Assign(t.Context(), 1, apply))

	// the distance step has changed, but the reload fails
	applyErr = errors.New("frr reload failed")
	require.Error(t, m.Assign(t.Context(), 1, apply))

	applyErr = nil
	m.runCheck(t.Context())
	m.runCheck(t.Context())

	require.Equal(t, []bool{true, false, true}, forced, "a failed attempt must be repeated once with a forced reload")
}

func TestManager_RestartOfController(t *testing.T) {
	var configured []firewallv2.FirewallDistance

	m := New(logr.Discard(), func() error { return nil }, func() string { return "" })
	require.NoError(t, m.Assign(t.Context(), 0, func(_ context.Context, d firewallv2.FirewallDistance, _ bool) error {
		configured = append(configured, d)
		return nil
	}))

	require.Equal(t, []firewallv2.FirewallDistance{0}, configured, "an active firewall must remain active")
}
