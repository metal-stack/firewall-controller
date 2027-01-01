// Package distance decides how strong the firewall attracts traffic.
package distance

import (
	"context"
	"sync"
	"time"

	"github.com/go-logr/logr"

	firewallv2 "github.com/metal-stack/firewall-controller-manager/api/v2"
)

const (
	defaultCheckInterval = time.Second

	// unhealthyThreshold is the number of consecutive failed checks after which the firewall releases the traffic
	unhealthyThreshold = 3
	// healthyThreshold is the number of consecutive successful checks after which the firewall may attract traffic again.
	// It is much higher in order to prevent that the traffic moves back and forth.
	healthyThreshold = 60
)

type (
	// ApplyFunc configures the given distance in the routing of the firewall.
	// If force is true, it is unknown whether the routing already uses the current configuration.
	ApplyFunc func(ctx context.Context, distance firewallv2.FirewallDistance, force bool) error

	// CheckFunc returns an error if the firewall is not able to forward traffic.
	CheckFunc func() error

	// ConfigFunc returns a value that changes if the routing configuration was written.
	ConfigFunc func() string

	// Manager configures the distance that was assigned to the firewall as long as the firewall is healthy.
	// Otherwise, it configures the longest distance, such that another firewall can take over. The routes are not withdrawn,
	// so the traffic still flows if there is no other firewall or if the check fails on all of them.
	Manager struct {
		log           logr.Logger
		check         CheckFunc
		config        ConfigFunc
		checkInterval time.Duration

		mu       sync.Mutex
		assigned *firewallv2.FirewallDistance
		apply    ApplyFunc
		applied  *firewallv2.FirewallDistance
		// appliedConfig is the routing configuration after the last attempt to apply a distance
		appliedConfig string
		// retry is true if the last attempt has failed. The configuration may already be written, but not loaded.
		retry     bool
		healthy   *bool
		failures  int
		successes int
	}
)

func New(log logr.Logger, check CheckFunc, config ConfigFunc) *Manager {
	return &Manager{
		log:           log,
		check:         check,
		config:        config,
		checkInterval: defaultCheckInterval,
	}
}

// Assign configures the distance that was assigned by the firewall-controller-manager.
// The apply function is kept in order to adjust the distance when the health of the firewall changes.
func (m *Manager) Assign(ctx context.Context, distance firewallv2.FirewallDistance, apply ApplyFunc) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.assigned = &distance
	m.apply = apply

	if m.healthy == nil {
		// The first check decides immediately. After a reboot, there are no rules yet, so it fails.
		// If only the firewall-controller was restarted, it succeeds and an active firewall remains active.
		err := m.check()
		if err != nil {
			m.log.Info("firewall does not attract traffic yet", "reason", err.Error())
		}
		m.healthy = new(err == nil)
	}

	return m.applyLocked(ctx)
}

// Applied returns the distance that is actually configured. It returns false as long as it is unknown.
func (m *Manager) Applied() (firewallv2.FirewallDistance, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.applied == nil {
		return 0, false
	}

	return *m.applied, true
}

// Start runs the health checks until the context is done.
func (m *Manager) Start(ctx context.Context) error {
	ticker := time.NewTicker(m.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			m.runCheck(ctx)
		}
	}
}

func (m *Manager) runCheck(ctx context.Context) {
	err := m.check()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.healthy == nil {
		// no distance assigned yet
		return
	}

	if m.config() != m.appliedConfig {
		// The routing was restarted and uses its boot configuration with the longest distance, e.g. because the
		// firewall was frozen. As after a reboot, the firewall must be healthy for a while to attract traffic again.
		m.log.Info("routing configuration was replaced, releasing the traffic")
		m.healthy = new(false)
		m.successes = 0
		m.applied = nil
	}

	if err != nil {
		m.failures++
		m.successes = 0
	} else {
		m.failures = 0
		m.successes++
	}

	switch {
	case *m.healthy && m.failures >= unhealthyThreshold:
		m.log.Error(err, "firewall is unhealthy, releasing the traffic")
		m.healthy = new(false)
	case !*m.healthy && m.successes >= healthyThreshold:
		m.log.Info("firewall is healthy, using the assigned distance", "distance", *m.assigned)
		m.healthy = new(true)
	}

	if !m.retry && m.applied != nil && *m.applied == m.desired() {
		return
	}

	if err := m.applyLocked(ctx); err != nil {
		m.log.Error(err, "unable to apply distance")
	}
}

func (m *Manager) desired() firewallv2.FirewallDistance {
	if !*m.healthy {
		return firewallv2.FirewallLongestDistance
	}

	return min(*m.assigned, firewallv2.FirewallLongestDistance)
}

func (m *Manager) applyLocked(ctx context.Context) error {
	var (
		distance = m.desired()
		force    = m.retry || m.applied == nil || *m.applied != distance
	)

	err := m.apply(ctx, distance, force)
	m.appliedConfig = m.config()
	m.retry = err != nil
	if err != nil {
		return err
	}

	m.applied = &distance

	return nil
}
