package network

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/coreos/go-systemd/v22/dbus"
	"github.com/go-logr/logr"
	apiv2 "github.com/metal-stack/api/go/metalstack/api/v2"
	"github.com/metal-stack/os-installer/pkg/frr"
	osnet "github.com/metal-stack/os-installer/pkg/network"
)

const (
	MetalNetworkerConfig = "/etc/metal/install.yaml"
	frrConfig            = "/etc/frr/frr.conf"
)

// ConfigState returns a value that changes if the FRR configuration was written.
func ConfigState() string {
	info, err := os.Stat(frrConfig)
	if err != nil {
		return err.Error()
	}

	return fmt.Sprintf("%d %s", info.Size(), info.ModTime().Format(time.RFC3339Nano))
}

// installBootConfig makes systemd use the FRR configuration with the longest distance whenever the service starts.
// This is not done by the os-installer, because older versions of the firewall-controller do not reset the distance.
func installBootConfig(ctx context.Context, log logr.Logger) error {
	changed, err := frr.WriteBootDropIn(ctx, slog.New(logr.ToSlogHandler(log)), nil)
	if err != nil {
		return fmt.Errorf("unable to write frr drop-in: %w", err)
	}
	if !changed {
		return nil
	}

	err = reloadUnits(ctx)
	if err != nil {
		// without the file, the next reconciliation tries it again
		return errors.Join(fmt.Errorf("unable to reload systemd units: %w", err), os.Remove(frr.FRRBootDropInPath))
	}

	return nil
}

func reloadUnits(ctx context.Context) error {
	dbc, err := dbus.NewWithContext(ctx)
	if err != nil {
		return fmt.Errorf("unable to connect to dbus: %w", err)
	}
	defer dbc.Close()

	return dbc.ReloadContext(ctx)
}

// ReconcileNetwork reconciles the network settings for a firewall
// The AS path of the announced routes is extended by the given amount of hops.
// Changes both the FRR-Configuration and Nftable rules when network prefixes or FRR template changes
func ReconcileNetwork(ctx context.Context, log logr.Logger, allocation *apiv2.MachineAllocation, frrVersion *semver.Version, hops uint8, forceReload bool) (bool, error) {
	changed, err := frr.Render(ctx, &frr.Config{
		Log:         slog.New(logr.ToSlogHandler(log)),
		Reload:      true,
		ForceReload: forceReload,
		Validate:    true,
		Network:     osnet.New(allocation),
		FRRVersion:  frrVersion,

		Distance: hops,
		// the health and the distance are unknown after a reboot
		WriteBootConfig: true,
	})
	if err != nil {
		return changed, fmt.Errorf("error during network reconciliation: %w", err)
	}

	if err := installBootConfig(ctx, log); err != nil {
		return changed, err
	}

	return changed, nil
}
