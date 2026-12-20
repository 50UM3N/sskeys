package vpn

import (
	"context"
	"errors"
	"fmt"
)

// Setup describes only missing system tools. The installer receives neither
// the profile nor the operator's answers to other prompts.
type Setup struct {
	Missing []string
	Method  string
	install func(context.Context) error
}

// CheckTools is a local, read-only preflight. Only DNS and routing needs
// influence the list of packages. Call Install only after explicit consent.
func CheckTools(cfg Config) (Setup, error) {
	return setupPlan(Config{DNS: cfg.DNS, FullTunnel: cfg.FullTunnel})
}

// Install waits for the platform installer and verifies its actual result.
func (s Setup) Install(ctx context.Context, cfg Config) error {
	if s.install == nil {
		return errors.New("no installer selected")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.install(ctx); err != nil {
		return fmt.Errorf("WireGuard installation failed: %w", err)
	}
	remaining, err := CheckTools(cfg)
	if err != nil {
		return err
	}
	if len(remaining.Missing) > 0 {
		return fmt.Errorf("installer finished but still missing %v in standard directories", remaining.Missing)
	}
	return nil
}
