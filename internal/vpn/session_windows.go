package vpn

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// startSession creates the native WireGuard tunnel as a demand-start service.
// Unlike /installtunnelservice this cannot replace a stopped service or enable
// autostart. The handle stays open, binding cleanup to this exact instance.
func startSession(path string, cfg Config) (*Session, error) {
	exe, err := wireGuardTool("wireguard")
	if err != nil {
		return nil, err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("opening Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.CreateService(serviceName, exe, mgr.Config{
		DisplayName:  "WireGuard Tunnel: " + tunnel,
		StartType:    mgr.StartManual,
		ErrorControl: mgr.ErrorNormal,
		Dependencies: []string{"Nsi", "TcpIp"},
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "/tunnelservice", path)
	if err != nil {
		return nil, fmt.Errorf("creating WireGuard tunnel service: %w", err)
	}
	if err := service.Start(); err != nil {
		return nil, errors.Join(fmt.Errorf("starting WireGuard tunnel service: %w", err), removeService(service))
	}
	return &Session{
		status: func() (State, error) {
			return (query{}).inspect(path, cfg)
		},
		stop: sync.OnceValue(func() error { return removeService(service) }),
	}, nil
}

// stopTunnel handles explicit disconnects, including stopped services created
// by older releases. Recheck ownership with the service handle held.
func stopTunnel(path string, cfg Config) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errAdministrator
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	state, err := (query{}).inspect(path, cfg)
	if err != nil || !state.Installed {
		service.Close()
		return err
	}
	return removeService(service)
}

// removeService stops the tunnel before deleting and closing its handle.
// Windows temporarily rejects stop requests while handling a start request.
func removeService(service *mgr.Service) error {
	defer service.Close()
	deadline := time.Now().Add(10 * time.Second)
	requested := false
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("checking WireGuard service: %w", err)
		}
		if status.State == svc.Stopped {
			if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				return fmt.Errorf("removing WireGuard service: %w", err)
			}
			return nil
		}
		if !requested && status.State != svc.StartPending && status.State != svc.StopPending {
			_, err := service.Control(svc.Stop)
			if err != nil && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return fmt.Errorf("stopping WireGuard service: %w", err)
			}
			requested = err == nil
		}
		if time.Now().After(deadline) {
			return errors.New("WireGuard service did not stop in time, check its status before retrying")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
