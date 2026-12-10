package tproxy

import (
	"errors"
	"fmt"
	"sync"

	"github.com/wzshiming/tproxy/internal/redirect"
)

// machine is the redirection of this machine, which every Capture goes through.
var machine = &redirection{newRedirector: redirect.New}

// redirection holds the rules that redirect the traffic of the machine: a machine has one set, so one Capture at a time holds it.
type redirection struct {
	// newRedirector is redirect.New, a test puts a fake in its place.
	newRedirector func(backend string, bypassRoutes []string, bypassPorts []int) (redirect.Redirector, error)

	mut sync.Mutex
	// rules are the rules installed, nil while nothing is redirected.
	rules redirect.Redirector
}

// install creates the rules of cfg and redirects the traffic of the machine to ports with them, unless rules are installed already.
func (m *redirection) install(cfg Config, ports redirect.Ports) (redirect.Redirector, error) {
	m.mut.Lock()
	defer m.mut.Unlock()
	if m.rules != nil {
		return nil, errors.New("tproxy: the traffic of the machine is already redirected by another Capture")
	}
	rules, err := m.newRedirector(cfg.Backend, cfg.bypassRoutes(), cfg.UDPBypassPorts)
	if err != nil {
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	if err := rules.Redirect(ports); err != nil {
		// Rules may have been installed before the failure.
		_ = rules.Close()
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	m.rules = rules
	return rules, nil
}

// remove removes rules, which install returned, and lets another Capture install its own.
func (m *redirection) remove(rules redirect.Redirector) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	if m.rules == rules {
		m.rules = nil
	}
	if err := rules.Close(); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	return nil
}
