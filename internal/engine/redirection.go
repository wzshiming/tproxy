package engine

import (
	"errors"
	"fmt"
	"sync"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// machine is the redirection of this machine, which every Capture goes through.
var machine = &redirection{newRedirector: redirect.New}

// redirection holds the rules that redirect the traffic of the machine: a machine has one set for each address family, so one Capture at a time holds them.
type redirection struct {
	// newRedirector is redirect.New, a test puts a fake in its place.
	newRedirector func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error)

	mut sync.Mutex
	// rules are the rules installed for each family, nil while nothing of the family is redirected.
	rules map[redirect.Family]redirect.Redirector
}

// install creates the rules of cfg for the traffic of family and redirects that traffic with rules, unless rules are installed for it already. The error wraps errors.ErrUnsupported when the backend cannot redirect the family.
func (m *redirection) install(cfg Config, family redirect.Family, redirects redirect.Rules) (redirect.Redirector, error) {
	m.mut.Lock()
	defer m.mut.Unlock()
	if m.rules[family] != nil {
		return nil, errors.New("tproxy: the traffic of the machine is already redirected by another Capture")
	}
	rules, err := m.newRedirector(cfg.Backend, family, cfg.Mark, cfg.Gateway)
	if err != nil {
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	if err := rules.Redirect(redirects); err != nil {
		// Rules may have been installed before the failure.
		_ = rules.Close()
		return nil, fmt.Errorf("tproxy: %w", err)
	}
	if m.rules == nil {
		m.rules = map[redirect.Family]redirect.Redirector{}
	}
	m.rules[family] = rules
	return rules, nil
}

// remove removes rules, which install returned, and lets another Capture install its own.
func (m *redirection) remove(rules redirect.Redirector) error {
	m.mut.Lock()
	defer m.mut.Unlock()
	for family, installed := range m.rules {
		if installed == rules {
			delete(m.rules, family)
		}
	}
	if err := rules.Close(); err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	return nil
}
