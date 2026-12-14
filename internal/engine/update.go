package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"

	"github.com/wzshiming/tproxy/internal/redirect"
	"github.com/wzshiming/tproxy/internal/rule"
)

// Update replaces the rules of c with the Rules of cfg and the Sets they name, while c is served or before. The Backend, the Listen and the Mark of cfg are those c was opened with, they cannot change.
//
// The listener and the sockets the rules still need stay, and so do the flows they serve; those the rules need and c has not are opened, and served at once when c is. The rules of the backend are replaced in place, the traffic of the machine never goes without them, see redirect.Redirector. Then the listener and the sockets no rule needs any more are closed: the TCP connections the listener accepted go on, the UDP sessions of a socket end with it.
// The traffic of a family that no rule captured before is redirected from then on, and the traffic of a family no rule captures any more is let alone.
// A flow to a destination the rules capture no more goes on as long as its socket stays.
//
// Nothing changes when Update fails: the sockets it opened are closed again and the rules that were installed before are installed again. It fails on a Config Open would refuse or that changes what cannot change, and once c is closed.
func (c *Capture) Update(ctx context.Context, cfg Config) error {
	cfg, err := cfg.resolved()
	if err != nil {
		return err
	}
	c.mut.Lock()
	defer c.mut.Unlock()
	if c.closed {
		return fmt.Errorf("tproxy: the Capture is closed: %w", net.ErrClosed)
	}
	if redirect.Name(cfg.Backend) != redirect.Name(c.cfg.Backend) || cfg.Listen != c.cfg.Listen || cfg.Mark.OrDefault() != c.cfg.Mark.OrDefault() {
		return errors.New("tproxy: Update cannot change the Backend, the Listen or the Mark of a Capture")
	}

	var changes []*familyChange
	rollback := func(err error) error {
		for _, ch := range slices.Backward(changes) {
			err = errors.Join(err, ch.rollback())
		}
		return err
	}
	noIPv6Now := false
	for _, family := range []redirect.Family{redirect.IPv4, redirect.IPv6} {
		if family == redirect.IPv6 && c.noIPv6 {
			continue
		}
		ch, err := c.prepare(ctx, cfg, family)
		if err != nil {
			if family == redirect.IPv6 && c.v6 == nil && noIPv6(err) {
				// The rules capture the IPv6 traffic for the first time, the machine or the backend has none: Open would leave it alone as well.
				noIPv6Now = true
				continue
			}
			return rollback(err)
		}
		if ch != nil {
			changes = append(changes, ch)
		}
	}
	if !slices.ContainsFunc(changes, func(ch *familyChange) bool { return ch.next != nil }) {
		return rollback(errNothingCaptured)
	}

	var errs []error
	for _, ch := range changes {
		errs = append(errs, ch.commit(c))
	}
	if noIPv6Now {
		c.noIPv6 = true
		if c.serving != nil {
			c.serving.opts.logf("the IPv6 traffic is not captured, the machine or the %s redirect backend has no IPv6", c.Backend)
		}
	}
	c.cfg = cfg
	return errors.Join(errs...)
}

// familyChange is what an Update changes of the capture of a family: the rules of the backend are installed already, the sockets are opened and not served yet, until commit; rollback undoes it.
type familyChange struct {
	family redirect.Family
	// prev is the capture of the family before the Update, nil when no rule captured it; next is the one after it, nil when no rule captures it any more. They are the same when the capture of the family stays.
	prev, next *familyCapture
	// cfg is the Config of the family, see Config.of, after the Update.
	cfg Config
	// sockets are those of next once the Update is done, opened are the ones of them the Update opened.
	sockets sockets
	opened  []io.Closer
	// rules are the rules of the backend after the Update.
	rules redirect.Rules
}

// family returns the capture of family, nil when no rule captures it.
func (c *Capture) family(family redirect.Family) *familyCapture {
	if family == redirect.IPv6 {
		return c.v6
	}
	return c.v4
}

func (c *Capture) setFamily(family redirect.Family, f *familyCapture) {
	if family == redirect.IPv6 {
		c.v6 = f
	} else {
		c.v4 = f
	}
}

// prepare opens what the capture of family needs for cfg and installs its rules, see familyChange; it returns nil when the family is captured neither before nor after.
func (c *Capture) prepare(ctx context.Context, cfg Config, family redirect.Family) (*familyChange, error) {
	prev := c.family(family)
	cfg = cfg.of(family)
	captures := cfg.captures(rule.TCP) || cfg.captures(rule.UDP)
	switch {
	case prev == nil && !captures:
		return nil, nil
	case prev == nil:
		next, err := openFamily(ctx, cfg, family)
		if err != nil {
			return nil, err
		}
		return &familyChange{family: family, next: next}, nil
	case !captures:
		// The rules of the family are removed once every family is ready, the traffic of the family keeps being captured until then.
		return &familyChange{family: family, prev: prev}, nil
	}
	s, opened, err := openSockets(ctx, cfg, family, prev.sockets)
	if err != nil {
		closeAll(opened)
		return nil, err
	}
	rules := s.redirectRules(cfg, family)
	if err := prev.rules.Redirect(rules); err != nil {
		closeAll(opened)
		err = fmt.Errorf("tproxy: %w", err)
		// A backend may have removed the rules it had before it failed.
		if restoreErr := prev.rules.Redirect(prev.installed); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("tproxy: restore the rules of the %s traffic: %w", family, restoreErr))
		}
		return nil, err
	}
	return &familyChange{family: family, prev: prev, next: prev, cfg: cfg, sockets: s, opened: opened, rules: rules}, nil
}

// rollback undoes what prepare did.
func (ch *familyChange) rollback() error {
	switch {
	case ch.prev == nil:
		err := machine.remove(ch.next.rules)
		ch.next.closeSockets()
		return err
	case ch.next == nil:
		return nil
	}
	closeAll(ch.opened)
	if err := ch.prev.rules.Redirect(ch.prev.installed); err != nil {
		return fmt.Errorf("tproxy: restore the rules of the %s traffic: %w", ch.family, err)
	}
	return nil
}

// commit makes the change the capture of the family of c: it serves the sockets that were opened when c is served, and closes those no rule needs any more.
func (ch *familyChange) commit(c *Capture) error {
	switch {
	case ch.prev == nil:
		c.setFamily(ch.family, ch.next)
		if c.serving != nil {
			ch.next.serve(c.serving)
			if ch.next.ln != nil {
				c.serving.opts.logf("the %sTCP traffic is redirected to %s", ch.next.prefix(), ch.next.ln.Addr())
			}
		}
		return nil
	case ch.next == nil:
		c.setFamily(ch.family, nil)
		err := machine.remove(ch.prev.rules)
		ch.prev.stopSockets()
		return err
	}
	f := ch.next
	prev := f.sockets
	f.sockets = ch.sockets
	f.installed = ch.rules
	f.setMatcher(ch.cfg.Rules)
	if prev.ln != nil && prev.ln != f.ln {
		f.stop(prev.ln)
	}
	for _, p := range prev.packets {
		if !slices.ContainsFunc(f.packets, func(q packetSocket) bool { return q.pc == p.pc }) {
			f.stop(p.pc)
		}
	}
	if c.serving == nil {
		return nil
	}
	for _, socket := range ch.opened {
		if socket == f.ln {
			f.serveListener(c.serving)
			c.serving.opts.logf("the %sTCP traffic is redirected to %s", f.prefix(), f.ln.Addr())
			continue
		}
		for _, p := range f.packets {
			if p.pc == socket {
				f.servePacket(c.serving, p)
			}
		}
	}
	return nil
}
