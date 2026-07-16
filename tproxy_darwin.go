package tproxy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

const (
	bypassTableName = "BYPASS_SNET"
	anchorName      = "tproxy"
	pfConfPath      = "/etc/pf.conf"
	loopbackDev     = "lo0"
	localHost       = "127.0.0.1"
)

// packetFilter drives pfctl(8).
//
// pf can only translate traffic that comes in on an interface, so outgoing
// traffic is first sent to the loopback interface with route-to and is then
// redirected to the proxy by a rdr rule on lo0.
//
// All rules live in their own anchor, the main ruleset only gets the two hooks
// of that anchor so the rules the system installed at startup keep working.
type packetFilter struct {
	mut         sync.Mutex
	bypassCidrs []string
	eni         string
	token       string
}

func newTProxy(byPassRoutes []string) (TProxy, error) {
	if _, err := exec.LookPath("pfctl"); err != nil {
		return nil, fmt.Errorf("pfctl is required: %w", err)
	}
	eni, err := findActiveInterface()
	if err != nil {
		return nil, err
	}
	return &packetFilter{bypassCidrs: byPassRoutes, eni: eni}, nil
}

func (pf *packetFilter) Redirect(snetPort int, dnsPort int, dnsHost string) error {
	if err := checkRedirect(snetPort, dnsPort, dnsHost); err != nil {
		return err
	}

	pf.mut.Lock()
	defer pf.mut.Unlock()

	mainRuleset, err := mainRuleset()
	if err != nil {
		return err
	}
	if err := pfctl(mainRuleset, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the main ruleset: %w", err)
	}
	if err := pfctl(pf.anchorRuleset(snetPort, dnsPort, dnsHost), "-a", anchorName, "-f", "-"); err != nil {
		return fmt.Errorf("failed to load the %q anchor: %w", anchorName, err)
	}
	if pf.token == "" {
		token, err := enablePacketFilter()
		if err != nil {
			return err
		}
		pf.token = token
	}
	return nil
}

func (pf *packetFilter) Close() error {
	pf.mut.Lock()
	defer pf.mut.Unlock()

	var errs []error
	if err := pfctl("", "-a", anchorName, "-F", "all"); err != nil {
		errs = append(errs, err)
	}
	if _, err := os.Stat(pfConfPath); err == nil {
		// Restoring the shipped configuration also drops the anchor hooks.
		if err := pfctl("", "-f", pfConfPath); err != nil {
			errs = append(errs, fmt.Errorf("failed to restore %s: %w", pfConfPath, err))
		}
	}
	if pf.token != "" {
		if err := pfctl("", "-X", pf.token); err != nil {
			errs = append(errs, err)
		}
		pf.token = ""
	}
	return errors.Join(errs...)
}

func (pf *packetFilter) anchorRuleset(snetPort int, dnsPort int, dnsHost string) string {
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "table <%s> { %s }\n", bypassTableName, strings.Join(ipv4Only(pf.bypassCidrs), " "))
	fmt.Fprintf(buf, "lo = %q\n", loopbackDev)
	fmt.Fprintf(buf, "dev = %q\n", pf.eni)

	// Every rule is bound to inet, only IPv4 is redirected. Without it the
	// route-to rules below would send IPv6 traffic to lo0 as well, where no rdr
	// rule can pick it up because the proxy listens on an IPv4 address.
	//
	// Translation rules have to be declared before any filter rule, and the
	// first matching one wins, so the exceptions come first.
	// Traffic between local addresses reaches lo0 without ever passing through
	// the physical interface, without these rules it would be redirected too.
	fmt.Fprintf(buf, "no rdr on $lo inet proto { tcp, udp } from any to <%s>\n", bypassTableName)
	if dnsHost != "" {
		fmt.Fprintf(buf, "no rdr on $lo inet proto { tcp, udp } from any to %s\n", dnsHost)
	}
	fmt.Fprintf(buf, "rdr on $lo inet proto tcp from any to any port 1:65535 -> %s port %d\n", localHost, snetPort)
	if dnsPort != 0 {
		fmt.Fprintf(buf, "rdr on $lo inet proto udp from any to any port 53 -> %s port %d\n", localHost, dnsPort)
	}

	// The proxy marks its own traffic with a TOS value, that traffic has to
	// leave the machine directly or it would be redirected to the proxy again.
	fmt.Fprintf(buf, "pass out quick on $dev inet proto { tcp, udp } from any to any tos 0x%02x\n", proxyMarkTOS)
	fmt.Fprintf(buf, "pass out quick on $dev inet proto { tcp, udp } from any to <%s>\n", bypassTableName)
	if dnsHost != "" {
		// The upstream DNS server is left alone entirely, the rule above kept
		// its own translation away and anything that is not passed here would
		// end up on lo0 with nothing to answer it.
		fmt.Fprintf(buf, "pass out quick on $dev inet proto { tcp, udp } from any to %s\n", dnsHost)
	}

	// Everything else is sent to the loopback interface where the rdr rules
	// above pick it up.
	fmt.Fprintf(buf, "pass out on $dev route-to $lo inet proto tcp from any to any port 1:65535 keep state\n")
	if dnsPort != 0 {
		fmt.Fprintf(buf, "pass out on $dev route-to $lo inet proto udp from any to any port 53 keep state\n")
	}
	return buf.String()
}

// mainRuleset returns the ruleset shipped by the system with the hooks of the
// tproxy anchor added to it.
func mainRuleset() (string, error) {
	base, err := os.ReadFile(pfConfPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("failed to read %s: %w", pfConfPath, err)
	}
	return insertAnchors(string(base)), nil
}

// insertAnchors hooks the tproxy anchor into the given main ruleset, pf wants
// the translation anchor to come after the other translation rules and before
// the first filter rule.
func insertAnchors(base string) string {
	rdrLine := fmt.Sprintf("rdr-anchor %q", anchorName)
	anchorLine := fmt.Sprintf("anchor %q", anchorName)

	lines := []string{}
	for line := range strings.SplitSeq(base, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == rdrLine || trimmed == anchorLine {
			continue
		}
		lines = append(lines, line)
	}

	rdrAt, filterAt, loadAt := -1, -1, -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case hasAnyPrefix(trimmed, "rdr", "nat", "binat"):
			rdrAt = i + 1
		case hasAnyPrefix(trimmed, "anchor", "pass", "block", "match", "antispoof"):
			if filterAt < 0 {
				filterAt = i
			}
		case hasAnyPrefix(trimmed, "load"):
			if loadAt < 0 {
				loadAt = i
			}
		}
	}

	anchorPos := len(lines)
	if loadAt >= 0 {
		anchorPos = loadAt
	}
	rdrPos := anchorPos
	if rdrAt >= 0 {
		rdrPos = min(rdrAt, anchorPos)
	} else if filterAt >= 0 {
		rdrPos = min(filterAt, anchorPos)
	}

	lines = insertAt(lines, anchorPos, anchorLine)
	lines = insertAt(lines, rdrPos, rdrLine)
	return strings.Join(lines, "\n")
}

func insertAt(lines []string, i int, line string) []string {
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:i]...)
	out = append(out, line)
	return append(out, lines[i:]...)
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

var tokenRegexp = regexp.MustCompile(`Token\s*:\s*(\d+)`)

// enablePacketFilter enables pf and returns the reference token, pf is only
// really turned off once every token is released, so other components of the
// system that rely on pf are not disturbed.
func enablePacketFilter() (string, error) {
	out, err := exec.Command("pfctl", "-E").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to enable pf: %s: %w", bytes.TrimSpace(out), err)
	}
	if token := tokenRegexp.FindSubmatch(out); token != nil {
		return string(token[1]), nil
	}
	return "", nil
}

func pfctl(stdin string, args ...string) error {
	cmd := exec.Command("pfctl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pfctl %s: %s: %w", strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
	return nil
}

func findActiveInterface() (string, error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to get the default route: %s: %w", bytes.TrimSpace(out), err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if _, name, ok := strings.Cut(strings.TrimSpace(line), "interface:"); ok {
			if name = strings.TrimSpace(name); name != "" {
				return name, nil
			}
		}
	}
	return "", errors.New("no default network interface found")
}
