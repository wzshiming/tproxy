package redirect

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/wzshiming/tproxy/cidr"
	"github.com/wzshiming/tproxy/internal/mark"
)

func (pf *packetFilter) anchorRuleset(snetPort int, dnsPort int, dnsHost string) string {
	buf := &strings.Builder{}
	fmt.Fprintf(buf, "table <%s> { %s }\n", bypassTableName, strings.Join(cidr.IPv4Only(pf.bypassCidrs), " "))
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
	fmt.Fprintf(buf, "pass out quick on $dev inet proto { tcp, udp } from any to any tos 0x%02x\n", mark.TOS)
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
