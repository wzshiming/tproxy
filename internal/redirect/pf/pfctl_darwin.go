package pf

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var tokenRegexp = regexp.MustCompile(`Token\s*:\s*(\d+)`)

// enablePacketFilter enables pf and returns the reference token, pf is only really turned off once every token is released, so other components of the system that rely on pf are not disturbed.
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

// defaultInterface returns the interface of the default route of the family, which the rules redirect what leaves through. A machine without an IPv6 default route sends its IPv6 traffic, if any, the way of the IPv4 one. A test puts a fake in its place.
var defaultInterface = func(f *family) (string, error) {
	if f == ipv6Family {
		if eni, err := findActiveInterface("-inet6"); err == nil {
			return eni, nil
		}
	}
	return findActiveInterface("-inet")
}

// findActiveInterface returns the interface of the default route of the address family of route(8), -inet or -inet6.
func findActiveInterface(family string) (string, error) {
	out, err := exec.Command("route", "-n", "get", family, "default").CombinedOutput()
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
