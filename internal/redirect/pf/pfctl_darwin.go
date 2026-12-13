package pf

import (
	"bytes"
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
