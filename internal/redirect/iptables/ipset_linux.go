package iptables

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"

	"github.com/wzshiming/tproxy/internal/cidr"
)

// restoreIPSet fills the set of the networks that are never redirected.
func (r *Redirector) restoreIPSet() error {
	lines := []string{
		"create " + bypassSetName + " hash:net family inet hashsize 1024 maxelem 65536 -exist",
		"flush " + bypassSetName,
	}
	for _, network := range cidr.IPv4Only(r.bypassCidrs) {
		lines = append(lines, "add "+bypassSetName+" "+network+" -exist")
	}

	cmd := exec.Command("ipset", "restore")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ipset restore: %s: %w", bytes.TrimSpace(out), err)
	}
	return nil
}
