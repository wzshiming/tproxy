package iptables

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// restoreIPSet fills the set of the networks of the family that are never redirected.
func (r *Redirector) restoreIPSet() error {
	f := r.f
	lines := []string{
		"create " + f.setName + " hash:net family " + f.setFamily + " hashsize 1024 maxelem 65536 -exist",
		"flush " + f.setName,
	}
	for _, network := range f.networks(r.bypassCidrs) {
		lines = append(lines, "add "+f.setName+" "+network+" -exist")
	}

	cmd := exec.Command("ipset", "restore")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ipset restore: %s: %w", bytes.TrimSpace(out), err)
	}
	return nil
}
