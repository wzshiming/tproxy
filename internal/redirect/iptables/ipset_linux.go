package iptables

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

// restoreIPSets creates the sets of the destinations of the rules, each with its destinations.
func restoreIPSets(f *family, sets map[string][]netip.Prefix) error {
	if len(sets) == 0 {
		return nil
	}
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		lines = append(lines,
			"create "+name+" hash:net family "+f.setFamily+" hashsize 1024 maxelem 65536 -exist",
			"flush "+name,
		)
		for _, p := range sets[name] {
			lines = append(lines, "add "+name+" "+p.String()+" -exist")
		}
	}

	cmd := exec.Command("ipset", "restore")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ipset restore: %s: %w", bytes.TrimSpace(out), err)
	}
	return nil
}

// destroyIPSets destroys the sets of the family: those of the rules, which ipset lists, and those of the versions before. A set some rule still matches stays.
func destroyIPSets(f *family) {
	names := slices.Clone(f.legacySetNames)
	if out, err := exec.Command("ipset", "list", "-n").Output(); err == nil {
		for name := range strings.FieldsSeq(string(out)) {
			if strings.HasPrefix(name, f.setPrefix) {
				names = append(names, name)
			}
		}
	}
	for _, name := range names {
		_ = exec.Command("ipset", "destroy", name).Run()
	}
}
