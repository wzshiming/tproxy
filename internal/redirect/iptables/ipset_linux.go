package iptables

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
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

// planSets returns the names of the ipsets of the destinations and of the sources of the rules of the family f, and the networks of each set: a rule of more than one destination gets one, and one of more than one source, the rules of the same networks share it.
func planSets(f *family, rules spec.Rules) (names ruleSets, sets map[string][]netip.Prefix) {
	names, sets = ruleSets{dst: map[int]string{}, src: map[int]string{}}, map[string][]netip.Prefix{}
	name := func(networks []netip.Prefix) string {
		for n, set := range sets {
			if slices.Equal(set, networks) {
				return n
			}
		}
		n := f.setPrefix + strconv.Itoa(len(sets))
		sets[n] = networks
		return n
	}
	for i, r := range rules {
		if len(r.Destinations) >= 2 {
			names.dst[i] = name(r.Destinations)
		}
		if len(r.Sources) >= 2 {
			names.src[i] = name(r.Sources)
		}
	}
	return names, sets
}
