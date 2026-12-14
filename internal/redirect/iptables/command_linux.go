package iptables

import (
	"bytes"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// restore installs the rules of the input of iptables-restore next to those that are there already. The table of a batch changes at once, with all of its rules or with none.
func (f *family) restore(input string) error {
	cmd := exec.Command(f.restoreCommand, "-w", "--noflush")
	cmd.Stdin = strings.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s: %w", f.restoreCommand, bytes.TrimSpace(out), err)
	}
	return nil
}

// run runs the command of the family, waiting for the lock of the tables when another program is changing them instead of failing on it.
func (f *family) run(args ...string) error {
	_, err := f.output(args...)
	return err
}

// output runs the command of the family like run does and returns what it printed.
func (f *family) output(args ...string) (string, error) {
	out, err := exec.Command(f.command, append([]string{"-w"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %s: %w", f.command, strings.Join(args, " "), bytes.TrimSpace(out), err)
	}
	return string(out), nil
}

// packetPorts returns the local ports the rules of a chain redirect datagrams to, chain is what iptables -S prints for it.
func packetPorts(chain string) []int {
	var ports []int
	for line := range strings.SplitSeq(chain, "\n") {
		fields := strings.Fields(line)
		proto, to := slices.Index(fields, "-p"), slices.Index(fields, "--to-ports")
		if proto < 0 || to < 0 || proto+1 >= len(fields) || to+1 >= len(fields) || fields[proto+1] != "udp" {
			continue
		}
		port, err := strconv.Atoi(fields[to+1])
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		ports = append(ports, port)
	}
	return ports
}
