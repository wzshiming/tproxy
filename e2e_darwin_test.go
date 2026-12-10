package tproxy_test

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// routeIPv6Destination gives the default interface machineAddress6 and routes the IPv6 test destination through gatewayAddress6 on it for the time of the test, it skips the test when it cannot.
func routeIPv6Destination(t *testing.T) {
	t.Helper()
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		t.Skipf("skipping, no default route: %s", bytes.TrimSpace(out))
	}
	var dev string
	for line := range strings.SplitSeq(string(out), "\n") {
		if _, name, ok := strings.Cut(strings.TrimSpace(line), "interface:"); ok {
			dev = strings.TrimSpace(name)
		}
	}
	if dev == "" {
		t.Skip("skipping, the default route has no interface")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Skipf("skipping, %s: %s: %v", strings.Join(args, " "), bytes.TrimSpace(out), err)
		}
	}
	run("ifconfig", dev, "inet6", machineAddress6, "prefixlen", "64", "alias")
	t.Cleanup(func() { _ = exec.Command("ifconfig", dev, "inet6", machineAddress6, "-alias").Run() })
	// The address is only used once duplicate address detection is done with it.
	for deadline := time.Now().Add(20 * time.Second); ; {
		out, _ := exec.Command("ifconfig", dev, "inet6").CombinedOutput()
		var line string
		for l := range strings.SplitSeq(string(out), "\n") {
			if strings.Contains(l, machineAddress6+" ") {
				line = l
			}
		}
		if line != "" && !strings.Contains(line, "tentative") {
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("skipping, %s is not usable: %q", machineAddress6, line)
		}
		time.Sleep(500 * time.Millisecond)
	}
	run("route", "-n", "add", "-inet6", "-host", testDestination6, gatewayAddress6)
	t.Cleanup(func() { _ = exec.Command("route", "-n", "delete", "-inet6", "-host", testDestination6).Run() })
}
