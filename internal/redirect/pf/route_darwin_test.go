package pf

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// fakePfctl puts a pfctl in the PATH that loads nothing and writes what it is given, arguments and rulesets, to the file it returns.
func fakePfctl(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pfctl.log")
	script := "#!/bin/sh\n" +
		"printf 'pfctl %s\\n' \"$*\" >> \"$TPROXY_PFCTL_LOG\"\n" +
		"cat >> \"$TPROXY_PFCTL_LOG\"\n" +
		"if [ \"$1\" = \"-E\" ]; then printf 'Token : 42\\n'; fi\n"
	if err := os.WriteFile(filepath.Join(dir, "pfctl"), []byte(script), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("TPROXY_PFCTL_LOG", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// TestFollowAddresses checks that the rules are loaded again once the interfaces have other addresses, and only then.
func TestFollowAddresses(t *testing.T) {
	logPath := fakePfctl(t)
	// The watch of the real routes may ask for the addresses too, while the test changes them.
	var mu sync.Mutex
	addrs := "192.0.2.1/24"
	change := func(to string) {
		mu.Lock()
		defer mu.Unlock()
		addrs = to
	}
	old := interfaceAddrs
	interfaceAddrs = func() string {
		mu.Lock()
		defer mu.Unlock()
		return addrs
	}
	t.Cleanup(func() { interfaceAddrs = old })

	pf := &Redirector{f: ipv4}
	if err := pf.Redirect(spec.Rules{{Network: spec.TCP, Local: true}, {Network: spec.TCP, To: 1080}}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	defer pf.Close()
	loads := func() int {
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		return strings.Count(string(data), "pfctl -a tproxy -f -")
	}
	if got := loads(); got != 1 {
		t.Fatalf("the anchor was loaded %d times, want 1", got)
	}

	// The same addresses leave the rules as they are.
	pf.followAddresses()
	if got := loads(); got != 1 {
		t.Fatalf("the anchor was loaded %d times without a change, want 1", got)
	}

	change("192.0.2.1/24 198.51.100.7/24")
	pf.followAddresses()
	if got := loads(); got != 2 {
		t.Fatalf("the anchor was loaded %d times after the change, want 2", got)
	}
	pf.mut.Lock()
	loaded := pf.addrs
	pf.mut.Unlock()
	if loaded != "192.0.2.1/24 198.51.100.7/24" {
		t.Fatalf("the rules are known as loaded with %q, want the new addresses", loaded)
	}
	pf.followAddresses()
	if got := loads(); got != 2 {
		t.Fatalf("the anchor was loaded %d times after a second look, want 2", got)
	}

	// Once closed, a change loads nothing.
	if err := pf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	change("203.0.113.9/24")
	pf.followAddresses()
	if got := loads(); got != 2 {
		t.Fatalf("the anchor was loaded %d times after Close, want 2", got)
	}
}

// TestWatchRoutes checks that the watch starts and stops on the routing socket of the machine.
func TestWatchRoutes(t *testing.T) {
	stop, err := watchRoutes(func() {})
	if err != nil {
		t.Fatalf("watchRoutes: %v", err)
	}
	stop()
	stop()
}
