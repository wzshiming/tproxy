package pf

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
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

// TestFollowRoute checks that the rules are loaded again for the interface the default route moves to, and only then.
func TestFollowRoute(t *testing.T) {
	logPath := fakePfctl(t)
	// The watch of the real routes may ask for the interface too, while the test moves it.
	var mu sync.Mutex
	route, found := "en0", error(nil)
	move := func(to string, err error) {
		mu.Lock()
		defer mu.Unlock()
		route, found = to, err
	}
	old := defaultInterface
	defaultInterface = func(*family) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return route, found
	}
	t.Cleanup(func() { defaultInterface = old })

	pf := &Redirector{f: ipv4, bypassCidrs: cidr.Strings(reserved.Prefixes()), eni: "en0"}
	if err := pf.Redirect(spec.Ports{TCP: 1080}); err != nil {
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

	// The same interface, or none for now, leaves the rules as they are.
	pf.followRoute()
	move("", errors.New("no default route"))
	pf.followRoute()
	if got := loads(); got != 1 {
		t.Fatalf("the anchor was loaded %d times without a move, want 1", got)
	}

	move("en7", nil)
	pf.followRoute()
	if got := loads(); got != 2 {
		t.Fatalf("the anchor was loaded %d times after the move, want 2", got)
	}
	data, _ := os.ReadFile(logPath)
	if !strings.Contains(string(data), `dev = "en7"`) {
		t.Fatalf("the rules were not loaded for en7:\n%s", data)
	}
	pf.mut.Lock()
	eni := pf.eni
	pf.mut.Unlock()
	if eni != "en7" {
		t.Fatalf("the rules are known as loaded for %q, want en7", eni)
	}

	// Once closed, a move loads nothing.
	if err := pf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	move("en8", nil)
	pf.followRoute()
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
