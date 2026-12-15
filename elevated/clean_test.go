package elevated

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tproxy/internal/elevation"
)

// testCleanBackend has Clean remove the rules with clean in place of tproxy.Clean.
func testCleanBackend(t *testing.T, clean func(backend string) error) {
	t.Helper()
	prev := cleanBackend
	t.Cleanup(func() { cleanBackend = prev })
	cleanBackend = clean
}

// testNotElevated has the process go without administrator privileges.
func testNotElevated(t *testing.T) {
	t.Helper()
	prev := elevation.IsElevated
	t.Cleanup(func() { elevation.IsElevated = prev })
	elevation.IsElevated = func() bool { return false }
}

// notRun is the RunFunc of a helper that Clean is to serve in its place.
func notRun(t *testing.T) RunFunc {
	return func(context.Context, []string, io.Writer) error {
		t.Error("the helper ran the RunFunc of the program for Clean")
		return nil
	}
}

func TestCleanCleansInTheHelperWithoutPrivileges(t *testing.T) {
	testNotElevated(t)
	testChildRun(t, notRun(t))
	var cleaned []string
	testCleanBackend(t, func(backend string) error {
		cleaned = append(cleaned, backend)
		return nil
	})
	for _, backend := range []string{"nftables", ""} {
		if err := Clean(t.Context(), nil, backend); err != nil {
			t.Fatalf("Clean(%q) = %v", backend, err)
		}
	}
	if len(cleaned) != 2 || cleaned[0] != "nftables" || cleaned[1] != "" {
		t.Fatalf("the helper cleaned %q, want nftables, then the default backend", cleaned)
	}
}

func TestCleanSaysWhyTheHelperFailed(t *testing.T) {
	testNotElevated(t)
	testChildRun(t, notRun(t))
	testCleanBackend(t, func(string) error { return errors.New(`tproxy: unknown redirect backend "nope"`) })
	if err := Clean(t.Context(), nil, "nope"); err == nil || err.Error() != `tproxy: unknown redirect backend "nope"` {
		t.Fatalf("Clean = %v, want what the helper said", err)
	}
}

func TestCleanCleansInThisProcessWithPrivileges(t *testing.T) {
	prev, prevLaunch := elevation.IsElevated, elevation.Launch
	t.Cleanup(func() { elevation.IsElevated, elevation.Launch = prev, prevLaunch })
	elevation.IsElevated = func() bool { return true }
	elevation.Launch = func(context.Context, string, []string) (elevate.Proc, error) {
		t.Error("Clean launched a helper in a process with administrator privileges")
		return nil, errors.New("no launch")
	}
	failure := errors.New("tproxy: iptables failed")
	var cleaned []string
	testCleanBackend(t, func(backend string) error {
		cleaned = append(cleaned, backend)
		return failure
	})
	if err := Clean(t.Context(), nil, "iptables"); err != failure || len(cleaned) != 1 || cleaned[0] != "iptables" {
		t.Fatalf("Clean = %v after cleaning %q, want the error of tproxy.Clean of iptables", err, cleaned)
	}
}

func TestCleanSaysThePromptWasDeclined(t *testing.T) {
	testNotElevated(t)
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	elevation.Launch = func(context.Context, string, []string) (elevate.Proc, error) { return nil, elevate.ErrDenied }
	testCleanBackend(t, func(string) error {
		t.Error("cleaned without the privileges")
		return nil
	})
	if err := Clean(t.Context(), nil, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("Clean = %v, want ErrDenied", err)
	}
}

func TestCleanRefusesArgumentsThatAreNotThoseOfClean(t *testing.T) {
	testCleanBackend(t, func(string) error {
		t.Error("cleaned for arguments that are not those of Clean")
		return nil
	})
	for _, args := range [][]string{{cleanCommand}, {cleanCommand, "iptables"}, {cleanCommand, "-backend=", "x"}} {
		if err := clean(t.Context(), args, io.Discard); err == nil {
			t.Errorf("clean(%q) = nil", args)
		}
	}
}
