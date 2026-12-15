package elevated

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tproxy/internal/elevation"
)

// testLauncher makes the process look unprivileged, fails t should the package's own launch be used, and returns
// a launcher that records the arguments of each launch and fails with ErrDenied.
func testLauncher(t *testing.T) (elevate.Launcher, *[][]string) {
	t.Helper()
	prevLaunch, prevElevated := elevation.Launch, elevation.IsElevated
	t.Cleanup(func() { elevation.Launch, elevation.IsElevated = prevLaunch, prevElevated })
	elevation.IsElevated = func() bool { return false }
	elevation.Launch = func(context.Context, string, []string) (elevate.Proc, error) {
		t.Error("launched with the package's launch, not the one given")
		return nil, errors.New("unused")
	}
	var calls [][]string
	return func(_ context.Context, exe string, args []string) (elevate.Proc, error) {
		if exe == "" {
			t.Error("the launcher got no executable")
		}
		calls = append(calls, args)
		return nil, elevate.ErrDenied
	}, &calls
}

func TestRunWithLaunchesWithTheLauncher(t *testing.T) {
	launcher, calls := testLauncher(t)
	run := func(context.Context, []string, io.Writer) error {
		t.Error("run ran in this process, which is not privileged")
		return nil
	}
	if err := RunWith(t.Context(), launcher, []string{"-x"}, io.Discard, run); !errors.Is(err, ErrDenied) {
		t.Errorf("RunWith = %v, want ErrDenied from the launcher", err)
	}
	if len(*calls) != 1 || len((*calls)[0]) == 0 || (*calls)[0][0] != Command || (*calls)[0][len((*calls)[0])-1] != "-x" {
		t.Errorf("the launcher got %q, want %s, where to connect, then -x", *calls, Command)
	}
}

func TestCleanWithLaunchesWithTheLauncher(t *testing.T) {
	launcher, calls := testLauncher(t)
	if err := CleanWith(t.Context(), launcher, "pf"); !errors.Is(err, ErrDenied) {
		t.Errorf("CleanWith = %v, want ErrDenied from the launcher", err)
	}
	if len(*calls) != 1 || (*calls)[0][0] != Command || (*calls)[0][len((*calls)[0])-1] != "-backend=pf" {
		t.Errorf("the launcher got %q, want %s, where to connect, %s, then -backend=pf", *calls, Command, cleanCommand)
	}
}
