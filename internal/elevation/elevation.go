// Package elevation holds the process-level seams of package elevated, which tests replace: whether the process has administrator privileges, and how a child is launched with them.
// They are not in package elevated, whose API they would be part of, so that the tests of other packages, such as those of cmd/tproxy, can replace them too.
package elevation

import (
	"context"

	"github.com/wzshiming/elevate"
)

var (
	// IsElevated reports whether the process already has administrator privileges.
	IsElevated = elevate.IsElevated
	// Launch starts a child behind the system's administrator prompt; nil is elevate.Launch.
	Launch func(ctx context.Context, exe string, args []string) (elevate.Proc, error)
)
