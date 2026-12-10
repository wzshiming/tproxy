//go:build !linux && !darwin && !windows

package redirect

// DefaultBackend is the backend of the platform, none exists for this
// platform yet.
const DefaultBackend = ""
