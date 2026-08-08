//go:build !linux && !darwin && !windows

package redirect

// No backend exists for this platform yet.
var backends []backend
