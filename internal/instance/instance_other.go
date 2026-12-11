//go:build !unix && !windows

package instance

// acquire holds nothing, the platform has no backend to capture with.
func acquire() (func() error, error) {
	return nil, nil
}
