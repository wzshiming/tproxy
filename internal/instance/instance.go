// Package instance keeps two captures of one machine from running at once, in one process or in two: the rules of a machine are one set, and a second capture would take the first one's for the leftovers of a run that died, remove them, and later remove its own under it.
//
// The lock is released by the system when its process dies, however it dies: what a capture that died left behind is for the next one to clean up.
package instance

import (
	"errors"
)

// ErrInUse reports that a capture of the machine is open, in this process or in another.
var ErrInUse = errors.New("another tproxy is capturing the traffic of the machine")

// Lock is held while a capture is open.
type Lock struct {
	release func() error
}

// Acquire takes the lock of the machine, it fails with an error that wraps ErrInUse while another holder has it. On a platform without a lock, or a machine without the directory of the lock, the lock it returns holds nothing.
func Acquire() (*Lock, error) {
	release, err := acquire()
	if err != nil {
		return nil, err
	}
	return &Lock{release: release}, nil
}

// Release gives the lock back, it is safe to call more than once.
func (l *Lock) Release() error {
	if l == nil || l.release == nil {
		return nil
	}
	release := l.release
	l.release = nil
	return release()
}
