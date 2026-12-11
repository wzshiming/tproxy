//go:build unix

package instance

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// paths are where the lock file is looked for, the first directory that exists holds it. Only root writes there, the lock cannot be planted by another user.
var paths = []string{"/run/tproxy.lock", "/var/run/tproxy.lock"}

func acquire() (func() error, error) {
	for _, path := range paths {
		release, err := acquireFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		return release, err
	}
	// No directory to keep the lock in: nothing to share it with either.
	return nil, nil
}

// acquireFile locks the file at path with flock(2), which the kernel releases with the last descriptor of the open file: the descriptor is closed on exec, a program the holder starts does not keep the lock. Two opens of the file in one process lock apart, as in two.
func acquireFile(path string) (func() error, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	if err := flock(f); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, busy(path)
		}
		return nil, fmt.Errorf("failed to lock %s: %w", path, err)
	}
	// The process id tells who holds the lock, the next one to ask says so.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return f.Close, nil
}

func flock(f *os.File) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var lockErr error
	if err := raw.Control(func(fd uintptr) {
		for {
			lockErr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
			if lockErr != syscall.EINTR {
				return
			}
		}
	}); err != nil {
		return err
	}
	return lockErr
}

// busy is the error of a lock held by another, with the process id its holder wrote.
func busy(path string) error {
	pid, err := os.ReadFile(path)
	if id := strings.TrimSpace(string(pid)); err == nil && id != "" {
		return fmt.Errorf("%w (pid %s holds %s)", ErrInUse, id, path)
	}
	return fmt.Errorf("%w (%s is locked)", ErrInUse, path)
}
