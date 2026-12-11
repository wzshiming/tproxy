package instance

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// mutexName names the mutex of the machine, in the global namespace every session of the machine shares.
const mutexName = `Global\tproxy`

// acquire creates the named mutex, which exists for as long as a handle of it is open: the system closes the handles of a process that dies, however it dies. A mutex that exists already is held by another, in this process or in another.
func acquire() (func() error, error) {
	name, err := windows.UTF16PtrFromString(mutexName)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(handle)
		return nil, fmt.Errorf("%w (the mutex %s exists)", ErrInUse, mutexName)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create the mutex %s: %w", mutexName, err)
	}
	return func() error { return windows.CloseHandle(handle) }, nil
}
