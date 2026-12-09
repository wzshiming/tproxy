package divert

import (
	"errors"
	"fmt"

	"github.com/wzshiming/windivert"
	"golang.org/x/sys/windows"
)

const (
	// defaultPriority is the priority of the first handle, a good middle
	// ground.
	defaultPriority int16 = 0

	// lowestPriority is the last priority a handle can have.
	lowestPriority int16 = windivert.PriorityLowest
)

// openHandle captures the packets that match the filter at the network layer.
// A packet passes the handles from the highest priority to the lowest, and
// what a handle injects is only seen by the handles below it.
func openHandle(filter string, priority int16) (*windivert.Handle, error) {
	handle, err := windivert.Open(filter, windivert.LayerNetwork, priority, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("redirecting the traffic needs Administrator privileges")
		}
		return nil, fmt.Errorf("failed to open WinDivert with the filter %q: %w", filter, err)
	}
	return handle, nil
}

// CheckPrivileges reports whether a WinDivert handle can be opened, which
// needs Administrator privileges and the WinDivert driver, installed on demand
// by the first handle.
func CheckPrivileges() error {
	// The filter matches nothing, so the traffic of the machine is left alone.
	handle, err := openHandle("false", defaultPriority)
	if err != nil {
		return err
	}
	return handle.Close()
}
