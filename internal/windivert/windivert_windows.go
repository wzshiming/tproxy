package windivert

import (
	"fmt"
	"syscall"
	"unsafe"
)

// MaxPacketSize is large enough for any IPv4 packet.
const MaxPacketSize = 0xFFFF

const (
	layerNetwork = 0
	shutdownBoth = 3

	// errAccessDenied is reported by WinDivertOpen when the process does not
	// have Administrator privileges.
	errAccessDenied = syscall.Errno(5)

	// ErrInsufficientBuffer is reported by Recv when the packet did not fit
	// into the buffer, the packet is truncated but the loop can go on.
	ErrInsufficientBuffer = syscall.Errno(122)

	// The bits of the flags word of a WINDIVERT_ADDRESS, the first two bytes
	// hold the layer and the event.
	flagOutbound = uint32(1) << 17
)

const (
	// DefaultPriority is the priority of the handles of Open, a good middle
	// ground.
	DefaultPriority int16 = 0

	// LowestPriority is the last priority a handle can have.
	LowestPriority int16 = -30000
)

var (
	dll                = syscall.NewLazyDLL("WinDivert.dll")
	procDivertOpen     = dll.NewProc("WinDivertOpen")
	procDivertRecv     = dll.NewProc("WinDivertRecv")
	procDivertSend     = dll.NewProc("WinDivertSend")
	procDivertShut     = dll.NewProc("WinDivertShutdown")
	procDivertClose    = dll.NewProc("WinDivertClose")
	procDivertChecksum = dll.NewProc("WinDivertHelperCalcChecksums")
)

// Handle is an open WinDivert handle.
type Handle = syscall.Handle

// InvalidHandle is what Open returns along with an error.
const InvalidHandle = syscall.InvalidHandle

// Address is a WINDIVERT_ADDRESS, the bit fields of the flags word are read
// and written with the methods below.
type Address struct {
	Timestamp int64
	Flags     uint32
	Reserved  uint32
	Data      [64]byte
}

func (a *Address) Outbound() bool {
	return a.Flags&flagOutbound != 0
}

func (a *Address) SetOutbound(outbound bool) {
	if outbound {
		a.Flags |= flagOutbound
		return
	}
	a.Flags &^= flagOutbound
}

// Open captures the packets that match the filter at the network layer.
func Open(filter string) (Handle, error) {
	return OpenAt(filter, DefaultPriority)
}

// OpenAt is Open with a priority of its own. A packet passes the handles from
// the highest priority to the lowest, and what a handle injects is only seen
// by the handles below it. The priority of Open is 0.
func OpenAt(filter string, priority int16) (Handle, error) {
	if err := dll.Load(); err != nil {
		return InvalidHandle, fmt.Errorf("WinDivert.dll is required: %w", err)
	}
	name, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return InvalidHandle, err
	}
	args := []uintptr{uintptr(unsafe.Pointer(name)), uintptr(layerNetwork), uintptr(priority)}
	args = append(args, uint64Arg(0)...)
	handle, _, errno := procDivertOpen.Call(args...)
	if Handle(handle) == InvalidHandle {
		if errno == errAccessDenied {
			return InvalidHandle, fmt.Errorf("redirecting the traffic needs Administrator privileges")
		}
		return InvalidHandle, fmt.Errorf("failed to open WinDivert with the filter %q: %w", filter, errno)
	}
	return Handle(handle), nil
}

func Recv(handle Handle, packet []byte, addr *Address) (int, error) {
	var recvLen uint32
	ok, _, errno := procDivertRecv.Call(uintptr(handle), uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)), uintptr(unsafe.Pointer(&recvLen)), uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return 0, errno
	}
	return int(recvLen), nil
}

func Send(handle Handle, packet []byte, addr *Address) error {
	ok, _, errno := procDivertSend.Call(uintptr(handle), uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)), 0, uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return errno
	}
	return nil
}

// CalcChecksums recalculates the checksums of a packet that was modified, an
// injected packet is dropped without them.
func CalcChecksums(packet []byte, addr *Address) error {
	args := []uintptr{uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)), uintptr(unsafe.Pointer(addr))}
	args = append(args, uint64Arg(0)...)
	ok, _, errno := procDivertChecksum.Call(args...)
	if ok == 0 {
		return errno
	}
	return nil
}

// Shutdown stops new packets from being queued, Recv fails once the queue is
// empty so the loop that reads it can stop.
func Shutdown(handle Handle) error {
	ok, _, errno := procDivertShut.Call(uintptr(handle), shutdownBoth)
	if ok == 0 {
		return errno
	}
	return nil
}

func Close(handle Handle) error {
	ok, _, errno := procDivertClose.Call(uintptr(handle))
	if ok == 0 {
		return errno
	}
	return nil
}

// uint64Arg splits a 64 bit argument into the words the calling convention of
// the platform expects.
func uint64Arg(value uint64) []uintptr {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		return []uintptr{uintptr(value)}
	}
	return []uintptr{uintptr(value), uintptr(value >> 32)}
}
