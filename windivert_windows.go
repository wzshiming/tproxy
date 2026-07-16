package tproxy

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Bindings for the part of the WinDivert API that this package needs, the
// library is loaded lazily so the command still runs on a machine where it is
// not installed, for example to remove the rules of an earlier run.
// https://reqrypt.org/windivert-doc.html

const (
	divertLayerNetwork = 0
	divertShutdownBoth = 3

	// errorAccessDenied is reported by WinDivertOpen when the process does not
	// have Administrator privileges.
	errorAccessDenied = syscall.Errno(5)
	// errorInsufficientBuffer is reported by WinDivertRecv when the packet did
	// not fit into the buffer, the packet is truncated but the loop can go on.
	errorInsufficientBuffer = syscall.Errno(122)

	// The bits of the flags word of a WINDIVERT_ADDRESS, the first two bytes
	// hold the layer and the event.
	divertFlagOutbound = uint32(1) << 17
)

var (
	winDivertDLL       = syscall.NewLazyDLL("WinDivert.dll")
	procDivertOpen     = winDivertDLL.NewProc("WinDivertOpen")
	procDivertRecv     = winDivertDLL.NewProc("WinDivertRecv")
	procDivertSend     = winDivertDLL.NewProc("WinDivertSend")
	procDivertShut     = winDivertDLL.NewProc("WinDivertShutdown")
	procDivertClose    = winDivertDLL.NewProc("WinDivertClose")
	procDivertChecksum = winDivertDLL.NewProc("WinDivertHelperCalcChecksums")
)

// divertAddress is a WINDIVERT_ADDRESS, the bit fields of the flags word are
// read and written with the methods below.
type divertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved  uint32
	Data      [64]byte
}

func (a *divertAddress) setOutbound(outbound bool) {
	if outbound {
		a.Flags |= divertFlagOutbound
		return
	}
	a.Flags &^= divertFlagOutbound
}

func divertOpen(filter string, layer int, priority int, flags uint64) (syscall.Handle, error) {
	if err := winDivertDLL.Load(); err != nil {
		return syscall.InvalidHandle, fmt.Errorf("WinDivert.dll is required: %w", err)
	}
	name, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	args := []uintptr{uintptr(unsafe.Pointer(name)), uintptr(layer), uintptr(priority)}
	args = append(args, uint64Arg(flags)...)
	handle, _, errno := procDivertOpen.Call(args...)
	if syscall.Handle(handle) == syscall.InvalidHandle {
		if errno == errorAccessDenied {
			return syscall.InvalidHandle, fmt.Errorf("redirecting the traffic needs Administrator privileges")
		}
		return syscall.InvalidHandle, fmt.Errorf("failed to open WinDivert with the filter %q: %w", filter, errno)
	}
	return syscall.Handle(handle), nil
}

func divertRecv(handle syscall.Handle, packet []byte, addr *divertAddress) (int, error) {
	var recvLen uint32
	ok, _, errno := procDivertRecv.Call(uintptr(handle), uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)), uintptr(unsafe.Pointer(&recvLen)), uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return 0, errno
	}
	return int(recvLen), nil
}

func divertSend(handle syscall.Handle, packet []byte, addr *divertAddress) error {
	ok, _, errno := procDivertSend.Call(uintptr(handle), uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)), 0, uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return errno
	}
	return nil
}

// divertCalcChecksums recalculates the checksums of a packet that was
// modified, an injected packet is dropped without them.
func divertCalcChecksums(packet []byte, addr *divertAddress) error {
	args := []uintptr{uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)), uintptr(unsafe.Pointer(addr))}
	args = append(args, uint64Arg(0)...)
	ok, _, errno := procDivertChecksum.Call(args...)
	if ok == 0 {
		return errno
	}
	return nil
}

// divertShutdown stops new packets from being queued, WinDivertRecv fails once
// the queue is empty so the loop that reads it can stop.
func divertShutdown(handle syscall.Handle) error {
	ok, _, errno := procDivertShut.Call(uintptr(handle), divertShutdownBoth)
	if ok == 0 {
		return errno
	}
	return nil
}

func divertClose(handle syscall.Handle) error {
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
