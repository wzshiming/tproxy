package windivert

import (
	"testing"
	"unsafe"
)

// TestAddressSize guards the layout of WINDIVERT_ADDRESS, the driver fills it
// in and reads it back.
func TestAddressSize(t *testing.T) {
	if got := unsafe.Sizeof(Address{}); got != 80 {
		t.Fatalf("Address is %d bytes, want 80", got)
	}
}

func TestSetOutbound(t *testing.T) {
	addr := new(Address)
	addr.SetOutbound(true)
	if !addr.Outbound() {
		t.Fatal("SetOutbound(true) did not set the flag")
	}
	addr.SetOutbound(false)
	if addr.Outbound() {
		t.Fatal("SetOutbound(false) did not clear the flag")
	}
}
