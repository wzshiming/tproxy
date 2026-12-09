package divert

import (
	"fmt"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/windivert"
)

// TestOpenWithManyNetworks opens a handle with more bypassed networks than fit
// into a filter of the driver, it has to open either way. The test says which
// way it went, the limit is the one of the driver that is installed.
func TestOpenWithManyNetworks(t *testing.T) {
	probe, err := windivert.Open("false")
	if err != nil {
		t.Skipf("skipping, %v", err)
	}
	_ = windivert.Close(probe)

	// Single addresses with a gap between each of them, they cannot be merged.
	const networks = 2000
	w := &Redirector{bypassPorts: []int{67, 68}}
	for i := range networks {
		w.bypassCidrs = append(w.bypassCidrs, fmt.Sprintf("11.0.%d.%d/32", i/128, i%128*2))
	}

	handle, bypass, err := w.open(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Nothing reads the handle, it must not hold on to the traffic of the machine.
	_ = windivert.Close(handle)

	switch len(bypass) {
	case 0:
		t.Logf("the filter of the driver took all %d networks", networks)
	case networks:
		t.Logf("the filter of the driver did not take %d networks, the loop tells them apart", networks)
	default:
		t.Fatalf("open returned %d networks for the loop, want all %d or none", len(bypass), networks)
	}
}
