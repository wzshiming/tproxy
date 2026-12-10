package tproxy_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/windivert"
	"golang.org/x/sys/windows"
)

// routeIPv6Destination gives the interface of the default route machineAddress6 and routes the IPv6 test destination through gatewayAddress6 on it for the time of the test, it skips the test when it cannot.
func routeIPv6Destination(t *testing.T) {
	t.Helper()
	powershell := func(script string) (string, error) {
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
		return string(bytes.TrimSpace(out)), err
	}
	index, err := powershell("(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).ifIndex")
	if err != nil || index == "" {
		t.Skipf("skipping, no default route: %s: %v", index, err)
	}
	if out, err := powershell(fmt.Sprintf("New-NetIPAddress -InterfaceIndex %s -IPAddress %s -PrefixLength 64 -ErrorAction Stop | Out-Null", index, machineAddress6)); err != nil {
		t.Skipf("skipping, cannot add %s: %s: %v", machineAddress6, out, err)
	}
	t.Cleanup(func() {
		_, _ = powershell(fmt.Sprintf("Remove-NetIPAddress -IPAddress %s -Confirm:$false", machineAddress6))
	})
	if out, err := powershell(fmt.Sprintf("New-NetRoute -InterfaceIndex %s -DestinationPrefix %s/128 -NextHop %s -ErrorAction Stop | Out-Null", index, testDestination6, gatewayAddress6)); err != nil {
		t.Skipf("skipping, cannot route %s: %s: %v", testDestination6, out, err)
	}
	t.Cleanup(func() {
		_, _ = powershell(fmt.Sprintf("Remove-NetRoute -DestinationPrefix %s/128 -Confirm:$false", testDestination6))
	})

	// Nothing answers for the gateway, a neighbor entry of its own keeps the packets from waiting for neighbor discovery before they reach the capture.
	if out, err := powershell(fmt.Sprintf("New-NetNeighbor -InterfaceIndex %s -IPAddress %s -LinkLayerAddress 02-00-00-00-00-01 -State Permanent -ErrorAction Stop | Out-Null", index, gatewayAddress6)); err != nil {
		t.Skipf("skipping, cannot add a neighbor entry for %s: %s: %v", gatewayAddress6, out, err)
	}
	t.Cleanup(func() {
		_, _ = powershell(fmt.Sprintf("Remove-NetNeighbor -InterfaceIndex %s -IPAddress %s -Confirm:$false", index, gatewayAddress6))
	})
	sniffIPv6Destination(t)

	// The address is only used once duplicate address detection is done with it.
	deadline := time.Now().Add(20 * time.Second)
	for {
		state, _ := powershell(fmt.Sprintf("(Get-NetIPAddress -IPAddress %s).AddressState", machineAddress6))
		if strings.Contains(state, "Preferred") {
			return
		}
		if time.Now().After(deadline) {
			t.Skipf("skipping, %s is %q", machineAddress6, state)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// sniffIPv6Destination logs the TCP packets to and from the IPv6 test destination when the test fails, as the capture sees them before and after it handles them.
func sniffIPv6Destination(t *testing.T) {
	t.Helper()
	filter := fmt.Sprintf("ipv6 and tcp and (ipv6.DstAddr == %s or ipv6.SrcAddr == %s)", testDestination6, testDestination6)
	var mu sync.Mutex
	var seen []string
	for _, priority := range []int16{windivert.PriorityHighest, windivert.PriorityLowest} {
		handle, err := windivert.Open(filter, windivert.LayerNetwork, priority, windivert.FlagSniff|windivert.FlagRecvOnly)
		if err != nil {
			t.Logf("cannot watch the IPv6 traffic: %v", err)
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, windivert.MTUMax)
			for {
				var addr windivert.Address
				n, err := handle.Recv(buf, &addr)
				if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
					continue
				}
				if err != nil {
					return
				}
				mu.Lock()
				seen = append(seen, describeIPv6(priority, buf[:n], &addr))
				mu.Unlock()
			}
		}()
		t.Cleanup(func() {
			handle.Shutdown(windivert.ShutdownBoth)
			<-done
			handle.Close()
			if priority != windivert.PriorityHighest || !t.Failed() {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			t.Logf("%d IPv6 packets of the test destination:\n%s", len(seen), strings.Join(seen, "\n"))
		})
	}
}

func describeIPv6(priority int16, packet []byte, addr *windivert.Address) string {
	if len(packet) < ipv6HeaderLen+20 {
		return fmt.Sprintf("priority %d: a packet of %d bytes", priority, len(packet))
	}
	src := netip.AddrFrom16([16]byte(packet[8:24]))
	dst := netip.AddrFrom16([16]byte(packet[24:40]))
	tcp := packet[ipv6HeaderLen:]
	direction := "inbound"
	if addr.Outbound() {
		direction = "outbound"
	}
	return fmt.Sprintf("priority %d %s if %d: [%s]:%d -> [%s]:%d flags %#02x impostor %v",
		priority, direction, addr.Network().IfIdx, src, uint16(tcp[0])<<8|uint16(tcp[1]), dst, uint16(tcp[2])<<8|uint16(tcp[3]), tcp[13], addr.Impostor())
}

const ipv6HeaderLen = 40
