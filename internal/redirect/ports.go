package redirect

import (
	"fmt"
	"slices"
)

// DefaultBypassPorts are the UDP ports that are never redirected. They carry
// the traffic a machine needs to find its way around the local network, it has
// no business on the other side of a proxy and answering it from there breaks
// the service.
var DefaultBypassPorts = []int{
	67,   // DHCP server
	68,   // DHCP client
	137,  // NetBIOS name service
	138,  // NetBIOS datagram service
	1900, // SSDP
	5353, // mDNS
}

// normalizePorts prepends the ports that are always bypassed and validates the
// ports of the user, the result is sorted and free of duplicates.
func normalizePorts(bypassPorts []int) ([]int, error) {
	ports := slices.Clone(DefaultBypassPorts)
	for _, port := range bypassPorts {
		if port <= 0 || port > 65535 {
			return nil, fmt.Errorf("invalid bypass port %d", port)
		}
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}
