package cidr

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"slices"
)

// Range is a range of IPv4 addresses, both ends included.
type Range struct {
	First, Last uint32
}

// Merge turns the networks into the ranges of addresses they cover and joins
// the ones that overlap or follow each other. IPv6 networks are skipped, only
// IPv4 is redirected so they need no exception.
func Merge(cidrs []string) ([]Range, error) {
	ranges := make([]Range, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		first := ipNet.IP.To4()
		if first == nil {
			continue
		}
		value := binary.BigEndian.Uint32(first)
		ranges = append(ranges, Range{First: value, Last: value | ^binary.BigEndian.Uint32(ipNet.Mask)})
	}
	slices.SortFunc(ranges, func(a, b Range) int { return cmp.Compare(a.First, b.First) })

	merged := make([]Range, 0, len(ranges))
	for _, r := range ranges {
		last := len(merged) - 1
		if last >= 0 && (merged[last].Last == math.MaxUint32 || r.First <= merged[last].Last+1) {
			merged[last].Last = max(merged[last].Last, r.Last)
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// Contains reports whether one of the ranges, which are the result of Merge,
// holds the address.
func Contains(ranges []Range, addr uint32) bool {
	i, found := slices.BinarySearchFunc(ranges, addr, func(r Range, addr uint32) int {
		return cmp.Compare(r.First, addr)
	})
	// Without a range that starts at the address, the one before is the only
	// one that may hold it.
	return found || i > 0 && addr <= ranges[i-1].Last
}

// AddrString formats an IPv4 address held as a number.
func AddrString(value uint32) string {
	ip := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(ip, value)
	return ip.String()
}
