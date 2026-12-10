package cidr

import (
	"fmt"
	"net/netip"
	"slices"
)

// Range6 is a range of IPv6 addresses, both ends included.
type Range6 struct {
	First, Last netip.Addr
}

// Merge6 is Merge for the IPv6 networks, the IPv4 ones are skipped.
func Merge6(cidrs []string) ([]Range6, error) {
	ranges := make([]Range6, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			continue
		}
		prefix = prefix.Masked()
		last := prefix.Addr().As16()
		for bit := prefix.Bits(); bit < 128; bit++ {
			last[bit/8] |= 0x80 >> (bit % 8)
		}
		ranges = append(ranges, Range6{First: prefix.Addr(), Last: netip.AddrFrom16(last)})
	}
	slices.SortFunc(ranges, func(a, b Range6) int { return a.First.Compare(b.First) })

	merged := make([]Range6, 0, len(ranges))
	for _, r := range ranges {
		last := len(merged) - 1
		// The address after the last one of the range, invalid when the range ends with the last address.
		if last >= 0 {
			next := merged[last].Last.Next()
			if !next.IsValid() || r.First.Compare(next) <= 0 {
				if r.Last.Compare(merged[last].Last) > 0 {
					merged[last].Last = r.Last
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// Contains6 reports whether one of the ranges, which are the result of Merge6, holds the address.
func Contains6(ranges []Range6, addr netip.Addr) bool {
	i, found := slices.BinarySearchFunc(ranges, addr, func(r Range6, addr netip.Addr) int {
		return r.First.Compare(addr)
	})
	return found || i > 0 && addr.Compare(ranges[i-1].Last) <= 0
}
