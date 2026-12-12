package iptables

import (
	"testing"
)

// conntrackSeeds adds tuples of both families to the corpus of f, as the kernel encodes them, and a few broken ones.
func conntrackSeeds(f *testing.F) {
	for _, tuple := range []flowTuple{
		udpTuple("192.168.1.5:40000", "8.8.8.8:443"),
		udpTuple("[2001:db8::5]:40000", "[2001:db8::1]:53"),
	} {
		encoded := parseAttrs(tupleAttr(ctaTupleOrig, tuple))[ctaTupleOrig]
		f.Add(encoded)
		f.Add(encoded[:len(encoded)/2])
	}
	f.Add([]byte{})
	f.Add([]byte{4, 0, 1, 0})
	f.Add([]byte{0xff, 0xff, 1, 0})
}

// FuzzParseAttrs checks that parseAttrs takes whatever the kernel may send without a panic, and that every attribute it finds lies within what it was given.
func FuzzParseAttrs(f *testing.F) {
	conntrackSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		total := 0
		for typ, payload := range parseAttrs(data) {
			if typ&^nlaTypeMask != 0 {
				t.Fatalf("parseAttrs kept the flags of the type %#x", typ)
			}
			total += 4 + len(payload)
		}
		if total > len(data) {
			t.Fatalf("parseAttrs found attributes of %d bytes in %d", total, len(data))
		}
	})
}

// FuzzParseTuple checks that parseTuple takes whatever the kernel may send without a panic, and that a flow it decodes is encoded back to one it decodes the same.
func FuzzParseTuple(f *testing.F) {
	conntrackSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		tuple, ok := parseTuple(data)
		if !ok {
			return
		}
		if !tuple.src.Addr().IsValid() || !tuple.dst.Addr().IsValid() || tuple.src.Addr().Is4() != tuple.dst.Addr().Is4() {
			t.Fatalf("parseTuple decoded the flow %v", tuple)
		}
		again, ok := parseTuple(parseAttrs(tupleAttr(ctaTupleOrig, tuple))[ctaTupleOrig])
		if !ok || again != tuple {
			t.Fatalf("parseTuple decoded %v, and %v, %v once it is encoded again", tuple, again, ok)
		}
	})
}
