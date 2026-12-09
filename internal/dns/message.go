package dns

import "encoding/binary"

const (
	headerSize = 12

	// minUDPSize is the largest message every client takes over UDP, RFC 1035
	// section 4.2.1.
	minUDPSize = 512

	// typeOPT is the pseudo record a client that speaks EDNS adds to its
	// query, RFC 6891, its class field holds the largest message it takes.
	typeOPT = 41

	flagResponse  = 0x80 // QR, in the first byte of the flags
	flagTruncated = 0x02 // TC, in the first byte of the flags
)

// fit returns the answer the sender of query gets over UDP. An answer that is
// larger than what the client takes is replaced by its question with the TC
// bit set, the client asks again over TCP then, where the size does not matter.
//
// The relay may have fetched the answer over TCP, the upstream server did not
// have to fit it into a datagram, and a client reads no more than it asked
// for, so the answer would arrive cut short and be thrown away.
func fit(query, response []byte) []byte {
	if len(response) <= udpSize(query) {
		return response
	}
	end, ok := skipQuestions(query)
	if !ok || len(response) < headerSize {
		// Not a DNS message, nothing can be said about it.
		return response
	}

	truncated := make([]byte, end)
	copy(truncated, query[:end])
	// The flags and the response code are the ones of the answer.
	copy(truncated[2:4], response[2:4])
	truncated[2] |= flagResponse | flagTruncated
	// Only the question is left, the three other sections are empty.
	clear(truncated[6:headerSize])
	return truncated
}

// udpSize returns the largest answer the sender of query takes over UDP.
func udpSize(query []byte) int {
	off, ok := skipQuestions(query)
	if !ok {
		return minUDPSize
	}
	// The OPT record is in the additional section, the last one, the answer
	// and authority sections of a query are empty but they are skipped anyway.
	records := int(binary.BigEndian.Uint16(query[6:])) +
		int(binary.BigEndian.Uint16(query[8:])) +
		int(binary.BigEndian.Uint16(query[10:]))
	for range records {
		off, ok = skipName(query, off)
		// The type, the class, the TTL and the length of the data follow.
		if !ok || off+10 > len(query) {
			return minUDPSize
		}
		if binary.BigEndian.Uint16(query[off:]) == typeOPT {
			return max(minUDPSize, int(binary.BigEndian.Uint16(query[off+2:])))
		}
		off += 10 + int(binary.BigEndian.Uint16(query[off+8:]))
	}
	return minUDPSize
}

// skipQuestions returns the offset right behind the question section of a
// message.
func skipQuestions(msg []byte) (int, bool) {
	if len(msg) < headerSize {
		return 0, false
	}
	off := headerSize
	for range int(binary.BigEndian.Uint16(msg[4:])) {
		var ok bool
		off, ok = skipName(msg, off)
		// The type and the class follow the name.
		if !ok || off+4 > len(msg) {
			return 0, false
		}
		off += 4
	}
	return off, true
}

// skipName returns the offset right behind the domain name at off, RFC 1035
// section 4.1.4.
func skipName(msg []byte, off int) (int, bool) {
	for {
		if off >= len(msg) {
			return 0, false
		}
		length := int(msg[off])
		switch {
		case length == 0:
			return off + 1, true
		case length&0xC0 == 0xC0:
			// A pointer to the rest of the name ends it.
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		case length&0xC0 != 0:
			return 0, false
		}
		off += 1 + length
	}
}
