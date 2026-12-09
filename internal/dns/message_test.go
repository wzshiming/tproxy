package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// testQuery builds the query for the A record of example.com, with the OPT
// record of a client that takes ednsSize bytes over UDP when it is not zero.
func testQuery(ednsSize int) []byte {
	query := []byte{
		0xbe, 0xef, // ID
		0x01, 0x00, // flags, recursion desired
		0, 1, 0, 0, 0, 0, 0, 0, // one question, the other sections are empty
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, 0, 1, // type A, class IN
	}
	if ednsSize != 0 {
		query[11] = 1 // one additional record
		query = append(query, 0, 0, typeOPT)
		query = binary.BigEndian.AppendUint16(query, uint16(ednsSize))
		query = append(query, 0, 0, 0, 0, 0, 0) // TTL and an empty data field
	}
	return query
}

// testResponse builds an answer to testQuery that is size bytes long, its
// records are padding, the relay never looks at them.
func testResponse(size int) []byte {
	question := testQuery(0)
	response := make([]byte, size)
	copy(response, question)
	response[2] = 0x81 // a response, recursion desired
	response[3] = 0x83 // recursion available, the name does not exist
	binary.BigEndian.PutUint16(response[6:], 9)
	return response
}

func TestUDPSize(t *testing.T) {
	withAnswer := testQuery(4096)
	// A record in front of the OPT record, it has to be skipped by its length.
	record := []byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4}
	opt := withAnswer[len(testQuery(0)):]
	withAnswer = append(append(append([]byte(nil), testQuery(0)...), record...), opt...)
	withAnswer[7], withAnswer[11] = 1, 1

	for _, test := range []struct {
		name  string
		query []byte
		want  int
	}{
		{"no edns", testQuery(0), 512},
		{"edns", testQuery(1232), 1232},
		{"the largest edns size", testQuery(65535), 65535},
		{"an edns size below the minimum", testQuery(100), 512},
		{"a record in front of the opt record", withAnswer, 4096},
		{"the opt record is cut short", testQuery(1232)[:len(testQuery(1232))-8], 512},
		{"the question is cut short", testQuery(0)[:20], 512},
		{"more questions than the message holds", append([]byte{0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0}, 0), 512},
		{"not a dns message", []byte("who-is-example"), 512},
		{"empty", nil, 512},
	} {
		if got := udpSize(test.query); got != test.want {
			t.Errorf("%s: udpSize = %d, want %d", test.name, got, test.want)
		}
	}
}

func TestFit(t *testing.T) {
	small := testResponse(512)
	if got := fit(testQuery(0), small); !bytes.Equal(got, small) {
		t.Fatalf("an answer that fits was changed")
	}
	large := testResponse(1232)
	if got := fit(testQuery(1232), large); !bytes.Equal(got, large) {
		t.Fatalf("an answer that fits the EDNS size of the client was changed")
	}

	for _, query := range [][]byte{testQuery(0), testQuery(1232)} {
		got := fit(query, testResponse(2000))
		question := testQuery(0)
		if len(got) != len(question) {
			t.Fatalf("the truncated answer is %d bytes, want the %d bytes of the question", len(got), len(question))
		}
		if !bytes.Equal(got[:2], question[:2]) {
			t.Errorf("the truncated answer has the ID %x, want %x", got[:2], question[:2])
		}
		// A truncated response that keeps the flags of the answer, the response
		// code included.
		if got[2] != 0x83 || got[3] != 0x83 {
			t.Errorf("the truncated answer has the flags %x, want 8383", got[2:4])
		}
		if !bytes.Equal(got[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0}) {
			t.Errorf("the truncated answer has the counts %v, want one question only", got[4:12])
		}
		if !bytes.Equal(got[12:], question[12:]) {
			t.Errorf("the truncated answer lost the question")
		}
	}

	// Nothing can be said about a message that is not DNS, it is left alone.
	opaque := bytes.Repeat([]byte("x"), 2000)
	if got := fit([]byte("who-is-example"), opaque); !bytes.Equal(got, opaque) {
		t.Fatalf("an answer to a query that is not DNS was changed")
	}
}

// TestServeTruncates checks that an answer the relay fetched over TCP is not
// handed to a client that cannot take it over UDP.
func TestServeTruncates(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				header := make([]byte, 2)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, binary.BigEndian.Uint16(header))); err != nil {
					return
				}
				response := testResponse(2000)
				binary.BigEndian.PutUint16(header, uint16(len(response)))
				conn.Write(append(header, response...))
			}()
		}
	}()

	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay := Server{Upstream: upstream.Addr().String(), Dialer: new(net.Dialer), OverTCP: true}
	done := make(chan error, 1)
	go func() { done <- relay.Serve(ctx, listener) }()

	for _, test := range []struct {
		name      string
		ednsSize  int
		wantSize  int
		truncated bool
	}{
		{"a client without edns", 0, len(testQuery(0)), true},
		{"a client that takes 1232 bytes", 1232, len(testQuery(0)), true},
		{"a client that takes 4096 bytes", 4096, 2000, false},
	} {
		client, err := net.Dial("udp", listener.LocalAddr().String())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		client.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Write(testQuery(test.ednsSize)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		buf := make([]byte, 65535)
		n, err := client.Read(buf)
		client.Close()
		if err != nil {
			t.Fatalf("%s: Read: %v", test.name, err)
		}
		if n != test.wantSize {
			t.Errorf("%s: the answer is %d bytes, want %d", test.name, n, test.wantSize)
		}
		if got := buf[2]&flagTruncated != 0; got != test.truncated {
			t.Errorf("%s: the TC bit is %v, want %v", test.name, got, test.truncated)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after its context was canceled")
	}
}
