package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/flowtest"
)

// readFrame reads a DNS message of a TCP conn, behind its length.
func readFrame(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeFrame(w io.Writer, b []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// upstream serves a DNS server over TCP on the loopback address that answers every query with the A record 192.0.2.1, and returns its address.
func upstream(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					b, err := readFrame(conn)
					if err != nil {
						return
					}
					var q dnsmessage.Message
					if q.Unpack(b) != nil || len(q.Questions) != 1 {
						return
					}
					reply := dnsmessage.Message{Header: q.Header, Questions: q.Questions}
					reply.Response = true
					reply.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
					}}
					packed, err := reply.Pack()
					if err != nil || writeFrame(conn, packed) != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

// TestHandler checks that a query of a TCP flow is answered with what the upstream answers, through a flow.Listener as the Handler is mounted.
func TestHandler(t *testing.T) {
	h := &Handler{Dialer: &net.Dialer{}, Upstreams: []string{upstream(t)}, Idle: 2 * time.Second}
	l := flow.NewListener()
	defer l.Close()
	go h.Serve(l)

	client, server := net.Pipe()
	defer client.Close()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.2:40000"), netip.MustParseAddrPort("10.0.0.53:53"), server)
	go l.ServeFlow(context.Background(), f)

	name := dnsmessage.MustNewName("example.com.")
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeFrame(client, query); err != nil {
		t.Fatal(err)
	}
	b, err := readFrame(client)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(b); err != nil {
		t.Fatal(err)
	}
	if reply.ID != 0x1234 || len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 1} {
		t.Fatalf("the answer is %+v, want the A record of the upstream under ID 0x1234", reply)
	}
}
