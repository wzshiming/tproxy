package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// httpDialer connects through a HTTP proxy with the CONNECT method, which
// carries TCP only.
type httpDialer struct {
	proxy   string
	auth    string
	forward Dialer
}

func newHTTPDialer(u *url.URL, forward Dialer) *httpDialer {
	address := u.Host
	if u.Port() == "" {
		address = net.JoinHostPort(u.Hostname(), "80")
	}
	d := &httpDialer{proxy: address, forward: forward}
	if u.User != nil {
		password, _ := u.User.Password()
		d.auth = base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + password))
	}
	return d
}

func (d *httpDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("a HTTP proxy cannot carry %s", network)
	}

	conn, err := d.dialProxy(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to reach the proxy %s: %w", d.proxy, err)
	}
	if err := setDeadline(ctx, conn); err != nil {
		conn.Close()
		return nil, err
	}

	request := &strings.Builder{}
	fmt.Fprintf(request, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address)
	if d.auth != "" {
		fmt.Fprintf(request, "Proxy-Authorization: Basic %s\r\n", d.auth)
	}
	request.WriteString("\r\n")

	if _, err := io.WriteString(conn, request.String()); err != nil {
		conn.Close()
		return nil, err
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("the proxy refused the connection: %s", resp.Status)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	if reader.Buffered() == 0 {
		return conn, nil
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

func (d *httpDialer) dialProxy(ctx context.Context) (net.Conn, error) {
	return d.forward.DialContext(ctx, "tcp", d.proxy)
}

// bufferedConn keeps the bytes that were read ahead of the payload.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// CloseWrite shuts down the sending half of the connection, the relay passes
// the end of the data of a client on with it.
func (c *bufferedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Conn.Close()
}

func setDeadline(ctx context.Context, conn net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(dialTimeout)
	}
	return conn.SetDeadline(deadline)
}
