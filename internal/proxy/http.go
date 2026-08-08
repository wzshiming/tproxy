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

	xproxy "golang.org/x/net/proxy"
)

func init() {
	xproxy.RegisterDialerType("http", newHTTPDialer)
}

// httpDialer connects through a HTTP proxy with the CONNECT method, it is
// registered so that proxy.FromURL understands http:// as well.
type httpDialer struct {
	proxy   string
	auth    string
	forward xproxy.Dialer
}

func newHTTPDialer(u *url.URL, forward xproxy.Dialer) (xproxy.Dialer, error) {
	d := &httpDialer{proxy: u.Host, forward: forward}
	if u.User != nil {
		password, _ := u.User.Password()
		d.auth = base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + password))
	}
	return d, nil
}

func (d *httpDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *httpDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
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
	if forward, ok := d.forward.(xproxy.ContextDialer); ok {
		return forward.DialContext(ctx, "tcp", d.proxy)
	}
	return d.forward.Dial("tcp", d.proxy)
}

// bufferedConn keeps the bytes that were read ahead of the payload.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func setDeadline(ctx context.Context, conn net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(dialTimeout)
	}
	return conn.SetDeadline(deadline)
}
