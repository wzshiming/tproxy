package flowrelay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
)

// ttAddrInUse is the error a connect fails with when its port is taken, as addrInUse tells it on this platform.
func ttAddrInUse(test *testing.T) error {
	for _, err := range ttAddrInUseErrors {
		if addrInUse(err) {
			return &net.OpError{Op: "dial", Net: "tcp", Err: fmt.Errorf("connect: %w", err)}
		}
	}
	test.Fatal("no error of a port taken")
	return nil
}

func TestDialLoopbackConnectsAgainFromAnotherPort(test *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	defer ln.Close()
	taken := ttAddrInUse(test)
	for _, scenario := range []struct {
		name  string
		fails int
		err   error
		want  error
		tries int
	}{
		{name: "connects", tries: 1},
		{name: "port taken, then connects", fails: 3, err: taken, tries: 4},
		{name: "port taken every time", fails: loopbackAttempts, err: taken, want: taken, tries: loopbackAttempts},
		{name: "refused at once", fails: loopbackAttempts, err: errors.New("refused"), want: errors.New("refused"), tries: 1},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			previous := dialTCP
			defer func() { dialTCP = previous }()
			tries := 0
			dialTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
				tries++
				if tries <= scenario.fails {
					return nil, scenario.err
				}
				return previous(ctx, network, address)
			}
			conn, err := dialLoopback(context.Background(), ln.Addr().String())
			if conn != nil {
				conn.Close()
			}
			if (err == nil) != (scenario.want == nil) || err != nil && err.Error() != scenario.want.Error() {
				test.Fatalf("dialled with %v, want %v", err, scenario.want)
			}
			if tries != scenario.tries {
				test.Fatalf("connected %d times, want %d", tries, scenario.tries)
			}
		})
	}
}
