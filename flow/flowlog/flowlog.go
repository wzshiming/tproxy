// Package flowlog logs the flows a flow.Handler serves, and the dials and listens that fail for them. Wrap a handler, usually the flow.Mux, with Handler, and give the handlers a Dialer to dial and listen through.
package flowlog

import (
	"context"
	"net"

	"github.com/wzshiming/tproxy/flow"
	"github.com/wzshiming/tproxy/internal/logflow"
)

// Logger is what the package logs each line with; a *log.Logger is one.
type Logger interface {
	Printf(format string, v ...any)
}

// Dialer dials and listens for the handlers, logging each dial and listen that fails with the client it was for, the flow.ClientAddr of its ctx.
type Dialer struct {
	// Dialer dials.
	Dialer flow.Dialer
	// ListenConfig listens.
	ListenConfig flow.ListenConfig
	// Logger is logged with; nil is log.Default().
	Logger Logger
}

var (
	_ flow.Dialer       = (*Dialer)(nil)
	_ flow.ListenConfig = (*Dialer)(nil)
)

func (d *Dialer) logged() *logflow.Dialer {
	return &logflow.Dialer{Dialer: d.Dialer, ListenConfig: d.ListenConfig, Logger: d.Logger}
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.logged().DialContext(ctx, network, address)
}

func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return d.logged().ListenPacket(ctx, network, address)
}

// Handler returns a handler that serves each flow with next and logs it with logger, nil being log.Default(): as it starts, each further target a UDP session sends to, and as it ends, either rejected or with the bytes it carried each way and how long it lasted.
func Handler(next flow.Handler, logger Logger) flow.Handler {
	return logflow.Handler(next, logger)
}
