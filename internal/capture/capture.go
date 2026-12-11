// Package capture is the left side of the proxy: it turns the connections and the datagrams the packet filter redirected to a local listener and socket into the flows of package netflow, and serves every one with a netflow.Handler, the right side.
package capture

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/wzshiming/netflow/flowlog"
)

const (
	// defaultAnswerTimeout is how long a handler may leave a TCP flow unanswered.
	defaultAnswerTimeout = 30 * time.Second

	// defaultKeepAliveIdle and defaultKeepAliveInterval are those of the keepalive probes of a TCP client, the defaults of tun.
	defaultKeepAliveIdle     = 60 * time.Second
	defaultKeepAliveInterval = 15 * time.Second

	// maxRetryDelay is the longest a capture waits before it accepts or reads again after a failure.
	maxRetryDelay = time.Second
)

// retry waits before a capture tries again after a failure that is not the end of its listener or socket, longer after every failure in a row. It reports false when ctx is done first.
func retry(ctx context.Context, logger flowlog.Logger, delay *time.Duration, what string, err error) bool {
	*delay = min(max(2**delay, 5*time.Millisecond), maxRetryDelay)
	logf(logger, "failed to %s: %v, retrying in %s", what, err, *delay)
	select {
	case <-time.After(*delay):
		return true
	case <-ctx.Done():
		return false
	}
}

// logf logs with logger, unless it is nil or a nil *log.Logger, whose methods would panic.
func logf(logger flowlog.Logger, format string, args ...any) {
	if l, ok := logger.(*log.Logger); logger == nil || ok && l == nil {
		return
	}
	logger.Println(fmt.Sprintf(format, args...))
}
