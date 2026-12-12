// Package logf logs with a flowlog.Logger that may be missing, as the Logger of the options of package tproxy may be.
package logf

import (
	"fmt"
	"log"

	"github.com/wzshiming/netflow/flowlog"
)

// Printf logs with logger like fmt.Sprintf formats, unless logger is nil or a nil *log.Logger, whose methods would panic: those report nothing.
func Printf(logger flowlog.Logger, format string, args ...any) {
	if l, ok := logger.(*log.Logger); logger == nil || ok && l == nil {
		return
	}
	logger.Println(fmt.Sprintf(format, args...))
}
