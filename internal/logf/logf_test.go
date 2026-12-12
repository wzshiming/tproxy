package logf

import (
	"bytes"
	"log"
	"testing"

	"github.com/wzshiming/netflow/flowlog"
)

func TestPrintf(t *testing.T) {
	var buf bytes.Buffer
	Printf(log.New(&buf, "", 0), "a %s of %d", "line", 1)
	if got, want := buf.String(), "a line of 1\n"; got != want {
		t.Errorf("Printf logged %q, want %q", got, want)
	}
}

func TestPrintfWithoutLogger(t *testing.T) {
	var nilLogger *log.Logger
	for _, logger := range []flowlog.Logger{nil, nilLogger} {
		// Neither panics.
		Printf(logger, "nothing")
	}
}
