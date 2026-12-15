package elevated

import (
	"context"
	"io"
	"reflect"
	"testing"

	"github.com/wzshiming/tproxy"
)

func TestServeRunsTheHelperWithRunRelay(t *testing.T) {
	var got RunFunc
	Serve(context.Background(), tproxy.Config{}, nil, Options{Run: func(_ context.Context, _ []string, _ io.Writer, run RunFunc) error {
		got = run
		return ErrDenied
	}})
	if reflect.ValueOf(got).Pointer() != reflect.ValueOf(RunFunc(RunRelay)).Pointer() {
		t.Fatal("Serve ran its helper with another RunFunc than RunRelay, which a program dispatches Command to")
	}
}

func TestStartReturnsErrDeniedForADeclinedPrompt(t *testing.T) {
	c, err := Start(context.Background(), tproxy.Config{}, nil, Options{Run: func(context.Context, []string, io.Writer, RunFunc) error { return ErrDenied }})
	if err != ErrDenied || c != nil {
		t.Fatalf("Start = %v, %v; want ErrDenied", c, err)
	}
}
