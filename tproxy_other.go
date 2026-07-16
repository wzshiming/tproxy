//go:build !linux && !darwin && !windows

package tproxy

import (
	"fmt"
)

func newTProxy(byPassRoutes []string) (TProxy, error) {
	return nil, fmt.Errorf("unsupported yet")
}
