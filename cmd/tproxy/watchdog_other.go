//go:build !unix

package main

import "github.com/wzshiming/tproxy"

// watchdog does nothing where the rules end with their process, as on Windows.
type watchdog struct{}

func isWatchdog() bool { return false }

func startWatchdog() (*watchdog, error) { return nil, nil }

func (w *watchdog) stop(removed bool) {}

func runWatchdog(cfg tproxy.Config) {}
