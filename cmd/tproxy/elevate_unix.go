//go:build !windows

package main

// childNetwork is the network a child with administrator privileges connects back over: a Unix socket in a directory of this user.
var childNetwork = "unix"
