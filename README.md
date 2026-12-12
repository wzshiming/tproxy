# tproxy

Captures a machine's IPv4 and IPv6 traffic with the system packet filter for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor, and follow the interface of the default route when the machine moves to another network |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed; IPv6 needs `ip6tables` |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

## Administrator privileges

`Open` and `Clean` need root, or an elevated process on Windows, and do not prompt for it.
A program that runs without it hands the whole capture to a copy of itself that the system prompt elevates, as `cmd/tproxy` does:

```go
if len(os.Args) > 1 && os.Args[1] == tproxy.ElevatedCommand {
	// The elevated child: open the capture and serve it until ctx ends, logging to out.
	os.Exit(tproxy.Elevated(ctx, os.Args[2:], func(ctx context.Context, args []string, out io.Writer) error {
		return run(ctx, args, out)
	}))
}
if tproxy.IsElevated() {
	err = run(ctx, os.Args[1:], os.Stderr)
} else {
	// Prompts, and copies what the child says to os.Stderr until ctx ends and the child has removed its rules.
	err = tproxy.RunElevated(ctx, os.Args[1:], os.Stderr)
}
```

The child serves the flows itself: the sockets of package `bypass` need the privileges as well, so unlike a TUN there is no handle to pass back.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
