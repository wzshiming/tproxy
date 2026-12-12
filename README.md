# tproxy

Captures a machine's IPv4 and IPv6 traffic with the system packet filter for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor, and follow the interface of the default route when the machine moves to another network |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed; IPv6 needs `ip6tables` |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

## Command

```sh
go install github.com/wzshiming/tproxy/cmd/tproxy@latest
```

`tproxy` captures the machine's traffic, connects every flow directly to its destination and logs it. It asks for administrator privileges with the system prompt when it runs without them. Press Ctrl-C to stop it and restore the system.

```sh
# TCP only, leaving the reserved and private ranges alone
tproxy

# UDP as well, and the DNS queries mirrored to a server of your own over TCP
tproxy -udp -dns 1.1.1.1:53

# Capture 10.0.0.0/8 although it is reserved, and leave 8.8.8.8 alone
tproxy -include 10.0.0.0/8 -bypass default,8.8.8.8
```

Once the traffic is captured, a ready page answers at http://192.0.0.8/ and http://[2001:2::8]/ (`-ready-port` sets its port, 0 turns it off).

The rules are state of the system's packet filter, not of the process. A process that is killed before it stops leaves every captured destination redirected to a listener that is gone. Run `tproxy -clean` to remove those rules, and run it before starting `tproxy` again under a supervisor that restarts it after a crash.

Run `tproxy -h` for every flag.

## Library

Package `tproxy` installs the capture, and the caller's [netflow](https://github.com/wzshiming/netflow) handler serves the flows:

```go
cfg := tproxy.DefaultConfig()
cfg.UDP = true
// Open needs administrator privileges, see package elevated to prompt for them.
c, err := tproxy.Open(ctx, cfg)
if err != nil {
	log.Fatal(err)
}

// What the handlers open has to stay out of the redirection: package bypass opens it.
dial := bypass.NewDialer().DialContext
listen := bypass.NewListenConfig().ListenPacket
mux := netflow.NewServeMux()
mux.Handle("tcp", "", &tcp.Handler{DialContext: dial})
mux.Handle("udp", "", &udp.Handler{DialContext: dial, ListenPacket: listen})

// Serve removes the rules when it returns, once ctx ends.
if err := tproxy.Serve(ctx, c, mux, tproxy.Options{Logger: log.Default()}); err != nil && ctx.Err() == nil {
	log.Fatal(err)
}
```

`tcp` and `udp` are the packages `handler/tcp` and `handler/udp` of netflow. A `netflow.ServeMux` dispatches flows by network and destination, so a handler can take a single port or network, such as `":53"` or `"10.0.0.0/8"`. `tproxy.Clean` does what `-clean` does.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
