# tproxy

Captures a machine's IPv4 and IPv6 traffic with the system packet filter for your program to serve flow by flow. Stopping it restores the system.

It has two pluggable sides:

- **Capture**: a redirect backend turns every TCP connection, and optionally every UDP session, into a `flow.Flow`.
- **Handlers**: a `flow.Mux` dispatches the flows by network and destination to the TCP, UDP and DNS handlers, or to your own.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor, and follow the interface of the default route when the machine moves to another network |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed; IPv6 needs `ip6tables` |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

IPv6 is captured along with IPv4; on a machine without IPv6, or Linux without `ip6tables`, only IPv4 is, and the log says so. By default the reserved ranges (`10.0.0.0/8`, `127.0.0.0/8`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`, …) and the UDP ports 67, 68, 137, 138, 1900 and 5353 are left alone: they are the defaults of `-bypass` and `-udp-bypass-port`, and of `tproxy.DefaultConfig()`.

## Install

```shell
go install github.com/wzshiming/tproxy/cmd/tproxy@latest
```

## Usage

Needs root, or Administrator on Windows. Every flow is forwarded directly and logged.

```shell
sudo tproxy                                 # capture TCP
sudo tproxy -udp                            # capture UDP too, DNS mirrors the server queried
sudo tproxy -dns 8.8.8.8:53 -dns 1.1.1.1:53 # capture DNS, answer from these servers
sudo tproxy -bypass 10.0.0.0/8 -bypass 1.2.3.0/24 # capture every destination but these, in place of the reserved ranges
sudo tproxy -clean                          # remove rules left by a killed run
```

| Side | Flags |
| --- | --- |
| Capture | `-backend`, `-listen`, `-udp`, `-bypass`, `-udp-bypass-port`, `-answer-timeout`, `-max-udp-sessions`, `-clean` |
| Handlers | `-dns`, `-dns-idle`, `-dns-cache-size`, `-dns-stale`, `-dns-failed-for`, `-tcp-half-close-idle`, `-udp-idle`, `-ready-port` |

Once the traffic is captured, `curl http://192.0.0.8/` (or `http://[2001:2::8]/`) answers `ready`: the page is served by tproxy itself, at port 80 or that of `-ready-port` (`0` serves none), so a client reaches it only through the capture. An address that `-bypass` leaves to the system has no page.

`tproxy -h` describes each flag and its default.

## Library

```go
m := flow.NewMux()
m.Handle("tcp", "", &tcp.Handler{Dialer: dialer})
m.Handle("udp", "", &udp.Handler{Dialer: dialer, ListenConfig: packets})
m.Handle("udp", ":443", flow.RejectHandler()) // no QUIC, clients fall back to TCP
queries := flow.NewListener()
m.Handle("udp", ":53", queries)
m.Handle("tcp", ":53", queries)
go (&dns.Handler{Dialer: dialer, Upstreams: []string{"8.8.8.8:53"}}).Serve(queries)

cfg := tproxy.DefaultConfig()
cfg.UDP = true
c, err := tproxy.Open(ctx, cfg)
if err != nil {
	return err
}
err = tproxy.Serve(ctx, c, flowlog.Handler(m, nil), tproxy.Options{})
```

- A `"tcp"` flow is an established connection: `Accept` returns it, `Reject` resets it.
- A `"udp"` flow is everything one client socket sends: its conn is a `net.PacketConn` whose `ReadFrom` returns each datagram with its destination, and whose `WriteTo` answers from a destination the client sent to.
- The sockets a handler opens must stay out of the capture: open them with `bypass.NewDialer()` and `bypass.NewListenConfig()`.
- `tproxy.DefaultConfig()` leaves the reserved ranges and the UDP ports of the local network alone; a zero `tproxy.Config` bypasses nothing, its `Bypass` and `UDPBypassPorts` are all that is left alone.
- `tproxy.Open` installs the rules a `tproxy.Config` describes and returns a `*tproxy.Capture`; `tproxy.Serve` serves it: it always closes it, removing the rules, waits for every handler, and returns `ctx.Err()` once `ctx` ends. A nil handler refuses every flow.
- One `Capture` is open at a time; `Capture.Close` removes its rules without `Serve`.
- The IPv6 traffic has rules and sockets of its own, on `::1` (every address on Windows); where it cannot be captured only the IPv4 traffic is. `tproxy -clean` removes the rules of both families.

## Limitations

- A killed process leaves its rules behind and every connection is refused until `tproxy -clean` or the next run. Stop it with Ctrl-C, `SIGTERM` or `SIGHUP`.
- A UDP socket only hears back from addresses it sent to, as behind a port-restricted NAT.
- On macOS and Windows the sockets of package `bypass` use local ports 40000 to 44999, which the rules leave alone: pf matches no TOS on IPv6, Windows has no mark at all. A program of the machine that binds one of these ports is not captured.
- Without `nf_conntrack_netlink` on Linux, `-udp` fails and a captured DNS query's server is unknown, so only `-dns` servers can answer it.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
