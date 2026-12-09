# tproxy

Captures the whole machine's traffic with the system packet filter and serves it flow by flow, like [wzshiming/tun](https://github.com/wzshiming/tun) does with a TUN device. Stopping it restores the system.

It has two pluggable sides:

- **Capture** (left): a redirect backend turns every TCP connection, and optionally every UDP session, into a `flow.Flow`.
- **Handlers** (right): a `flow.Mux` dispatches the flows by network and destination to the TCP, UDP and DNS handlers, or to your own.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

Only IPv4 is captured. Reserved ranges (`10.0.0.0/8`, `127.0.0.0/8`, `192.168.0.0/16`, …) and the UDP ports 67, 68, 137, 138, 1900 and 5353 are never captured.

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
sudo tproxy -bypass 1.2.3.0/24              # never capture these destinations
sudo tproxy -clean                          # remove rules left by a killed run
```

| Side | Flags |
| --- | --- |
| Capture | `-backend`, `-listen`, `-udp`, `-bypass`, `-udp-bypass-port`, `-answer-timeout`, `-max-udp-sessions`, `-clean` |
| Handlers | `-dns`, `-dns-idle`, `-dns-cache-size`, `-dns-stale`, `-dns-failed-for`, `-tcp-half-close-idle`, `-udp-idle` |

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

err := tproxy.Serve(ctx, flowlog.Handler(m, nil), tproxy.Options{UDP: true})
```

- A `"tcp"` flow is an established connection: `Accept` returns it, `Reject` resets it.
- A `"udp"` flow is everything one client socket sends: its conn is a `net.PacketConn` whose `ReadFrom` returns each datagram with its destination, and whose `WriteTo` answers from a destination the client sent to.
- The sockets a handler opens must stay out of the capture: open them with `bypass.NewDialer()` and `bypass.NewListenConfig()`.
- `tproxy.ServeListener` and `tproxy.ServePacket` capture onto a listener or packet socket you opened on `tproxy.ListenAddr`. Run both at once to split TCP and UDP; they share one set of rules.

The handler packages (`flow`, `flow/flowlog`, `handler/tcp`, `handler/udp`, `handler/dns`) match those of wzshiming/tun.

## Limitations

- A killed process leaves its rules behind and every connection is refused until `tproxy -clean` or the next run. Stop it with Ctrl-C, `SIGTERM` or `SIGHUP`.
- One instance at a time.
- A UDP socket only hears back from addresses it sent to, as behind a port-restricted NAT.
- Without `nf_conntrack_netlink` on Linux, `-udp` fails and a captured DNS query's server is unknown, so only `-dns` servers can answer it.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
