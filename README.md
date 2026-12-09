# tproxy

Transparent proxy for the whole machine. It captures every TCP connection (and
optionally every UDP datagram and DNS query) of the host with the packet filter
of the system and forwards each one to the destination it was meant for,
directly or through a dialer of your own. Stopping it puts the system back the
way it was.

Supports macOS (pf), Linux (iptables) and Windows (WinDivert).

## Install

```shell
go install github.com/wzshiming/tproxy/cmd/tproxy@latest
```

On Windows the [WinDivert](https://reqrypt.org/windivert.html) library is used
to redirect the traffic, through [wzshiming/windivert](https://github.com/wzshiming/windivert),
which embeds `WinDivert.dll` and its driver into `tproxy.exe`, nothing has to
be put next to it. The driver is installed on demand and is removed again on
the next reboot. A redirected connection arrives at the proxy as inbound traffic,
so the firewall has to let `tproxy.exe` accept incoming connections.

## Usage

Changing the network rules needs root privileges, on Windows the command has
to run as Administrator.

The command captures the traffic and forwards every flow straight to its
destination, `-v` logs where each one goes.

```shell
# Capture everything and forward it directly, Ctrl-C restores the system
sudo tproxy -v

# Answer every DNS query of the machine from one server
sudo tproxy -d 8.8.8.8

# Capture the UDP traffic as well
sudo tproxy -udp

# Keep some destinations out of it
sudo tproxy -b 1.2.3.0/24 -b 5.6.7.8

# Remove the rules of a run that did not shut down cleanly
sudo tproxy -clean
```

| Flag     | Description                                                             |
| -------- | ----------------------------------------------------------------------- |
| `-d`     | DNS server every DNS query of the machine is relayed to, e.g. `8.8.8.8` or `8.8.8.8:53` |
| `-udp`   | Relay the UDP traffic as well                                           |
| `-udp-bypass-port` | Extra UDP port that is never redirected, may be repeated or comma separated |
| `-b`     | Extra IP or CIDR that is never redirected, may be repeated or comma separated |
| `-l`     | Address the transparent proxy listens on, `127.0.0.1:0` by default, `0.0.0.0:0` on Windows. Useful to pick the port, the traffic is redirected to `127.0.0.1` and to the address of the machine on Windows, so another address is refused. With `-udp` the UDP relay is opened on it as well, which has to be `127.0.0.1` itself on macOS and Linux |
| `-clean` | Remove the rules left over by an earlier run and exit                   |
| `-v`     | Log every connection                                                    |

Reserved ranges such as `10.0.0.0/8`, `127.0.0.0/8` or `192.168.0.0/16` are
never redirected.

## As a library

Where the captured traffic goes is up to a `Dialer`, the command only uses the
default one. `tproxy.Run` hands it the address every flow was meant for:

```go
err := tproxy.Run(ctx, tproxy.Options{
	// Called with "tcp" for a connection and with "udp" for the datagrams of
	// a UDP flow, the address is the IP and the port the client asked for.
	// Nil forwards directly.
	Dialer: dialer,
	// Called with "udp4" and ":0" for every UDP socket of the machine, what
	// the socket sends leaves through the one that is returned. Nil forwards
	// the datagrams through Dialer, or directly when that is nil as well.
	ListenConfig: packets,
	UDP:          true,
})
```

Whatever they do, the sockets they open have to stay out of the redirection, or
they are captured in turn and the flow is forwarded to itself. Package `bypass`
opens such sockets, a dialer that sends the traffic through a proxy has to
reach that proxy through one of them:

```go
direct := bypass.NewDialer()       // DialContext, for connections
packets := bypass.NewListenConfig() // ListenPacket, for packet sockets
```

Nothing else is exempt. A proxy client that runs on the same machine as a
process of its own is captured like every other program, bypass the address of
its server with `Options.Bypass`.

### On a listener of the caller

`tproxy.Serve` is `Run` on a listener the caller opened, for a program that
opens and keeps track of its listeners itself. The TCP traffic of the machine is
redirected to that listener:

```go
ln, err := net.Listen("tcp", tproxy.ListenAddr)
if err != nil {
	return err
}
err = tproxy.Serve(ctx, ln, tproxy.Options{Dialer: dialer})
```

- The redirected traffic has to reach the listener. `tproxy.ListenAddr` is the
  address for that, `127.0.0.1:0`, and `0.0.0.0:0` on Windows, the port is up to
  the caller. A listener on another address is refused.
- The listener may wrap the connections it accepts, as long as the wrapper
  hands out the TCP connection underneath with a `NetConn() net.Conn` method,
  the way `tls.Conn` does. The destination a client asked for is read from the
  TCP connection itself. A listener whose connections are anything else ends
  `Serve` with an error at the first one, and the rules are removed.
- `Serve` closes the listener before it returns. It returns `nil` when the
  context is done, and an error that wraps `net.ErrClosed`, after removing the
  rules, when the listener is closed under it.
- The socket of the DNS relay is still opened by `Serve`, and the socket of the
  UDP relay when `Options.UDP` is set.

### On a packet socket of the caller

`tproxy.ServePacket` does the same for the UDP traffic, on a socket the caller
opened. The UDP traffic of the machine is redirected to that socket, and the TCP
traffic is left alone:

```go
pc, err := net.ListenPacket("udp", tproxy.ListenAddr)
if err != nil {
	return err
}
err = tproxy.ServePacket(ctx, pc, tproxy.Options{Dialer: dialer})
```

- The socket is opened on `tproxy.ListenAddr` as well. Unlike a listener, it
  must not be bound to every address where that is `127.0.0.1`: the answers have
  to leave from the address the datagrams were redirected to.
- The socket may be wrapped, as long as `LocalAddr` and `ReadFrom` report the
  UDP addresses of the socket underneath.
- `ServePacket` closes the socket before it returns. It returns `nil` when the
  context is done, and an error that wraps `net.ErrClosed`, after taking its
  rules out, when the socket is closed under it.
- Where the UDP traffic cannot be redirected, on a Linux kernel without
  `nf_conntrack_netlink`, it changes nothing and returns an error that wraps
  `errors.ErrUnsupported`.

### Both at once

A server that is handed its listener and its packet socket separately runs
`Serve` and `ServePacket` at the same time:

```go
opts := tproxy.Options{Dialer: dialer, DNS: "8.8.8.8"}
go tproxy.Serve(ctx, ln, opts)
go tproxy.ServePacket(ctx, pc, opts)
```

The machine has one set of rules, the two calls share it. Each one adds its
relay to the rules when it starts and takes it out again when it stops, the
flows of the other one go on, and the last one removes the rules.

- Both are given the same `Bypass` and `UDPBypassPorts`.
- `Options.UDP` stays unset, the UDP traffic belongs to `ServePacket`.
- With the same `DNS` server, the queries are relayed by the call that started
  first, until it stops.
- A redirection carries one listener and one packet socket, a second `Serve` or
  a second `ServePacket` is refused while the first one runs.
- Where the UDP traffic cannot be redirected, `ServePacket` returns at once. A
  server that stops both halves when one of them returns keeps its listener by
  waiting for the context instead when the error wraps `errors.ErrUnsupported`.

This fits a server that is handed a listener, a packet socket and the network
its targets are reached through, a `Serve(ctx, ln, upstream)` and a
`ServePacket(ctx, pc, upstream)`: `upstream` is the `Dialer` when it has a
`DialContext` and the `ListenConfig` when it has a `ListenPacket`, and it has
to open its sockets with package `bypass`.

## DNS

When a DNS server is given, UDP queries to port 53 are answered by a local
relay, whichever server they were sent to. The relay forwards them over UDP
when the traffic is forwarded directly, and over TCP through the `Dialer`
otherwise. The queries to the DNS server itself are relayed like the queries to
any other server, the machine may well be configured with the very server the
relay forwards to. An answer that is larger than what the client takes over UDP
is truncated, the client asks again over TCP and that connection is captured
like any other.

The reserved ranges are bypassed for DNS as well, the queries to a resolver on
the local network, a home router at `192.168.1.1` or a stub at `127.0.0.53`, are
not relayed.

## UDP

`-udp` captures the UDP traffic of the machine too, it is off by default.

Whatever one socket of the machine sends leaves through one socket of the
proxy, to every destination. They all see the program behind the same address
and port, the way they would without the proxy: a program that asks a STUN
server what its address looks like and hands the answer to a peer gets what it
expects. The answers come back from the address they were sent from, and the
socket is closed once nothing went through it for a minute.

As a library, `Options.ListenConfig` opens these sockets, `ListenPacket` is
called once for every socket of the machine and the datagrams are written to it
with the address the client sent to. With a `Dialer` and no `ListenConfig`,
every flow, the datagrams one socket sends to one destination, is forwarded
through a connection of its own instead, `Dialer` is asked for it with the
`udp` network.

| Platform | UDP |
| -------- | --- |
| macOS    | Yes, `rdr` translates the datagrams like the connections, and `nat` gives every flow a source of its own first |
| Windows  | Yes, the datagrams are reflected like the packets of a connection |
| Linux    | Yes, a `REDIRECT` rule sends the datagrams to the relay like the connections, and the connection tracking of the kernel tells where each one was meant to go. It is asked over netlink, which needs the `nf_conntrack_netlink` module |

The ports a machine needs to find its way around the local network are never
redirected, `67` and `68` (DHCP), `137` and `138` (NetBIOS), `1900` (SSDP) and
`5353` (mDNS). Add more with `-udp-bypass-port`.

This also captures QUIC, the UDP traffic to port `443`. Bypass port `443` when
the dialer cannot carry UDP, browsers fall back to TCP then.

## How it works

The proxy itself listens on a local port, and the traffic of the machine is
pushed to it by the packet filter of the operating system. The connection keeps
the address the client asked for, so the proxy can read it back and connect to
the real destination.

The sockets of the `bypass` package are told apart from the rest, `SO_MARK` on
Linux and the `TOS` field on macOS, and the rules let their traffic out
untouched. Without that the proxy would redirect its own connections back to
itself. Windows has no such mark, there the sockets are bound to a local port
of a reserved range instead, `40000` to `44999`.

Only the flows the programs of this machine open are captured. What the machine
answers to a connection another machine opened, a server it runs for one, leaves
the way it is, and so does a connection that was open before the redirection
started.

- **macOS**: all rules live in the `tproxy` anchor, only the hooks of that
  anchor are added to the main ruleset, so the rules the system installed at
  startup keep working. Outgoing traffic is sent to `lo0` with `route-to` and is
  translated there by a `rdr` rule, because pf can only translate traffic that
  comes in on an interface. Every rule is bound to `inet`, so IPv6 traffic is
  not sent to `lo0` where no `rdr` rule could pick it up. pf is enabled with
  `pfctl -E` and the reference is released again on shutdown.

  pf knows a translated flow by the two ends the relay sees, the socket of the
  relay and the source of the datagram. A UDP socket that talks to two
  destinations would be the same source twice, and the datagrams to the second
  one would be dropped. So a `nat` rule gives every UDP flow a source of its
  own on its way to `lo0`, an address of `127.64.0.0/10` and a port, which is
  where the relay sees the flow come from.

  A datagram has nothing that marks the first one of a flow, the way a `SYN`
  does for a connection. So with `-udp` the datagrams that come in on the
  interface create a state, and what a UDP server of the machine answers
  follows it out. The rule lives in the `tproxy-inbound` anchor, which is
  hooked in before every other filter rule and is not `quick`: the rules of
  the system still decide what is passed and what is blocked.
- **Linux**: the rules live in the `SNET` chain of the `nat` table, which is
  hooked into `OUTPUT`, and the bypassed networks are kept in the `BYPASS_SNET`
  ipset when `ipset` is installed and the kernel supports it. The addresses of
  the machine itself are never redirected, whatever range they are in. Only the
  traffic the machine itself creates passes `OUTPUT`, the traffic it forwards,
  the one of its containers for one, is not redirected.

  A connection knows the address it was meant for, `SO_ORIGINAL_DST`, a
  datagram does not: the relay asks the connection tracking of the kernel for
  the flow of every datagram, over netlink. The kernel also keeps redirecting a
  flow for as long as it tracks it, whatever becomes of the rules, and a socket
  that keeps sending keeps its flow alive. So the kernel is made to forget the
  UDP flows of a relay that stops, their next datagram leaves the machine the
  way it is.
- **Windows**: nothing is written to the configuration of the system. WinDivert
  captures the outgoing packets and they are reflected, their source and
  destination are swapped and they are injected back into the inbound path of
  the machine where the proxy receives them. The address of the original
  destination stays the address of the connection, only the port is looked up
  again, and a connection that was not redirected is refused. The bypassed
  networks are part of the WinDivert filter, a list that is too long for it is
  matched by `tproxy` itself instead. Closing the handle puts the traffic back
  on its normal path.

## Limitations

- Needs root privileges.
- Only IPv4 is redirected. On a network with IPv6 the connections to a
  destination that has an IPv6 address are not captured.
- A UDP server on the machine has to answer while the packet filter remembers
  the datagram of its client, a later answer is captured like the flow of a
  local program. That is 30 seconds on Linux, two minutes once the flow went
  back and forth; a minute on macOS, 30 seconds after a second datagram that
  is not answered yet; and 3 minutes on Windows. On macOS a rule of the
  firewall that passes the datagrams of the client with `no state` leaves the
  answers without a state as well.
- A UDP socket only hears from the addresses it sent to. What another address
  sends to the socket of the proxy is dropped, the packet filter has no flow
  that would carry it back to the program, so a peer has to be sent to before
  it can be heard, the way it is behind a port restricted NAT.
- On Windows a socket is known by its port alone, two sockets that are bound
  to the same port on two addresses of the machine share a socket of the proxy.
- The rules are only removed when `tproxy` is stopped with Ctrl-C, `SIGTERM` or
  `SIGHUP`. A process that is killed leaves them behind and every connection of
  the machine is refused until `tproxy -clean` has run, or `tproxy` runs again.
- One instance at a time. A second one replaces the rules of the first, and
  takes them away when it stops.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
