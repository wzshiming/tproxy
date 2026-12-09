# tproxy

Transparent proxy for the whole machine. One command sends every TCP connection
(and optionally every UDP datagram and DNS query) of the host through a proxy,
stopping it puts the system back the way it was.

Supports macOS (pf), Linux (iptables) and Windows (WinDivert).

## Install

```shell
go install github.com/wzshiming/tproxy/cmd/tproxy@latest
```

On Windows the [WinDivert](https://reqrypt.org/windivert.html) library is used
to redirect the traffic, put `WinDivert.dll` and `WinDivert64.sys` next to
`tproxy.exe`. The driver is installed on demand and is removed again on the
next reboot. A redirected connection arrives at the proxy as inbound traffic,
so the firewall has to let `tproxy.exe` accept incoming connections.

## Usage

Changing the network rules needs root privileges, on Windows the command has
to run as Administrator.

```shell
# Send everything through a SOCKS5 proxy, Ctrl-C restores the system
sudo tproxy -p socks5://127.0.0.1:1080

# The same with a HTTP proxy and a DNS relay
sudo tproxy -p http://127.0.0.1:8080 -d 8.8.8.8

# Send the UDP traffic through the proxy as well, macOS and Windows only
sudo tproxy -p socks5://127.0.0.1:1080 -udp

# Keep some destinations out of the proxy
sudo tproxy -p socks5://127.0.0.1:1080 -b 1.2.3.0/24 -b 5.6.7.8

# Remove the rules of a run that did not shut down cleanly
sudo tproxy -clean
```

Only the traffic of `tproxy` itself is kept out of the redirection. When the
upstream is a proxy client that runs on the same machine, `127.0.0.1:1080` in
the examples above, the connections that client opens to its own server are
redirected like everything else, and they would come back to it in a loop.
Bypass the address of that server:

```shell
sudo tproxy -p socks5://127.0.0.1:1080 -b 203.0.113.10
```

| Flag     | Description                                                             |
| -------- | ----------------------------------------------------------------------- |
| `-p`     | Upstream proxy, `socks5://host:port` or `http://host:port`, credentials may be given as `socks5://user:password@host:port`. The port defaults to `1080` and `80`, a HTTP proxy is spoken to in the clear, `https://` is not supported. Empty connects directly |
| `-d`     | Upstream DNS server, e.g. `8.8.8.8` or `8.8.8.8:53`, enables the DNS relay |
| `-udp`   | Relay the UDP traffic as well, it needs a SOCKS5 upstream or none at all |
| `-udp-bypass-port` | Extra UDP port that is never redirected, may be repeated or comma separated |
| `-b`     | Extra IP or CIDR that is never redirected, may be repeated or comma separated |
| `-l`     | Address the transparent proxy listens on, `127.0.0.1:0` by default, `0.0.0.0:0` on Windows. Useful to pick the port, the traffic is redirected to `127.0.0.1` and to the address of the machine on Windows, so another address is refused |
| `-clean` | Remove the rules left over by an earlier run and exit                   |
| `-v`     | Log every connection                                                    |

Reserved ranges such as `10.0.0.0/8`, `127.0.0.0/8` or `192.168.0.0/16` are
never redirected.

When a DNS server is given, UDP queries to port 53 are answered by a local
relay. The relay forwards them over TCP through the upstream proxy, or over UDP
when no proxy is used. The queries to the DNS server itself are relayed like
the queries to any other server, the machine may well be configured with the
very server the relay forwards to. An answer that is larger than what the
client takes over UDP is truncated, the client asks again over TCP and that
connection goes through the proxy like any other.

The reserved ranges are bypassed for DNS as well, the queries to a resolver on
the local network, a home router at `192.168.1.1` or a stub at `127.0.0.53`, are
not relayed.

## UDP

`-udp` sends the UDP traffic of the machine through the proxy too, it is off by
default. A SOCKS5 proxy carries the datagrams in a UDP association, RFC 1928,
and a HTTP proxy cannot carry them at all, so `-udp` is refused together with a
HTTP upstream. Without an upstream the datagrams leave the machine directly.

| Platform | UDP |
| -------- | --- |
| macOS    | Yes, `rdr` translates the datagrams like the connections |
| Windows  | Yes, the datagrams are reflected like the packets of a connection |
| Linux    | Not yet, the address a datagram was meant to reach cannot be read back from a `REDIRECT` rule, it needs `TPROXY` |

The ports a machine needs to find its way around the local network are never
redirected, `67` and `68` (DHCP), `137` and `138` (NetBIOS), `1900` (SSDP) and
`5353` (mDNS). Add more with `-udp-bypass-port`.

On Windows this also captures QUIC, the UDP traffic to port `443`, so browsers
send their QUIC connections through the proxy as well. Bypass port `443` when
that is not wanted.

## How it works

The proxy itself listens on a local port, and the traffic of the machine is
pushed to it by the packet filter of the operating system. The connection keeps
the address the client asked for, so the proxy can read it back and connect to
the real destination.

The traffic the proxy creates on behalf of a client is marked, `SO_MARK` on
Linux and the `TOS` field on macOS, and the rules let marked traffic out
untouched. Without that mark the proxy would redirect its own connections back
to itself. Windows has no such mark, there the proxy binds its own connections
to a local port of a reserved range instead.

- **macOS**: all rules live in the `tproxy` anchor, only the two hooks of that
  anchor are added to the main ruleset, so the rules the system installed at
  startup keep working. Outgoing traffic is sent to `lo0` with `route-to` and is
  translated there by a `rdr` rule, because pf can only translate traffic that
  comes in on an interface. Every rule is bound to `inet`, so IPv6 traffic is
  not sent to `lo0` where no `rdr` rule could pick it up. pf is enabled with
  `pfctl -E` and the reference is released again on shutdown.
- **Linux**: the rules live in the `SNET` chain of the `nat` table, which is
  hooked into `OUTPUT`, and the bypassed networks are kept in the `BYPASS_SNET`
  ipset when `ipset` is installed and the kernel supports it. The addresses of
  the machine itself are never redirected, whatever range they are in. Only the
  traffic the machine itself creates passes `OUTPUT`, the traffic it forwards,
  the one of its containers for one, is not redirected.
- **Windows**: nothing is written to the configuration of the system. WinDivert
  captures the outgoing packets and they are reflected, their source and
  destination are swapped and they are injected back into the inbound path of
  the machine where the proxy receives them. The address of the original
  destination stays the address of the connection, only the port is looked up
  again, and a connection that was not redirected is refused. Closing the handle
  puts the traffic back on its normal path.

## Limitations

- Needs root privileges.
- UDP is not redirected on Linux yet.
- Only IPv4 is redirected. On a network with IPv6 the connections to a
  destination that has an IPv6 address do not go through the proxy.
- The rules are only removed when `tproxy` is stopped with Ctrl-C, `SIGTERM` or
  `SIGHUP`. A process that is killed leaves them behind and every connection of
  the machine is refused until `tproxy -clean` has run, or `tproxy` runs again.
- One instance at a time. A second one replaces the rules of the first, and
  takes them away when it stops.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
