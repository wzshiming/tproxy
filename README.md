# tproxy

Captures a machine's IPv4 and IPv6 traffic with the system packet filter for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor, and follow the interface of the default route when the machine moves to another network |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed; IPv6 needs `ip6tables` |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

IPv6 is captured along with IPv4; on a machine without IPv6, or Linux without `ip6tables`, only IPv4 is, and the log says so. By default the reserved ranges (`10.0.0.0/8`, `127.0.0.0/8`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`, …) and the UDP ports 67, 68, 137, 138, 1900 and 5353 are left alone: they are the defaults of `-bypass` and `-udp-bypass-port`, and of `tproxy.DefaultConfig()`.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
