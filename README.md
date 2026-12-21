# tproxy

Captures a machine's IPv4 and IPv6 traffic with the system packet filter for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor, and follow the interface of the default route when the machine moves to another network; macOS drops an answer of the relay to an IPv6 address of a utun, which comes through lo0, so the traffic from the addresses of a TUN or a VPN beside the redirection is let through with a rule of sources, as `pass:udp<-fd00::1` |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed; IPv6 needs `ip6tables` |
| Linux | `nftables` | select it with `-backend nftables`; needs `nft`, rules live in the `tproxy_nat` table of the `ip` and `ip6` families; UDP needs the `nf_conntrack_netlink` module |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
