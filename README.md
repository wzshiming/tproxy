# tproxy

Captures a machine's IPv4 and IPv6 traffic with the system packet filter for your program to serve flow by flow. Stopping it restores the system.

## Platforms

| | Backend | Notes |
| --- | --- | --- |
| macOS | `pf` | rules live in the `tproxy` anchor, and follow the interface of the default route when the machine moves to another network |
| Linux | `iptables` | UDP needs the `nf_conntrack_netlink` module; uses `ipset` when installed; IPv6 needs `ip6tables` |
| Linux | `nftables` | select it with `-backend nftables`; needs `nft`, rules live in the `tproxy_nat` table of the `ip` and `ip6` families; UDP needs the `nf_conntrack_netlink` module |
| Windows | `windivert` | [WinDivert](https://reqrypt.org/windivert.html) is embedded in the binary; the firewall has to let `tproxy.exe` accept incoming connections |

## Gateway mode

With `-gateway`, or `Config.Gateway` of the library, the traffic the machine routes for other machines is captured as well as its own: that of the machines that use it as their gateway, and of the containers and virtual machines it hosts. The same rules decide it, and a rule of sources, such as `tcp<-192.168.1.0/24`, matches the machines it comes from. What they send to the machine itself, broadcasts and multicasts are left alone.

```bash
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
```

```bash
sudo tproxy -gateway
```

The machine has to route their traffic already, tproxy does not turn forwarding on. The listener and the UDP sockets are opened on every address, the traffic a gateway routes is redirected to an address of the interface it arrives on. Only the `iptables` and `nftables` backends of Linux can be a gateway.

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
