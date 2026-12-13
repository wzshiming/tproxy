// Package netfilter holds what the Linux backends that redirect with the NAT of netfilter share, whichever command installs their rules: the original destination of a redirected connection, read back with the SO_ORIGINAL_DST socket option, and that of a redirected datagram, read back from the connection tracking of the kernel over netlink.
package netfilter
