package nftables

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
	"github.com/wzshiming/tproxy/internal/redirect/netfilter/netfiltertest"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// testRules are rules of every kind: the DNS queries to the relay of dns, the traffic to 10.0.0.0/8, to 10.1.0.0/16 within it, to 192.168.0.0/16 and to the machine let through, the datagrams to the ports 67 to 70 and 5353 let through, and the rest to the relays of tcp and udp. A port of 0 redirects nothing.
func testRules(tcp, udp, dns int) spec.Rules {
	var rules spec.Rules
	if dns != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: dns})
	}
	for _, network := range spec.Networks {
		rules = append(rules, spec.Rule{Network: network, Destinations: []netip.Prefix{
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("10.1.0.0/16"),
			netip.MustParsePrefix("10.0.0.0/8"),
		}, Local: true})
	}
	rules = append(rules, spec.Rule{Network: spec.UDP, Ports: []spec.PortRange{{First: 5353, Last: 5353}, {First: 67, Last: 68}, {First: 68, Last: 70}}})
	if tcp != 0 {
		rules = append(rules, spec.Rule{Network: spec.TCP, To: tcp})
	}
	if udp != 0 {
		rules = append(rules, spec.Rule{Network: spec.UDP, To: udp})
	}
	return rules.Trim()
}

// TestChainRules checks the rules of the chain, in the order they are evaluated in.
func TestChainRules(t *testing.T) {
	want := []string{
		"meta mark 0x2e return",
		"udp dport 53 redirect to :1053",
		"ip daddr { 10.0.0.0/8, 192.168.0.0/16 } meta l4proto tcp return",
		"fib daddr type local meta l4proto tcp return",
		"ip daddr { 10.0.0.0/8, 192.168.0.0/16 } meta l4proto udp return",
		"fib daddr type local meta l4proto udp return",
		"udp dport { 67-70, 5353 } return",
		"meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn redirect to :1080",
		"meta l4proto udp redirect to :1081",
	}
	if got := chainRules(ipv4, mark.Mark{}, testRules(1080, 1081, 1053), true); !slices.Equal(got, want) {
		t.Errorf("chainRules =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Without the match of the addresses of the machine, and with a mark of its own.
	got := chainRules(ipv4, mark.Mark{Value: 0x100}, testRules(1080, 0, 0), false)
	want = []string{
		"meta mark 0x100 return",
		"ip daddr { 10.0.0.0/8, 192.168.0.0/16 } meta l4proto tcp return",
		"meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn redirect to :1080",
	}
	if !slices.Equal(got, want) {
		t.Errorf("chainRules without local =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// A rule of the machine alone matches nothing without the match of its addresses.
	local := spec.Rules{{Network: spec.TCP, Local: true}, {Network: spec.TCP, To: 1080}}
	if got := chainRules(ipv4, mark.Mark{}, local, false); len(got) != 2 {
		t.Errorf("chainRules of a rule of the machine alone, without local = %q", got)
	}

	ipv6Rule := spec.Rule{Network: spec.TCP, Ports: []spec.PortRange{{First: 443, Last: 443}}, Destinations: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}}
	if got := matchRules(ipv6, ipv6Rule, true); !slices.Equal(got, []string{"ip6 daddr fd00::/8 tcp dport 443 return"}) {
		t.Errorf("matchRules of an IPv6 rule = %q", got)
	}

	sources := spec.Rule{Network: spec.UDP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16")}, SourcePorts: []spec.PortRange{{First: 5000, Last: 5999}, {First: 68, Last: 68}}, Ports: []spec.PortRange{{First: 67, Last: 67}}, Destinations: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Local: true}
	if got, want := matchRules(ipv4, sources, true), []string{
		"ip saddr { 10.0.0.0/8, 192.168.0.0/16 } ip daddr 192.0.2.0/24 udp sport { 68, 5000-5999 } udp dport 67 return",
		"ip saddr { 10.0.0.0/8, 192.168.0.0/16 } " + localMatch + " udp sport { 68, 5000-5999 } udp dport 67 return",
	}; !slices.Equal(got, want) {
		t.Errorf("matchRules of a rule of sources =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	sourcePort := spec.Rule{Network: spec.TCP, SourcePorts: []spec.PortRange{{First: 22, Last: 22}}, To: 1080}
	if got := matchRules(ipv6, sourcePort, true); !slices.Equal(got, []string{"tcp sport 22 " + synMatch + " redirect to :1080"}) {
		t.Errorf("matchRules of a rule of a source port = %q", got)
	}
	sourceOnly := spec.Rule{Network: spec.TCP, Sources: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}}
	if got := matchRules(ipv6, sourceOnly, true); !slices.Equal(got, []string{"ip6 saddr fd00::/8 meta l4proto tcp return"}) {
		t.Errorf("matchRules of a rule of a source = %q", got)
	}
}

func TestPortRanges(t *testing.T) {
	for _, test := range []struct {
		ranges []spec.PortRange
		want   []string
	}{
		{[]spec.PortRange{{First: 80, Last: 80}}, []string{"80"}},
		{[]spec.PortRange{{First: 443, Last: 443}, {First: 80, Last: 80}}, []string{"80", "443"}},
		{[]spec.PortRange{{First: 80, Last: 90}, {First: 85, Last: 86}, {First: 91, Last: 100}}, []string{"80-100"}},
		{[]spec.PortRange{{First: 65535, Last: 65535}, {First: 1, Last: 65535}}, []string{"1-65535"}},
	} {
		if got := portRanges(test.ranges); !slices.Equal(got, test.want) {
			t.Errorf("portRanges(%v) = %q, want %q", test.ranges, got, test.want)
		}
	}
}

func TestPrefixes(t *testing.T) {
	var networks []netip.Prefix
	for _, p := range []string{"10.1.0.0/16", "192.0.2.1/32", "10.0.0.0/8", "10.2.3.0/24", "11.0.0.0/8", "192.0.2.0/24"} {
		networks = append(networks, netip.MustParsePrefix(p))
	}
	want := []string{"10.0.0.0/8", "11.0.0.0/8", "192.0.2.0/24"}
	if got := prefixes(networks); !slices.Equal(got, want) {
		t.Errorf("prefixes = %q, want %q", got, want)
	}
}

func TestPacketPorts(t *testing.T) {
	table := "table ip tproxy_nat {\n" +
		"\tchain output {\n" +
		"\t\ttype nat hook output priority dstnat; policy accept;\n" +
		"\t\tmeta mark 0x0000002e return\n" +
		"\t\tudp dport 53 redirect to :1053\n" +
		"\t\tudp dport { 67-70, 5353 } return\n" +
		"\t\ttcp flags syn / fin,syn,rst,ack redirect to :1080\n" +
		"\t\tmeta l4proto udp redirect to :1081\n" +
		"\t\tmeta l4proto udp redirect to :0\n" +
		"\t\tmeta l4proto udp redirect to\n" +
		"\t}\n}\n"
	if got := packetPorts(table); !slices.Equal(got, []int{1053, 1081}) {
		t.Fatalf("packetPorts = %v, want [1053 1081]", got)
	}
	if got := packetPorts(""); len(got) != 0 {
		t.Fatalf("packetPorts of nothing = %v", got)
	}
}

// TestNFTablesLifecycle checks that the table is replaced in a single script and deleted again.
func TestNFTablesLifecycle(t *testing.T) {
	log := installFakeNFT(t)
	useFakeKernel(t, nil)

	r := newRedirector(ipv4, mark.Mark{})
	if err := r.Redirect(testRules(1080, 1081, 1053)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	got := readTestLog(t, log)
	want := "-f -\n" + replaceTable(ipv4, mark.Mark{}, testRules(1080, 1081, 1053), true, false)
	if !strings.Contains(got, want) {
		t.Fatalf("nft was not run with the table of the rules:\n%s\nwant\n%s", got, want)
	}
	// The table is replaced in the same transaction that creates it, nothing is ever deleted on its own.
	if strings.Count(got, "-f -\n") != 1 {
		t.Fatalf("nft was run more than once to install the rules:\n%s", got)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := readTestLog(t, log); !strings.HasSuffix(got, "-f -\n"+deleteTable(ipv4)+"applied\nlist table ip tproxy_nat\n") {
		t.Fatalf("the table was not deleted:\n%s", got)
	}
}

// TestNFTablesIPv6 checks that the IPv6 traffic is redirected by a table of its own, with the IPv6 networks.
func TestNFTablesIPv6(t *testing.T) {
	log := installFakeNFT(t)
	useFakeKernel(t, nil)

	rules := spec.Rules{
		{Network: spec.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("fd00::/8")}},
		{Network: spec.TCP, To: 1080},
		{Network: spec.UDP, To: 1081},
	}
	r := newRedirector(ipv6, mark.Mark{})
	if err := r.Redirect(rules); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	got := readTestLog(t, log)
	for _, want := range []string{
		"table ip6 tproxy_nat {",
		"ip6 daddr { 2001:db8::/32, fd00::/8 } meta l4proto tcp return",
		"meta l4proto udp redirect to :1081",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("nft log is missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "table ip tproxy_nat") {
		t.Errorf("the IPv6 rules touched the IPv4 table:\n%s", got)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestNFTablesWithoutFib checks that the rules go in without the match of the addresses of the machine when the kernel has no fib expression.
func TestNFTablesWithoutFib(t *testing.T) {
	log := installFakeNFT(t)
	t.Setenv("TPROXY_NFT_REFUSE", "fib daddr")

	r := newRedirector(ipv4, mark.Mark{})
	if err := r.Redirect(testRules(1080, 0, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	got := readTestLog(t, log)
	if !strings.Contains(got, "applied\n") || !strings.Contains(got, replaceTable(ipv4, mark.Mark{}, testRules(1080, 0, 0), false, false)) {
		t.Fatalf("the rules without the match of the machine were not installed:\n%s", got)
	}
}

// TestNFTablesRefused checks that the error of nft is reported when it takes no table at all.
func TestNFTablesRefused(t *testing.T) {
	installFakeNFT(t)
	t.Setenv("TPROXY_NFT_REFUSE", "table")

	r := newRedirector(ipv4, mark.Mark{})
	if err := r.Redirect(testRules(1080, 0, 0)); err == nil {
		t.Fatal("Redirect succeeded although nft refused the rules")
	}
}

// TestNFTablesReportsLeftovers checks that Close fails when the table is still there after it was deleted.
func TestNFTablesReportsLeftovers(t *testing.T) {
	dir := t.TempDir()
	// Every command succeeds, listing the table included, as if it could not be deleted.
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\ncat >/dev/null\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := newRedirector(ipv4, mark.Mark{}).Close(); err == nil {
		t.Fatal("Close should report the table it could not delete")
	}
}

// TestNFTablesUDPUnsupported checks that nothing is changed on a kernel that does not tell where a redirected datagram was meant to go, the datagrams of the machine would be sent to a relay that cannot forward them.
func TestNFTablesUDPUnsupported(t *testing.T) {
	log := installFakeNFT(t)
	useOpenKernel(t, netfiltertest.Broken(syscall.EINVAL).Open)

	r := newRedirector(ipv4, mark.Mark{})
	err := r.Redirect(testRules(1080, 1081, 0))
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Redirect returned %v, want an error that wraps errors.ErrUnsupported", err)
	}
	if got := readTestLog(t, log); strings.Contains(got, "-f -") {
		t.Fatalf("the rejected Redirect changed the rules:\n%s", got)
	}

	// The connections can still be redirected, and so can the datagrams to a single port, whose destination is known by the port.
	if err := r.Redirect(testRules(1080, 0, 1053)); err != nil {
		t.Fatalf("Redirect without the UDP relay: %v", err)
	}
}

// TestNFTablesPacketFlow checks what the relay is told about the datagrams it receives.
func TestNFTablesPacketFlow(t *testing.T) {
	installFakeNFT(t)
	useFakeKernel(t, map[netfilter.Tuple]netfilter.Tuple{
		netfiltertest.UDP("127.0.0.1:1081", "192.168.1.5:40000"): netfiltertest.UDP("192.168.1.5:40000", "8.8.8.8:443"),
		netfiltertest.UDP("127.0.0.1:1081", "127.0.0.1:50000"):   netfiltertest.UDP("127.0.0.1:50000", "127.0.0.1:1081"),
	})

	r := newRedirector(ipv4, mark.Mark{})
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}
	from := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 40000}
	if _, _, err := r.PacketFlow(local, from); err == nil {
		t.Fatal("a datagram was placed before the UDP traffic was redirected")
	}
	if err := r.Redirect(testRules(0, 1081, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	client, dst, err := r.PacketFlow(local, from)
	if err != nil || client.String() != "192.168.1.5:40000" || dst.String() != "8.8.8.8:443" {
		t.Fatalf("PacketFlow = %s, %s, %v, want 192.168.1.5:40000, 8.8.8.8:443", client, dst, err)
	}
	if _, _, err := r.PacketFlow(local, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}); err == nil {
		t.Fatal("a datagram that was sent to the relay itself was placed")
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, err := r.PacketFlow(local, from); err == nil {
		t.Fatal("a datagram was placed after the rules were removed")
	}
}

// TestNFTablesForgetsFlows checks that the kernel is made to forget the flows it redirected to a relay that is gone, those of an earlier run included, and only those.
func TestNFTablesForgetsFlows(t *testing.T) {
	installFakeNFT(t)
	table := filepath.Join(t.TempDir(), "table")
	t.Setenv("TPROXY_NFT_TABLE", table)

	toRelay := netfiltertest.UDP("127.0.0.1:1081", "192.168.1.5:40000")
	toDNS := netfiltertest.UDP("127.0.0.1:1053", "192.168.1.5:40001")
	forgotten := useFakeKernel(t, map[netfilter.Tuple]netfilter.Tuple{
		toRelay: netfiltertest.UDP("192.168.1.5:40000", "8.8.8.8:443"),
		toDNS:   netfiltertest.UDP("192.168.1.5:40001", "8.8.8.8:53"),
		// A program sent it to the port itself, it was not redirected.
		netfiltertest.UDP("127.0.0.1:1053", "127.0.0.1:50000"): netfiltertest.UDP("127.0.0.1:50000", "127.0.0.1:1053"),
		// The redirection of another program.
		netfiltertest.UDP("127.0.0.1:2000", "192.168.1.5:40002"): netfiltertest.UDP("192.168.1.5:40002", "8.8.8.8:53"),
	})

	// What an earlier run left behind: the queries went to one relay and the other datagrams to another.
	leftover := "table ip tproxy_nat {\n\tchain output {\n" +
		"\t\tudp dport 53 redirect to :1053\n" +
		"\t\tmeta l4proto udp redirect to :1081\n" +
		"\t}\n}\n"
	if err := os.WriteFile(table, []byte(leftover), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	r := newRedirector(ipv4, mark.Mark{})
	if err := r.Redirect(testRules(1080, 1081, 0)); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	if got := forgotten(); !slices.Equal(got, []netfilter.Tuple{toDNS}) {
		t.Fatalf("the kernel forgot %v, want the flow of the DNS relay %v", got, toDNS)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := forgotten(); !slices.Equal(got, []netfilter.Tuple{toDNS, toRelay}) {
		t.Fatalf("the kernel forgot %v, want the flow of the UDP relay as well", got)
	}
}

// TestNFTablesScripts has the nft of the system check the scripts of the rules of both families, without changing anything. It needs nft and the privileges to ask the kernel.
func TestNFTablesScripts(t *testing.T) {
	if _, err := exec.LookPath(command); err != nil {
		t.Skipf("skipping, %v", err)
	}
	if os.Geteuid() != 0 {
		t.Skip("skipping, nft needs root privileges to check a script")
	}
	ipv6Rules := spec.Rules{
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 53, Last: 53}}, To: 1053},
		{Network: spec.TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("2001:db8::/32")}, Local: true},
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 80, Last: 80}, {First: 8000, Last: 8999}}, To: 1080},
		{Network: spec.UDP, To: 1081},
	}
	for _, test := range []struct {
		f     *family
		rules spec.Rules
	}{
		{ipv4, testRules(1080, 1081, 1053)},
		{ipv6, ipv6Rules},
	} {
		for _, script := range []string{
			replaceTable(test.f, mark.Mark{}, test.rules, true, false),
			replaceTable(test.f, mark.Mark{Value: 0xff00}, test.rules, false, false),
			deleteTable(test.f),
		} {
			cmd := exec.Command(command, "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("nft refused the script:\n%s\n%s: %v", script, out, err)
			}
		}
	}
}

// useOpenKernel puts a kernel of the test behind the redirectors.
func useOpenKernel(t *testing.T, open func() (netfilter.Kernel, error)) {
	t.Helper()
	real := openKernel
	openKernel = open
	t.Cleanup(func() { openKernel = real })
}

// useFakeKernel puts a kernel behind the redirectors that tracks the given flows, see netfiltertest.Kernel. It returns the flows the kernel was made to forget so far, in the order of their ports.
func useFakeKernel(t *testing.T, known map[netfilter.Tuple]netfilter.Tuple) (forgotten func() []netfilter.Tuple) {
	t.Helper()
	kernel := netfiltertest.New(known)
	useOpenKernel(t, kernel.Open)
	return kernel.Forgotten
}

// installFakeNFT puts a fake nft on the PATH and returns the file it logs to: its arguments, and the script of a run with -f -, followed by applied when it took it. It refuses a script that contains TPROXY_NFT_REFUSE. Nothing is ever installed for real, listing the table fails like it does on a clean system, unless TPROXY_NFT_TABLE names a file that holds what is listed; the file is gone once the table is deleted.
func installFakeNFT(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "nft.log")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"$TPROXY_NFT_LOG\"\n" +
		"if [ \"$1\" = \"list\" ]; then\n" +
		"  if [ -n \"$TPROXY_NFT_TABLE\" ] && [ -f \"$TPROXY_NFT_TABLE\" ]; then cat \"$TPROXY_NFT_TABLE\"; exit 0; fi\n" +
		"  echo 'Error: No such file or directory' >&2; exit 1\n" +
		"fi\n" +
		"if [ \"$1 $2\" != \"-f -\" ]; then exit 2; fi\n" +
		"input=$(cat)\n" +
		"printf '%s\\n' \"$input\" >> \"$TPROXY_NFT_LOG\"\n" +
		"if [ -n \"$TPROXY_NFT_REFUSE\" ]; then case \"$input\" in *\"$TPROXY_NFT_REFUSE\"*) echo 'Error: refused' >&2; exit 1;; esac; fi\n" +
		"echo applied >> \"$TPROXY_NFT_LOG\"\n" +
		"case \"$input\" in *'{'*) ;; *) [ -n \"$TPROXY_NFT_TABLE\" ] && rm -f \"$TPROXY_NFT_TABLE\";; esac\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("TPROXY_NFT_LOG", log)
	t.Setenv("TPROXY_NFT_TABLE", "")
	t.Setenv("TPROXY_NFT_REFUSE", "")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

// readTestLog returns what a fake command logged, nothing when it never ran.
func readTestLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	return string(data)
}

// TestReject checks that a rule that rejects marks the connection and returns, and that the table rejects the TCP connections that are marked and drops the datagrams in a chain of the filter type, only when a rule rejects.
func TestReject(t *testing.T) {
	rules := spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 81, Last: 81}}, Reject: true},
		{Network: spec.UDP, Ports: []spec.PortRange{{First: 91, Last: 91}}, Reject: true},
		{Network: spec.TCP, To: 1080},
	}
	want := []string{
		"tcp dport 81 " + synMatch + " ct mark set ct mark | 0x20000000 return",
		"udp dport 91 ct mark set ct mark | 0x20000000 return",
	}
	for i, w := range want {
		if got := matchRules(ipv4, rules[i], true); !slices.Equal(got, []string{w}) {
			t.Errorf("matchRules of %s = %q, want %q", rules[i], got, w)
		}
	}
	table := replaceTable(ipv4, mark.Mark{}, rules, true, false)
	if !strings.Contains(table, "chain rejects {\n\t\ttype filter hook output priority 0; policy accept;\n\t\tmeta l4proto tcp ct state new ct mark & 0x20000000 == 0x20000000 reject\n\t\tmeta l4proto udp ct state new ct mark & 0x20000000 == 0x20000000 drop\n\t}\n") {
		t.Errorf("the table of rules that reject has no reject chain:\n%s", table)
	}
	if table := replaceTable(ipv4, mark.Mark{}, rules[2:], true, false); strings.Contains(table, "chain rejects") {
		t.Errorf("the table of rules that reject nothing has a reject chain:\n%s", table)
	}
}

// TestGatewayTable checks the table of a gateway: a chain of the prerouting hook with the rules of the output hook, but the one that lets the traffic of the proxy out, after the rules that let out what is not routed for other machines, and a chain of the forward hook that rejects.
func TestGatewayTable(t *testing.T) {
	rules := spec.Rules{
		{Network: spec.TCP, Ports: []spec.PortRange{{First: 25, Last: 25}}, Reject: true},
		{Network: spec.TCP, To: 1080},
	}
	table := replaceTable(ipv4, mark.Mark{}, rules, true, true)
	for _, want := range []string{
		"\tchain prerouting {\n\t\ttype nat hook prerouting priority -100; policy accept;\n" +
			"\t\tiifname \"lo\" return\n" +
			"\t\tfib daddr type != unicast return\n" +
			"\t\ttcp dport 25 " + synMatch + " " + markReject + "\n" +
			"\t\tmeta l4proto tcp " + synMatch + " redirect to :1080\n" +
			"\t}\n",
		"\tchain forward_rejects {\n\t\ttype filter hook forward priority 0; policy accept;\n",
		"\tchain rejects {\n",
		"\tchain output {\n",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("the table of a gateway is missing\n%s\nin\n%s", want, table)
		}
	}
	if table := replaceTable(ipv4, mark.Mark{}, rules[1:], true, true); strings.Contains(table, "forward_rejects") || !strings.Contains(table, "chain prerouting") {
		t.Errorf("the table of a gateway whose rules reject nothing is\n%s", table)
	}
	if table := replaceTable(ipv4, mark.Mark{}, rules, true, false); strings.Contains(table, "prerouting") || strings.Contains(table, "forward") {
		t.Errorf("the table of a machine that is no gateway hooks the traffic it routes:\n%s", table)
	}
}
