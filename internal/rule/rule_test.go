package rule

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
)

// port returns the range of port alone.
func port(p uint16) PortRange {
	return PortRange{First: p, Last: p}
}

// TestDefaults checks the default rules, which each call makes anew.
func TestDefaults(t *testing.T) {
	rules := Defaults()
	for i, r := range rules {
		if r.String() != defaults[i] {
			t.Errorf("default rule %d is %q, want %q", i+1, r, defaults[i])
		}
	}
	if err := Check(rules, nil); err != nil {
		t.Fatalf("Check of the defaults: %v", err)
	}
	rules[0].Sets[0], rules[1].Ports[0] = "changed", PortRange{}
	if again := Defaults(); again[0].Sets[0] != Reserved || again[1].Ports[0] == (PortRange{}) {
		t.Fatalf("a change to the default rules changed the next ones")
	}
}

func TestParse(t *testing.T) {
	prefixes := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, p := range s {
			out[i] = netip.MustParsePrefix(p)
		}
		return out
	}
	for _, test := range []struct {
		text string
		want Rule
		// canonical is what String returns, the text itself when empty.
		canonical string
	}{
		{text: "tcp", want: Rule{Network: TCP}},
		{text: "capture:udp", want: Rule{Network: UDP}, canonical: "udp"},
		{text: "udp->53", want: Rule{Network: UDP, Ports: []PortRange{port(53)}}},
		{text: "pass:udp->67..68,137..138,1900,5353", want: Rule{Network: UDP, Ports: []PortRange{{First: 67, Last: 68}, {First: 137, Last: 138}, port(1900), port(5353)}, Action: Pass}},
		{text: "pass:tcp->22", want: Rule{Network: TCP, Ports: []PortRange{port(22)}, Action: Pass}},
		{text: "tcp->80,8000..8999", want: Rule{Network: TCP, Ports: []PortRange{port(80), {First: 8000, Last: 8999}}}},
		{text: "office=tcp->10.0.0.0/8", want: Rule{Network: TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Name: "office"}},
		{text: "dns-v4_1=udp->53", want: Rule{Network: UDP, Ports: []PortRange{port(53)}, Name: "dns-v4_1"}},
		{text: "all=capture", want: Rule{Name: "all"}},
		{text: "tcp->10.0.0.0/8,@lan, 10.0.0.0/8,10.0.0.1,10.0.0.1/32,@lan<-192.0.2.1/32,192.0.2.1,@lan,@lan", want: Rule{Network: TCP, Destinations: prefixes("10.0.0.0/8", "10.0.0.1/32"), Sets: []string{"lan"}, Sources: prefixes("192.0.2.1/32"), SourceSets: []string{"lan"}}, canonical: "tcp->10.0.0.0/8,10.0.0.1,@lan<-192.0.2.1,@lan"},
		{text: "pass<-@reserved", want: Rule{SourceSets: []string{Reserved}, Action: Pass}},
		{text: " vpn = udp->53", want: Rule{Network: UDP, Ports: []PortRange{port(53)}, Name: "vpn"}, canonical: "vpn=udp->53"},
		{text: "tcp->443..443", want: Rule{Network: TCP, Ports: []PortRange{port(443)}}, canonical: "tcp->443"},
		{text: "tcp->81, 80,90..95,93..99", want: Rule{Network: TCP, Ports: []PortRange{{First: 80, Last: 81}, {First: 90, Last: 99}}}, canonical: "tcp->80..81,90..99"},
		{text: "pass", want: Rule{Action: Pass}},
		{text: "capture", want: Rule{}},
		{text: "->443", want: Rule{Ports: []PortRange{port(443)}}, canonical: "capture->443"},
		{text: "tcp->::/0", want: Rule{Network: TCP, Destinations: prefixes("::/0")}},
		{text: "pass:tcp->[fe80::/10]:22,[::1]:22", want: Rule{Network: TCP, Destinations: prefixes("fe80::/10", "::1/128"), Ports: []PortRange{port(22)}, Action: Pass}, canonical: "pass:tcp->[fe80::/10]:22,[::1]:22"},
		{text: "udp->192.0.2.0/24:53<-[2001:db8::/32]:5000..5999", want: Rule{Network: UDP, Destinations: prefixes("192.0.2.0/24"), Ports: []PortRange{port(53)}, Sources: prefixes("2001:db8::/32"), SourcePorts: []PortRange{{First: 5000, Last: 5999}}}},
		{text: "->[::/0]:443", want: Rule{Destinations: prefixes("::/0"), Ports: []PortRange{port(443)}}, canonical: "capture->[::/0]:443"},
		{text: "pass : udp", want: Rule{Network: UDP, Action: Pass}, canonical: "pass:udp"},
		{text: "udp->[::1]:53", want: Rule{Network: UDP, Destinations: prefixes("::1/128"), Ports: []PortRange{port(53)}}, canonical: "udp->[::1]:53"},
		{text: "udp->[::1]:53, 127.0.0.1:53", want: Rule{Network: UDP, Destinations: prefixes("::1/128", "127.0.0.1/32"), Ports: []PortRange{port(53)}}, canonical: "udp->[::1]:53,127.0.0.1:53"},
		{text: "tcp->192.0.2.1:443<-[2001:db8::1]:5000", want: Rule{Network: TCP, Destinations: prefixes("192.0.2.1/32"), Ports: []PortRange{port(443)}, Sources: prefixes("2001:db8::1/128"), SourcePorts: []PortRange{port(5000)}}, canonical: "tcp->192.0.2.1:443<-[2001:db8::1]:5000"},
		{text: "udp->2001:db8::1:53", want: Rule{Network: UDP, Destinations: prefixes("2001:db8::1:53/128")}, canonical: "udp->2001:db8::1:53"},
		{text: "pass:udp->@local:5353", want: Rule{Network: UDP, Local: true, Ports: []PortRange{port(5353)}, Action: Pass}, canonical: "pass:udp->@local:5353"},
		{text: "pass->@reserved,@local", want: Rule{Sets: []string{Reserved}, Local: true, Action: Pass}},
		{text: "tcp->@lan,10.0.0.0/8,@office-vpn_2", want: Rule{Network: TCP, Destinations: prefixes("10.0.0.0/8"), Sets: []string{"lan", "office-vpn_2"}}, canonical: "tcp->10.0.0.0/8,@lan,@office-vpn_2"},
		{text: "->@local", want: Rule{Local: true}, canonical: "capture->@local"},
		{text: "tcp->192.0.2.0/24:443,[2001:db8::1]:443", want: Rule{Network: TCP, Ports: []PortRange{port(443)}, Destinations: prefixes("192.0.2.0/24", "2001:db8::1/128")}, canonical: "tcp->192.0.2.0/24:443,[2001:db8::1]:443"},
		{text: "pass:udp->10.0.0.0/8, fd00::/8", want: Rule{Network: UDP, Destinations: prefixes("10.0.0.0/8", "fd00::/8"), Action: Pass}, canonical: "pass:udp->10.0.0.0/8,fd00::/8"},
		{text: "tcp<-192.168.1.0/24", want: Rule{Network: TCP, Sources: prefixes("192.168.1.0/24")}},
		{text: "pass:udp<-5000..5999", want: Rule{Network: UDP, SourcePorts: []PortRange{{First: 5000, Last: 5999}}, Action: Pass}},
		{text: "<-@lan", want: Rule{SourceSets: []string{"lan"}}, canonical: "capture<-@lan"},
		{text: "office=tcp->192.0.2.0/24:443<-10.0.0.1:5001,10.0.0.1:5000,@lan:5001,@lan:5000,[fd00::/8]:5001,[fd00::/8]:5000", want: Rule{Network: TCP, Ports: []PortRange{port(443)}, Destinations: prefixes("192.0.2.0/24"), Sources: prefixes("10.0.0.1/32", "fd00::/8"), SourceSets: []string{"lan"}, SourcePorts: []PortRange{{First: 5000, Last: 5001}}, Name: "office"}, canonical: "office=tcp->192.0.2.0/24:443<-10.0.0.1:5000..5001,[fd00::/8]:5000..5001,@lan:5000..5001"},
		{text: "pass->@local<-@reserved", want: Rule{Local: true, SourceSets: []string{Reserved}, Action: Pass}},
		{text: "reject:udp->443", want: Rule{Network: UDP, Ports: []PortRange{port(443)}, Action: Reject}},
		{text: "reject", want: Rule{Action: Reject}},
		{text: "tls", want: Rule{Network: TCP, Protocol: TLS}},
		{text: "tcp->localhost:445,nas:445,nas:139,localhost:139,localhost:445", want: Rule{Network: TCP, Domains: []string{"localhost", "nas"}, Ports: []PortRange{port(139), port(445)}}, canonical: "tcp->localhost:139,localhost:445,nas:139,nas:445"},
		{text: "reject:tls->*", want: Rule{Network: TCP, Protocol: TLS, Domains: []string{"*"}, Action: Reject}},
		{text: "tcp->udp,1lan,my-printer_2", want: Rule{Network: TCP, Domains: []string{"udp", "1lan", "my-printer_2"}}},
		{text: "reject:quic", want: Rule{Network: UDP, Protocol: QUIC, Action: Reject}},
		{text: "unknown", want: Rule{Protocol: Unknown}},
		{text: "reject:tcp:unknown->443", want: Rule{Network: TCP, Protocol: Unknown, Ports: []PortRange{port(443)}, Action: Reject}},
		{text: "pass:udp:unknown", want: Rule{Network: UDP, Protocol: Unknown, Action: Pass}},
		{text: "pass:ssh->22", want: Rule{Network: TCP, Protocol: SSH, Ports: []PortRange{port(22)}, Action: Pass}},
		{text: "tcp->example.com", want: Rule{Network: TCP, Domains: []string{"example.com"}}},
		{text: "ads=tls->*.ads.example.com:443,ads.example.com:443", want: Rule{Network: TCP, Protocol: TLS, Domains: []string{"*.ads.example.com", "ads.example.com"}, Ports: []PortRange{port(443)}, Name: "ads"}},
		{text: "reject->img*.cdn.example.com, example.com,10.0.0.0/8,@lan,@local,example.com", want: Rule{Domains: []string{"img*.cdn.example.com", "example.com"}, Destinations: prefixes("10.0.0.0/8"), Sets: []string{"lan"}, Local: true, Action: Reject}, canonical: "reject->10.0.0.0/8,img*.cdn.example.com,example.com,@lan,@local"},
		{text: "tcp->example.*,xn--fiqs8s.cn,a_b.example.com,1.example.com", want: Rule{Network: TCP, Domains: []string{"example.*", "xn--fiqs8s.cn", "a_b.example.com", "1.example.com"}}},
		{text: "reject->[2001:db8::/32]:25<-@lan", want: Rule{Destinations: prefixes("2001:db8::/32"), Ports: []PortRange{port(25)}, SourceSets: []string{"lan"}, Action: Reject}},
		{text: " reject : tcp ", want: Rule{Network: TCP, Action: Reject}, canonical: "reject:tcp"},
	} {
		got, err := Parse(test.text)
		if err != nil {
			t.Errorf("Parse(%q) = %v", test.text, err)
			continue
		}
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("Parse(%q) = %+v, want %+v", test.text, got, test.want)
		}
		canonical := test.canonical
		if canonical == "" {
			canonical = test.text
		}
		if s := got.String(); s != canonical {
			t.Errorf("Parse(%q).String() = %q, want %q", test.text, s, canonical)
		}
		if again, err := Parse(got.String()); err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("Parse(%q) = %+v, %v, want %+v again", got.String(), again, err, got)
		}
	}

	for _, bad := range []string{"icmp", "pass:", "tcp->0", "tcp->65536", "tcp->90..80", "tcp:http", "tcp->80:always", "udp->53:ignore-bypass", "udp:53", "tcp:443->10.0.0.0/8", "443", "capture:1-65535", "tcp->[::1]:53,10.0.0.1:80", "tcp->[::1]:53,10.0.0.1", "tcp->[::1]:53,80", "tcp->[::1]:53,10.0.0.1:53,10.0.0.1:80", "tcp->2001:db8::/32:443", "tcp->[10.0.0.0/8]:443", "tcp->10.0.0.0/8&443", "tcp->10.0.0.0/8:90..80", "tcp->1.2.3.4:0", "tcp->[fe80::1%eth0]:53", "tcp->10.0.0.1:53&10.0.0.2", "tcp->1..2-3", "tcp->80,", "tcp->", "tcp->10.0.0.0/8,443", "tcp->443&80", "tcp->1&2&3", "tcp->&443", "tcp->10.0.0.0/8&", "tcp->10.0.0.1/8", "tcp->fe80::1%eth0", "tcp->[2001:db8::1]", "tcp->::ffff:10.0.0.0/80", "tcp<-10.0.0.0/8,5000", "tcp->Example.com", "tcp->example.com.", "tcp->.example.com", "tcp->ex%ample.com", "tcp:tls", "tls:quic", "Tls", "tcp->@tls", "http=tcp", "tcp->10.0.0.0/33", "tcp->@local->@local", "tcp#office", "=tcp", "x=y=tcp", "pass=", "", "all=", "TCP=tcp", "->Local", "tcp->::ffff:1.2.3.4", "tcp->@udp", "pass:->@local", "tcp<-", "tcp<-,", "tcp<-@local", "tcp<-0", "tcp<-65536", "tcp<-90..80", "tcp<-10.0.0.0/33", "tcp<-example.com", "tcp<-10.0.0.1->10.0.0.2", "tcp<-1..2-3", "tcp@10.0.0.0/8", "tcp<10.0.0.0/8", "tcp>10.0.0.0/8", "tcp->10.0.0.0/8@lan:80"} {
		if r, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", bad, r)
		}
	}
}

// TestStringUnmaps checks that String writes a network of the API mapped into IPv6 as the IPv4 one, which Parse reads, as a text has no mapped network.
func TestStringUnmaps(t *testing.T) {
	r := Rule{Destinations: []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.0/120"), netip.MustParsePrefix("::ffff:1.2.3.4/128")}, Sources: []netip.Prefix{netip.MustParsePrefix("::ffff:0.0.0.0/96")}}
	if got, want := r.String(), "capture->192.0.2.0/24,1.2.3.4<-0.0.0.0/0"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if _, err := Parse(r.String()); err != nil {
		t.Errorf("Parse(%q) = %v", r.String(), err)
	}
}

// TestParseErrors checks that the error of a rule says what is wrong with it, a word out of place or unknown is not taken for a port.
func TestParseErrors(t *testing.T) {
	for _, test := range []struct{ text, want string }{
		{"TCP", `unknown "TCP"`},
		{"icmp", `unknown "icmp"`},
		{"tcp:http", `the protocol "http" is of tcp, which it names alone: "http"`},
		{"udp:quic", `the protocol "quic" is of udp, which it names alone: "quic"`},
		{"tls:tcp", `the network "tcp" comes once, after the action`},
		{"tls:tls", `the protocol "tls" is of tcp`},
		{"unknown:tcp", `the network "tcp" comes before the protocol "unknown": "tcp:unknown"`},
		{"tcp:unknown:unknown", `the protocol "unknown" comes once`},
		{"tls:unknown", `the protocol "unknown" comes after the network, not after the protocol "tls"`},
		{"tcp:unknown:tcp", `the network "tcp" comes before the protocol "unknown"`},
		{"unknown->example.com", `the protocol "unknown" tells no domain`},
		{"ssh->*", `the protocol "ssh" tells no domain`},
		{"Tls", `unknown "Tls"`},
		{"http=tcp", `the name "http" is a word of the rules`},
		{"tcp->example.com.", `destination "example.com." ends with a dot, which a domain is written without: "example.com"`},
		{"tcp->.example.com", `destination ".example.com" starts with a dot: write "*.example.com" for the domains under example.com, and "example.com" for itself`},
		{"tcp->Example.com", `destination "Example.com" has "E", a domain is made of lower-case letters, digits, "-", "_" and "*", which matches any characters: a domain is matched in lower case, "example.com"`},
		{"tcp->exa..com", `destination "exa..com" has an empty label`},
		{"tcp->local", `destination "local" is no domain a rule matches: the set of the addresses of the machine is written "@local"`},
		{"tcp->Reserved:443", `destination "Reserved" is no domain a rule matches: the set of the reserved blocks is written "@reserved"`},
		{"tcp->@Lan", `destination "@Lan": no set is named so`},
		{"tcp->@", `destination "@": no set is named so`},
		{"tcp->@lan.example", `destination "@lan.example": no set is named so`},
		{"tcp->nas.1", `destination "nas.1" is neither a network nor an address, nor a domain`},
		{"tcp->example.com,10.0.0.1:443", `networks with a port and networks without one`},
		{"tcp:pass", `"pass" has to be the first word`},
		{"pass:pass", `"pass" has to be the first word`},
		{"udp:tcp", `the network "tcp" comes once, after the action`},
		{"tcp:reject", `"reject" has to be the first word`},
		{"reject:pass", `"pass" has to be the first word`},
		{"Reject", `unknown "Reject"`},
		{"block=reject:tcp", `the name "block" is of a reject rule, which hands no flow over`},
		{"reject=tcp", `the name "reject" is a word of the rules`},
		{"tcp->@reject", `destination "@reject": no set is named so: the name "reject" is a word of the rules`},
		{"pass:", `nothing follows ":"`},
		{"tcp: ", `nothing follows ":"`},
		{"udp:53", `unknown "53", the head of a rule is the action, capture, pass or reject, then the network, tcp or udp, or the protocol, tls, http, http2, ssh, socks4, socks5, quic, unknown, each optional`},
		{"tcp:80:always", `unknown "80"`},
		{"tcp->[::1]:53,10.0.0.1:80", `the destinations "[::1]:53,10.0.0.1:80" have ::1 with the ports 53 and 10.0.0.1 with the ports 80, which one rule cannot match: a rule matches every one of its networks with every one of its ports, write one rule for each`},
		{"tcp->10.0.0.0/8:80,10.0.0.0/8:443,@lan:80", `have 10.0.0.0/8 with the ports 80,443 and @lan with the ports 80`},
		{"tcp<-[::1]:53, 10.0.0.1", `the sources "[::1]:53, 10.0.0.1" are networks with a port and networks without one, which are matched on every port: write one rule for each`},
		{"tcp->[::1]:53,80", `the destinations "[::1]:53,80" are networks with a port and ports alone, which reads two ways`},
		{"tcp->10.0.0.0/8,@lan,443,80", `the destinations "10.0.0.0/8,@lan,443,80" are networks and ports, which reads two ways: write each port after its network and ":", such as "10.0.0.0/8:443,10.0.0.0/8:80,@lan:443,@lan:80"`},
		{"pass:udp<-::1,53", `such as "[::1]:53"`},
		{"tcp->10.0.0.0/8&443", `destination "10.0.0.0/8&443" is neither a network nor an address`},
		{"tcp->[2001:db8::]/32:443", `destination "[2001:db8::]/32:443" has the length of its network out of the brackets, which hold the whole network: "[2001:db8::/32]:443"`},
		{"tcp->2001:db8::/32:443", `destination "2001:db8::/32:443" is a network of IPv6 with a port, which is in brackets: "[2001:db8::/32]:443"`},
		{"tcp->[10.0.0.0/8]:443", `destination "[10.0.0.0/8]:443" is in brackets, which only a network of IPv6 with a port is: "10.0.0.0/8:443"`},
		{"tcp->[fe80::1%eth0]:53", `has the zone "eth0"`},
		{"tcp->1.2.3.4:0", `destination "1.2.3.4": port 0 is no port`},
		{"tcp->10.0.0.0/8:90..80", `has its first port above its last`},
		{"tcp->10.0.0.0/8,443", `such as "10.0.0.0/8:443"`},
		{"tcp->", `a destination after "->" is empty`},
		{"tcp->10.0.0.1/8", `"10.0.0.1/8" has bits set past /8: write the network, "10.0.0.0/8", or the address alone, "10.0.0.1"`},
		{"tcp<-2001:db8::1/32", `write the network, "2001:db8::/32", or the address alone, "2001:db8::1"`},
		{"tcp->fe80::1%eth0", `"fe80::1%eth0" has the zone "eth0"`},
		{"tcp->fe80::/10%eth0", `has the zone "eth0"`},
		{"tcp->fe80::1%eth0/64", `has the zone "eth0", of an interface, which a rule does not match: write it without, "fe80::1/64"`},
		{"tcp->::ffff:10.0.0.1/104", `"::ffff:10.0.0.1/104" holds IPv4 addresses mapped into IPv6, which are matched as IPv4 and written so: "10.0.0.0/8"`},
		{"tcp->::ffff:1.2.3.4", `"::ffff:1.2.3.4" is an IPv4 address mapped into IPv6, which is matched as IPv4 and written so: "1.2.3.4"`},
		{"udp->[::ffff:1.2.3.4]:53", `written so: "1.2.3.4"`},
		{"tcp<-::ffff:0.0.0.0/96", `written so: "0.0.0.0/0"`},
		{"", `rule "" is empty: "capture" is the rule that captures all the traffic`},
		{" ", `is empty`},
		{"all=", `rule "all=" is empty`},
		{"Tcp", `unknown "Tcp", the head of a rule is the action, capture, pass or reject, then the network, tcp or udp, or the protocol, tls, http, http2, ssh, socks4, socks5, quic, unknown, each optional and in lower case: the words and the names of the rules are in lower case, "tcp"`},
		{"tcp->Local", `destination "Local" is no domain a rule matches: the set of the addresses of the machine is written "@local"`},
		{"tcp<-LAN", `source "LAN" is a domain, which a rule matches among its destinations alone`},
		{"tcp<-@LAN", `source "@LAN": no set is named so: the name "LAN" is not made of lower-case letters, digits, "-" and "_", starting with a letter: the words and the names of the rules are in lower case, "lan"`},
		{"Office=tcp", `the name "Office" is not made of lower-case letters`},
		{"1abc=tcp", `the name "1abc" is not made of lower-case letters`},
		{"a.b=tcp", `the name "a.b" is not made of lower-case letters`},
		{"local=tcp", `the name "local" is a word of the rules`},
		{"tcp->@udp", `destination "@udp": no set is named so: the name "udp" is a word of the rules`},
		{"tcp<-@pass", `source "@pass": no set is named so: the name "pass" is a word of the rules`},
		{"tcp->[2001:db8::1]", `which an IPv6 address is written without: "2001:db8::1"`},
		{"tcp->[2001:db8::]/32", `"2001:db8::/32"`},
		{"tcp->::ffff:10.0.0.0/80", `"::ffff:10.0.0.0/80" holds IPv4 addresses mapped into IPv6 and more, which no traffic is sent to`},
		{"tcp->80:always", `destination "80:always" is neither`},
		{"tcp->0", `port 0 is no port of the traffic`},
		{"tcp->1..70000", `port "1..70000" is no port or range of ports, such as 443 or 8000..8999, from 1 to 65535`},
		{"tcp->10.0.0.0/8:5..3", `the range of ports "5..3" has its first port above its last`},
		{"tcp->1..0", `port 0 is no port of the traffic`},
		{"tcp->90..80", `has its first port above its last`},
		{"lan=pass->10.0.0.0/8", `the name "lan" is of a pass rule`},
		{"=tcp", `the name before "=" is empty`},
		{"tcp=udp", `the name "tcp" is a word of the rules`},
		{"pass=capture", `the name "pass" is a word`},
		{"a b=tcp", `is not made of lower-case letters`},
		{"a->b=tcp", `is not made of lower-case letters`},
		{"x=y=tcp", `unknown "y=tcp"`},
		{"tcp->10.0.0.0/8#office", `destination "10.0.0.0/8#office" is neither a network nor an address`},
		{"tcp->1.2.3.4.5", `destination "1.2.3.4.5" is neither a network nor an address`},
		{"tcp<-example.com", `source "example.com" is a domain, which a rule matches among its destinations alone`},
		{"tcp<-@local", `"@local" is no source`},
		{"tcp<-0", `source port 0 is no port`},
		{"tcp<-10.0.0.1->10.0.0.2", `the destinations after "->" come before the sources after "<-"`},
		{"tcp<-", `a source after "<-" is empty`},
		{"tcp@10.0.0.0/8", `unexpected "@", the destinations follow "->" and the sources "<-"`},
		{"tcp<10.0.0.0/8", `unexpected "<"`},
		{"tcp->80-->10.0.0.0/8", `80-`},
	} {
		_, err := Parse(test.text)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Parse(%q) = %v, want an error with %s", test.text, err, test.want)
		}
	}
}

// FuzzParse checks that a rule ParseRule reads is read again the same from its String.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{"tcp", "pass:udp->10.0.0.0/8:67..68,10.0.0.0/8:137..138,@local:67..68,@local:137..138", "tcp->192.0.2.1:443,[2001:db8::/32]:443", "pass->@reserved", "->@local", "->1..65535", "udp->[::ffff:1.2.3.4/128]:53", "office=tcp->10.0.0.0/8:80,@local:80", "pass->@lan,@reserved,@local", "office=tcp->10.0.0.0/8:443<-192.168.0.0/16:5000..5999,@lan:5000..5999", "pass:udp<-[::1]:53", "udp->[::1]:53,127.0.0.1:53", "tcp<-[fe80::1]:5000", "reject:udp->443", "reject->[2001:db8::/32]:25<-@lan", "tls->*.example.com:443,example.com:443", "pass:quic->a*b.example.*", "ssh", "tcp:unknown->22", "reject:unknown"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		r, err := Parse(text)
		if err != nil {
			return
		}
		again, err := Parse(r.String())
		if err != nil {
			t.Fatalf("Parse(%q) = %+v, whose String %q does not parse: %v", text, r, r.String(), err)
		}
		if !reflect.DeepEqual(again, r) {
			t.Fatalf("Parse(%q) = %+v, its String %q parses to %+v", text, r, r.String(), again)
		}
	})
}

// TestDecide checks that the rules are evaluated in order, the first that matches deciding, and that Local matches the addresses the caller tells are those of the machine.
func TestDecide(t *testing.T) {
	rules := []Rule{
		{Network: UDP, Ports: []PortRange{port(53)}},
		{Network: UDP, Ports: []PortRange{port(443)}, Action: Reject},
		{Destinations: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}},
		{Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::ffff:192.0.2.0/120")}, Action: Pass},
		{Network: TCP, Ports: []PortRange{port(8080)}, Local: true},
		{Local: true, Action: Pass},
		{Network: UDP, Ports: []PortRange{{First: 67, Last: 68}, {First: 137, Last: 138}, port(1900), port(5353)}, Action: Pass},
		{Network: TCP, Ports: []PortRange{port(22)}, Action: Pass},
		{Network: TCP},
		{Network: UDP},
	}
	if err := Check(rules, nil); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		network Network
		dst     string
		local   bool
		want    Action
	}{
		{TCP, "1.2.3.4:443", false, Capture},
		{TCP, "1.2.3.4:22", false, Pass},
		{UDP, "1.2.3.4:443", false, Reject},
		{UDP, "1.2.3.4:444", false, Capture},
		{UDP, "1.2.3.4:5353", false, Pass},
		{UDP, "1.2.3.4:53", false, Capture},
		{TCP, "10.0.0.1:443", false, Pass},
		{UDP, "10.0.0.1:443", false, Reject},
		{UDP, "10.0.0.1:444", false, Pass},
		{UDP, "10.0.0.1:53", false, Capture},
		{TCP, "10.1.0.1:22", false, Capture},
		{TCP, "192.0.2.1:443", false, Pass},
		{TCP, "[::ffff:10.0.0.1]:443", false, Pass},
		{TCP, "192.168.1.5:8080", true, Capture},
		{TCP, "192.168.1.5:443", true, Pass},
		{TCP, "192.168.1.5:443", false, Capture},
		{UDP, "192.168.1.5:53", true, Capture},
		{"icmp", "1.2.3.4:0", false, Pass},
	} {
		traffic := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst), Local: test.local}
		if got := Decide(rules, nil, traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", traffic, got, test.want)
		}
	}
	if got := Decide(nil, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
		t.Errorf("no rules decide %v, want pass", got)
	}
}

// TestDecideSources checks that a rule of sources and of source ports matches the traffic from one of its sources and from one of its source ports alone, and none whose source is not known.
func TestDecideSources(t *testing.T) {
	rules := []Rule{
		{Network: TCP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, SourcePorts: []PortRange{{First: 5000, Last: 5999}}, Action: Pass},
		{Network: TCP, SourceSets: []string{"lan"}, Ports: []PortRange{port(22)}, Action: Pass},
		{Network: UDP, SourcePorts: []PortRange{port(68)}, Action: Pass},
		{Network: UDP, SourceSets: []string{Reserved}, Ports: []PortRange{port(53)}},
		{Network: UDP, Ports: []PortRange{port(53)}, Action: Pass},
		{},
	}
	sets := Sets{"lan": {netip.MustParsePrefix("10.0.0.0/8")}}
	if err := Check(rules, sets); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		network  Network
		src, dst string
		want     Action
	}{
		{TCP, "192.168.1.2:5000", "1.2.3.4:443", Pass},
		{TCP, "[::ffff:192.168.1.2]:5999", "1.2.3.4:443", Pass},
		{TCP, "192.168.1.2:6000", "1.2.3.4:443", Capture},
		{TCP, "192.168.2.2:5000", "1.2.3.4:443", Capture},
		{TCP, "10.1.2.3:40000", "1.2.3.4:22", Pass},
		{TCP, "10.1.2.3:40000", "1.2.3.4:23", Capture},
		{TCP, "8.8.4.4:40000", "1.2.3.4:22", Capture},
		{UDP, "8.8.4.4:68", "1.2.3.4:67", Pass},
		{UDP, "192.168.1.2:40000", "1.2.3.4:53", Capture},
		{UDP, "8.8.4.4:40000", "1.2.3.4:53", Pass},
		{TCP, "", "1.2.3.4:22", Capture},
		{UDP, "", "1.2.3.4:53", Pass},
	} {
		traffic := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst)}
		if test.src != "" {
			traffic.Src = netip.MustParseAddrPort(test.src)
		}
		if got := Decide(rules, sets, traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", traffic, got, test.want)
		}
		m := NewMatcher(rules, sets)
		got := Pass
		if r, ok := m.First(traffic); ok {
			got = r.Action
		}
		if got != test.want {
			t.Errorf("Matcher.First(%+v) = %v, want %v", traffic, got, test.want)
		}
	}
	for _, r := range []Rule{{Sources: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}, {SourcePorts: []PortRange{{First: 1, Last: 65535}}}} {
		if got := Decide([]Rule{r}, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
			t.Errorf("%q decides %v for traffic of no known source, want pass", r, got)
		}
	}
}

// TestCheckReachable checks that Check refuses a rule an earlier one matches all the traffic of, and only such a rule.
func TestCheckReachable(t *testing.T) {
	for _, test := range []struct {
		rules []string
		// never is the number of the rule never reached, 0 for none.
		never int
	}{
		{[]string{"tcp", "tcp->443"}, 2},
		{[]string{"capture", "pass:udp->53"}, 2},
		{[]string{"udp->53", "udp"}, 0},
		{[]string{"tcp->443", "tcp"}, 0},
		{[]string{"tcp", "udp", "tcp->10.0.0.0/8"}, 3},
		{[]string{"tcp->1..100,101..200", "pass:tcp->50..150"}, 2},
		{[]string{"tcp->1..100,102..200", "pass:tcp->50..150"}, 0},
		{[]string{"tcp->80", "tcp->80..81"}, 0},
		{[]string{"pass->10.0.0.0/8", "tcp->10.1.0.0/16"}, 2},
		{[]string{"pass->10.1.0.0/16", "tcp->10.0.0.0/8"}, 0},
		{[]string{"pass->10.0.0.0/8", "tcp->10.1.0.0/16,@local"}, 0},
		{[]string{"pass->@local", "tcp->@local"}, 2},
		{[]string{"pass->@local", "tcp"}, 0},
		{[]string{"pass->0.0.0.0/0,::/0", "tcp"}, 0},
		{[]string{"pass<-10.0.0.0/8", "tcp"}, 0},
		{[]string{"pass<-10.0.0.0/8", "tcp<-10.1.0.0/16"}, 2},
		{[]string{"pass<-10.1.0.0/16", "tcp<-10.0.0.0/8"}, 0},
		{[]string{"pass", "tcp<-10.0.0.0/8"}, 2},
		{[]string{"pass<-1000..2000", "tcp<-1500"}, 2},
		{[]string{"pass<-1000..2000", "tcp<-1500,3000"}, 0},
		{[]string{"pass<-1000..2000", "tcp"}, 0},
		{[]string{"pass:tcp<-10.0.0.0/8:1000..2000", "a=tcp->192.0.2.0/24:443<-10.1.0.0/16:1500"}, 2},
		{[]string{"pass:tcp<-10.0.0.0/8:1000..2000", "a=tcp->192.0.2.0/24:443<-10.1.0.0/16"}, 0},
		{[]string{"pass<-@reserved", "tcp<-192.168.1.0/24"}, 2},
		{defaultRulesText(t), 0},
	} {
		var rules []Rule
		for _, s := range test.rules {
			r, err := Parse(s)
			if err != nil {
				t.Fatalf("Parse(%q): %v", s, err)
			}
			rules = append(rules, r)
		}
		err := Check(rules, nil)
		if test.never == 0 {
			if err != nil {
				t.Errorf("Check(%q) = %v, want nil", test.rules, err)
			}
			continue
		}
		if want := fmt.Sprintf("rule %d %q is never reached", test.never, test.rules[test.never-1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Check(%q) = %v, want an error with %s", test.rules, err, want)
		}
	}
}

// TestNameOf checks that the name a ctx carries is the one it was given, and none without one.
func TestNameOf(t *testing.T) {
	ctx := context.Background()
	if got := NameOf(ctx); got != "" {
		t.Errorf("NameOf a ctx without a name = %q", got)
	}
	if got := NameOf(WithName(ctx, "office")); got != "office" {
		t.Errorf("NameOf = %q, want office", got)
	}
	if err := Check([]Rule{{Network: TCP, Name: "x"}, {Action: Pass, Name: "y"}}, nil); err == nil || !strings.Contains(err.Error(), "rule 2") {
		t.Errorf("Check of a named pass rule = %v, want it refused", err)
	}
	if err := Check([]Rule{{Network: UDP, Ports: []PortRange{port(443)}, Action: Reject}}, nil); err != nil {
		t.Errorf("Check of rules that only reject = %v, want them accepted", err)
	}
	if err := Check([]Rule{{Action: Pass}}, nil); err == nil || !strings.Contains(err.Error(), "no rule captures or rejects any traffic") {
		t.Errorf("Check of rules that only pass = %v, want them refused", err)
	}
	if err := Check([]Rule{{Network: TCP, Action: 3}}, nil); err == nil || !strings.Contains(err.Error(), "the action 3 is none of capture, pass and reject") {
		t.Errorf("Check of an unknown action = %v, want it refused", err)
	}
	if !Captures([]Rule{{Network: UDP, Action: Reject}}, UDP) || Captures([]Rule{{Network: UDP, Action: Pass}}, UDP) {
		t.Error("Captures does not tell that the backends capture the traffic of a reject rule and not that of a pass rule")
	}
}

// defaultRulesText returns Defaults in the form ParseRule reads.
func defaultRulesText(t *testing.T) []string {
	var texts []string
	for _, r := range Defaults() {
		texts = append(texts, r.String())
	}
	return texts
}

// TestSets checks the sets of the rules: which are refused, that the rules match the networks of the sets they name once resolved, and that a rule of sets alone never matches every destination.
func TestSets(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	sets := Sets{"lan": lan, "vpn": {netip.MustParsePrefix("11.0.0.0/8")}}
	if err := sets.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		sets Sets
		want string
	}{
		{Sets{"": lan}, `the set "" cannot be defined: the name "" is not made of lower-case letters`},
		{Sets{"1lan": lan}, `the set "1lan" cannot be defined`},
		{Sets{"a.b": lan}, `the set "a.b" cannot be defined`},
		{Sets{Reserved: lan}, `the set "reserved" cannot be defined: the name "reserved" is a word of the rules`},
		{Sets{"Lan": lan}, `the set "Lan" cannot be defined`},
		{Sets{"tcp": lan}, `the set "tcp" cannot be defined: the name "tcp" is a word of the rules`},
		{Sets{"local": lan}, `the set "local" cannot be defined: the name "local" is a word of the rules`},
		{Sets{"empty": nil}, `the set "empty" has no networks`},
		{Sets{"bad": {{}}}, `the set "bad" has invalid Prefix`},
	} {
		if err := test.sets.Check(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Check of %v = %v, want an error with %s", test.sets, err, test.want)
		}
	}

	rules := mustParse(t, "pass->@lan,@reserved", "vpn=tcp->@vpn", "tcp")
	if rules[0].AnyDestination() || rules[1].AnyDestination() {
		t.Fatal("a rule of sets matches every destination")
	}
	if err := Check(rules, sets); err != nil {
		t.Fatalf("Check: %v", err)
	}
	resolved, err := Resolve(rules, sets)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := append(slices.Clone(lan), reserved.Prefixes()...); !slices.Equal(resolved[0].Destinations, want) || resolved[0].Sets != nil {
		t.Fatalf("the rule of the sets lan and reserved is resolved to %v, %v, want the networks of both", resolved[0].Destinations, resolved[0].Sets)
	}
	if len(rules[0].Destinations) != 0 {
		t.Fatal("Resolve changed the rules it resolved")
	}
	for _, test := range []struct {
		dst  string
		want Action
	}{
		{"192.168.1.1:443", Pass},
		{"172.16.0.1:443", Pass},
		{"11.1.1.1:443", Capture},
		{"1.2.3.4:443", Capture},
	} {
		if got := Decide(resolved, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort(test.dst)}); got != test.want {
			t.Errorf("Decide(%s) = %v, want %v", test.dst, got, test.want)
		}
	}
	// Decide knows the sets of its Sets, and Reserved, without resolving.
	for _, test := range []struct {
		dst  string
		want Action
	}{
		{"192.168.1.1:443", Pass},
		{"11.1.1.1:443", Capture},
	} {
		if got := Decide(rules, sets, Traffic{Network: TCP, Dst: netip.MustParseAddrPort(test.dst)}); got != test.want {
			t.Errorf("Decide(%s) with the sets = %v, want %v", test.dst, got, test.want)
		}
	}
	// Without them only Reserved is known: the rule of the set vpn alone matches nothing, it does not match every destination.
	if got := Decide(rules[1:2], nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
		t.Errorf("Decide of an unknown set = %v, want pass", got)
	}
	if got := Decide(rules, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("172.16.0.1:443")}); got != Pass {
		t.Errorf("Decide of the reserved set = %v, want pass", got)
	}
	if got := Decide(rules, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("192.168.1.1:443")}); got != Pass {
		t.Errorf("Decide of a set inside the reserved one = %v, want pass", got)
	}

	for _, test := range []struct {
		rules []string
		sets  Sets
		want  string
	}{
		{[]string{"tcp->@wan"}, sets, `rule 1 "tcp->@wan": no set is named ["wan"]`},
		{[]string{"pass->@lan", "tcp->10.1.0.0/16"}, sets, `rule 2 "tcp->10.1.0.0/16" is never reached, rule 1 "pass->@lan" before it`},
		{[]string{"tcp->@lan"}, Sets{"lan": nil}, `the set "lan" has no networks`},
	} {
		if err := Check(mustParse(t, test.rules...), test.sets); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Check(%q) = %v, want an error with %s", test.rules, err, test.want)
		}
	}
}

// TestOfSources checks that the rules of a family keep the sources of the family alone, leave out those of sources of the other family alone, and stop after a rule that matches all of the traffic only when it matches every source.
func TestOfSources(t *testing.T) {
	rules := mustParse(t, "tcp<-fd00::/8", "tcp<-10.0.0.0/8,fd00::/8", "capture->0.0.0.0/0,::/0<-1000", "capture->0.0.0.0/0,::/0<-0.0.0.0/0", "capture->0.0.0.0/0,::/0", "udp")
	// The rules of the API may have networks mapped into IPv6, which no text has.
	rules[3].Sources = []netip.Prefix{netip.MustParsePrefix("::ffff:0.0.0.0/96")}
	var got []string
	for _, r := range Of(rules, spec.IPv4) {
		got = append(got, r.String())
	}
	if want := []string{"tcp<-10.0.0.0/8", "capture->0.0.0.0/0<-1000", "capture->0.0.0.0/0<-0.0.0.0/0"}; !slices.Equal(got, want) {
		t.Errorf("Of(IPv4) = %q, want %q", got, want)
	}
	got = nil
	for _, r := range Of(rules, spec.IPv6) {
		got = append(got, r.String())
	}
	if want := []string{"tcp<-fd00::/8", "tcp<-fd00::/8", "capture->::/0<-1000", "capture->::/0"}; !slices.Equal(got, want) {
		t.Errorf("Of(IPv6) = %q, want %q", got, want)
	}
}

// TestKernel checks the rules the backends install for rules that sniff: those that capture or reject without what the backends cannot match, a protocol and domains, which may be at any address; those that let the traffic through left out.
func TestKernel(t *testing.T) {
	rules := mustParse(t, "pass->@reserved", "reject:quic->*.ads.example", "pass:tls->example.com:443", "ads=tls->*.ads.example:443,10.0.0.0/8:443", "ssh->22", "tcp->192.0.2.0/24:443", "pass:ssh", "reject:tcp:unknown->25", "pass:unknown")
	var got []string
	for _, r := range Kernel(rules) {
		got = append(got, r.String())
	}
	want := []string{"pass->@reserved", "reject:udp", "ads=tcp->443", "tcp->22", "tcp->192.0.2.0/24:443", "reject:tcp->25"}
	if !slices.Equal(got, want) {
		t.Errorf("Kernel = %q, want %q", got, want)
	}
}

// TestCheckSniffed checks the rules that sniff a rule before them covers, and those it does not: a protocol or domains it is not sure to match.
func TestCheckSniffed(t *testing.T) {
	for _, test := range []struct {
		earlier, later string
		covers         bool
	}{
		{"tcp", "tls->example.com", true},
		{"tls", "tls->example.com:443", true},
		{"tls", "http", false},
		{"tls->example.com", "tcp->example.com", false},
		{"tcp->*.example.com", "tcp->a.example.com,*.b.example.com,x*y.example.com", true},
		{"tcp->*.example.com", "tcp->example.com", false},
		{"tcp->*.example.com", "tcp->*example.com", false},
		{"tcp->*.example.com", "tcp->a.example.*", false},
		{"tcp->a*.example.com", "tcp->ab.example.com", false},
		{"tcp->example.com,10.0.0.0/8", "tcp->example.com", true},
		{"tcp->example.com", "tcp->10.0.0.0/8", false},
		{"tcp->10.0.0.0/8", "tcp->example.com", false},
		{"tcp->0.0.0.0/0,::/0", "tcp->example.com", false},
		{"udp->example.com", "quic->example.com", true},
		{"unknown", "tcp:unknown->22", true},
		{"tcp:unknown", "unknown", false},
		{"unknown", "tls", false},
		{"tcp", "tcp:unknown", true},
	} {
		rules := mustParse(t, test.earlier, test.later)
		if got := rules[0].covers(rules[1]); got != test.covers {
			t.Errorf("%q covers %q = %v, want %v", test.earlier, test.later, got, test.covers)
		}
	}
}

// TestMatchesDomain checks the domains a pattern matches, its "*" any characters, dots included.
func TestMatchesDomain(t *testing.T) {
	for _, test := range []struct {
		pattern, domain string
		want            bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "a.example.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "badexample.com", false},
		{"img*.example.com", "img.example.com", true},
		{"img*.example.com", "img2.example.com", true},
		{"img*.example.com", "img.a.example.com", true},
		{"img*.example.com", "aimg.example.com", false},
		{"example.*", "example.co.uk", true},
		{"*a*b*.com", "xaybz.com", true},
		{"*a*b*.com", "xbya.com", false},
	} {
		if got := matchesDomain(test.pattern, test.domain); got != test.want {
			t.Errorf("matchesDomain(%q, %q) = %v, want %v", test.pattern, test.domain, got, test.want)
		}
	}
}

// mustParse returns the rules of texts, see Parse, and fails t when one is no rule.
func mustParse(t *testing.T, texts ...string) []Rule {
	t.Helper()
	rules := make([]Rule, len(texts))
	for i, text := range texts {
		r, err := Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text, err)
		}
		rules[i] = r
	}
	return rules
}
