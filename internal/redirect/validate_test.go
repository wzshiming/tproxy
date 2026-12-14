package redirect

import (
	"net/netip"
	"testing"
)

func TestCheckRedirect(t *testing.T) {
	for _, test := range []struct {
		name    string
		rules   Rules
		wantErr bool
	}{
		{name: "tcp only", rules: Rules{{Network: TCP, To: 1080}}},
		{name: "with dns", rules: Rules{{Network: TCP, To: 1080}, {Network: UDP, Ports: []PortRange{{First: 53, Last: 53}}, To: 1053}}},
		{name: "with udp", rules: Rules{{Network: TCP, To: 1080}, {Network: UDP, To: 1081}}},
		{name: "udp only", rules: Rules{{Network: UDP, To: 1081}}},
		{name: "passed ports", rules: Rules{{Network: UDP, Ports: []PortRange{{First: 67, Last: 68}, {First: 5353, Last: 5353}}}, {Network: UDP, To: 1081}}},
		{name: "lowest ports", rules: Rules{{Network: TCP, Ports: []PortRange{{First: 1, Last: 1}}, To: 1}}},
		{name: "highest ports", rules: Rules{{Network: UDP, Ports: []PortRange{{First: 65535, Last: 65535}}, To: 65535}}},
		{name: "no rule", wantErr: true},
		{name: "reject only", rules: Rules{{Network: UDP, Ports: []PortRange{{First: 443, Last: 443}}, Reject: true}}},
		{name: "reject that redirects", rules: Rules{{Network: UDP, Reject: true, To: 1081}}, wantErr: true},
		{name: "only passing rules", rules: Rules{{Network: TCP}}, wantErr: true},
		{name: "unknown network", rules: Rules{{Network: "icmp", To: 1080}}, wantErr: true},
		{name: "port 0", rules: Rules{{Network: TCP, Ports: []PortRange{{First: 0, Last: 80}}, To: 1080}}, wantErr: true},
		{name: "reversed range", rules: Rules{{Network: TCP, Ports: []PortRange{{First: 443, Last: 80}}, To: 1080}}, wantErr: true},
		{name: "negative port", rules: Rules{{Network: TCP, To: -1}}, wantErr: true},
		{name: "port out of range", rules: Rules{{Network: TCP, To: 65536}}, wantErr: true},
		{name: "destinations", rules: Rules{{Network: TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Local: true}, {Network: TCP, To: 1080}}},
		{name: "unmasked destination", rules: Rules{{Network: TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/8")}, To: 1080}}, wantErr: true},
		{name: "destination of the other family", rules: Rules{{Network: TCP, Destinations: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}, To: 1080}}, wantErr: true},
		{name: "invalid destination", rules: Rules{{Network: TCP, Destinations: []netip.Prefix{{}}, To: 1080}}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkRedirect(IPv4, test.rules)
			if (err != nil) != test.wantErr {
				t.Fatalf("checkRedirect(%v) = %v", test.rules, err)
			}
		})
	}
}
