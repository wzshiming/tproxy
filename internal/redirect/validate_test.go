package redirect

import "testing"

func TestCheckRedirect(t *testing.T) {
	for _, test := range []struct {
		name    string
		ports   Ports
		wantErr bool
	}{
		{name: "tcp only", ports: Ports{TCP: 1080}},
		{name: "with dns", ports: Ports{TCP: 1080, DNS: 1053, DNSHost: "8.8.8.8"}},
		{name: "with udp", ports: Ports{TCP: 1080, UDP: 1081}},
		{name: "lowest ports", ports: Ports{TCP: 1, UDP: 1, DNS: 1, DNSHost: "1.1.1.1"}},
		{name: "highest ports", ports: Ports{TCP: 65535, UDP: 65535, DNS: 65535, DNSHost: "8.8.8.8"}},
		{name: "no port", wantErr: true},
		{name: "negative proxy port", ports: Ports{TCP: -1}, wantErr: true},
		{name: "port out of range", ports: Ports{TCP: 65536}, wantErr: true},
		{name: "negative udp port", ports: Ports{TCP: 1080, UDP: -1}, wantErr: true},
		{name: "udp port out of range", ports: Ports{TCP: 1080, UDP: 65536}, wantErr: true},
		{name: "negative dns port", ports: Ports{TCP: 1080, DNS: -1}, wantErr: true},
		{name: "dns port out of range", ports: Ports{TCP: 1080, DNS: 65536, DNSHost: "8.8.8.8"}, wantErr: true},
		{name: "dns without host", ports: Ports{TCP: 1080, DNS: 1053}, wantErr: true},
		{name: "dns host is not an ip", ports: Ports{TCP: 1080, DNS: 1053, DNSHost: "dns.example.com"}, wantErr: true},
		{name: "dns host is not ipv4", ports: Ports{TCP: 1080, DNS: 1053, DNSHost: "2001:4860:4860::8888"}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkRedirect(test.ports)
			if (err != nil) != test.wantErr {
				t.Fatalf("checkRedirect(%+v) = %v", test.ports, err)
			}
		})
	}
}
