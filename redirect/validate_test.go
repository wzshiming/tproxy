package redirect

import "testing"

func TestCheckRedirect(t *testing.T) {
	for _, test := range []struct {
		name     string
		snetPort int
		dnsPort  int
		dnsHost  string
		wantErr  bool
	}{
		{name: "tcp only", snetPort: 1080},
		{name: "with dns", snetPort: 1080, dnsPort: 1053, dnsHost: "8.8.8.8"},
		{name: "lowest ports", snetPort: 1, dnsPort: 1, dnsHost: "1.1.1.1"},
		{name: "highest ports", snetPort: 65535, dnsPort: 65535, dnsHost: "8.8.8.8"},
		{name: "no port", wantErr: true},
		{name: "negative proxy port", snetPort: -1, wantErr: true},
		{name: "port out of range", snetPort: 65536, wantErr: true},
		{name: "negative dns port", snetPort: 1080, dnsPort: -1, wantErr: true},
		{name: "dns port out of range", snetPort: 1080, dnsPort: 65536, dnsHost: "8.8.8.8", wantErr: true},
		{name: "dns without host", snetPort: 1080, dnsPort: 1053, wantErr: true},
		{name: "dns host is not an ip", snetPort: 1080, dnsPort: 1053, dnsHost: "dns.example.com", wantErr: true},
		{name: "dns host is not ipv4", snetPort: 1080, dnsPort: 1053, dnsHost: "2001:4860:4860::8888", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkRedirect(test.snetPort, test.dnsPort, test.dnsHost)
			if (err != nil) != test.wantErr {
				t.Fatalf("checkRedirect(%d, %d, %q) = %v", test.snetPort, test.dnsPort, test.dnsHost, err)
			}
		})
	}
}
