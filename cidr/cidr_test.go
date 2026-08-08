package cidr

import "testing"

func TestNormalize(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"10.1.2.3/8", "10.0.0.0/8"},
		{"1.2.3.4", "1.2.3.4/32"},
		{"::1", "::1/128"},
		{"fd00::/8", "fd00::/8"},
	} {
		got, err := Normalize(test.input)
		if err != nil {
			t.Errorf("Normalize(%q): %v", test.input, err)
			continue
		}
		if got != test.want {
			t.Errorf("Normalize(%q) = %q, want %q", test.input, got, test.want)
		}
	}

	for _, input := range []string{"", "not an ip", "1.2.3.4/33", "8.8.8.8; rm -rf /"} {
		if _, err := Normalize(input); err == nil {
			t.Errorf("Normalize(%q) should have failed", input)
		}
	}
}

func TestWhitelist(t *testing.T) {
	for _, network := range Whitelist() {
		got, err := Normalize(network)
		if err != nil {
			t.Errorf("%q: %v", network, err)
			continue
		}
		if got != network {
			t.Errorf("%q is not in its canonical form, want %q", network, got)
		}
	}
}

func TestIPv4Only(t *testing.T) {
	got := IPv4Only([]string{"10.0.0.0/8", "fd00::/8", "1.2.3.4/32"})
	want := []string{"10.0.0.0/8", "1.2.3.4/32"}
	if len(got) != len(want) {
		t.Fatalf("IPv4Only = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("IPv4Only = %q, want %q", got, want)
		}
	}
}

func TestMerge(t *testing.T) {
	ranges, err := Merge([]string{"10.0.0.0/8", "1.2.3.4/32", "fd00::/8", "10.1.0.0/16", "11.0.0.0/8"})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	want := []Range{
		{First: 0x01020304, Last: 0x01020304},
		{First: 0x0a000000, Last: 0x0bffffff},
	}
	if len(ranges) != len(want) {
		t.Fatalf("Merge returned %d ranges, want %d", len(ranges), len(want))
	}
	for i := range want {
		if ranges[i] != want[i] {
			t.Fatalf("Merge[%d] = %s-%s, want %s-%s", i,
				AddrString(ranges[i].First), AddrString(ranges[i].Last),
				AddrString(want[i].First), AddrString(want[i].Last))
		}
	}

	if _, err := Merge([]string{"not a cidr"}); err == nil {
		t.Fatal("Merge should have failed")
	}
}
