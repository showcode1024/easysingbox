package activity

import "testing"

func TestParseEndpointIPv6AndBareIPv6(t *testing.T) {
	host, port := parseEndpoint("[2001:db8::5]:443")
	if host != "2001:db8::5" || port != 443 {
		t.Fatalf("bracketed IPv6 = (%q, %d)", host, port)
	}
	host, port = parseEndpoint("2001:db8::5")
	if host != "2001:db8::5" || port != 0 {
		t.Fatalf("bare IPv6 = (%q, %d)", host, port)
	}
	host, port = parseEndpoint("example.com:8443")
	if host != "example.com" || port != 8443 {
		t.Fatalf("host:port = (%q, %d)", host, port)
	}
}
