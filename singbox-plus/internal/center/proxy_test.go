package center

import (
	"net/http/httptest"
	"testing"
)

func TestClientIPTrustedLocalProxy(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct{ peer, real, xff, want string }{
		{"127.0.0.1:1234", "192.0.2.1", "", "192.0.2.1"},
		{"127.0.0.1:1234", "", "203.0.113.2", "203.0.113.2"},
		{"[::1]:1234", "192.0.2.1", "203.0.113.2, 2001:db8::1", "2001:db8::1"},
		{"127.0.0.1:1234", "", "203.0.113.2, bad", "127.0.0.1"},
		{"192.0.2.3:1234", "192.0.2.1", "203.0.113.2", "192.0.2.3"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("X-Real-IP", tc.real)
		if tc.xff != "" {
			r.Header.Add("X-Forwarded-For", "198.51.100.4")
			r.Header.Add("X-Forwarded-For", tc.xff)
		}
		if got := s.clientIP(r); got != tc.want {
			t.Errorf("%v got %s", tc, got)
		}
	}
}
