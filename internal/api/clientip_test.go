package api

import (
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	const peer = "203.0.113.7:51234"
	tests := []struct {
		name    string
		header  string // TRUSTED_PROXY_HEADER
		hops    int    // TRUSTED_PROXY_HOPS
		remote  string
		headers map[string][]string
		want    string
	}{
		{name: "default uses peer", remote: peer, want: "203.0.113.7"},
		{
			name:    "default ignores forwarding headers",
			remote:  peer,
			headers: map[string][]string{"X-Forwarded-For": {"1.1.1.1"}, "X-Real-Ip": {"2.2.2.2"}, "Cf-Connecting-Ip": {"3.3.3.3"}},
			want:    "203.0.113.7",
		},
		{name: "peer IPv6 with port bucketed to /64", remote: "[2001:db8:1:2:3:4:5:6]:443", want: "2001:db8:1:2::/64"},
		{name: "peer IPv4-mapped IPv6 unmapped", remote: "[::ffff:192.0.2.9]:80", want: "192.0.2.9"},
		{name: "peer IPv6 with zone", remote: "[fe80::1%eth0]:80", want: "fe80::/64"},
		{name: "peer without port", remote: "192.0.2.10", want: "192.0.2.10"},
		{name: "non-IP peer kept verbatim", remote: "@", want: "@"},

		{name: "trusted header used", header: "CF-Connecting-IP", remote: peer,
			headers: map[string][]string{"Cf-Connecting-Ip": {"198.51.100.4"}}, want: "198.51.100.4"},
		{name: "trusted header name is case-insensitive", header: "x-real-ip", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"198.51.100.4"}}, want: "198.51.100.4"},
		{name: "trusted header IPv6 /64", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"2001:db8:aa:bb:cc::1"}}, want: "2001:db8:aa:bb::/64"},
		{name: "trusted header with port", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"198.51.100.4:999"}}, want: "198.51.100.4"},
		{name: "trusted header bracketed IPv6", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"[2001:db8::1]"}}, want: "2001:db8::/64"},
		{name: "trusted header missing falls back to peer", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"1.1.1.1"}}, want: "203.0.113.7"},
		{name: "trusted header garbage falls back to peer", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"not-an-ip"}}, want: "203.0.113.7"},
		{name: "trusted header list value rejected", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"1.1.1.1, 2.2.2.2"}}, want: "203.0.113.7"},
		{name: "trusted header repeated rejected", header: "X-Real-IP", remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"1.1.1.1", "2.2.2.2"}}, want: "203.0.113.7"},
		{name: "trusted header wins over hops", header: "X-Real-IP", hops: 1, remote: peer,
			headers: map[string][]string{"X-Real-Ip": {"198.51.100.4"}, "X-Forwarded-For": {"1.1.1.1"}}, want: "198.51.100.4"},

		{name: "hops 1 takes right-most", hops: 1, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"6.6.6.6, 198.51.100.4"}}, want: "198.51.100.4"},
		{name: "hops 1 ignores spoofed left entries", hops: 1, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"1.1.1.1,2.2.2.2,  198.51.100.4  "}}, want: "198.51.100.4"},
		{name: "hops 2 takes second from right", hops: 2, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"6.6.6.6, 198.51.100.4, 10.0.0.2"}}, want: "198.51.100.4"},
		{name: "hops across multiple header lines", hops: 2, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"6.6.6.6, 198.51.100.4", "10.0.0.2"}}, want: "198.51.100.4"},
		{name: "hops IPv6 entry /64", hops: 1, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"2001:db8:5:6:7::9"}}, want: "2001:db8:5:6::/64"},
		{name: "hops too few entries falls back to peer", hops: 2, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"198.51.100.4"}}, want: "203.0.113.7"},
		{name: "hops missing header falls back to peer", hops: 1, remote: peer, want: "203.0.113.7"},
		{name: "hops garbage entry falls back to peer", hops: 1, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"1.1.1.1, unknown"}}, want: "203.0.113.7"},
		{name: "hops empty entry falls back to peer", hops: 1, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"1.1.1.1,"}}, want: "203.0.113.7"},
		{name: "negative hops means disabled", hops: -1, remote: peer,
			headers: map[string][]string{"X-Forwarded-For": {"1.1.1.1"}}, want: "203.0.113.7"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.remote
			for k, vs := range tt.headers {
				for _, v := range vs {
					r.Header.Add(k, v)
				}
			}
			got := NewClientIPResolver(tt.header, tt.hops).ClientIP(r)
			if got != tt.want {
				t.Fatalf("ClientIP = %q, want %q", got, tt.want)
			}
		})
	}
}
