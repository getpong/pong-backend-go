package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/netguard/fakedns"
)

// resolverTo returns a Go resolver that sends every query to addr (UDP).
func resolverTo(addr string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", addr)
	}}
}

// The startup probe of the default tenant resolvers reports a resolver that
// does not answer, and accepts any answer, NXDOMAIN included. No network
// access: a local fake server, and a refused dial.
func TestProbeTenantResolvers(t *testing.T) {
	srv := fakedns.Start(t, map[string]fakedns.Records{"example.com": {A: []string{"93.184.215.14"}}})
	if err := probeTenantResolvers(context.Background(), resolverTo(srv.AddrPort().String()), 5*time.Second); err != nil {
		t.Fatalf("answering resolver: %v", err)
	}
	empty := fakedns.Start(t, nil)
	if err := probeTenantResolvers(context.Background(), resolverTo(empty.AddrPort().String()), 5*time.Second); err != nil {
		t.Fatalf("NXDOMAIN must count as answering: %v", err)
	}
	dead := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}}
	if err := probeTenantResolvers(context.Background(), dead, 2*time.Second); err == nil {
		t.Fatal("dead resolver not reported")
	}
	silent := fakedns.Start(t, map[string]fakedns.Records{"example.com": {Drop: true}})
	if err := probeTenantResolvers(context.Background(), resolverTo(silent.AddrPort().String()), 300*time.Millisecond); err == nil {
		t.Fatal("silent resolver not reported")
	}
}
