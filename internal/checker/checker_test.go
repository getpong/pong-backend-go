package checker

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
)

// silentUDP returns the address of a local UDP socket that never replies.
func silentUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func TestPortCheckerUDPBoundedByTimeout(t *testing.T) {
	addr := silentUDP(t)
	m := model.Monitor{ID: 1, Type: "port", Protocol: "udp", Target: addr, TimeoutSecs: 1}

	start := time.Now()
	res := (&PortChecker{Guard: netguard.Permissive()}).Check(context.Background(), m)
	took := time.Since(start)

	// No reply and no ICMP rejection: classified as up (unchanged).
	if res.Status != "up" {
		t.Fatalf("status = %q (%s), want up", res.Status, res.Message)
	}
	if took > 1500*time.Millisecond {
		t.Fatalf("check took %v, want at most about the 1s timeout", took)
	}
}

func TestPortCheckerUDPHonoursCancellation(t *testing.T) {
	addr := silentUDP(t)
	m := model.Monitor{ID: 1, Type: "port", Protocol: "udp", Target: addr, TimeoutSecs: 30}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	(&PortChecker{Guard: netguard.Permissive()}).Check(ctx, m)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("check took %v after cancellation, want it to return promptly", took)
	}
}
