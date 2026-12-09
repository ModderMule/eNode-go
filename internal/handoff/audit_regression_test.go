//go:build unix

package handoff

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// TestAuditSendWritevPayloads verifies Channel.Send via scatter-gather writev
// transfers empty, small, and large frames intact without allocating a full
// combined header+payload buffer.
func TestAuditSendWritevPayloads(t *testing.T) {
	a, b := channelPair(t)

	cases := []struct {
		name    string
		kind    Kind
		payload []byte
	}{
		{name: "empty", kind: MsgDataEnd, payload: nil},
		{name: "small", kind: MsgSession, payload: []byte("session-state")},
		{name: "large", kind: MsgData, payload: bytes.Repeat([]byte("abcdefgh"), 128*1024)}, // 1 MiB
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errCh := make(chan error, 1)
			go func() {
				errCh <- a.Send(tc.kind, tc.payload)
			}()
			gotKind, gotPayload, err := b.Recv()
			if err != nil {
				t.Fatalf("Recv: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("Send: %v", err)
			}
			if gotKind != tc.kind {
				t.Fatalf("kind = %v, want %v", gotKind, tc.kind)
			}
			if !bytes.Equal(gotPayload, tc.payload) {
				t.Fatalf("payload len=%d differs from want len=%d", len(gotPayload), len(tc.payload))
			}
		})
	}
}

// TestAuditSpawnFailureRestoresNonblocking verifies that if Spawn fails (for
// example because the binary path is missing), registered listeners are still
// restored to non-blocking mode so deadlines continue to work.
func TestAuditSpawnFailureRestoresNonblocking(t *testing.T) {
	ln, err := Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	_, err = Spawn(SpawnConfig{
		Path: "/nonexistent-enode-handoff-binary-audit-test",
	})
	if err == nil {
		t.Fatal("expected Spawn with nonexistent binary to fail")
	}

	tcpLn := ln.(*net.TCPListener)
	_ = tcpLn.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = tcpLn.Accept()
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Accept after failed Spawn returned %v, want deadline exceeded (socket stayed blocking)", err)
	}
}
