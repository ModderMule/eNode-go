//go:build unix

package main

import (
	"net"
	"os/exec"
	"testing"
	"time"

	"enode/ed2k"
	"enode/storage"
)

// TestAuditSessionExporterQuiesceClosesAndResumesUDPGate verifies that
// sessionExporter.Quiesce closes both tcpGate and udpGate (stopping UDP
// handlers from mutating storage mid-export) and Resume reopens both.
func TestAuditSessionExporterQuiesceClosesAndResumesUDPGate(t *testing.T) {
	rt := ed2k.NewServerRuntime(ed2k.TCPRuntimeConfig{}, ed2k.UDPRuntimeConfig{}, storage.NewMemoryEngine())
	tcpGate := ed2k.NewGate(true)
	udpGate := ed2k.NewGate(true)

	exp := &sessionExporter{
		d: handoffDeps{
			runtime: rt,
			tcpGate: tcpGate,
			udpGate: udpGate,
		},
	}

	if err := exp.Quiesce(); err != nil {
		t.Fatalf("Quiesce: %v", err)
	}
	if tcpGate.IsOpen() {
		t.Fatal("tcpGate remained open after Quiesce()")
	}
	if udpGate.IsOpen() {
		t.Fatal("udpGate remained open after Quiesce()")
	}

	exp.Resume()
	if !tcpGate.IsOpen() {
		t.Fatal("tcpGate did not reopen after Resume()")
	}
	if !udpGate.IsOpen() {
		t.Fatal("udpGate did not reopen after Resume()")
	}
}

// TestAuditEd3kCloseUnstarted verifies that closeUnstarted closes the pre-bound
// UDP socket if Start was never called, and does not close it once started.
func TestAuditEd3kCloseUnstarted(t *testing.T) {
	udp1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	rt1 := &ed3kRuntime{udp: udp1}
	rt1.closeUnstarted()
	if _, _, err := udp1.ReadFromUDP(make([]byte, 1)); err == nil {
		t.Fatal("expected unstarted ed3k UDP socket to be closed")
	}

	udp2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udp2.Close()
	rt2 := &ed3kRuntime{udp: udp2}
	rt2.started.Store(true)
	rt2.closeUnstarted()
	_ = udp2.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, _, err := udp2.ReadFromUDP(make([]byte, 1)); err == nil || !err.(net.Error).Timeout() {
		t.Fatalf("expected started ed3k UDP socket to stay open (timeout), got %v", err)
	}
}

// TestAuditSetDaemonSysProcAttr verifies daemon child processes detach into a
// new session (Setsid=true) so terminal SIGHUP does not terminate them.
func TestAuditSetDaemonSysProcAttr(t *testing.T) {
	cmd := exec.Command("true")
	setDaemonSysProcAttr(cmd)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setsid {
		t.Fatalf("SysProcAttr = %+v, want Setsid=true", cmd.SysProcAttr)
	}
}
