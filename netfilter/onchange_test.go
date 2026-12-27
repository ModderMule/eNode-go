package netfilter

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestOnChangeRunsAfterTheNewListIsInUse: the callback must see the new verdict, for the
// timed reload and the manual one, and must not run when the reload failed.
func TestOnChangeRunsAfterTheNewListIsInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ipfilter.dat")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("10.0.0.1 - 10.0.0.1 , 0 , a\n")
	f, err := New(context.Background(), Config{IPFilterEnabled: true, IPFilterFile: path})
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("203.0.113.7")
	calls, blocked := 0, false
	f.OnChange(func() { calls++; blocked, _ = f.Blocked(ip) })

	write("203.0.113.0 - 203.0.113.255 , 0 , listed\n")
	f.reloadIPFilterOnce()
	t.Logf("input: file now lists %s, timed reload output: calls=%d blocked=%v", ip, calls, blocked)
	if calls != 1 || !blocked {
		t.Fatalf("calls=%d blocked=%v", calls, blocked)
	}
	f.reloadIPFilterOnce()
	if calls != 1 {
		t.Fatalf("an unchanged file ran the callback: %d", calls)
	}
	if err := f.Reload(); err != nil || calls != 2 {
		t.Fatalf("manual reload: calls=%d err=%v", calls, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	err = f.Reload()
	t.Logf("input: file removed, manual reload output: err=%v calls=%d", err, calls)
	if err == nil || calls != 2 {
		t.Fatal("a failed reload must keep the list and stay silent")
	}
}
