package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditRegressionStoragePoolConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(path, []byte(`
storage:
  engine: mysql
  mysql:
    host: db.example
    port: 3306
    user: enode
    database: enode
    connections: 32
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	sc := cfg.StorageEngineConfig()
	if sc.MySQL.MaxIdleConns == 16 {
		t.Fatalf("MySQL.MaxIdleConns = %d (halved Connections/2); should leave unset (0 -> MaxOpenConns) or match MaxOpenConns", sc.MySQL.MaxIdleConns)
	}
	if sc.MySQL.ConnMaxLifetime == 5*time.Minute {
		t.Fatalf("MySQL.ConnMaxLifetime hardcoded to %s; should default to 0 (-> 30m in engine) unless configured", sc.MySQL.ConnMaxLifetime)
	}

	// Verify explicit new DB & Manticore tuning fields parse and wire through.
	path2 := filepath.Join(dir, "cfg2.yaml")
	if err := os.WriteFile(path2, []byte(`
storage:
  engine: mysql
  mysql:
    host: db.example
    port: 3306
    user: enode
    database: enode
    connections: 40
    maxIdleConns: 30
    connMaxLifetimeMinutes: 45
    connMaxIdleTimeSeconds: 90
    tls: skip-verify
    skipFullTextIndex: true
  mongodb:
    uri: mongodb://mongo.example:27017
    database: enode
    minPoolSize: 6
    maxConnIdleTimeSeconds: 120
    skipFullTextIndex: true
  manticore:
    enabled: true
    dsn: tcp(127.0.0.1:9306)/
    connections: 32
    columnar: true
    expansionLimit: 128
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg2, err := Load(path2)
	if err != nil {
		t.Fatal(err)
	}
	sc2 := cfg2.StorageEngineConfig()
	if sc2.MySQL.MaxIdleConns != 30 || sc2.MySQL.ConnMaxLifetime != 45*time.Minute ||
		sc2.MySQL.ConnMaxIdleTime != 90*time.Second || sc2.MySQL.TLS != "skip-verify" || !sc2.MySQL.SkipFullTextIndex {
		t.Fatalf("unexpected MySQL config: %+v", sc2.MySQL)
	}
	if sc2.MongoDB.MinPoolSize != 6 || sc2.MongoDB.MaxConnIdleTime != 120*time.Second || !sc2.MongoDB.SkipFullTextIndex {
		t.Fatalf("unexpected MongoDB config: %+v", sc2.MongoDB)
	}
	if sc2.Manticore.Connections != 32 || !sc2.Manticore.Columnar || sc2.Manticore.ExpansionLimit != 128 {
		t.Fatalf("unexpected Manticore config: %+v", sc2.Manticore)
	}
}

// TestEmptyLogFileAndZeroKeepPercentTakeDefaults: an empty logFile and a zero
// memory.keepPercent mean "the default", as before: logs/enode.log and 50.
func TestEmptyLogFileAndZeroKeepPercentTakeDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(path, []byte(`
logFile: ""
memory:
  keepPercent: 0
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("input: logFile \"\", keepPercent 0; output: logFile=%q keepPercent=%d", cfg.LogFile, cfg.Memory.KeepPercent)
	if cfg.LogFile != "logs/enode.log" {
		t.Fatalf("logFile = %q, want logs/enode.log", cfg.LogFile)
	}
	if cfg.Memory.KeepPercent != 50 {
		t.Fatalf("memory.keepPercent = %d, want 50", cfg.Memory.KeepPercent)
	}
}

func TestAuditRegressionRedactURLCredentials(t *testing.T) {
	var cfg Config
	cfg.MetaSearch.Torrent.URL = "https://crawler-user:crawler-secret@torrent.internal:9701"
	cfg.Filter.Update.BanlistURL = "https://feed-user:feed-secret@lists.example.com/banlist.txt"
	cfg.ServerSearch.Peers = []ServerSearchPeer{{URL: "https://peer-user:peer-secret@peer.example.com"}}

	out, err := RedactedYAML(cfg)
	if err != nil {
		t.Fatalf("RedactedYAML: %v", err)
	}
	text := string(out)
	for _, secret := range []string{"crawler-user", "crawler-secret", "feed-user", "feed-secret", "peer-user", "peer-secret"} {
		if strings.Contains(text, secret) {
			t.Errorf("RedactedYAML leaked URL credential %q:\n%s", secret, text)
		}
	}
	for _, host := range []string{"torrent.internal:9701", "lists.example.com/banlist.txt", "peer.example.com"} {
		if !strings.Contains(text, host) {
			t.Errorf("RedactedYAML unexpectedly removed host/path %q:\n%s", host, text)
		}
	}
}

// TestRedactURLCredentialsWithRawSpecials: a password holding a raw '@' or '/'
// is hidden whole, and the host stays readable.
func TestRedactURLCredentialsWithRawSpecials(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://user:p@ss@host.example:9701/x", "https://" + RedactedMark + "@host.example:9701/x"},
		{"https://user:pa/ss@host.example", "https://" + RedactedMark + "@host.example"},
		{"https://user:secret@host.example/?mail=a@b", "https://" + RedactedMark + "@host.example/?mail=a@b"},
	}
	for _, c := range cases {
		got, ok := scrubURLCredentials(c.in)
		t.Logf("input: %s; output: %s ok=%v", c.in, got, ok)
		if !ok || got != c.want {
			t.Fatalf("scrubURLCredentials(%q) = %q, %v; want %q", c.in, got, ok, c.want)
		}
	}
	if _, ok := scrubURLCredentials("https://host.example/path"); ok {
		t.Fatal("a URL without credentials was scrubbed")
	}
}
