package storage

import (
	"context"
	"database/sql"
	"slices"
	"testing"
)

// TestMySQLMigratesIndexes: a schema with the indexes of a build before the
// index rework gets the new ones and loses the replaced ones at Init, and a
// current schema is not touched again.
func TestMySQLMigratesIndexes(t *testing.T) {
	requireIntegration(t)
	engine, db := startMySQL(t, "enode")

	// Put the schema back the way an older build created it.
	for _, stmt := range []string{
		"ALTER TABLE files ADD KEY `time_creation` (`time_creation`)",
		"ALTER TABLE files DROP INDEX `source_addr`, DROP INDEX `sources_time_offer`",
		"ALTER TABLE sources ADD KEY `id_client` (`id_client`), ADD KEY `time_offer` (`time_offer`), ADD KEY `complete` (`complete`)",
		"ALTER TABLE sources DROP INDEX `id_client_online`, DROP INDEX `id_file_online_time`, DROP INDEX `id_file_complete`",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	t.Logf("input: old indexes files=%v sources=%v", mysqlIndexNames(t, db, "files"), mysqlIndexNames(t, db, "sources"))

	if err := engine.ensureSchema(context.Background(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	files, sources := mysqlIndexNames(t, db, "files"), mysqlIndexNames(t, db, "sources")
	t.Logf("output: migrated indexes files=%v sources=%v", files, sources)
	for _, c := range mysqlIndexChanges {
		names := files
		if c.table == "sources" {
			names = sources
		}
		if has := slices.Contains(names, c.name); has != (c.columns != "") {
			t.Fatalf("%s.%s present=%v after migration", c.table, c.name, has)
		}
	}

	if err := engine.ensureSchema(context.Background(), db); err != nil {
		t.Fatalf("second run on a current schema: %v", err)
	}
}

// TestMySQLDefersIndexMigration: a handover successor (DeferMigrations) leaves an
// older schema's indexes alone at Init, and RunDeferredMigrations applies them.
func TestMySQLDefersIndexMigration(t *testing.T) {
	requireIntegration(t)
	engine, db := startMySQL(t, "enode")
	for _, stmt := range []string{
		"ALTER TABLE files ADD KEY `time_creation` (`time_creation`)",
		"ALTER TABLE sources DROP INDEX `id_file_complete`",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	before := mysqlIndexNames(t, db, "sources")
	t.Logf("input: old indexes files=%v sources=%v", mysqlIndexNames(t, db, "files"), before)

	engine.cfg.DeferMigrations = true
	if err := engine.ensureSchema(context.Background(), db); err != nil {
		t.Fatalf("deferred check: %v", err)
	}
	t.Logf("output: deferred statements=%v", engine.deferredIndexes)
	if len(engine.deferredIndexes) != 2 {
		t.Fatalf("%d statements deferred, want 2", len(engine.deferredIndexes))
	}
	if got := mysqlIndexNames(t, db, "sources"); !slices.Equal(got, before) {
		t.Fatalf("indexes changed while deferred: %v, was %v", got, before)
	}

	engine.RunDeferredMigrations(context.Background())
	files, sources := mysqlIndexNames(t, db, "files"), mysqlIndexNames(t, db, "sources")
	t.Logf("output: after RunDeferredMigrations files=%v sources=%v", files, sources)
	if slices.Contains(files, "time_creation") || !slices.Contains(sources, "id_file_complete") {
		t.Fatal("deferred index changes were not applied")
	}
	if len(engine.deferredIndexes) != 0 {
		t.Fatal("deferred statements kept after running them")
	}
}

func mysqlIndexNames(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT DISTINCT index_name FROM information_schema.statistics
		WHERE table_schema = DATABASE() AND table_name = ?`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
