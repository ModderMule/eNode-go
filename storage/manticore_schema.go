package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"enode/logging"
)

// ErrManticoreSchemaDrift is Init's answer to a Manticore table that differs from
// the one this build creates in a way only a rebuild repairs.
var ErrManticoreSchemaDrift = errors.New("manticore: table does not match this build")

// errManticoreMigrationDeferred is setup's answer, while ManticoreConfig.
// DeferMigrations holds, for a table it would have to recreate or alter.
var errManticoreMigrationDeferred = errors.New("manticore: the table migration waits for the handover to complete")

// manticoreColumn is one column of the search table.
type manticoreColumn struct {
	name string
	// decl is the column's type as CREATE TABLE and ALTER TABLE ADD COLUMN spell it.
	decl string
	// rowWise keeps the attribute in row-wise storage when columnar is on: the
	// server UPDATEs it in place (Manticore cannot update a columnar attribute)
	// or filters every disconnect on it.
	rowWise bool
}

// manticoreColumns is the table: one document per source row, carrying its file's
// hash and size so a search can group the sources back into files. The CREATE
// statement is built from it and a drifted table is repaired from it, so the two
// cannot disagree. Text fields are stored as well as indexed (Manticore's default
// for "text"), because a search result is answered from the index alone.
var manticoreColumns = []manticoreColumn{
	{name: "name", decl: "text"},
	{name: "title", decl: "text"},
	{name: "artist", decl: "text"},
	{name: "album", decl: "text"},
	{name: "file_key", decl: "bigint"},
	{name: "hash_hi", decl: "bigint"},
	{name: "hash_lo", decl: "bigint"},
	{name: "size", decl: "bigint"},
	{name: "client_key", decl: "bigint", rowWise: true},
	{name: "type", decl: "uint"},
	{name: "ext", decl: "string"},
	{name: "codec", decl: "string"},
	{name: "length", decl: "uint"},
	{name: "bitrate", decl: "uint"},
	{name: "complete", decl: "bool"},
	{name: "online", decl: "bool", rowWise: true},
	{name: "time_offer", decl: "timestamp", rowWise: true},
	{name: "src_id", decl: "uint", rowWise: true},
	{name: "src_port", decl: "uint", rowWise: true},
	{name: "pass", decl: "uint"},
}

// manticoreDescribed is one row of DESCRIBE, less the name.
type manticoreDescribed struct {
	Type       string
	Properties []string
}

// manticoreShape is what Manticore reports about a table.
//
// Settings holds only what differs from the engine's defaults: Manticore leaves a
// setting out of SHOW TABLE SETTINGS when it equals the default and normalises
// the rest (ngram_len='01' reads back as 1). That is why the shape a table should
// have is read off a probe table rather than written down here.
type manticoreShape struct {
	Columns  map[string]manticoreDescribed
	Settings map[string]string
}

// manticoreProbeDropTimeout bounds dropping the probe table, which runs even when
// the caller's context has ended so a cancelled startup does not leave one behind.
const manticoreProbeDropTimeout = 5 * time.Second

// manticoreCreateStatement is the CREATE TABLE for this build's definition.
// columnar puts every attribute but the row-wise ones in columnar storage.
func manticoreCreateStatement(table, options string, columnar bool) string {
	declarations := make([]string, 0, len(manticoreColumns))
	for _, c := range manticoreColumns {
		declarations = append(declarations, c.name+" "+c.declaration(columnar))
	}
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (%s) %s", table, strings.Join(declarations, ", "), options)
}

// manticoreStateTable is the table beside the index that records the last
// reconcile pass that finished. One row, id manticoreStateID.
func manticoreStateTable(table string) string {
	return table + "_state"
}

// manticoreStateStatement is the CREATE TABLE of the state table.
// Row id=manticoreStateID (1) stores the last finished reconcile pass;
// row id=manticoreSecretID (2) stores the persistent keyed-BLAKE3 secret hex.
func manticoreStateStatement(table string) string {
	return "CREATE TABLE IF NOT EXISTS " + manticoreStateTable(table) +
		" (pass bigint, written bigint, orphans bigint, took_ms bigint, finished timestamp, key_secret string)"
}

// compareManticoreTable lists what separates a table from the one this build
// would create.
//
// add is the attribute columns the table lacks, which can be added in place.
// problems is everything that cannot: a missing text field, a column of another
// type, a text field that is not indexed or not stored, a setting that differs.
// Extra columns and extra column properties are not drift — a Manticore upgrade
// adds properties of its own, and a false alarm here stops the server starting.
func compareManticoreTable(want, got manticoreShape) (add []manticoreColumn, problems []string) {
	for _, c := range manticoreColumns {
		wanted, ok := want.Columns[c.name]
		if !ok {
			continue
		}
		have, ok := got.Columns[c.name]
		switch {
		case !ok && c.fullText():
			problems = append(problems, fmt.Sprintf("text field %s is missing", c.name))
		case !ok:
			add = append(add, c)
		case !strings.EqualFold(have.Type, wanted.Type):
			problems = append(problems, fmt.Sprintf("column %s is %s, want %s", c.name, have.Type, wanted.Type))
		default:
			for _, property := range []string{"indexed", "stored"} {
				if slices.Contains(wanted.Properties, property) && !slices.Contains(have.Properties, property) {
					problems = append(problems, fmt.Sprintf("text field %s is not %s", c.name, property))
				}
			}
			// Storage is compared both ways: a columnar attribute the server
			// updates fails every UPDATE, and a row-wise one where columnar is
			// configured holds RAM the option was meant to free.
			wantColumnar := slices.Contains(wanted.Properties, "columnar")
			if haveColumnar := slices.Contains(have.Properties, "columnar"); haveColumnar != wantColumnar {
				problems = append(problems, fmt.Sprintf("column %s storage is %s, want %s",
					c.name, manticoreStorage(haveColumnar), manticoreStorage(wantColumnar)))
			}
		}
	}

	keys := make([]string, 0, len(want.Settings)+len(got.Settings))
	for key := range want.Settings {
		keys = append(keys, key)
	}
	for key := range got.Settings {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		wanted, inWant := want.Settings[key]
		have, inGot := got.Settings[key]
		switch {
		case !inGot:
			problems = append(problems, fmt.Sprintf("option %s is the default, want %s", key, shortSetting(wanted)))
		case !inWant:
			problems = append(problems, fmt.Sprintf("option %s is %s, want the default", key, shortSetting(have)))
		case have != wanted:
			problems = append(problems, fmt.Sprintf("option %s is %s, want %s", key, shortSetting(have), shortSetting(wanted)))
		}
	}
	return add, problems
}

// shortSetting cuts a setting down for a log line: a charset_table runs to 40 KB.
func shortSetting(value string) string {
	const limit = 60
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "..."
}

// parseManticoreDescribe turns DESCRIBE rows — field, type and, where the version
// reports them, properties — into columns by lower-case name.
func parseManticoreDescribe(rows [][]string) map[string]manticoreDescribed {
	columns := make(map[string]manticoreDescribed, len(rows))
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		described := manticoreDescribed{Type: strings.ToLower(strings.TrimSpace(row[1]))}
		if len(row) >= 3 {
			described.Properties = strings.Fields(strings.ToLower(row[2]))
		}
		columns[strings.ToLower(strings.TrimSpace(row[0]))] = described
	}
	return columns
}

// parseManticoreSettings reads the value of SHOW TABLE ... SETTINGS: one
// "key = value" per line.
func parseManticoreSettings(value string) map[string]string {
	settings := map[string]string{}
	for line := range strings.Lines(value) {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			continue
		}
		settings[key] = strings.TrimSpace(val)
	}
	return settings
}

// checkTable makes sure an existing table is the one this build would create,
// migrating one an older build made.
//
// The comparison is against a probe: a table made from this build's definition
// and the configured options, read back and dropped. Manticore reports both
// tables the same way, so a Manticore upgrade that changes how DESCRIBE spells a
// type, or which settings count as defaults, cannot make a correct table look
// wrong. A table that only lacks attribute columns is given them in place.
//
// A table that differs otherwise (a column of another type, other options) or
// holds documents under the unkeyed ids of a build before the keyed BLAKE3 ids is
// dropped and recreated, and the background reconcile pass refills it from the
// database: the index is a copy, and only a rebuild repairs it. Searches go to the
// database meanwhile when fallbackToEngine is on. A table missing one of our text
// fields is not ours and is refused untouched, as before.
func (m *ManticoreEngine) checkTable(ctx context.Context) error {
	want, err := m.probeShape(ctx)
	if err != nil {
		return err
	}
	got, err := m.readShape(ctx, m.cfg.Table)
	if err != nil {
		return err
	}
	add, problems := compareManticoreTable(want, got)
	if len(problems) > 0 {
		if !manticoreTableIsOurs(got) {
			return fmt.Errorf("%w (%s: %s). Start once with -reindex-manticore to recreate it",
				ErrManticoreSchemaDrift, m.cfg.Table, strings.Join(problems, "; "))
		}
		if m.migrationsDeferred.Load() {
			return fmt.Errorf("%w (%s)", errManticoreMigrationDeferred, strings.Join(problems, "; "))
		}
		return m.migrateTable(ctx, strings.Join(problems, "; "))
	}
	legacy, err := m.legacyDocIDs(ctx)
	if err != nil {
		return err
	}
	if legacy {
		if m.migrationsDeferred.Load() {
			return fmt.Errorf("%w (documents use the unkeyed ids of an older build)", errManticoreMigrationDeferred)
		}
		return m.migrateTable(ctx, "documents use the unkeyed ids of an older build")
	}
	if len(add) == 0 {
		return nil
	}
	if m.migrationsDeferred.Load() {
		return fmt.Errorf("%w (%d column(s) to add)", errManticoreMigrationDeferred, len(add))
	}
	// An attribute starts out empty rather than wrong, so the table stays usable
	// while the next reconcile pass fills it.
	names := make([]string, 0, len(add))
	for _, c := range add {
		names = append(names, c.name)
	}
	logging.Infof("manticore: starting migration of table %s: adding the %s column(s)", m.cfg.Table, strings.Join(names, ", "))
	for _, c := range add {
		alter := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", m.cfg.Table, c.name, c.declaration(m.cfg.Columnar))
		if _, err := m.db.ExecContext(ctx, alter); err != nil {
			return fmt.Errorf("manticore: adding the %s column to %s: %w", c.name, m.cfg.Table, err)
		}
	}
	logging.Infof("manticore: added the %s column(s) to %s; the startup reconcile pass fills them",
		strings.Join(names, ", "), m.cfg.Table)
	return nil
}

// probeShape creates a throwaway table from this build's definition, reads it
// and drops it. The name is random so two servers sharing one Manticore cannot
// drop each other's probe halfway through reading it.
func (m *ManticoreEngine) probeShape(ctx context.Context) (manticoreShape, error) {
	name := manticoreProbeName(m.cfg.Table)
	if _, err := m.db.ExecContext(ctx, manticoreCreateStatement(name, m.cfg.TableOptions, m.cfg.Columnar)); err != nil {
		return manticoreShape{}, fmt.Errorf("manticore: creating the probe table %s: %w", name, err)
	}
	defer func() {
		dropCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), manticoreProbeDropTimeout)
		defer cancel()
		if _, err := m.db.ExecContext(dropCtx, "DROP TABLE IF EXISTS "+name); err != nil {
			logging.Warnf("manticore: dropping the probe table %s: %v; it is empty and safe to drop by hand", name, err)
		}
	}()
	return m.readShape(ctx, name)
}

// readShape reads a table's columns and settings.
func (m *ManticoreEngine) readShape(ctx context.Context, table string) (manticoreShape, error) {
	described, err := m.readRows(ctx, "DESCRIBE "+table)
	if err != nil {
		return manticoreShape{}, fmt.Errorf("manticore: describing table %s: %w", table, err)
	}
	settings, err := m.readRows(ctx, fmt.Sprintf("SHOW TABLE %s SETTINGS", table))
	if err != nil {
		return manticoreShape{}, fmt.Errorf("manticore: reading the settings of table %s: %w", table, err)
	}
	shape := manticoreShape{Columns: parseManticoreDescribe(described), Settings: map[string]string{}}
	for _, row := range settings {
		if len(row) >= 2 && strings.EqualFold(row[0], "settings") {
			shape.Settings = parseManticoreSettings(row[1])
		}
	}
	return shape, nil
}

// readRows runs a statement and returns every row as strings. DESCRIBE's column
// count varies between Manticore versions, so rows are scanned into as many cells
// as the result actually has.
func (m *ManticoreEngine) readRows(ctx context.Context, statement string) ([][]string, error) {
	rows, err := m.db.QueryContext(ctx, statement)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out [][]string
	for rows.Next() {
		cells := make([]sql.RawBytes, len(columns))
		targets := make([]any, len(cells))
		for i := range cells {
			targets[i] = &cells[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, err
		}
		row := make([]string, len(cells))
		for i, cell := range cells {
			row[i] = string(cell)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// recreateTable drops the table and creates it from this build's definition. A
// drop rather than TRUNCATE, which would keep whatever definition and options the
// table was made with — and a table that no longer matches them is the reason to
// call this. The state table goes too: no pass has filled the new table.
func (m *ManticoreEngine) recreateTable(ctx context.Context) error {
	for _, table := range []string{manticoreStateTable(m.cfg.Table), m.cfg.Table} {
		if _, err := m.db.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
			return fmt.Errorf("manticore: dropping %s: %w", table, err)
		}
	}
	if _, err := m.db.ExecContext(ctx, manticoreCreateStatement(m.cfg.Table, m.cfg.TableOptions, m.cfg.Columnar)); err != nil {
		return fmt.Errorf("manticore: creating table %s: %w", m.cfg.Table, err)
	}
	return nil
}

// manticoreProbeName is a table name no other process will pick.
func manticoreProbeName(table string) string {
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix) // never fails: crypto/rand crashes the program instead
	return table + "_probe_" + hex.EncodeToString(suffix)
}

// fullText reports whether the column is a text field. A text field is never
// added in place: a table without one is far more likely someone else's than an
// older build's, and a table that is not ours is refused rather than reshaped.
func (c manticoreColumn) fullText() bool {
	return strings.HasPrefix(c.decl, "text")
}

// migrateTable recreates a table an older build (or other tableOptions) made.
func (m *ManticoreEngine) migrateTable(ctx context.Context, reason string) error {
	logging.Warnf("manticore: starting migration of table %s (%s): recreating it; the background pass refills it from the database",
		m.cfg.Table, reason)
	return m.recreateTable(ctx)
}

// manticoreTableIsOurs reports whether a table has every text field this build
// declares. Text fields have not changed between builds, so a table lacking one
// was made by something else.
func manticoreTableIsOurs(got manticoreShape) bool {
	for _, c := range manticoreColumns {
		if !c.fullText() {
			continue
		}
		if _, ok := got.Columns[c.name]; !ok {
			return false
		}
	}
	return true
}

// legacyDocIDs reports whether the table holds documents but its state table has
// no key secret: an older build wrote them under unkeyed FNV ids, which this
// build would never overwrite or delete. One single-row read on each table, and
// only at setup.
func (m *ManticoreEngine) legacyDocIDs(ctx context.Context) (bool, error) {
	var id int64
	err := m.db.QueryRowContext(ctx, "SELECT id FROM "+m.cfg.Table+" LIMIT 1").Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("manticore: reading %s: %w", m.cfg.Table, err)
	}
	stateTable := manticoreStateTable(m.cfg.Table)
	var secretHex string
	err = m.db.QueryRowContext(ctx, "SELECT key_secret FROM "+stateTable+" WHERE id = ?", manticoreSecretID).Scan(&secretHex)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return true, nil
	case err != nil:
		// No key_secret column or no state table also mean an older build; any
		// other error (a dropped connection) must not wipe a good table.
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "unknown column") || strings.Contains(msg, "unknown local table") {
			return true, nil
		}
		return false, fmt.Errorf("manticore: reading the key secret from %s: %w", stateTable, err)
	}
	raw, err := hex.DecodeString(secretHex)
	return err != nil || len(raw) != 32, nil
}

// declaration is the column's type, with engine='columnar' when columnar is on
// and the column is an attribute the server neither updates nor filters on
// every disconnect.
func (c manticoreColumn) declaration(columnar bool) string {
	if !columnar || c.rowWise || c.fullText() {
		return c.decl
	}
	return c.decl + " engine='columnar'"
}

// manticoreStorage names an attribute's storage for a drift message.
func manticoreStorage(columnar bool) string {
	if columnar {
		return "columnar"
	}
	return "row-wise"
}
