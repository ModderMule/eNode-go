package storage

import (
	"strings"
	"testing"
)

func TestManticoreCreateStatement(t *testing.T) {
	got := manticoreCreateStatement("enode_sources", DefaultManticoreTableOptions, false)
	t.Logf("output: %s", got)
	if !strings.HasPrefix(got, "CREATE TABLE IF NOT EXISTS enode_sources (name text, title text, ") ||
		!strings.HasSuffix(got, "pass uint) "+DefaultManticoreTableOptions) {
		t.Fatalf("unexpected statement %q", got)
	}
}

func TestCompareManticoreTable(t *testing.T) {
	want := manticoreShape{Columns: map[string]manticoreDescribed{}, Settings: map[string]string{"min_infix_len": "2"}}
	for _, c := range manticoreColumns {
		d := manticoreDescribed{Type: c.decl}
		if c.fullText() {
			d.Properties = []string{"indexed", "stored"}
		}
		want.Columns[c.name] = d
	}
	clone := func() manticoreShape {
		got := manticoreShape{Columns: map[string]manticoreDescribed{}, Settings: map[string]string{}}
		for k, v := range want.Columns {
			got.Columns[k] = v
		}
		for k, v := range want.Settings {
			got.Settings[k] = v
		}
		return got
	}

	same := clone()
	same.Columns["extra"] = manticoreDescribed{Type: "uint"}
	if add, problems := compareManticoreTable(want, same); len(add) != 0 || len(problems) != 0 {
		t.Fatalf("an extra column is not drift: add=%v problems=%v", add, problems)
	}

	missingAttr := clone()
	delete(missingAttr.Columns, "pass")
	add, problems := compareManticoreTable(want, missingAttr)
	t.Logf("output: missing attribute add=%v problems=%v", add, problems)
	if len(add) != 1 || add[0].name != "pass" || len(problems) != 0 {
		t.Fatal("a missing attribute is added in place")
	}

	broken := clone()
	delete(broken.Columns, "name")
	broken.Columns["size"] = manticoreDescribed{Type: "uint"}
	broken.Columns["title"] = manticoreDescribed{Type: "text", Properties: []string{"indexed"}}
	broken.Settings["min_infix_len"] = "3"
	_, problems = compareManticoreTable(want, broken)
	t.Logf("output: problems=%v", problems)
	if len(problems) != 4 {
		t.Fatalf("got %d problems, want 4: %v", len(problems), problems)
	}
}

func TestParseManticoreSettings(t *testing.T) {
	got := parseManticoreSettings("min_infix_len = 2\nngram_len = 1\n\nngram_chars = cont")
	t.Logf("output: %v", got)
	if got["min_infix_len"] != "2" || got["ngram_chars"] != "cont" || len(got) != 3 {
		t.Fatalf("parsed %v", got)
	}
}

func TestManticoreCreateStatementColumnar(t *testing.T) {
	got := manticoreCreateStatement("enode_sources", DefaultManticoreTableOptions, true)
	t.Logf("output: %s", got)
	for _, c := range manticoreColumns {
		columnar := strings.Contains(got, c.name+" "+c.decl+" engine='columnar'")
		want := !c.rowWise && !c.fullText()
		if columnar != want {
			t.Fatalf("column %s columnar=%v, want %v", c.name, columnar, want)
		}
	}
	if strings.Contains(got, ") engine=") {
		t.Fatal("columnar must not be table-wide: Manticore cannot UPDATE a columnar attribute")
	}
}

func TestCompareManticoreTableStorage(t *testing.T) {
	shape := func(columnar bool) manticoreShape {
		s := manticoreShape{Columns: map[string]manticoreDescribed{}, Settings: map[string]string{}}
		for _, c := range manticoreColumns {
			d := manticoreDescribed{Type: c.decl}
			if c.fullText() {
				d.Properties = []string{"indexed", "stored"}
			} else if columnar && !c.rowWise {
				d.Properties = []string{"columnar", "fast_fetch"}
			}
			s.Columns[c.name] = d
		}
		return s
	}
	_, problems := compareManticoreTable(shape(true), shape(true))
	t.Logf("input: columnar vs columnar, output: problems=%v", problems)
	if len(problems) != 0 {
		t.Fatalf("a current columnar table drifted: %v", problems)
	}
	_, problems = compareManticoreTable(shape(true), shape(false))
	t.Logf("input: want columnar, have row-wise, output: problems=%v", problems)
	if len(problems) == 0 {
		t.Fatal("turning columnar on is not migrated")
	}
	_, problems = compareManticoreTable(shape(false), shape(true))
	t.Logf("input: want row-wise, have columnar, output: problems=%v", problems)
	if len(problems) == 0 {
		t.Fatal("turning columnar off is not migrated")
	}
	wholeTable := shape(true)
	wholeTable.Columns["online"] = manticoreDescribed{Type: "bool", Properties: []string{"columnar", "fast_fetch"}}
	_, problems = compareManticoreTable(shape(true), wholeTable)
	t.Logf("input: columnar online attribute, output: problems=%v", problems)
	if len(problems) != 1 {
		t.Fatalf("a columnar online attribute (whole-table columnar) is not migrated: %v", problems)
	}
}
