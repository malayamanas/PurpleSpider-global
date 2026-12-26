package db

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestApplySeedTranslations verifies the zh→en seed migration rewrites only rows
// whose value still equals the old built-in default (matched by hash), leaves
// user-edited rows alone, handles jsonb columns, and rejects columns outside the
// allow-list.
func TestApplySeedTranslations(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const (
		keyDefault = "zz_seed_i18n_default"
		keyEdited  = "zz_seed_i18n_edited"
		oldDesc    = "旧的默认描述"
		oldSchema  = `{"type": "object", "properties": {"q": {"type": "string", "description": "查询词"}}}`
		newSchema  = `{"type": "object", "properties": {"q": {"type": "string", "description": "query"}}}`
	)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tools WHERE key IN ($1,$2)`, keyDefault, keyEdited) })
	for _, k := range []string{keyDefault, keyEdited} {
		if err := d.SeedTool(k, oldDesc, []byte(oldSchema), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`UPDATE tools SET description='edited by user' WHERE key=$1`, keyEdited); err != nil {
		t.Fatal(err)
	}
	var schemaText string
	if err := d.QueryRow(`SELECT schema::text FROM tools WHERE key=$1`, keyDefault).Scan(&schemaText); err != nil {
		t.Fatal(err)
	}

	entries := []seedTranslation{
		{Table: "tools", Column: "description", OldSHA256: sha256Hex(oldDesc), New: "old default description"},
		{Table: "tools", Column: "schema", OldSHA256: sha256Hex(schemaText), New: newSchema},
	}
	n, err := d.applySeedTranslations(entries)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 { // default: desc + schema; edited: schema only
		t.Errorf("updated %d values, want 3", n)
	}

	var desc, schema string
	if err := d.QueryRow(`SELECT description, schema->'properties'->'q'->>'description' FROM tools WHERE key=$1`, keyDefault).Scan(&desc, &schema); err != nil {
		t.Fatal(err)
	}
	if desc != "old default description" || schema != "query" {
		t.Errorf("default row = (%q, %q), want translated", desc, schema)
	}
	if err := d.QueryRow(`SELECT description FROM tools WHERE key=$1`, keyEdited).Scan(&desc); err != nil {
		t.Fatal(err)
	}
	if desc != "edited by user" {
		t.Errorf("edited row description = %q, must be left untouched", desc)
	}

	// Idempotent: nothing matches the old hashes any more.
	if n, err := d.applySeedTranslations(entries); err != nil || n != 0 {
		t.Errorf("second run updated %d (err %v), want 0", n, err)
	}

	if _, err := d.applySeedTranslations([]seedTranslation{{Table: "tools", Column: "key", OldSHA256: "x", New: "y"}}); err == nil {
		t.Error("column outside the allow-list must be rejected")
	}
}

// TestEmbeddedSeedTranslationsParse makes sure the embedded migration data is
// valid and only names allow-listed columns.
func TestEmbeddedSeedTranslationsParse(t *testing.T) {
	entries, err := embeddedSeedTranslations()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !seedTranslationColumns[e.Table+"."+e.Column] {
			t.Fatalf("embedded entry names column %s.%s outside the allow-list", e.Table, e.Column)
		}
		if len(e.OldSHA256) != 64 {
			t.Fatalf("bad hash %q", e.OldSHA256)
		}
	}
}
