package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

// validationTestDB opens the dev PG and returns a task-scoped exploration store so
// findings carry a real node_id (SetFindingPoCByNodeID / FindingValidationByNodeID key
// on it). Skips when no database is configured.
func validationTestDB(t *testing.T) (*DB, *ExplorationStore, func()) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	tk, err := d.CreateTask("P0 验证状态测试", "目标", nil, 0, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	cleanup := func() { _ = d.DeleteTask(tk.ID); d.Close() }
	return d, d.Exploration(tk.ExplorationID), cleanup
}

// A findings row archived before the P0 columns existed must restore cleanly: the
// NOT NULL validation/poc/replay_evidence columns are backfilled with their defaults,
// so json_populate_recordset does not write NULL into them. Pure function, no DB.
func TestNormalizeArchivedFindingVersionsBackfillsP0Columns(t *testing.T) {
	legacy := json.RawMessage(`[{"id":1,"severity":"high","summary":"old archive"}]`)
	out, err := normalizeArchivedFindingVersions(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 row, got %d", len(rows))
	}
	r := rows[0]
	if r["validation"] != "unverified" {
		t.Errorf("validation backfill = %v, want unverified", r["validation"])
	}
	if r["poc"] != "" {
		t.Errorf("poc backfill = %v, want empty", r["poc"])
	}
	if r["replay_evidence"] != "" {
		t.Errorf("replay_evidence backfill = %v, want empty", r["replay_evidence"])
	}
	// P5: a legacy archive without findings.kind must backfill to 'single', or the
	// NOT NULL column rejects the restore.
	if r["kind"] != FindingKindSingle {
		t.Errorf("kind backfill = %v, want single", r["kind"])
	}
	// The pre-existing version backfill must still apply.
	if r["evidence_version"] != float64(0) {
		t.Errorf("evidence_version backfill = %v, want 0", r["evidence_version"])
	}
	// A row that already carries a proven validation must be left intact.
	proven := json.RawMessage(`[{"id":2,"validation":"proven","poc":"x","replay_evidence":"y","evidence_version":3}]`)
	out2, err := normalizeArchivedFindingVersions(proven)
	if err != nil {
		t.Fatal(err)
	}
	var rows2 []map[string]any
	_ = json.Unmarshal(out2, &rows2)
	if rows2[0]["validation"] != "proven" || rows2[0]["poc"] != "x" {
		t.Errorf("existing values clobbered: %+v", rows2[0])
	}
}

func TestValidFindingValidation(t *testing.T) {
	for _, s := range []string{ValidationUnverified, ValidationValidated, ValidationProven} {
		if !ValidFindingValidation(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	for _, s := range []string{"", "confirmed", "proved", "VALIDATED"} {
		if ValidFindingValidation(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

// A finding reported WITHOUT a PoC is unverified; reported WITH a PoC it is validated.
func TestRecordFindingValidationFromPoC(t *testing.T) {
	d, es, cleanup := validationTestDB(t)
	defer cleanup()
	ctx := context.Background()

	bare, err := es.RecordFinding(ctx, RecordFindingInput{Worker: "w", VulnClass: "SQLi", Severity: "high", Summary: "no poc"})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := d.GetFinding(bare.FindingID); err != nil || f.Validation != ValidationUnverified || f.ValidatedAt != nil {
		t.Fatalf("no-PoC finding should be unverified: %+v err=%v", f, err)
	}

	withPoC, err := es.RecordFinding(ctx, RecordFindingInput{Worker: "w", VulnClass: "SQLi", Severity: "high", Summary: "has poc", PoC: "curl -s target/?id=1' -> 500"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(withPoC.FindingID)
	if err != nil || f.Validation != ValidationValidated {
		t.Fatalf("PoC finding should be validated: %+v err=%v", f, err)
	}
	if f.PoC == "" {
		t.Fatalf("PoC text should round-trip, got empty")
	}
	if f.ValidatedAt != nil {
		t.Fatalf("validated (not proven) must not stamp validated_at: %+v", f)
	}
}

// SetFindingPoCByNodeID lifts unverified→validated, round-trips the PoC, and never
// downgrades a finding that is already proven.
func TestSetFindingPoCByNodeID(t *testing.T) {
	d, es, cleanup := validationTestDB(t)
	defer cleanup()
	ctx := context.Background()

	rec, err := es.RecordFinding(ctx, RecordFindingInput{Worker: "w", VulnClass: "XSS", Severity: "medium", Summary: "s"})
	if err != nil {
		t.Fatal(err)
	}
	n, err := d.SetFindingPoCByNodeID(ctx, rec.NodeID, "alert(1) reflected")
	if err != nil || n != 1 {
		t.Fatalf("attach PoC: n=%d err=%v", n, err)
	}
	if v, ok, err := d.FindingValidationByNodeID(rec.NodeID); err != nil || !ok || v != ValidationValidated {
		t.Fatalf("after PoC: v=%q ok=%v err=%v", v, ok, err)
	}

	// Prove it. Re-writing the SAME PoC text must NOT disturb a proven finding.
	if _, err := d.MarkFindingProven(ctx, rec.FindingID, "captured req/resp"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingPoCByNodeID(ctx, rec.NodeID, "alert(1) reflected"); err != nil {
		t.Fatal(err)
	}
	if f, _ := d.GetFinding(rec.FindingID); f.Validation != ValidationProven || f.ValidatedAt == nil || f.ReplayEvidence == "" {
		t.Fatalf("unchanged PoC must not disturb proven: %+v", f)
	}

	// Changing the PoC text invalidates the prior proof: reset to validated and clear
	// the now-stale validated_at + replay_evidence (the new PoC has not been replayed).
	if _, err := d.SetFindingPoCByNodeID(ctx, rec.NodeID, "refined poc, not yet replayed"); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Validation != ValidationValidated || f.ValidatedAt != nil || f.ReplayEvidence != "" {
		t.Fatalf("changed PoC should reset proven→validated and clear stale proof: %+v", f)
	}

	// Unknown node → not found, no error.
	if _, ok, err := d.FindingValidationByNodeID(-1); err != nil || ok {
		t.Fatalf("unknown node: ok=%v err=%v", ok, err)
	}
}

func TestMarkFindingProven(t *testing.T) {
	d, es, cleanup := validationTestDB(t)
	defer cleanup()
	ctx := context.Background()

	rec, err := es.RecordFinding(ctx, RecordFindingInput{Worker: "w", VulnClass: "IDOR", Severity: "high", Summary: "s"})
	if err != nil {
		t.Fatal(err)
	}
	n, err := d.MarkFindingProven(ctx, rec.FindingID, "GET /u/2 -> 200 other user's data")
	if err != nil || n != 1 {
		t.Fatalf("mark proven: n=%d err=%v", n, err)
	}
	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f.Validation != ValidationProven {
		t.Fatalf("validation not proven: %+v err=%v", f, err)
	}
	if f.ValidatedAt == nil {
		t.Fatalf("proven finding must stamp validated_at")
	}
	if f.ReplayEvidence == "" {
		t.Fatalf("replay evidence should persist")
	}
	// Empty replay evidence on a re-prove keeps the prior capture.
	if _, err := d.MarkFindingProven(ctx, rec.FindingID, ""); err != nil {
		t.Fatal(err)
	}
	if f2, _ := d.GetFinding(rec.FindingID); f2.ReplayEvidence != f.ReplayEvidence {
		t.Fatalf("empty replay evidence clobbered the capture: %q", f2.ReplayEvidence)
	}
}

// A reproduced retest marks the finding proven (and carries the retest conclusion as
// replay evidence); a fixed/inconclusive retest does NOT, and triage Status is untouched
// by "reproduced" (proven is an orthogonal axis).
func TestRetestReproducedMarksProven(t *testing.T) {
	for _, tc := range []struct {
		verdict   string
		terminal  string
		poc       string
		wantValid string
	}{
		{"reproduced", "completed", "curl ... -> internal", ValidationProven},
		{"reproduced", "completed", "", ValidationUnverified}, // reproduced but no PoC artifact: not proven
		{"reproduced", "failed", "curl ...", ValidationValidated},
		{"fixed", "completed", "curl ...", ValidationValidated},
		{"inconclusive", "completed", "curl ...", ValidationValidated},
	} {
		t.Run(fmt.Sprintf("%s/%s/poc=%v", tc.verdict, tc.terminal, tc.poc != ""), func(t *testing.T) {
			d, es, cleanup := validationTestDB(t)
			defer cleanup()
			ctx := context.Background()

			rec, err := es.RecordFinding(ctx, RecordFindingInput{Worker: "w", VulnClass: "SSRF", Severity: "high", Summary: "s", PoC: tc.poc})
			if err != nil {
				t.Fatal(err)
			}
			fid := rec.FindingID
			r, c, _, err := d.CreateFindingRetest(ctx, fid, "replay")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
				t.Fatal(err)
			}
			if err := d.RecordFindingRetestResult(ctx, c.ID, tc.verdict, "reproduced on fresh request", "GET /fetch?u=... -> internal 169.254 body"); err != nil {
				t.Fatal(err)
			}
			if err := d.FinishFindingRetest(r.ID, tc.terminal, ""); err != nil {
				t.Fatal(err)
			}
			f, err := d.GetFinding(fid)
			if err != nil {
				t.Fatal(err)
			}
			if f.Validation != tc.wantValid {
				t.Fatalf("validation=%q want=%q", f.Validation, tc.wantValid)
			}
			if tc.wantValid == ValidationProven {
				if f.ValidatedAt == nil || f.ReplayEvidence == "" {
					t.Fatalf("proven retest should stamp validated_at + replay evidence: %+v", f)
				}
			}
		})
	}
}
