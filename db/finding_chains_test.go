package db

import (
	"context"
	"testing"
)

func TestRollupChainSeverity(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"low", "high", "medium"}, "high"},
		{[]string{"low", "critical"}, "critical"},
		{[]string{"low", "low"}, "low"},
		{[]string{"", ""}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := RollupChainSeverity(c.in); got != c.want {
			t.Errorf("RollupChainSeverity(%v)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestChainRoundTrip(t *testing.T) {
	d, es, cleanup := validationTestDB(t)
	defer cleanup()
	ctx := context.Background()
	tk := es.ID() // exploration id; task id derived below via a second lookup is unnecessary

	// two member findings in this task
	m1, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: taskOf(t, d, tk), ExplorationID: tk, Worker: "w", VulnClass: "SSRF", Severity: "high", Summary: "ssrf"})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: taskOf(t, d, tk), ExplorationID: tk, Worker: "w", VulnClass: "RCE", Severity: "critical", Summary: "rce"})
	if err != nil {
		t.Fatal(err)
	}

	chain, err := es.RecordChain(ctx, RecordChainInput{
		TaskID: taskOf(t, d, tk), Name: "SSRF→RCE", Severity: "critical", Summary: "chain",
		PoC: "step1; step2", Worker: "w",
		Members: []ChainMemberInput{{FindingID: m1.FindingID, Note: "entry"}, {FindingID: m2.FindingID, Note: "pivot"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := d.GetFinding(chain.FindingID)
	if err != nil || got == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.Kind != FindingKindChain {
		t.Errorf("chain finding kind = %q, want chain", got.Kind)
	}
	if got.Validation != ValidationValidated { // has a PoC
		t.Errorf("chain validation = %q, want validated", got.Validation)
	}

	members, err := d.ListChainMembers(chain.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 || members[0].FindingID != m1.FindingID || members[1].FindingID != m2.FindingID {
		t.Fatalf("members not in order: %+v", members)
	}
	if members[0].Note != "entry" || members[1].VulnClass != "RCE" {
		t.Errorf("member fields not joined: %+v", members)
	}

	// member sees its parent chain
	parents, err := d.ChainParentsOf(m1.FindingID)
	if err != nil || len(parents) != 1 || parents[0].ChainFindingID != chain.FindingID {
		t.Fatalf("ChainParentsOf: %v / %+v", err, parents)
	}

	// Mark the chain proven, then editing membership must demote it (stale trust).
	if _, err := d.MarkFindingProven(ctx, chain.FindingID, "replayed end-to-end"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetChainMembers(ctx, chain.FindingID, []ChainMemberInput{{FindingID: m2.FindingID}, {FindingID: m1.FindingID}}); err != nil {
		t.Fatal(err)
	}
	members, _ = d.ListChainMembers(chain.FindingID)
	if len(members) != 2 || members[0].FindingID != m2.FindingID {
		t.Errorf("reorder failed: %+v", members)
	}
	after, _ := d.GetFinding(chain.FindingID)
	if after.Validation != ValidationValidated { // had a PoC, so demotes to validated not unverified
		t.Errorf("editing a proven chain should demote it to validated, got %q", after.Validation)
	}
	if after.ValidatedAt != nil || after.ReplayEvidence != "" {
		t.Errorf("stale proven evidence not cleared: validatedAt=%v replay=%q", after.ValidatedAt, after.ReplayEvidence)
	}
}

func TestChainRejections(t *testing.T) {
	d, es, cleanup := validationTestDB(t)
	defer cleanup()
	ctx := context.Background()
	tk := es.ID()
	task := taskOf(t, d, tk)

	m1, _ := es.RecordFinding(ctx, RecordFindingInput{TaskID: task, ExplorationID: tk, Worker: "w", VulnClass: "A", Severity: "low", Summary: "a"})
	m2, _ := es.RecordFinding(ctx, RecordFindingInput{TaskID: task, ExplorationID: tk, Worker: "w", VulnClass: "B", Severity: "low", Summary: "b"})

	// < 2 members
	if _, err := es.RecordChain(ctx, RecordChainInput{TaskID: task, Severity: "low", Members: []ChainMemberInput{{FindingID: m1.FindingID}}}); err == nil {
		t.Error("expected error for < 2 members")
	}
	// duplicate member
	if _, err := es.RecordChain(ctx, RecordChainInput{TaskID: task, Severity: "low", Members: []ChainMemberInput{{FindingID: m1.FindingID}, {FindingID: m1.FindingID}}}); err == nil {
		t.Error("expected error for duplicate member")
	}
	// nonexistent member
	if _, err := es.RecordChain(ctx, RecordChainInput{TaskID: task, Severity: "low", Members: []ChainMemberInput{{FindingID: m1.FindingID}, {FindingID: 999999999}}}); err == nil {
		t.Error("expected error for nonexistent member")
	}

	// a chain cannot be a member of another chain (no nesting)
	chain, err := es.RecordChain(ctx, RecordChainInput{TaskID: task, Severity: "low", Members: []ChainMemberInput{{FindingID: m1.FindingID}, {FindingID: m2.FindingID}}})
	if err != nil {
		t.Fatal(err)
	}
	m3, _ := es.RecordFinding(ctx, RecordFindingInput{TaskID: task, ExplorationID: tk, Worker: "w", VulnClass: "C", Severity: "low", Summary: "c"})
	if _, err := es.RecordChain(ctx, RecordChainInput{TaskID: task, Severity: "low", Members: []ChainMemberInput{{FindingID: chain.FindingID}, {FindingID: m3.FindingID}}}); err == nil {
		t.Error("expected error: chains cannot nest")
	}
}

// taskOf returns the task id owning an exploration id.
func taskOf(t *testing.T, d *DB, expID int64) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, expID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
