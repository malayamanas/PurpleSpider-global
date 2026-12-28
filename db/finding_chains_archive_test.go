package db

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// A task carrying a vulnerability chain must survive archive → restore with its
// chain finding and ordered membership intact.
func TestChainArchiveRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("chain archive roundtrip", "goal", TaskCreateOptions{Name: "chain task"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	ctx := context.Background()
	es := d.Exploration(task.ExplorationID)
	m1, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "w", VulnClass: "SSRF", Severity: "high", Summary: "ssrf"})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "w", VulnClass: "RCE", Severity: "critical", Summary: "rce"})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := es.RecordChain(ctx, RecordChainInput{
		TaskID: task.ID, Name: "SSRF→RCE", Severity: "critical", Summary: "chain", PoC: "e2e", Worker: "w",
		Members: []ChainMemberInput{{FindingID: m1.FindingID, Note: "entry"}, {FindingID: m2.FindingID, Note: "pivot"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	var llm bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llm)
	if err != nil {
		t.Fatal(err)
	}
	if n := rawRowCount(snapshot.Tables["finding_chain_members"]); n != 2 {
		t.Fatalf("snapshot should capture 2 chain-member rows, got %d", n)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/chain-test.tar.zst", "h", 100, 50); err != nil {
		t.Fatal(err)
	}
	// archived + compacted: the chain finding is gone from the live DB
	if f, _ := d.GetFinding(chain.FindingID); f != nil {
		t.Fatal("chain finding should be compacted away after archive")
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llm.Bytes())); err != nil {
		t.Fatal(err)
	}

	got, err := d.GetFinding(chain.FindingID)
	if err != nil || got == nil {
		t.Fatalf("restored chain finding = %v, %v", got, err)
	}
	if got.Kind != FindingKindChain {
		t.Errorf("restored kind = %q, want chain", got.Kind)
	}
	members, err := d.ListChainMembers(chain.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 || members[0].FindingID != m1.FindingID || members[1].FindingID != m2.FindingID {
		t.Fatalf("restored members not intact/ordered: %+v", members)
	}
	if members[0].Note != "entry" {
		t.Errorf("member note lost on restore: %+v", members[0])
	}
}
