package db

import (
	"context"
	"fmt"
	"testing"
)

func TestAttackSurfaceOverlay(t *testing.T) {
	d, es, cleanup := validationTestDB(t)
	defer cleanup()
	ctx := context.Background()
	tk := es.ID()
	task := taskOf(t, d, tk)

	asset, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("surface-%d.example", task), TaskID: task})
	if err != nil {
		t.Fatal(err)
	}
	m1, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: task, ExplorationID: tk, Worker: "w", VulnClass: "ssrf", Severity: "high", Summary: "s", AssetIDs: []int64{asset}})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: task, ExplorationID: tk, Worker: "w", VulnClass: "rce", Severity: "critical", Summary: "s", AssetIDs: []int64{asset}})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := es.RecordChain(ctx, RecordChainInput{TaskID: task, Name: "c", Severity: "critical", Worker: "w",
		Members: []ChainMemberInput{{FindingID: m1.FindingID}, {FindingID: m2.FindingID}}})
	if err != nil {
		t.Fatal(err)
	}

	ov, err := d.Assets().AttackSurfaceOverlay(task)
	if err != nil {
		t.Fatal(err)
	}
	a := ov[asset]
	if a == nil {
		t.Fatalf("asset %d missing from overlay", asset)
	}
	if a.Findings != 2 {
		t.Errorf("findings = %d, want 2", a.Findings)
	}
	if a.MaxSeverity != "critical" {
		t.Errorf("max severity = %q, want critical", a.MaxSeverity)
	}
	if len(a.ChainIDs) != 1 || a.ChainIDs[0] != chain.FindingID {
		t.Errorf("chain ids = %v, want [%d]", a.ChainIDs, chain.FindingID)
	}
}
