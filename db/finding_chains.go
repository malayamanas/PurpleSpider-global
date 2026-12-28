package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// P5 — vulnerability chaining. A chain is a first-class finding (findings.kind =
// 'chain') with its own combined severity / summary / end-to-end PoC, linked to an
// ordered list of member findings via finding_chain_members. Because a chain IS a
// finding, it reuses triage, validation/proven (P0 replay), export and traffic.

const (
	FindingKindSingle = "single"
	FindingKindChain  = "chain"
)

// ValidFindingKind reports whether s is a known finding kind.
func ValidFindingKind(s string) bool {
	return s == FindingKindSingle || s == FindingKindChain
}

// ChainMemberInput is one member to link into a chain; slice order sets position.
type ChainMemberInput struct {
	FindingID int64  `json:"finding_id"`
	Note      string `json:"note"`
}

// ChainMember is a member row joined with the member finding's display fields.
type ChainMember struct {
	FindingID  int64  `json:"finding_id"`
	Position   int    `json:"position"`
	Note       string `json:"note"`
	Name       string `json:"name"`
	VulnClass  string `json:"vulnclass"`
	Severity   string `json:"severity"`
	Validation string `json:"validation"`
	Kind       string `json:"kind"`
}

// ChainRef is a lightweight reference to a chain a finding belongs to.
type ChainRef struct {
	ChainFindingID int64  `json:"chain_finding_id"`
	Name           string `json:"name"`
	Severity       string `json:"severity"`
}

// RecordChainInput creates a chain finding. ExplorationID + TaskID identify the
// owning task; Members are linked in slice order.
type RecordChainInput struct {
	TaskID, ExplorationID, IntentID        int64
	Name, Severity, Summary, Evidence, PoC string
	Worker                                 string
	Members                                []ChainMemberInput
}

// severityRank orders severities for roll-up (higher = more severe).
func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// RollupChainSeverity returns the most severe severity among the given severities,
// the conventional default for a chain's combined severity ("" if none rank).
func RollupChainSeverity(severities []string) string {
	best, bestRank := "", 0
	for _, s := range severities {
		if r := severityRank(s); r > bestRank {
			best, bestRank = s, r
		}
	}
	return best
}

// recordChainTx creates the chain finding (via RecordFindingTx, then marks kind) and
// links its members, validating that each member exists and belongs to the same task
// and is not the chain itself. Duplicate member ids are rejected.
func recordChainTx(ctx context.Context, tx *sql.Tx, in RecordChainInput) (*RecordedFinding, error) {
	if len(in.Members) < 2 {
		return nil, errors.New("a chain needs at least two member findings")
	}
	out, err := RecordFindingTx(ctx, tx, RecordFindingInput{
		TaskID: in.TaskID, ExplorationID: in.ExplorationID, IntentID: in.IntentID,
		VulnClass: "chain", Name: in.Name, Severity: in.Severity, Summary: in.Summary,
		Evidence: in.Evidence, PoC: in.PoC, Worker: in.Worker,
	}, nil)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE findings SET kind=$1 WHERE id=$2`, FindingKindChain, out.FindingID); err != nil {
		return nil, err
	}
	if err := setChainMembersTx(tx, out.FindingID, in.TaskID, in.Members); err != nil {
		return nil, err
	}
	return out, nil
}

// setChainMembersTx replaces the chain's members, validating each against taskID.
// Fails closed: a chain must belong to a task, and every member must belong to it.
func setChainMembersTx(tx *sql.Tx, chainID, taskID int64, members []ChainMemberInput) error {
	if taskID <= 0 {
		return errors.New("a chain must belong to a task")
	}
	if _, err := tx.Exec(`DELETE FROM finding_chain_members WHERE chain_finding_id=$1`, chainID); err != nil {
		return err
	}
	seen := map[int64]bool{}
	for pos, m := range members {
		if m.FindingID == chainID {
			return errors.New("a chain cannot contain itself")
		}
		if m.FindingID <= 0 {
			return errors.New("invalid member finding id")
		}
		if seen[m.FindingID] {
			return fmt.Errorf("duplicate member finding id %d", m.FindingID)
		}
		seen[m.FindingID] = true
		var memberTask sql.NullInt64
		var memberKind string
		if err := tx.QueryRow(`SELECT task_id, COALESCE(kind,'single') FROM findings WHERE id=$1`, m.FindingID).Scan(&memberTask, &memberKind); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("member finding %d does not exist", m.FindingID)
			}
			return err
		}
		if memberKind == FindingKindChain {
			return fmt.Errorf("member finding %d is itself a chain; chains cannot nest", m.FindingID)
		}
		if !memberTask.Valid || memberTask.Int64 != taskID {
			return fmt.Errorf("member finding %d belongs to a different task", m.FindingID)
		}
		if _, err := tx.Exec(`INSERT INTO finding_chain_members(chain_finding_id, member_finding_id, position, note)
VALUES($1,$2,$3,$4)`, chainID, m.FindingID, pos, m.Note); err != nil {
			return err
		}
	}
	return nil
}

// RecordChain is the atomic no-recorder path (agent tool + tests).
func (s *ExplorationStore) RecordChain(ctx context.Context, in RecordChainInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = recordChainTx(ctx, tx, in); return e })
	return
}

// CreateOperatorChain builds a chain from already-recorded findings (the UI
// builder). It infers the owning task/exploration from the members (which must all
// share one task), so the operator need not supply it.
func (d *DB) CreateOperatorChain(ctx context.Context, name, severity, summary, poc string, members []ChainMemberInput) (*RecordedFinding, error) {
	if len(members) < 2 {
		return nil, errors.New("a chain needs at least two member findings")
	}
	taskID, expID, err := d.chainTaskForMembers(members)
	if err != nil {
		return nil, err
	}
	in := RecordChainInput{
		TaskID: taskID, ExplorationID: expID, Name: name, Severity: severity,
		Summary: summary, PoC: poc, Worker: "operator", Members: members,
	}
	var out *RecordedFinding
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = recordChainTx(ctx, tx, in); return e })
	return out, err
}

// chainTaskForMembers returns the single task + exploration the members share.
func (d *DB) chainTaskForMembers(members []ChainMemberInput) (taskID, expID int64, err error) {
	var task sql.NullInt64
	for i, m := range members {
		var t sql.NullInt64
		if err = d.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, m.FindingID).Scan(&t); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, 0, fmt.Errorf("member finding %d does not exist", m.FindingID)
			}
			return 0, 0, err
		}
		if !t.Valid {
			return 0, 0, fmt.Errorf("member finding %d is not attached to a task", m.FindingID)
		}
		if i == 0 {
			task = t
		} else if t.Int64 != task.Int64 {
			return 0, 0, errors.New("all chain members must belong to the same task")
		}
	}
	if err = d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.Int64).Scan(&expID); err != nil {
		return 0, 0, fmt.Errorf("task %d not found for chain members: %w", task.Int64, err)
	}
	return task.Int64, expID, nil
}

// SetChainMembers replaces a chain's members (UI builder edit). The chain must be a
// kind='chain' finding; members are validated against the chain's task.
func (d *DB) SetChainMembers(ctx context.Context, chainID int64, members []ChainMemberInput) error {
	if len(members) < 2 {
		return errors.New("a chain needs at least two member findings")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var kind string
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT COALESCE(kind,'single'), task_id FROM findings WHERE id=$1`, chainID).Scan(&kind, &taskID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("chain finding %d does not exist", chainID)
			}
			return err
		}
		if kind != FindingKindChain {
			return fmt.Errorf("finding %d is not a chain", chainID)
		}
		if !taskID.Valid {
			return fmt.Errorf("chain finding %d is not attached to a task", chainID)
		}
		if err := setChainMembersTx(tx, chainID, taskID.Int64, members); err != nil {
			return err
		}
		// Editing the member set/order changes what the chain claims, so a prior
		// 'proven' no longer holds: demote to validated (if a PoC remains) or
		// unverified, and clear the replay evidence + validated_at.
		_, err := tx.Exec(`UPDATE findings
SET validation = CASE WHEN poc <> '' THEN 'validated' ELSE 'unverified' END,
    validated_at = NULL, replay_evidence = ''
WHERE id=$1`, chainID)
		return err
	})
}

// ListChainMembers returns a chain's members in position order, each joined with the
// member finding's display fields.
func (d *DB) ListChainMembers(chainID int64) ([]ChainMember, error) {
	rows, err := d.Query(`
SELECT m.member_finding_id, m.position, m.note,
       COALESCE(f.name,''), COALESCE(f.vulnclass,''), COALESCE(f.severity,''),
       COALESCE(f.validation,'unverified'), COALESCE(f.kind,'single')
FROM finding_chain_members m
JOIN findings f ON f.id = m.member_finding_id
WHERE m.chain_finding_id=$1
ORDER BY m.position, m.member_finding_id`, chainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainMember
	for rows.Next() {
		var c ChainMember
		if err := rows.Scan(&c.FindingID, &c.Position, &c.Note, &c.Name, &c.VulnClass, &c.Severity, &c.Validation, &c.Kind); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ChainParentsOf returns the chains a given finding is a member of (for member
// detail: "part of chain …").
func (d *DB) ChainParentsOf(findingID int64) ([]ChainRef, error) {
	rows, err := d.Query(`
SELECT m.chain_finding_id, COALESCE(f.name,''), COALESCE(f.severity,'')
FROM finding_chain_members m
JOIN findings f ON f.id = m.chain_finding_id
WHERE m.member_finding_id=$1
ORDER BY m.chain_finding_id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainRef
	for rows.Next() {
		var r ChainRef
		if err := rows.Scan(&r.ChainFindingID, &r.Name, &r.Severity); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// restoreChainMembersTx restores a task's chain membership from an archive,
// validating (like restoreFindingTrafficTx) that both the chain and the member of
// every row belong to the archived task — so a tampered archive cannot link
// findings across tasks. It replaces the generic inserter to keep that guarantee.
func restoreChainMembersTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	rows, err := decodeArchiveRows(snapshot.Tables["finding_chain_members"])
	if err != nil {
		return err
	}
	for _, row := range rows {
		cid, ok := jsonInt64(row["chain_finding_id"])
		if !ok {
			return errors.New("invalid archived chain finding id")
		}
		mid, ok := jsonInt64(row["member_finding_id"])
		if !ok {
			return errors.New("invalid archived chain member id")
		}
		for _, id := range []int64{cid, mid} {
			var owned bool
			if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, id, snapshot.TaskID).Scan(&owned); err != nil {
				return err
			}
			if !owned {
				return fmt.Errorf("chain membership references finding outside archived task: %d", id)
			}
		}
	}
	if len(rows) == 0 {
		return nil
	}
	raw, _ := json.Marshal(rows)
	_, err = tx.Exec(`INSERT INTO finding_chain_members SELECT * FROM json_populate_recordset(NULL::finding_chain_members,$1::json)`, string(raw))
	return err
}
