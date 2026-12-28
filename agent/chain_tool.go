package agent

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/malayamanas/PurpleSpider-global/db"
)

// addChain is the P5 report_chain tool: promote an ordered set of already-recorded
// member findings into a first-class kind='chain' finding with a combined severity
// and a single end-to-end PoC. The chain reuses P0 validation/proven (replay) and
// triage like any finding.
func (t *ToolSet) addChain() actool.CoreTool {
	return writeTool("report_chain",
		"Record a vulnerability CHAIN: link two or more already-reported findings in this task into one ordered attack chain with a combined impact/severity and a single end-to-end proof-of-concept. Use when the real impact comes from composing primitives (e.g. open-redirect → token theft → account takeover) rather than any single finding. Reference members by the finding_id returned from report_finding / list_findings in THIS task (earliest step first). The chain becomes its own finding (returned finding_id / finding_node_id); supplying an end-to-end poc marks it 'validated' and a replay can mark it 'proven'. Do NOT invent members or a PoC you did not actually chain.",
		obj(map[string]any{
			"name":      str("Chain name, e.g. 'Open-redirect to account takeover'"),
			"severity":  str("Combined severity of the whole chain: critical|high|medium|low (usually >= the most severe member)"),
			"summary":   str("How the members compose into end-to-end impact"),
			"intent_id": idp("Intent id of the current task"),
			"poc":       str("Optional but strongly encouraged: a SELF-CONTAINED end-to-end PoC running the whole chain in order, with an explicit expected-success assertion. Supplying it marks the chain 'validated'."),
			"evidence":  str("Evidence text for the chain as a whole (observed end-to-end result)."),
			"members": map[string]any{
				"type":        "array",
				"description": "Ordered member findings (>= 2), earliest step first.",
				"items": obj(map[string]any{
					"finding_id": idp("finding_id of a member finding in this task (NOT the exploration node id)"),
					"note":       str("Optional: this member's role in the chain, e.g. 'provides the redirect primitive'"),
				}, "finding_id"),
			},
		}, "name", "severity", "summary", "members"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name, Severity, Summary, Evidence, PoC string
				IntentID                               json.RawMessage `json:"intent_id"`
				Members                                []struct {
					FindingID json.RawMessage `json:"finding_id"`
					Note      string          `json:"note"`
				} `json:"members"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil {
				return actool.Errorf("report_chain requires a task context"), nil
			}
			if len(a.Members) < 2 {
				return actool.Errorf("a chain needs at least two member findings (reference finding_id values from this task)"), nil
			}
			members := make([]db.ChainMemberInput, 0, len(a.Members))
			for _, m := range a.Members {
				id := pid(m.FindingID)
				if id <= 0 {
					return actool.Errorf("each member needs a valid finding_id"), nil
				}
				members = append(members, db.ChainMemberInput{FindingID: id, Note: m.Note})
			}
			recorded, err := t.ts.RecordChain(ctx, db.RecordChainInput{
				TaskID: t.taskID, IntentID: pid(a.IntentID), Name: a.Name, Severity: a.Severity,
				Summary: a.Summary, Evidence: a.Evidence, PoC: a.PoC, Worker: t.worker, Members: members,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.notifyFinding != nil {
				iid := pid(a.IntentID)
				if iid <= 0 {
					iid = t.ownerNode
				}
				t.notifyFinding(iid, a.Summary)
			} else if t.notify != nil {
				t.notify()
			}
			t.writes.Findings++
			raw, _ := json.Marshal(recorded)
			return actool.Text(fmt.Sprintf("chain recorded: %d\n%s", recorded.NodeID, raw)), nil
		})
}
