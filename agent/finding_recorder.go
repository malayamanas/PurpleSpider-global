package agent

import (
	"context"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**Vulnerability traffic evidence (optional)**: when calling report_finding to report a vulnerability, if there are HTTP requests/responses you have reviewed and confirmed to support the vulnerability conclusion, you may bind their real IDs via traffic_refs in reproduction order; domain and time are only for screening candidates, do not presume an association from them. For TCP and other non-HTTP vulnerabilities, when nothing was captured, or when there is no exact match, omit it or pass []; keep command output, logs and other verifiable evidence in evidence, and preferably explain why nothing was bound. Do not guess IDs, and do not repeat probes just to obtain packets."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
