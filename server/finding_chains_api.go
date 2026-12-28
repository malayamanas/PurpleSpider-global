package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// P5 vulnerability chaining — operator builder endpoints + DTO mappers.

func chainMemberDTOs(members []db.ChainMember) []ChainMemberDTO {
	out := make([]ChainMemberDTO, 0, len(members))
	for _, m := range members {
		out = append(out, ChainMemberDTO{
			FindingID: strconv.FormatInt(m.FindingID, 10), Position: m.Position, Note: m.Note,
			Name: m.Name, VulnClass: m.VulnClass, Severity: m.Severity, Validation: m.Validation,
		})
	}
	return out
}

func chainRefDTOs(refs []db.ChainRef) []ChainRefDTO {
	out := make([]ChainRefDTO, 0, len(refs))
	for _, r := range refs {
		out = append(out, ChainRefDTO{FindingID: strconv.FormatInt(r.ChainFindingID, 10), Name: r.Name, Severity: r.Severity})
	}
	return out
}

// chainMemberReq is one member in a create/update chain request. finding_id accepts
// a JSON string or number (the frontend carries finding ids as strings).
type chainMemberReq struct {
	FindingID json.RawMessage `json:"finding_id"`
	Note      string          `json:"note"`
}

func parseChainMembers(raw []chainMemberReq) ([]db.ChainMemberInput, bool) {
	out := make([]db.ChainMemberInput, 0, len(raw))
	for _, m := range raw {
		s := strings.Trim(strings.TrimSpace(string(m.FindingID)), `"`)
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil || id <= 0 {
			return nil, false
		}
		out = append(out, db.ChainMemberInput{FindingID: id, Note: m.Note})
	}
	return out, true
}

// createChain builds a chain finding from already-recorded findings (operator
// builder). POST /api/exploration/findings/chain.
func (s *Server) createChain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string           `json:"name"`
		Severity string           `json:"severity"`
		Summary  string           `json:"summary"`
		PoC      string           `json:"poc"`
		Members  []chainMemberReq `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad request body")
		return
	}
	req.Severity = strings.TrimSpace(req.Severity)
	if !db.ValidSeverity(req.Severity) {
		writeErr(w, 400, "severity must be one of critical|high|medium|low")
		return
	}
	members, ok := parseChainMembers(req.Members)
	if !ok {
		writeErr(w, 400, "each member needs a valid finding_id")
		return
	}
	if len(members) < 2 {
		writeErr(w, 400, "a chain needs at least two member findings")
		return
	}
	rec, err := s.m.pg.CreateOperatorChain(r.Context(), strings.TrimSpace(req.Name), req.Severity, req.Summary, req.PoC, members)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.returnChainFinding(w, rec.FindingID)
}

// setChainMembers replaces a chain's members (builder edit). PUT
// /api/exploration/findings/{id}/chain-members.
func (s *Server) setChainMembers(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Members []chainMemberReq `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad request body")
		return
	}
	members, ok := parseChainMembers(req.Members)
	if !ok {
		writeErr(w, 400, "each member needs a valid finding_id")
		return
	}
	if err := s.m.pg.SetChainMembers(r.Context(), id, members); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.returnChainFinding(w, id)
}

// returnChainFinding writes the chain finding DTO (with its members) as the response.
func (s *Server) returnChainFinding(w http.ResponseWriter, id int64) {
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	if members, err := s.m.pg.ListChainMembers(id); err == nil {
		dto.ChainMembers = chainMemberDTOs(members)
	}
	writeJSON(w, 200, dto)
}
