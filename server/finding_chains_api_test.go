package server

import (
	"encoding/json"
	"testing"
)

func TestParseChainMembers(t *testing.T) {
	// accepts string and numeric finding ids
	raw := []chainMemberReq{
		{FindingID: json.RawMessage(`"12"`), Note: "a"},
		{FindingID: json.RawMessage(`34`), Note: "b"},
	}
	got, ok := parseChainMembers(raw)
	if !ok || len(got) != 2 || got[0].FindingID != 12 || got[1].FindingID != 34 {
		t.Fatalf("parse = %+v ok=%v", got, ok)
	}
	if got[0].Note != "a" {
		t.Errorf("note lost: %+v", got[0])
	}
	// rejects non-numeric / non-positive ids
	for _, bad := range []json.RawMessage{json.RawMessage(`"x"`), json.RawMessage(`0`), json.RawMessage(`"-3"`), json.RawMessage(`""`)} {
		if _, ok := parseChainMembers([]chainMemberReq{{FindingID: bad}}); ok {
			t.Errorf("finding_id %s should be rejected", bad)
		}
	}
}
