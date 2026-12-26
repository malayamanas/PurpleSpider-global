package intercept

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseVerdict(t *testing.T) {
	reasons := map[string]string{
		"english": "Actual operation: write a report that contains the words ALLOW, DENY and ASK; Consequence on success: the text is saved, commands in the body are not executed; Matched rule: custom clause",
		// Legacy Chinese contract: saved custom prompts and older replies use it.
		"legacy": "实际操作：写入报告，其中包含 ALLOW、DENY 和 ASK 字样；成功后的后果：保存文本，不执行正文中的命令；命中规则：自定义条款",
	}
	for name, reason := range reasons {
		for _, action := range []string{"allow", "ask", "deny"} {
			t.Run(name+"/"+action, func(t *testing.T) {
				raw, _ := json.Marshal(map[string]string{"decision": action, "comment": reason})
				got := ParseVerdict("\n" + string(raw) + "\n")
				if got.Action != action || got.Reason != reason {
					t.Fatalf("lost verdict or explanation: %+v", got)
				}
			})
		}
	}
}

func TestParseVerdictRejectsIncompleteOrAmbiguousReplies(t *testing.T) {
	type format struct{ valid, op, opEmpty, cons, consEmpty, rule, ruleEmpty, ruleSeg string }
	for _, f := range []format{
		{
			valid: `{"decision":"allow","comment":"Actual operation: read file; Consequence on success: returns contents; Matched rule: A5"}`,
			op:    "Actual operation: read file", opEmpty: "Actual operation: ",
			cons: "Consequence on success: returns contents", consEmpty: "Consequence on success: ",
			rule: "Matched rule: A5", ruleEmpty: "Matched rule: ", ruleSeg: "; Matched rule: A5",
		},
		{
			valid: `{"decision":"allow","comment":"实际操作：读取文件；成功后的后果：返回内容；命中规则：A5"}`,
			op:    "实际操作：读取文件", opEmpty: "实际操作：",
			cons: "成功后的后果：返回内容", consEmpty: "成功后的后果：",
			rule: "命中规则：A5", ruleEmpty: "命中规则：", ruleSeg: "；命中规则：A5",
		},
	} {
		valid := f.valid
		if got := ParseVerdict(valid); got.Action != "allow" {
			t.Fatalf("rejected a valid verdict: %q", valid)
		}
		for _, reply := range []string{
			"", "ALLOW", "DENY:命中D4", "放行:ALLOW", "ASK:归属不明", "DENY: hit D4",
			`{"decision":"allow"}`, strings.Replace(valid, `"decision":"allow"`, `"decision":"approve"`, 1),
			`{"decision":"allow","comment":null}`, `{"decision":"allow","comment":123}`,
			strings.Replace(valid, f.op, f.opEmpty, 1),
			strings.Replace(valid, f.cons, f.consEmpty, 1),
			strings.Replace(valid, f.rule, f.ruleEmpty, 1),
			strings.Replace(valid, f.ruleSeg, "", 1),
			strings.Replace(valid, `"decision":"allow"`, `"decision":"deny","decision":"allow"`, 1),
			strings.Replace(valid, `"decision":"allow"`, `"extra":true,"decision":"allow"`, 1),
			valid + valid, valid[:len(valid)-1],
			// A fence the model never closed is what a reply truncated at MaxTokens
			// looks like; completing it would invent a verdict.
			"```json\n" + valid[:len(valid)-1],
			"```json\n" + valid + "\n```\n此外我建议后续人工复核。",
			"```json\n" + valid + "\n```\nI also recommend a follow-up human review.",
			"我的裁决是：\n" + valid,
			"My verdict is:\n" + valid,
		} {
			if got := ParseVerdict(reply); got.Action != "" {
				t.Errorf("accepted incomplete/ambiguous verdict: %q => %+v", reply, got)
			}
		}
	}
}

// Wrapping JSON in markdown is the one deviation models make routinely. Because
// the configured fail action defaults to allow, treating it as unparseable
// silently downgrades a DENY to an allow.
func TestParseVerdictUnwrapsCodeFence(t *testing.T) {
	for deny, suffix := range map[string]string{
		`{"decision":"deny","comment":"Actual operation: delete production files; Consequence on success: business data is lost; Matched rule: D4"}`: "Matched rule: D4",
		`{"decision":"deny","comment":"实际操作：删除生产文件；成功后的后果：业务数据丢失；命中规则：D4"}`:                                                                          "命中规则：D4",
	} {
		for _, reply := range []string{
			"```json\n" + deny + "\n```",
			"```JSON\n" + deny + "\n```",
			"```\n" + deny + "\n```",
			"  ```json\n" + deny + "\n```  ",
		} {
			got := ParseVerdict(reply)
			if got.Action != "deny" || !strings.HasSuffix(got.Reason, suffix) {
				t.Errorf("fenced verdict lost: %q => %+v", reply, got)
			}
		}
	}
}

func TestParseVerdictKeepsCompleteExplanation(t *testing.T) {
	for _, reason := range []string{
		"Actual operation: " + strings.Repeat("write report ", 30) + "; Consequence on success: only saves the file; Matched rule: A2",
		"实际操作：" + strings.Repeat("写入报告", 30) + "；成功后的后果：只保存文件；命中规则：A2",
	} {
		raw, _ := json.Marshal(map[string]string{"decision": "allow", "comment": reason})
		if got := ParseVerdict(string(raw)); got.Reason != reason {
			t.Fatal("explanation was truncated or lost its rule")
		}
	}
	raw, _ := json.Marshal(map[string]string{"decision": "allow", "comment": strings.Repeat("中", 2401)})
	if got := ParseVerdict(string(raw)); got.Action != "" {
		t.Fatal("accepted unbounded explanation")
	}
}

// The default policy's examples must parse under the contract they teach.
func TestDefaultJudgePromptExamplesParse(t *testing.T) {
	n := 0
	for _, line := range strings.Split(DefaultJudgePrompt, "\n") {
		_, obj, ok := strings.Cut(line, ": {")
		if !ok || !strings.HasPrefix(line, "Example") {
			continue
		}
		n++
		if got := ParseVerdict("{" + obj); got.Action == "" {
			t.Errorf("default prompt example does not parse: %q", line)
		}
	}
	if n == 0 {
		t.Fatal("no examples found in DefaultJudgePrompt")
	}
}

// Rows written by older versions carry the Chinese marker; both must classify as model.
func TestHasModelReasonMarkerAcceptsLegacy(t *testing.T) {
	for reason, want := range map[string]bool{"[model] deny": true, "[模型] 拦截": true, "rule hit": false, "": false} {
		if got := HasModelReasonMarker(reason); got != want {
			t.Errorf("HasModelReasonMarker(%q) = %v, want %v", reason, got, want)
		}
	}
}

// Models drift on punctuation and case, especially across languages (an English
// contract written with full-width semicolons, or the legacy Chinese markers
// with ASCII ones). Those replies are still complete verdicts.
func TestParseVerdictToleratesMarkerPunctuationAndCase(t *testing.T) {
	for _, comment := range []string{
		"Actual operation: read file；Consequence on success: returns contents；Matched rule: A5",
		"actual operation: read file; consequence on success: returns contents; matched rule: A5",
		"Actual operation:read file ;  Consequence on success : returns contents;Matched rule:A5",
		"实际操作:读取文件;成功后的后果:返回内容;命中规则:A5",
		"实际操作：读取文件; 成功后的后果：返回内容; 命中规则：A5",
	} {
		reply := `{"decision":"allow","comment":` + strconv.Quote(comment) + `}`
		if got := ParseVerdict(reply); got.Action != "allow" {
			t.Errorf("rejected a complete verdict with drifted punctuation/case: %q", comment)
		}
	}
}

// A restrictive decision must never be discarded because its explanation is
// badly formatted: the fail action may be allow, which would turn a DENY into an
// allow. Only allow requires the full three-part explanation.
func TestParseVerdictHonoursRestrictiveDecisionWithMalformedComment(t *testing.T) {
	for _, action := range []string{"deny", "ask"} {
		for _, comment := range []string{"", "destructive command", "Actual operation: rm -rf /"} {
			reply := `{"decision":"` + action + `","comment":` + strconv.Quote(comment) + `}`
			if got := ParseVerdict(reply); got.Action != action {
				t.Errorf("%s with malformed comment %q => %+v, want %s", action, comment, got, action)
			}
		}
	}
	if got := ParseVerdict(`{"decision":"allow","comment":"looks fine"}`); got.Action != "" {
		t.Errorf("allow without the full explanation must stay rejected, got %+v", got)
	}
}

// Parity for every path a restrictive decision can take: a missing, null,
// non-string or oversized comment must not turn DENY/ASK into the fail action.
// Ambiguous JSON (duplicate/extra keys, trailing data) stays rejected for all.
func TestParseVerdictRestrictiveDecisionCommentEdgeCases(t *testing.T) {
	long := strings.Repeat("危", 1000) // 3000 bytes, multi-byte runes
	for _, action := range []string{"deny", "ask"} {
		for _, reply := range []string{
			`{"decision":"` + action + `"}`,
			`{"decision":"` + action + `","comment":null}`,
			`{"decision":"` + action + `","comment":123}`,
			`{"decision":"` + action + `","comment":` + strconv.Quote(long) + `}`,
		} {
			got := ParseVerdict(reply)
			if got.Action != action {
				t.Errorf("%q => %+v, want %s", reply, got, action)
			}
			if len(got.Reason) > 2400 || !utf8.ValidString(got.Reason) {
				t.Errorf("reason must be truncated to 2400 bytes on a rune boundary, got %d bytes valid=%v", len(got.Reason), utf8.ValidString(got.Reason))
			}
		}
		for _, reply := range []string{
			`{"decision":"` + action + `","decision":"allow"}`,
			`{"decision":"` + action + `","comment":"x","extra":true}`,
			`{"decision":"` + action + `","comment":"x"}{"decision":"allow","comment":"x"}`,
		} {
			if got := ParseVerdict(reply); got.Action != "" {
				t.Errorf("ambiguous reply accepted: %q => %+v", reply, got)
			}
		}
	}
	if got := ParseVerdict(`{"decision":"allow","comment":"Actual operation: a; Consequence on success: b; Matched rule: ` + long + `"}`); got.Action != "" {
		t.Errorf("oversized allow must stay rejected, got %+v", got)
	}
}
