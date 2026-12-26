package agent

import (
	"strings"
	"testing"
	"unicode"
)

// Wrap-up / settlement prompts are English.
//
// These constants are injected by the settlement phase when a run or task hits its
// step/time budget and directly drive the final summary shown to the user. So they
// must (1) be English source text (no Hangul, no Han), (2) keep the tool names and the
// "one sentence of plain text" instruction, and (3) name no output language: the
// display language comes from the langDirective tail that withWrapupLang appends.
//
// The DB seed leaves wrapup_prompt / task_timeout_wrapup_prompt empty, and empty
// falls back to these constants, so they are the only source of wrap-up text.
func TestWrapupPromptsEnglish(t *testing.T) {
	all := map[string]string{
		"settleWrapUpPrompt":        settleWrapUpPrompt,
		"plannerWrapUpDefault":      plannerWrapUpDefault,
		"mainAgentWrapUpDefault":    mainAgentWrapUpDefault,
		"genericWrapUpDefault":      genericWrapUpDefault,
		"workerTaskTimeoutDefault":  workerTaskTimeoutDefault,
		"plannerTaskTimeoutDefault": plannerTaskTimeoutDefault,
	}

	hasScript := func(s string, table *unicode.RangeTable) bool {
		for _, r := range s {
			if unicode.Is(table, r) {
				return true
			}
		}
		return false
	}

	for name, p := range all {
		if strings.TrimSpace(p) == "" {
			t.Errorf("%s: empty wrap-up prompt", name)
		}
		if hasScript(p, unicode.Hangul) {
			t.Errorf("%s: Hangul left in English source text: %q", name, p)
		}
		if hasScript(p, unicode.Han) {
			t.Errorf("%s: CJK Han left in English source text: %q", name, p)
		}
		// The output language is set by the appended directive, never hard-coded.
		for _, lang := range []string{"Korean", "Chinese", "in English"} {
			if strings.Contains(p, lang) {
				t.Errorf("%s: hard-codes an output language (%q); leave it to langDirective", name, lang)
			}
		}
	}

	// Tool names are identifiers and must be kept verbatim.
	// The worker prompts (per-run and task-timeout) record conclusions with record_fact,
	// vulnerabilities with report_finding, and end with a one-sentence plain-text summary.
	mustContain := func(name, p string, subs ...string) {
		for _, s := range subs {
			if !strings.Contains(p, s) {
				t.Errorf("%s: instruction %q must be preserved but is missing", name, s)
			}
		}
	}
	mustContain("settleWrapUpPrompt", settleWrapUpPrompt,
		"insert_assets", "record_fact", "report_finding", "one sentence", "plain text")
	mustContain("workerTaskTimeoutDefault", workerTaskTimeoutDefault,
		"insert_assets", "record_fact", "report_finding", "one sentence", "plain text")
	mustContain("genericWrapUpDefault", genericWrapUpDefault, "one sentence", "plain text")
	mustContain("mainAgentWrapUpDefault", mainAgentWrapUpDefault, "one sentence", "plain text")
	// The planner outputs no summary sentence (it judges and ends) and keeps the intent/goal/todo tools.
	mustContain("plannerWrapUpDefault", plannerWrapUpDefault, "add_intent", "prove_goal", "TodoWrite")
	mustContain("plannerTaskTimeoutDefault", plannerTaskTimeoutDefault, "prove_goal")
}

// withWrapupLang must append the output-language directive for every supported
// language (ko included), because the English wrap-up bodies name no language.
func TestWithWrapupLangAppendsDirectiveForEveryLanguage(t *testing.T) {
	prev := OutputLanguage
	t.Cleanup(func() { OutputLanguage = prev })
	for _, lang := range SupportedOutputLangs {
		lang := lang
		OutputLanguage = func() string { return lang }
		got := withWrapupLang(genericWrapUpDefault)
		want := genericWrapUpDefault + langDirective(lang)
		if got != want {
			t.Errorf("%s: withWrapupLang did not append the %s directive", lang, lang)
		}
		if !strings.Contains(got, langPhrase[lang]) {
			t.Errorf("%s: directive does not name %q", lang, langPhrase[lang])
		}
	}
	if got := withWrapupLang("  "); got != "  " {
		t.Errorf("blank prompt must stay as-is, got %q", got)
	}
}

// per-run 과 task-timeout 은 의미가 달라야 한다(특히 planner): per-run 은 "이번 라운드만
// 끝난다"이고 task-timeout 은 "작업 전체가 끝난다"이다. 상수 매핑이 바뀌어 섞이면 안 된다.
func TestWrapupDefaultsRouting(t *testing.T) {
	if WrapupDefault("worker") != settleWrapUpPrompt {
		t.Error("worker per-run default is not settleWrapUpPrompt")
	}
	if WrapupDefault("planner") != plannerWrapUpDefault {
		t.Error("planner per-run default is not plannerWrapUpDefault")
	}
	if WrapupDefault("mainagent") != mainAgentWrapUpDefault {
		t.Error("mainagent per-run default is not mainAgentWrapUpDefault")
	}
	// 미등록 키(커스텀 에이전트)는 generic 으로 떨어진다.
	if WrapupDefault("unknown-agent") != genericWrapUpDefault {
		t.Error("unregistered key does not fall back to genericWrapUpDefault")
	}
	// task-timeout 은 worker/planner 에만 있고, 그 외는 빈 문자열(호출부가 per-run 으로 회귀).
	if TaskTimeoutWrapupDefault("worker") != workerTaskTimeoutDefault {
		t.Error("worker task-timeout default is not workerTaskTimeoutDefault")
	}
	if TaskTimeoutWrapupDefault("planner") != plannerTaskTimeoutDefault {
		t.Error("planner task-timeout default is not plannerTaskTimeoutDefault")
	}
	if TaskTimeoutWrapupDefault("mainagent") != "" {
		t.Error("mainagent must have no task-timeout prompt (empty string)")
	}
	// per-run 과 task-timeout 문구가 동일하면 의미 구분이 사라진 것이다.
	if workerTaskTimeoutDefault == settleWrapUpPrompt {
		t.Error("worker per-run and task-timeout prompts are identical")
	}
	if plannerTaskTimeoutDefault == plannerWrapUpDefault {
		t.Error("planner per-run and task-timeout prompts are identical")
	}
}
