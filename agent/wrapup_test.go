package agent

import (
	"strings"
	"testing"
	"unicode"
)

// Wrap-up / settlement prompts are injected when a run or task hits its step or
// time budget and directly drive the final summary the user sees. They are
// English operating instructions with no fixed output language: withWrapupLang
// appends the output-language directive. They MUST keep the tool names and the
// "one sentence of plain text" instruction.
//
// The DB seed leaves wrapup_prompt / task_timeout_wrapup_prompt empty, so these
// constants are the only source of the wrap-up text (also used as the agent
// editor's placeholder).
func TestWrapupPromptsAreEnglish(t *testing.T) {
	all := map[string]string{
		"settleWrapUpPrompt":        settleWrapUpPrompt,
		"plannerWrapUpDefault":      plannerWrapUpDefault,
		"mainAgentWrapUpDefault":    mainAgentWrapUpDefault,
		"genericWrapUpDefault":      genericWrapUpDefault,
		"workerTaskTimeoutDefault":  workerTaskTimeoutDefault,
		"plannerTaskTimeoutDefault": plannerTaskTimeoutDefault,
	}
	for name, p := range all {
		for _, r := range p {
			if unicode.Is(unicode.Hangul, r) || unicode.Is(unicode.Han, r) {
				t.Errorf("%s: non-English text left: %q", name, p)
				break
			}
		}
		// The language comes from withWrapupLang, never from the prose itself.
		for _, lang := range []string{"Korean", "Chinese", "English"} {
			if strings.Contains(p, lang) {
				t.Errorf("%s: must not hard-code an output language (%s)", name, lang)
			}
		}
	}
	mustContain := func(name, p string, subs ...string) {
		for _, s := range subs {
			if !strings.Contains(p, s) {
				t.Errorf("%s: instruction %q must be preserved", name, s)
			}
		}
	}
	mustContain("settleWrapUpPrompt", settleWrapUpPrompt,
		"insert_assets", "record_fact", "report_finding", "one sentence", "plain text")
	mustContain("workerTaskTimeoutDefault", workerTaskTimeoutDefault,
		"insert_assets", "record_fact", "report_finding", "one sentence", "plain text")
	mustContain("genericWrapUpDefault", genericWrapUpDefault, "one sentence", "plain text")
	mustContain("mainAgentWrapUpDefault", mainAgentWrapUpDefault, "one sentence", "plain text")
	// The planner emits no summary sentence; it keeps the intent/goal/todo tools.
	mustContain("plannerWrapUpDefault", plannerWrapUpDefault, "add_intent", "prove_goal", "TodoWrite")
	mustContain("plannerTaskTimeoutDefault", plannerTaskTimeoutDefault, "prove_goal")
}

// The prose names no language, so the output-language directive must be
// appended for every language, Korean included.
func TestWithWrapupLangAppendsDirectiveForEveryLanguage(t *testing.T) {
	orig := OutputLanguage
	defer func() { OutputLanguage = orig }()
	for _, lang := range []string{"ko", "en", "zh", "es", "ja"} {
		OutputLanguage = func() string { return lang }
		got := withWrapupLang(genericWrapUpDefault)
		if got == genericWrapUpDefault || !strings.HasSuffix(got, langDirective(lang)) {
			t.Errorf("lang %s: directive not appended", lang)
		}
	}
	if withWrapupLang("  ") != "  " {
		t.Error("an empty prompt must stay empty")
	}
}

// per-run 과 task-timeout 은 의미가 달라야 한다(특히 planner): per-run 은 "이번 라운드만
// 끝난다"이고 task-timeout 은 "작업 전체가 끝난다"이다. 상수 매핑이 바뀌어 섞이면 안 된다.
func TestWrapupDefaultsRouting(t *testing.T) {
	if WrapupDefault("worker") != settleWrapUpPrompt {
		t.Error("worker per-run 기본값이 settleWrapUpPrompt 가 아니다")
	}
	if WrapupDefault("planner") != plannerWrapUpDefault {
		t.Error("planner per-run 기본값이 plannerWrapUpDefault 가 아니다")
	}
	if WrapupDefault("mainagent") != mainAgentWrapUpDefault {
		t.Error("mainagent per-run 기본값이 mainAgentWrapUpDefault 가 아니다")
	}
	// 미등록 키(커스텀 에이전트)는 generic 으로 떨어진다.
	if WrapupDefault("unknown-agent") != genericWrapUpDefault {
		t.Error("미등록 키가 genericWrapUpDefault 로 떨어지지 않는다")
	}
	// task-timeout 은 worker/planner 에만 있고, 그 외는 빈 문자열(호출부가 per-run 으로 회귀).
	if TaskTimeoutWrapupDefault("worker") != workerTaskTimeoutDefault {
		t.Error("worker task-timeout 기본값이 workerTaskTimeoutDefault 가 아니다")
	}
	if TaskTimeoutWrapupDefault("planner") != plannerTaskTimeoutDefault {
		t.Error("planner task-timeout 기본값이 plannerTaskTimeoutDefault 가 아니다")
	}
	if TaskTimeoutWrapupDefault("mainagent") != "" {
		t.Error("mainagent 은 task-timeout 문구가 없어야 한다(빈 문자열)")
	}
	// per-run 과 task-timeout 문구가 동일하면 의미 구분이 사라진 것이다.
	if workerTaskTimeoutDefault == settleWrapUpPrompt {
		t.Error("worker 의 per-run 과 task-timeout 문구가 동일하다")
	}
	if plannerTaskTimeoutDefault == plannerWrapUpDefault {
		t.Error("planner 의 per-run 과 task-timeout 문구가 동일하다")
	}
}
