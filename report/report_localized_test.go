package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// containsCJK reports the first Hangul or Han character in s, if any. The report
// skeleton has no translation layer and is English for every language, so with
// ASCII sample data the whole rendered output must be free of both.
func containsCJK(s string) (rune, bool) {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hangul, r) {
			return r, true
		}
	}
	return 0, false
}

func sampleFindingNode(t *testing.T, name, summary string) *db.Node {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"vulnclass": "SQL Injection",
		"name":      name,
		"severity":  "high",
		"summary":   summary,
		"evidence":  map[string]string{"poc": "' OR '1'='1"},
	})
	if err != nil {
		t.Fatalf("failed to marshal payload: %v", err)
	}
	return &db.Node{ID: 1, Kind: "finding", Payload: payload}
}

func sampleDBFinding() *db.DBFinding {
	return &db.DBFinding{
		ID:              123,
		VulnClass:       "SQL Injection",
		Name:            "Login form SQL injection",
		Severity:        "high",
		Summary:         "Error-based SQL injection confirmed in the login parameter.",
		Evidence:        "' OR '1'='1",
		Status:          "confirmed",
		Report:          "Detailed analysis body.",
		CreatedAt:       time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		EvidenceVersion: 2,
		TaskDescription: "Demo target penetration test",
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   9,
				Role: "request",
				Note: "Injection payload sent here",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://sandbox.local/login",
					Status: 200,
				},
			},
		},
	}
}

// TestReportMarkdownEnglish checks that the exploration-graph report
// (report.Markdown) skeleton is English with no Hangul or Han characters.
func TestReportMarkdownEnglish(t *testing.T) {
	out := Markdown(Input{
		Title:       "Demo task",
		Goal:        "Full sandbox sweep",
		GeneratedAt: time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		AssetCounts: map[string]int{"host": 2, "url": 5},
		Findings:    []*db.Node{sampleFindingNode(t, "Login form SQL injection", "Error-based SQL injection.")},
	})
	if r, ok := containsCJK(out); ok {
		t.Fatalf("report skeleton still contains CJK character %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Penetration Test Report: Demo task",
		"- **Task goal**: Full sandbox sweep",
		"- **Generated at**: 2026-10-04 02:30:00",
		"## Summary",
		"- Confirmed findings: **1**",
		"- Assets: host 2, url 5",
		"## Findings",
		"### 1. [HIGH] Login form SQL injection",
		"**PoC / Evidence:**",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report skeleton is missing %q:\n%s", want, out)
		}
	}
}

// TestReportMarkdownEmptyEnglish checks the placeholders used when the task has
// no title/goal and no findings.
func TestReportMarkdownEmptyEnglish(t *testing.T) {
	out := Markdown(Input{GeneratedAt: time.Now()})
	if r, ok := containsCJK(out); ok {
		t.Fatalf("empty report still contains CJK character %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Penetration Test Report: Untitled task",
		"- **Task goal**: (not specified)",
		"_No findings were confirmed in this run._",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("empty report is missing %q:\n%s", want, out)
		}
	}
}

// TestReportMarkdownUnclassifiedFallback checks the title fallback for a finding
// with neither name nor vulnclass.
func TestReportMarkdownUnclassifiedFallback(t *testing.T) {
	node := &db.Node{ID: 2, Kind: "finding", Payload: []byte(`{"severity":"low"}`)}
	out := Markdown(Input{Title: "t", GeneratedAt: time.Now(), Findings: []*db.Node{node}})
	if !strings.Contains(out, "### 1. [LOW] Unclassified") {
		t.Errorf("missing Unclassified fallback title:\n%s", out)
	}
	f := &db.DBFinding{ID: 7, Severity: "low"}
	if got := FindingFilename(f); got != "low_Unclassified__7.md" {
		t.Errorf("FindingFilename fallback = %q, want %q", got, "low_Unclassified__7.md")
	}
}

// TestReportPreservesKoreanUserData checks that Korean user/target data is passed
// through untouched (the skeleton is English, the data is not translated), and
// that FindingFilename keeps Hangul letters.
func TestReportPreservesKoreanUserData(t *testing.T) {
	out := Markdown(Input{
		Title:       "데모 작업",
		GeneratedAt: time.Now(),
		Findings:    []*db.Node{sampleFindingNode(t, "로그인 폼 SQL 주입", "오류 기반 SQL 주입")},
	})
	for _, want := range []string{
		"# Penetration Test Report: 데모 작업",
		"### 1. [HIGH] 로그인 폼 SQL 주입",
		"오류 기반 SQL 주입",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q:\n%s", want, out)
		}
	}
	f := &db.DBFinding{ID: 5, Severity: "high", Name: "로그인 폼 SQL 주입"}
	if got, want := FindingFilename(f), "high_로그인_폼_SQL_주입__5.md"; got != want {
		t.Errorf("FindingFilename = %q, want %q", got, want)
	}
}

// TestFindingsMarkdownEnglish checks the multi-finding summary and single-finding
// Markdown exports: English skeleton and severity labels, no Hangul or Han.
func TestFindingsMarkdownEnglish(t *testing.T) {
	f := sampleDBFinding()
	out := FindingsMarkdown([]*db.DBFinding{f}, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsCJK(out); ok {
		t.Fatalf("findings summary report still contains CJK character %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Vulnerability Summary Report",
		"- **Generated at**: 2026-10-04 02:30:00",
		"- **Total findings**: 1",
		"## Summary",
		"| Severity | Count |",
		"| Critical | 0 |", "| High | 1 |", "| Medium | 0 |", "| Low | 0 |",
		"## Finding Details",
		"### 1. [HIGH] Login form SQL injection",
		"- **Type**: SQL Injection",
		"- **Status**: confirmed",
		"- **Task**: Demo target penetration test",
		"- **Found at**: 2026-10-04 02:30:00",
		"**Evidence:**",
		"**Detailed report:**",
		"## Related Traffic Evidence",
		"Evidence version: 2, bindings: 1.",
		"The evidence has changed; the detailed report needs to be updated.",
		"1. **Evidence #9 - request**: `POST https://sandbox.local/login`, status code 200",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("findings summary report is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "request.http") {
		t.Errorf("summary report must not link per-finding attachments:\n%s", out)
	}

	single := SingleFindingMarkdown(f, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsCJK(single); ok {
		t.Fatalf("single-finding report still contains CJK character %q:\n%s", string(r), single)
	}
	for _, want := range []string{
		"# [HIGH] Login form SQL injection",
		"- **Severity**: high",
		"- **Generated at**: 2026-10-04 02:30:00",
		"## Overview",
		"## Evidence",
		"## Detailed Report",
		"## Related Traffic Evidence",
		"[Request](evidence/123/9/request.http)",
		"[Response](evidence/123/9/response.http)",
	} {
		if !strings.Contains(single, want) {
			t.Errorf("single-finding report is missing %q:\n%s", want, single)
		}
	}
}

// TestFindingsMarkdownEmptyEnglish checks the no-match placeholder.
func TestFindingsMarkdownEmptyEnglish(t *testing.T) {
	out := FindingsMarkdown(nil, time.Now())
	if r, ok := containsCJK(out); ok {
		t.Fatalf("empty findings report still contains CJK character %q:\n%s", string(r), out)
	}
	if !strings.Contains(out, "_No matching findings._") {
		t.Errorf("empty findings report is missing the placeholder:\n%s", out)
	}
}

// TestFindingsCSVEnglish checks the CSV export header (after the BOM) is English.
// Data values are written as-is.
func TestFindingsCSVEnglish(t *testing.T) {
	raw := FindingsCSV([]*db.DBFinding{sampleDBFinding()})
	if !strings.HasPrefix(string(raw), "\xEF\xBB\xBF") {
		t.Fatalf("CSV export lost its UTF-8 BOM")
	}
	out := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	header := strings.TrimRight(strings.SplitN(out, "\n", 2)[0], "\r")
	if r, ok := containsCJK(header); ok {
		t.Fatalf("CSV header still contains CJK character %q: %s", string(r), header)
	}
	want := "ID,Name,Type,Severity,Status,Task,Found at,Overview,Traffic evidence count,Traffic evidence IDs"
	if header != want {
		t.Errorf("CSV header = %q, want %q", header, want)
	}
}
