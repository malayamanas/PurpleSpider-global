package db

import "testing"

// TestManualTaskScopeSummaryEnglish pins the manual task-scope provenance label.
// It is stored on task_asset_links.source_summary (AddTaskScope / SetTaskAssetSource)
// and rendered verbatim on the task detail sessions/assets tabs, so it must be
// English source text like the other provenance labels. The existing
// task_assets_test.go already asserts the stored value equals this constant via the
// symbol, so pinning the constant here protects the user-facing text too.
func TestManualTaskScopeSummaryEnglish(t *testing.T) {
	assertEnglishSource(t, "manualTaskScopeSummary", manualTaskScopeSummary)
}
