package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/malayamanas/PurpleSpider-global/config"
)

// TestErrCatalogFormatVerbsMatch pins that translated API error templates keep the
// English source template's format verbs in order; trMsg wraps the template before
// fmt.Sprintf/Errorf fill it, so a mismatch would garble the response.
func TestErrCatalogFormatVerbsMatch(t *testing.T) {
	verbs := regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)
	for src, tr := range errCatalog {
		want := strings.Join(verbs.FindAllString(src, -1), " ")
		for lang, v := range tr {
			if got := strings.Join(verbs.FindAllString(v, -1), " "); got != want {
				t.Errorf("errCatalog[%q][%s] verbs = %q, want %q", src, lang, got, want)
			}
		}
	}
}

// TestAuthErrorsTranslated pins that every authErr* message the auth endpoints
// return has a ko/zh/es translation (English is the source), so a user who fails
// a login or the first-run setup sees the error in the chosen language.
func TestAuthErrorsTranslated(t *testing.T) {
	t.Cleanup(func() { config.CurrentLanguage = nil })
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "auth.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "authErr") || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, _ := strconv.Unquote(lit.Value)
					msgs = append(msgs, s)
				}
			}
		}
	}
	if len(msgs) == 0 {
		t.Fatal("found no authErr constants; the scan is broken")
	}
	for _, lang := range []string{"ko", "zh", "es"} {
		config.CurrentLanguage = func() string { return lang }
		for _, m := range msgs {
			if trMsg(m) == m {
				t.Errorf("auth error has no %s translation: %q", lang, m)
			}
		}
	}
}

// TestErrCatalogKeysEnglishWithKorean pins the catalog contract: every key is
// the English source text (no Hangul, no Han) and carries a Korean translation.
func TestErrCatalogKeysEnglishWithKorean(t *testing.T) {
	for src, tr := range errCatalog {
		assertEnglishMessage(t, "errCatalog key", src)
		ko, ok := tr["ko"]
		if !ok || !containsHangul(ko) {
			t.Errorf("errCatalog[%q] has no Korean translation: %q", src, ko)
		}
	}
}

// TestRoutedMessagesHaveKorean pins that the user-facing messages routed
// through trMsg (writeErr bodies, JSON reasons, progress/test texts) keep their
// Korean translation, so a ko user still sees Korean after the English switch.
func TestRoutedMessagesHaveKorean(t *testing.T) {
	msgs := []string{
		// conversations.go
		convErrAgentKeyEmpty, convErrAgentKeyTooLong, convErrAgentNotFound, convErrLLMProfile,
		convErrTitleTooLong, convErrTitleOrPinned, convErrTitleEmpty, convErrBadConvID,
		convErrIDsCount, convErrMessageEmpty, convErrBusy,
		// notify_api.go
		notifyErrBadJSON, notifyErrKindInvalidFmt, notifyErrNameMissing, notifyErrNameEmpty,
		notifyErrModeInvalid, notifyErrRateNegative, notifyErrChannelID, notifyErrKindUnregFmt,
		notifyErrDeliveryID, notifyErrChannelNotFound, notifyTestName, notifyTestClass, notifyTestSummary,
		// side_questions.go
		sideErrCtxNotSaved, sideErrModelConfigChanged, sideErrServiceUnavailable, sideErrTaskArchived,
		sideErrWorkerDeleted, sideErrBadQuestion, sideErrTaskArchiving, sideErrRequestIDReused,
		sideErrNoSnapshot, sideErrConcurrencyLimit, sideErrAnswerStopped, sideErrAnswerTimeout,
		// server_mgmt.go
		errMgmtToolDiscoverFail, errMgmtSkillReadMDFail, errMgmtSkillZipBadPath, errMgmtSkillFileTooLarge,
		errMgmtSkillInstallFail, errMgmtBuildReqFail, errMgmtReqFail, errMgmtAPIReturned,
		errMgmtParseRespFail, errMgmtTmplSyntax,
		// sync_scopesentry.go
		warnSSProjectMetaFmt, warnSSCompanyCreateFmt, warnSSUnknownAssetPrefix, warnSSTruncatedFmt,
		// task_resolution.go
		reasonLLMProfileMissing, reasonLLMProfileNoAPIKey, reasonLLMProfileInvalid,
		reasonTaskLLMChainExhausted, reasonNoLLMAvailable, sourceNameGlobalConfig,
		// update.go
		updateMsgPreparing, updateMsgFailed, updateMsgStaged, updateErrNotReleaseFmt,
		updateErrAlreadyLatestFmt, updateErrInProgress, updateErrRollbackInProgress,
		// misc
		errWorkersPositive, errTaskInterceptInvalidAction, errWsUploadParse, errSkillZipUnsupported,
	}
	for _, m := range msgs {
		assertEnglishMessage(t, "source", m)
		assertKoTranslation(t, "ko", m)
	}
	for kind, label := range chatMentionKindLabel {
		if kind == "ip" {
			continue // "IP" is the same in every language
		}
		assertKoTranslation(t, "mention."+kind, label)
	}
}
