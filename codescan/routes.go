package codescan

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
)

// maxRoutes caps route extraction output.
const maxRoutes = 1000

// Route is one HTTP route discovered by static heuristics. Method is uppercase, or
// empty when the framework construct does not name one. Extraction is best-effort
// and framework-aware but not a parser: it finds the common registration forms and
// may miss dynamically built or unusual routes.
type Route struct {
	Method    string `json:"method,omitempty"`
	Path      string `json:"path"`
	Framework string `json:"framework"`
	File      string `json:"file"`
	Line      int    `json:"line"`
}

// routeRule is one regex heuristic. On a match, pathGroup gives the path submatch;
// the method is fixedVerb if set, else the uppercased verbGroup submatch, else "".
// When go122 is set the path submatch may itself be "METHOD /path" (Go 1.22 mux).
type routeRule struct {
	framework string
	re        *regexp.Regexp
	verbGroup int
	pathGroup int
	fixedVerb string
	go122     bool
}

// rulesByExt maps a file extension (lowercase, with dot) to the heuristics to run.
var rulesByExt = func() map[string][]routeRule {
	goChi := regexp.MustCompile(`\.(Get|Post|Put|Patch|Delete|Head|Options|Connect|Trace)\(\s*"([^"]+)"`)
	goHTTP := regexp.MustCompile(`(?:mux|http|r|router|m)\.HandleFunc\(\s*"([^"]+)"`)
	express := regexp.MustCompile(`\b(?:app|router|r|api)\.(get|post|put|patch|delete|options|head|all)\(\s*['"` + "`" + `]([^'"` + "`" + `]+)`)
	flaskRoute := regexp.MustCompile(`@\w+\.route\(\s*['"]([^'"]+)['"]`)
	flaskVerb := regexp.MustCompile(`@\w+\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]`)
	django := regexp.MustCompile(`\b(?:path|re_path|url)\(\s*(?:r?['"])([^'"]*)['"]`)
	spring := regexp.MustCompile(`@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?\{?\s*"([^"]+)"`)
	rails := regexp.MustCompile(`\b(get|post|put|patch|delete)\s+['"]([^'"]+)['"]`)

	py := []routeRule{
		{framework: "flask/fastapi", re: flaskVerb, verbGroup: 1, pathGroup: 2},
		{framework: "flask", re: flaskRoute, pathGroup: 1},
		{framework: "django", re: django, pathGroup: 1},
	}
	js := []routeRule{{framework: "express", re: express, verbGroup: 1, pathGroup: 2}}
	return map[string][]routeRule{
		".go":   {{framework: "go-http", re: goHTTP, pathGroup: 1, go122: true}, {framework: "go-router", re: goChi, verbGroup: 1, pathGroup: 2}},
		".py":   py,
		".js":   js,
		".ts":   js,
		".mjs":  js,
		".jsx":  js,
		".tsx":  js,
		".java": {{framework: "spring", re: spring, verbGroup: 1, pathGroup: 2}},
		".rb":   {{framework: "rails", re: rails, verbGroup: 1, pathGroup: 2}},
	}
}()

var go122Prefix = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(\S.*)$`)

// Routes walks the repo (honouring ignore rules, pruning .git, skipping binary and
// oversize files) and returns routes discovered by per-framework heuristics, capped
// at maxRoutes.
func (r *Repo) Routes() ([]Route, error) {
	var (
		out      []Route
		walked   int
		stopWalk = errStop
	)
	err := filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		walked++
		if walked > maxWalkFiles || len(out) >= maxRoutes {
			return stopWalk
		}
		rel := r.relOf(p)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || r.ignore.Match(rel, true) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // skip symlinks/devices; never follow out of tree
			return nil
		}
		rules := rulesByExt[strings.ToLower(filepath.Ext(p))]
		if len(rules) == 0 || r.ignore.Match(rel, false) {
			return nil
		}
		lines, ok := r.readLinesLimited(p)
		if !ok {
			return nil
		}
		for i, ln := range lines {
			for _, rule := range rules {
				m := rule.re.FindStringSubmatch(ln)
				if m == nil || rule.pathGroup >= len(m) {
					continue
				}
				path := m[rule.pathGroup]
				method := rule.fixedVerb
				if rule.verbGroup > 0 && rule.verbGroup < len(m) {
					method = strings.ToUpper(m[rule.verbGroup])
				}
				if rule.go122 {
					if pm := go122Prefix.FindStringSubmatch(path); pm != nil {
						method, path = pm[1], pm[2]
					}
				}
				if strings.TrimSpace(path) == "" {
					continue
				}
				out = append(out, Route{
					Method:    normMethod(method),
					Path:      path,
					Framework: rule.framework,
					File:      rel,
					Line:      i + 1,
				})
				if len(out) >= maxRoutes {
					return stopWalk
				}
			}
		}
		return nil
	})
	if err != nil && err != errStop {
		return out, err
	}
	return out, nil
}

func normMethod(m string) string {
	m = strings.ToUpper(strings.TrimSpace(m))
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "ALL", "REQUEST":
		if m == "REQUEST" || m == "ALL" {
			return "" // ambiguous / any-method
		}
		return m
	default:
		return ""
	}
}
