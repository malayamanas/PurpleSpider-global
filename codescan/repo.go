// Package codescan gives the worker a confined, read-only, never-execute view of
// a source repository for grey-box testing (P1). Every path operation is resolved
// and checked to stay within the repo root — symlinks that escape are refused —
// and .gitignore / .purplespiderignore are honoured so excluded files (secrets,
// vendored trees) are never ingested. Nothing here executes repo content; callers
// that run an interpreter over results must still do so with isolation (-I) per
// repo-hygiene rules. It is defense-in-depth, not a hard sandbox: true containment
// is the deferred per-task container (P3b step 3).
package codescan

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Hygiene caps. These bound the blast radius of pointing the tool at a huge or
// hostile tree; they are not security boundaries on their own.
const (
	maxFileSize    = 2 << 20   // 2 MiB: files larger are skipped / truncated
	maxWalkFiles   = 200_000   // stop walking after this many entries
	maxSearchHits  = 200       // cap results returned by Search
	maxReadLines   = 4000      // cap lines returned by ReadFile in one call
	binarySniffLen = 8 << 10   // bytes inspected to classify a file as binary
	maxScanBytes   = 256 << 20 // total bytes Search will read before stopping
)

var (
	// ErrNotFound is returned for a path that does not resolve to a readable file.
	ErrNotFound = errors.New("codescan: file not found")
	// ErrEscapes is returned when a path resolves outside the repo root.
	ErrEscapes = errors.New("codescan: path escapes repo root")
	// ErrIgnored is returned for a path excluded by an ignore rule.
	ErrIgnored = errors.New("codescan: path is ignored")
	// ErrBinary is returned when a binary file is read as text.
	ErrBinary = errors.New("codescan: binary file")
	// ErrTooLarge is returned for a file above maxFileSize.
	ErrTooLarge = errors.New("codescan: file too large")

	// errStop is an internal sentinel to halt a WalkDir early (cap reached).
	errStop = errors.New("codescan: walk stopped")
)

// Repo is a confined read-only view of a source tree rooted at an absolute,
// symlink-resolved path.
type Repo struct {
	Root   string // absolute, filepath.EvalSymlinks-canonical
	ignore *ignoreMatcher
}

// Open prepares a Repo from a local directory path. The path must exist and be a
// directory; the root is canonicalised (symlinks resolved) so later containment
// checks compare against a stable prefix. .gitignore and .purplespiderignore at
// the root are loaded.
func Open(path string) (*Repo, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("codescan: empty repo path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("codescan: resolve root: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("codescan: %s is not a directory", path)
	}
	r := &Repo{Root: root}
	ig, err := r.loadIgnore()
	if err != nil {
		return nil, err
	}
	r.ignore = ig
	return r, nil
}

// loadIgnore reads the root-level ignore files. A missing file is not an error,
// but an ignore file that EXISTS yet cannot be read as a regular file is fatal:
// silently skipping it would fail open, reading files the operator meant to
// exclude. .git is always pruned by the walker regardless of these.
func (r *Repo) loadIgnore() (*ignoreMatcher, error) {
	var lines []string
	for _, name := range []string{".gitignore", ".purplespiderignore"} {
		p := filepath.Join(r.Root, name)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("codescan: stat %s: %w", name, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("codescan: %s is not a regular file (refusing to fail open)", name)
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("codescan: open %s: %w", name, err)
		}
		b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("codescan: read %s: %w", name, err)
		}
		if len(b) > maxFileSize {
			b = b[:maxFileSize]
		}
		lines = append(lines, strings.Split(string(b), "\n")...)
	}
	return newIgnoreMatcher(lines), nil
}

// resolve maps a repo-relative path to an absolute path inside the root, refusing
// anything that escapes (via "..", an absolute input, or a symlink out of tree).
// The returned path is guaranteed to lie within r.Root.
func (r *Repo) resolve(rel string) (string, error) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" {
		return "", ErrNotFound
	}
	// Force the input into the root's namespace: a leading "/" or ".." cannot
	// climb above root because we clean against "/" first, then join onto Root.
	clean := filepath.Clean("/" + rel)
	// Never expose the .git directory: it holds the remote URL (which may carry
	// clone credentials) and other internals that are not source under test.
	if hasGitComponent(clean) {
		return "", ErrIgnored
	}
	abs := filepath.Join(r.Root, filepath.FromSlash(clean))

	// Resolve symlinks on the target (or its nearest existing ancestor) and verify
	// the result is still within the canonical root.
	resolved, err := resolveExisting(abs)
	if err != nil {
		return "", err
	}
	if !within(r.Root, resolved) {
		return "", ErrEscapes
	}
	// Refuse any path that traversed a symlink component: because the root is
	// canonicalised at Open, an escape-free, symlink-free path satisfies
	// resolved == abs. If they differ, a symlinked directory (or file) was in the
	// path — which could redirect to .git or an ignored tree after the lexical
	// checks — so reject it rather than read the real target.
	if resolved != abs {
		return "", ErrEscapes
	}
	return abs, nil
}

// resolveExisting runs EvalSymlinks on p, or on its nearest existing ancestor when
// p itself does not exist yet, so a symlinked ancestor cannot be used to escape.
func resolveExisting(p string) (string, error) {
	cur := p
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			if cur == p {
				return resolved, nil
			}
			// p's ancestor resolved; re-attach the remaining, non-existent tail.
			tail := strings.TrimPrefix(p, cur)
			return filepath.Join(resolved, tail), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", ErrNotFound
		}
		cur = parent
	}
}

// hasGitComponent reports whether any path component is ".git" (case-insensitive),
// so the version-control metadata directory is never read through the tools.
func hasGitComponent(slashOrOSPath string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(slashOrOSPath), "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

// within reports whether p is root or lies beneath it, both assumed clean/abs.
func within(root, p string) bool {
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// relOf returns the clean, slash path of abs relative to the repo root.
func (r *Repo) relOf(abs string) string {
	rel, err := filepath.Rel(r.Root, abs)
	if err != nil {
		return abs
	}
	return filepath.ToSlash(rel)
}

// ReadResult is the outcome of ReadFile.
type ReadResult struct {
	Path      string // repo-relative, slash-separated
	Start     int    // 1-based first line returned
	End       int    // 1-based last line returned
	Content   string // the returned lines, joined with "\n"
	Truncated bool   // true when the file had more lines than returned
	Totalest  int    // best-effort total line count of the returned window's file region
}

// ReadFile returns lines [startLine, endLine] (1-based, inclusive) of a text file.
// startLine<=0 means from the top; endLine<=0 means to EOF (capped by maxReadLines).
// Ignored, binary, oversize, escaping or missing files are refused.
func (r *Repo) ReadFile(rel string, startLine, endLine int) (ReadResult, error) {
	abs, err := r.resolve(rel)
	if err != nil {
		return ReadResult{}, err
	}
	relClean := r.relOf(abs)
	if r.ignore.ignoredPath(relClean, false) {
		return ReadResult{}, ErrIgnored
	}
	// Lstat (not Stat): a symlink must not be followed, even one that resolve let
	// through because its ultimate target happens to land back inside the root.
	info, err := os.Lstat(abs)
	if err != nil {
		return ReadResult{}, ErrNotFound
	}
	if !info.Mode().IsRegular() {
		return ReadResult{}, ErrNotFound
	}
	if info.Size() > maxFileSize {
		return ReadResult{}, ErrTooLarge
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return ReadResult{}, err
	}
	if isBinary(data) {
		return ReadResult{}, ErrBinary
	}
	if startLine <= 0 {
		startLine = 1
	}
	lines := strings.Split(string(data), "\n")
	total := len(lines)
	if endLine <= 0 || endLine > total {
		endLine = total
	}
	if startLine > total {
		startLine = total
	}
	// After clamping, an inverted range (end before start) would slice lines[a:b]
	// with a > b and panic; reject it rather than crash.
	if endLine < startLine {
		return ReadResult{}, fmt.Errorf("codescan: end line %d is before start line %d", endLine, startLine)
	}
	truncated := false
	if endLine-startLine+1 > maxReadLines {
		endLine = startLine + maxReadLines - 1
		truncated = true
	}
	window := lines[startLine-1 : endLine]
	return ReadResult{
		Path:      relClean,
		Start:     startLine,
		End:       endLine,
		Content:   strings.Join(window, "\n"),
		Truncated: truncated || endLine < total,
		Totalest:  total,
	}, nil
}

// SearchOptions configures Search.
type SearchOptions struct {
	Query         string // required
	Regex         bool   // treat Query as a regular expression
	IgnoreCase    bool
	PathGlob      string // optional: only files whose repo-relative path matches
	MaxHits       int    // 0 → maxSearchHits
	ContextBefore int    // lines of leading context per hit (capped)
	ContextAfter  int
}

// Hit is one search match.
type Hit struct {
	Path    string   `json:"path"`
	Line    int      `json:"line"`
	Text    string   `json:"text"`
	Context []string `json:"context,omitempty"`
}

// SearchResult is the outcome of Search.
type SearchResult struct {
	Hits      []Hit `json:"hits"`
	Truncated bool  `json:"truncated"` // hit cap reached
	Scanned   int   `json:"scanned"`   // files scanned
}

// Search walks the repo (honouring ignore rules, pruning .git, skipping binary and
// oversize files) and returns matching lines, capped. It never executes anything.
func (r *Repo) Search(opts SearchOptions) (SearchResult, error) {
	q := strings.TrimSpace(opts.Query)
	if q == "" {
		return SearchResult{}, errors.New("codescan: empty query")
	}
	var re *regexp.Regexp
	var err error
	pattern := q
	if !opts.Regex {
		pattern = regexp.QuoteMeta(q)
	}
	if opts.IgnoreCase {
		pattern = "(?i)" + pattern
	}
	if re, err = regexp.Compile(pattern); err != nil {
		return SearchResult{}, fmt.Errorf("codescan: bad query: %w", err)
	}
	var pathRe *regexp.Regexp
	if g := strings.TrimSpace(opts.PathGlob); g != "" {
		pathRe, err = regexp.Compile("^" + globToRegex(filepath.ToSlash(g)) + "$")
		if err != nil {
			return SearchResult{}, fmt.Errorf("codescan: bad path_glob: %w", err)
		}
	}
	maxHits := opts.MaxHits
	if maxHits <= 0 || maxHits > maxSearchHits {
		maxHits = maxSearchHits
	}
	ctxBefore := clampCtx(opts.ContextBefore)
	ctxAfter := clampCtx(opts.ContextAfter)

	var (
		res      SearchResult
		walked   int
		scanned  int64
		stopWalk = errors.New("stop")
	)
	err = filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // skip unreadable entries, keep going
		}
		walked++
		if walked > maxWalkFiles || scanned > maxScanBytes {
			return stopWalk
		}
		rel := r.relOf(p)
		if rel == "." {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || r.ignore.Match(rel, true) {
				return fs.SkipDir
			}
			return nil
		}
		// Only regular files: never follow a symlink out of the tree (WalkDir does
		// not descend symlinks, but os.ReadFile below would still follow a symlink
		// file), and skip devices/sockets/named pipes.
		if !d.Type().IsRegular() {
			return nil
		}
		if r.ignore.Match(rel, false) {
			return nil
		}
		if pathRe != nil && !pathRe.MatchString(rel) {
			return nil
		}
		info, e := d.Info()
		if e != nil || info.Size() > maxFileSize {
			return nil
		}
		data, e := os.ReadFile(p)
		if e != nil {
			return nil
		}
		scanned += int64(len(data))
		if isBinary(data) {
			return nil
		}
		res.Scanned++
		lines := strings.Split(string(data), "\n")
		for i, ln := range lines {
			if !re.MatchString(ln) {
				continue
			}
			hit := Hit{Path: rel, Line: i + 1, Text: ln}
			if ctxBefore > 0 || ctxAfter > 0 {
				lo := max(0, i-ctxBefore)
				hi := min(len(lines), i+ctxAfter+1)
				hit.Context = append([]string(nil), lines[lo:hi]...)
			}
			res.Hits = append(res.Hits, hit)
			if len(res.Hits) >= maxHits {
				res.Truncated = true
				return stopWalk
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, stopWalk) {
		return res, err
	}
	if walked > maxWalkFiles || scanned > maxScanBytes {
		res.Truncated = true
	}
	return res, nil
}

func clampCtx(n int) int {
	if n < 0 {
		return 0
	}
	if n > 20 {
		return 20
	}
	return n
}

// isBinary classifies data as binary if a NUL byte appears in the sniff window.
func isBinary(data []byte) bool {
	n := len(data)
	if n > binarySniffLen {
		n = binarySniffLen
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// readLinesLimited is a helper used by route extraction to scan a file line by
// line without loading pathological files whole. It honours maxFileSize.
func (r *Repo) readLinesLimited(abs string) ([]string, bool) {
	info, err := os.Stat(abs)
	if err != nil || info.IsDir() || info.Size() > maxFileSize {
		return nil, false
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var head [binarySniffLen]byte
	n, _ := f.Read(head[:])
	if isBinary(head[:n]) {
		return nil, false
	}
	if _, err := f.Seek(0, 0); err != nil {
		return nil, false
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > maxReadLines*4 {
			break
		}
	}
	return lines, true
}
