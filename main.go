// segscan is a statistical secret scanner: it looks for fragments that do not
// decompose into the ordinary words and letter patterns of the repository.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const usage = `segscan - statistical secret scanner

  segscan train [-m model] [-words list,...] [-guard] [path...]
                                        train a model (no paths: git ls-files)
  segscan model check [-m model] [-since REV]
                                        dictionary words of the model that look like keys
  segscan allow fp [-file FILE | -path GLOB] FP... | allow path FILE... [-n]
                                        fingerprints (everywhere or in some files), files -> allowlist
  segscan ignore [-n] [-history] FILE...
                                        files -> .gitignore, and out of the index
  segscan tui [-now] [-llm] [path...]    review the findings in a terminal and mark actions
  segscan scan  [flags] [-scanall] [path...|-]
                                        scan files (in git: tracked and untracked, not
                                        ignored, not .sec/; -scanall: every file)
  segscan diff  [flags]                 scan the added lines of a unified diff on stdin
                                        (git log -p --all -U0 | segscan diff)
  segscan hook  [flags]                 scan staged changes (for pre-commit)
  segscan install                       install a pre-commit hook in the current repository
  segscan calib [flags] file...         noise on files and recall on synthetic secrets
  segscan explain [flags] 'string'      show per-character cost and segmentation

Configuration repositories (a .sec/ directory, see DESIGN.md):
  segscan init                          create .sec/ and point core.hooksPath at .sec/hooks
  segscan key add <name> [-scope GLOB,...]
                                        add a key name, print its placeholder
  segscan key rm <name> | key list      remove an unused key / list keys and their uses
  segscan key set <name> [-gen N]       set a value (stdin, or N random base58 chars)   (keystore)
  segscan key check [-weak]             names <-> keystore consistency   (keystore)
  segscan key retire [-secret] <name>   retire a value that no name uses any more   (keystore)
  segscan check [-staged|-range REVS|-all]
                                        blocking checks: placeholders, names, manifest,
                                        forbidden paths, private keys, and with the
                                        keystore known values (default: working tree)
  segscan expand [-n] (-node N | -from REPO/DIR) -to DIR [path...]
                                        the node's files with placeholders resolved   (keystore)
  segscan import [-n] (-node N | -map SRC=DST) [-list FILE] [-secret NAME] /path...
                                        live files -> quarantine in .git, as they are
  segscan import [-status | -apply | -drop] [-accept NAME] [-form FILE:LINE=T] [path...]
                                        review it; values -> placeholders, into the tree   (keystore)
  segscan manifest fix                  add manifest entries for new files, drop deleted ones

Flags for scan/diff/hook/calib:
  -m file       model (default $SEGSCAN_MODEL, then .git/segscan.model)
  -tau N        randomness threshold, bits per char
  -excess N     minimum accumulated excess over a segment, bits
  -minlen N     minimum segment length
  -bpc N        report only findings with at least N average bits per char
  -kw N         threshold multiplier when password/token/key... precedes on the line (1 = off)
  -skip-uuids   do not score !SECKEY_..! placeholders and canonical UUIDs
  -allow file   allowlist (fp fingerprints and path:glob lines)
  -warn         (hook) print the findings but do not block the commit

Inside a .sec/ repository the model defaults to .sec/segscan.model, the
allowlist to .sec/allow, and -skip-uuids and the hook mode to .sec/config.
  -json         JSON Lines output (one object per finding) instead of TSV
  -preview N    how many chars of a finding to print (default 10)
  -show         print findings in full
  -no-header    omit the TSV header line

TSV columns: commit file line col bits_per_char length excess_bits count kind fp text
Exit code: 0 clean, 1 findings, 2 error.
`

type common struct {
	model, allow string
	show, noDef  bool
	json         bool
	noHeader     bool
	preview      int
	skipUUIDs    bool
	o            Opts

	sec        *secConfig // set by finish inside a .sec/ repository
	fromStaged bool       // the hook: .sec/ settings come from the index, see fromIndex
	top        string     // the repository top, with sec
	set        map[string]bool
	allowList  *allowList // if set, runDiff uses it instead of loading c.allow
}

func flags(name string) (*flag.FlagSet, *common) {
	c := &common{o: defaultOpts}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.StringVar(&c.model, "m", "", "model file")
	fs.StringVar(&c.allow, "allow", ".segscan-allow", "allowlist file")
	fs.BoolVar(&c.show, "show", false, "print findings in full")
	fs.BoolVar(&c.json, "json", false, "JSON Lines output instead of TSV")
	fs.BoolVar(&c.noHeader, "no-header", false, "omit the TSV header line")
	fs.IntVar(&c.preview, "preview", 10, "how many chars of a finding to print")
	fs.Float64Var(&c.o.MinBpc, "bpc", c.o.MinBpc, "report only findings with at least this many bits per char")
	fs.BoolVar(&c.noDef, "no-default-excludes", false, "do not skip lock files and *.min.js")
	fs.Float64Var(&c.o.Tau, "tau", c.o.Tau, "randomness threshold, bits per char")
	fs.Float64Var(&c.o.MinExcess, "excess", c.o.MinExcess, "minimum accumulated excess, bits")
	fs.IntVar(&c.o.MinLen, "minlen", c.o.MinLen, "minimum segment length")
	fs.Float64Var(&c.o.KwFactor, "kw", c.o.KwFactor, "threshold multiplier after password/token/key words (1 = off)")
	fs.BoolVar(&c.skipUUIDs, "skip-uuids", false, "do not score !SECKEY_..! placeholders and canonical UUIDs")
	return fs, c
}

// finish applies the defaults of a .sec/ repository to the flags that were
// not given. Call it after Parse.
func (c *common) finish(fs *flag.FlagSet) {
	c.set = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { c.set[f.Name] = true })
	if c.skipUUIDs {
		c.o.Skip = skipAll
	}
	top := secRoot()
	if top == "" {
		// .segscan-allow is the one at the repository top, from any
		// directory: allow writes it there and scan reads it there.
		if t := repoTop(); t != "" && !c.set["allow"] {
			c.allow = filepath.Join(t, ".segscan-allow")
		}
		return
	}
	cfg, err := loadSecConfig(top)
	if err != nil && !c.fromStaged {
		die(err)
	}
	if err != nil {
		// The hook takes its policy from the index; an unstaged broken
		// config must not stop it (fromIndex sets the real one).
		cfg, _ = parseSecConfig(nil, filepath.Base(top))
	}
	c.sec, c.top = cfg, top
	if !c.set["allow"] {
		c.allow = secPath(top, "allow")
	}
	if !c.set["m"] && os.Getenv("SEGSCAN_MODEL") == "" {
		c.model = secPath(top, "segscan.model")
	}
	c.applySec(cfg)
}

// applySec takes the statistical settings of .sec/config for every flag
// that was not given on the command line. A key the config leaves out
// means the default, not whatever an earlier config set: the hook applies
// the working tree's config first and then the staged one.
func (c *common) applySec(cfg *secConfig) {
	if !c.set["skip-uuids"] {
		c.o.Skip = cfg.SkipUUIDs
	}
	if !c.set["bpc"] {
		c.o.MinBpc = defaultOpts.MinBpc
		if cfg.ScanBpc > 0 {
			c.o.MinBpc = cfg.ScanBpc
		}
	}
	if !c.set["minlen"] {
		c.o.MinLen = defaultOpts.MinLen
		if cfg.ScanMinLen > 0 {
			c.o.MinLen = cfg.ScanMinLen
		}
	}
}

func modelPath(v string) string {
	if v != "" {
		return v
	}
	if e := os.Getenv("SEGSCAN_MODEL"); e != "" {
		return e
	}
	if gd := gitDir(); gd != "" {
		return filepath.Join(gd, "segscan.model")
	}
	return "segscan.model"
}

func die(err error) {
	if dieHook != nil {
		dieHook() // the TUI gives the terminal back first
	}
	fmt.Fprintln(os.Stderr, "segscan:", err)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "train":
		cmdTrain(args)
	case "scan":
		cmdScan(args)
	case "diff":
		cmdDiff(args, os.Stdin, false)
	case "hook":
		cmdHook(args)
	case "install":
		cmdInstall()
	case "calib":
		cmdCalib(args)
	case "explain":
		cmdExplain(args)
	case "init":
		cmdInit(args)
	case "key":
		cmdKey(args)
	case "check":
		cmdCheck(args)
	case "manifest":
		cmdManifest(args)
	case "expand":
		cmdExpand(args)
	case "import":
		cmdImport(args)
	case "model":
		cmdModel(args)
	case "allow":
		cmdAllow(args)
	case "ignore":
		cmdIgnore(args)
	case "tui":
		cmdTUI(args)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// ---------- files ----------

func readText(path string) ([]byte, bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	head := data
	if len(head) > 8000 {
		head = head[:8000]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, false // binary
	}
	return data, true
}

func expand(paths []string) []string {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, "segscan:", err)
			continue
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if n := d.Name(); n == ".git" || n == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			out = append(out, path)
			return nil
		})
	}
	return out
}

var repoTop = func() func() string {
	var once sync.Once
	var top string
	return func() string {
		once.Do(func() {
			if t, err := gitOut("rev-parse", "--show-toplevel"); err == nil {
				top = canonical(t)
			}
		})
		return top
	}
}()

var repoCwd = func() func() string {
	var once sync.Once
	var cwd string
	return func() string {
		once.Do(func() {
			wd, _ := os.Getwd()
			cwd = canonical(wd)
		})
		return cwd
	}
}()

// repoPath gives a file named on the command line or by git ls-files (both
// relative to the current directory) as a path from the repository top, the
// form path:<glob> lines are written in. Outside a repository, or for a file
// outside it, the path is only cleaned.
func repoPath(f string) string {
	top := repoTop()
	if top == "" {
		return cleanRel(f)
	}
	// The directory part is resolved (an absolute path may reach the
	// checkout through an alias); the name itself, a symlink in the
	// repository included, stays the repository entry being scanned.
	abs := physAbs(f)
	rel, err := filepath.Rel(top, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return cleanRel(f)
	}
	return cleanRel(rel)
}

// scanFiles is the file set of segscan scan. In a git repository it is
// what git would offer to commit, the set check uses: tracked and untracked
// files without ignored ones (git ls-files -co --exclude-standard), and
// without .sec/. Given paths limit that set; a file named explicitly is
// read even if git ignores it. With -scanall, outside a repository and for
// paths outside it, the paths are walked as they are (expand).
func scanFiles(paths []string, all bool) []string {
	if all || repoTop() == "" {
		if len(paths) == 0 {
			if repoTop() == "" {
				die(fmt.Errorf("no paths given and not a git repository"))
			}
			paths = []string{"."}
		}
		return expand(paths)
	}
	var inside, outside []string
	for _, p := range paths {
		if rel, ok := cwdRelInRepo(p); ok {
			if _, err := os.Stat(p); err != nil {
				fmt.Fprintln(os.Stderr, "segscan:", err)
				continue
			}
			inside = append(inside, rel)
		} else {
			outside = append(outside, p)
		}
	}
	var files []string
	if len(paths) == 0 || len(inside) > 0 {
		args := []string{"--literal-pathspecs", "-c", "core.quotepath=off", "ls-files", "-co", "--exclude-standard", "-z"}
		if len(inside) > 0 {
			args = append(append(args, "--"), inside...)
		}
		out, err := exec.Command("git", args...).Output()
		if err != nil {
			die(fmt.Errorf("git ls-files: %v", err))
		}
		seen := map[string]bool{}
		for _, f := range bytes.Split(out, []byte{0}) {
			if len(f) == 0 {
				continue
			}
			p := string(f)
			if rp := repoPath(p); rp != secDir && !strings.HasPrefix(rp, secDir+"/") {
				files = append(files, p)
				seen[filepath.Clean(p)] = true
			}
		}
		for _, p := range inside {
			if st, err := os.Stat(p); err == nil && !st.IsDir() && !seen[filepath.Clean(p)] {
				files = append(files, p) // named explicitly: read even if ignored or in .sec/
			}
		}
	}
	return append(files, expand(outside)...)
}

// physAbs makes p absolute. With a ".." in it, the directory part is
// resolved the way the system does, component by component, so that ".."
// after a symlinked directory goes up from its target (filepath.Join would
// drop both lexically). The last component keeps its own name: a symlink in
// the repository is the entry being scanned.
func physAbs(p string) string {
	if !hasDotDot(p) {
		// No ".." to misplace: resolve only an absolute path's directory
		// (an alias of the checkout); a relative one stays as written.
		if filepath.IsAbs(p) {
			return filepath.Join(canonical(filepath.Dir(p)), filepath.Base(p))
		}
		return filepath.Join(repoCwd(), p)
	}
	raw := p
	if !filepath.IsAbs(p) {
		raw = repoCwd() + string(filepath.Separator) + p
	}
	dir, base := raw, ""
	if i := strings.LastIndexByte(raw, filepath.Separator); i >= 0 {
		dir, base = raw[:i], raw[i+1:]
	}
	if base == "" || base == "." || base == ".." {
		return canonical(raw)
	}
	return filepath.Join(canonical(dir), base)
}

func hasDotDot(p string) bool {
	for _, c := range strings.Split(p, string(filepath.Separator)) {
		if c == ".." {
			return true
		}
	}
	return false
}

// cwdRelInRepo reports whether p lies inside the current repository, and
// gives it relative to the current directory (for a git pathspec).
func cwdRelInRepo(p string) (string, bool) {
	top := repoTop()
	if top == "" {
		return "", false
	}
	abs := physAbs(p)
	rel, err := filepath.Rel(top, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	if r, err := filepath.Rel(repoCwd(), abs); err == nil {
		return r, true
	}
	return "", false
}

func filesOrGit(paths []string) []string {
	if len(paths) > 0 {
		return expand(paths)
	}
	files, err := gitFiles()
	if err != nil {
		die(fmt.Errorf("no paths given and not a git repository"))
	}
	return files
}

// ---------- commands ----------

func train(files []string, allow *allowList, top, skip int, guard *trainGuardScan, lists ...string) *Model {
	t := newTrainer()
	t.skip = skip
	t.guard = guard
	for _, l := range lists {
		data, err := os.ReadFile(l)
		if err != nil {
			die(err)
		}
		t.addWords(data)
	}
	for _, f := range files {
		rel := repoPath(f)
		if allow.skipPath(rel) {
			continue
		}
		if data, ok := readText(f); ok {
			if guard != nil {
				guard.file = rel
			}
			t.addFile(data)
		}
	}
	return t.finish(top)
}

func cmdTrain(args []string) {
	fs, c := flags("train")
	top := fs.Int("top", 0, "keep only the N most frequent corpus words in the dictionary")
	words := fs.String("words", "", "comma-separated word lists (one word per line, a-z)")
	guard := fs.Bool("guard", false, "leave out of the model every fragment inside a finding of the built-in model, unless its fp is in the allowlist")
	guardBpc := fs.Float64("guard-bpc", 0, "with -guard: only findings with at least this many bits per char count")
	fs.Parse(args)
	c.finish(fs)
	var lists []string
	if *words != "" {
		lists = strings.Split(*words, ",")
	}
	files := filesOrGit(fs.Args())
	trainGuard(c, files, lists)
	allow := loadAllow(c.allow, !c.noDef)
	var g *trainGuardScan
	if *guard {
		if baseModel == nil {
			die(fmt.Errorf("train -guard: no built-in model"))
		}
		// The default thresholds, not this command's: scan_bpc and
		// scan_minlen are for reporting, and a key shorter than
		// scan_minlen must still be kept out.
		o := defaultOpts
		o.Skip = c.o.Skip
		o.MinBpc = *guardBpc
		g = &trainGuardScan{sc: NewScanner(baseModel, o), allow: allow}
	}
	m := train(files, allow, *top, c.o.Skip, g, lists...)
	path := modelPath(c.model)
	if abs, err := filepath.Abs(path); err == nil && c.top != "" {
		if err := repoDir(c.top, filepath.Dir(abs)); err != nil {
			die(err)
		}
	}
	if err := m.save(path); err != nil {
		die(err)
	}
	fmt.Fprintf(os.Stderr, "segscan: model %s: %d files, %d fragments, %d dictionary words\n",
		path, m.Files, m.Tokens, len(m.Words))
	if m.Tokens < 200000 {
		fmt.Fprintln(os.Stderr, "segscan: small corpus, expect many false positives: train on several repositories")
	}
	if g != nil {
		fmt.Fprintf(os.Stderr, "segscan: train -guard: %d findings of the built-in model, %d of them allowed; %d fragments left out\n",
			g.findings, g.allowed, g.dropped)
		if g.listDropped > 0 {
			fmt.Fprintf(os.Stderr, "segscan: train -guard: %d word-list entries look random and were left out\n", g.listDropped)
		}
	}
}

// trainGuard: inside a .sec/ repository with the keystore available, no
// known value may become a dictionary word (DESIGN.md 6.6). Check 6 runs on
// every input first, and any finding stops training.
func trainGuard(c *common, files, lists []string) {
	if c.top == "" {
		return
	}
	ks, why := checkKeystore(c.top)
	if ks == nil {
		fmt.Fprintln(os.Stderr, "segscan: train: known values not checked: "+why)
		return
	}
	defer ks.close()
	m := buildMatcher(ks, nil)
	n := 0
	for _, f := range append(append([]string{}, lists...), files...) {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		found, _ := m.knownFindings(f, data)
		for _, x := range found {
			fmt.Fprintf(os.Stderr, "segscan: train: %s:%d:%d: %s\n", f, x.Line, x.Col, x.Msg)
			n++
		}
	}
	if n > 0 {
		die(fmt.Errorf("train: %d known value(s) in the input; remove them before training", n))
	}
}

// mustModel returns the working model: the repository model mixed with the built-in one.
func mustModel(c *common) *Model {
	m, err := loadModel(modelPath(c.model))
	if err != nil {
		if !os.IsNotExist(err) {
			die(err)
		}
		if baseModel == nil {
			die(fmt.Errorf("no model %s: run segscan train first", modelPath(c.model)))
		}
		fmt.Fprintf(os.Stderr, "segscan: no model %s, using the built-in one (segscan train makes it more precise)\n", modelPath(c.model))
		m = nil
	}
	return combine(m, baseModel)
}

// ---------- output ----------

const tsvHeader = "commit\tfile\tline\tcol\tbits_per_char\tlength\texcess_bits\tcount\tkind\tfp\ttext"

type printer struct {
	show    bool
	json    bool
	header  bool // a TSV header is still to be printed
	preview int
	uniq    bool
	n       int
	order   []string
	byFP    map[string]*Finding
}

func (c *common) printer(uniq bool) *printer {
	return &printer{show: c.show, json: c.json, header: !c.json && !c.noHeader, preview: c.preview, uniq: uniq}
}

func (p *printer) add(f Finding) {
	p.n++
	f.Count = 1
	if !p.uniq {
		p.print(&f)
		return
	}
	if p.byFP == nil {
		p.byFP = map[string]*Finding{}
	}
	fp := f.FP()
	if old := p.byFP[fp]; old != nil {
		old.Count++
		return
	}
	p.byFP[fp] = &f
	p.order = append(p.order, fp)
}

func (p *printer) flush() {
	for _, fp := range p.order {
		p.print(p.byFP[fp])
	}
}

// text returns the printed part of a finding and whether it was cut.
func (p *printer) text(f *Finding) (string, bool) {
	if f.Kind == kindPEM {
		return f.Label, false
	}
	if p.show || len(f.Text) <= p.preview {
		return f.Text, false
	}
	return f.Text[:p.preview], true
}

// escape makes a string safe for one TSV field: backslash escapes for tab,
// backslash and every byte outside printable ASCII.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

type jsonRow struct {
	Commit    string  `json:"commit"`
	File      string  `json:"file"`
	Line      int     `json:"line"`
	Col       int     `json:"col"`
	Bits      float64 `json:"bits_per_char"`
	Length    int     `json:"length"`
	Excess    float64 `json:"excess_bits"`
	Count     int     `json:"count"`
	Kind      string  `json:"kind"`
	FP        string  `json:"fp"`
	Text      string  `json:"text"`
	Truncated bool    `json:"truncated"`
}

func (p *printer) print(f *Finding) {
	text, cut := p.text(f)
	length := len(f.Text)
	if f.Kind == kindPEM {
		length = 0
	}
	if p.json {
		row := jsonRow{f.Commit, f.File, f.Line, f.Col, math.Round(f.Bits*100) / 100, length,
			math.Round(f.Excess*10) / 10, f.Count, f.Kind, f.FP(), strings.ToValidUTF8(text, "\uFFFD"), cut}
		out, _ := json.Marshal(row)
		fmt.Println(string(out))
		return
	}
	if p.header {
		p.header = false
		fmt.Println(tsvHeader)
	}
	text = escape(text)
	if cut {
		text += "..."
	}
	fmt.Printf("%s\t%s\t%d\t%d\t%.2f\t%d\t%.1f\t%d\t%s\t%s\t%s\n",
		f.Commit, escape(f.File), f.Line, f.Col, f.Bits, length, f.Excess, f.Count, f.Kind, f.FP(), text)
}

func cmdScan(args []string) {
	fs, c := flags("scan")
	scanall := fs.Bool("scanall", false, "walk the paths as they are: also ignored files and .sec/ (default in git: what git would commit)")
	fs.Parse(args)
	c.finish(fs)
	m := mustModel(c)
	allow := loadAllow(c.allow, !c.noDef)
	p := c.printer(false)
	s := &fileScan{sc: NewScanner(m, c.o), allow: allow, out: p.add}
	if fs.NArg() == 1 && fs.Arg(0) == "-" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			die(err)
		}
		s.data("<stdin>", data)
	} else {
		for _, f := range scanFiles(fs.Args(), *scanall) {
			rel := repoPath(f)
			if allow.skipPath(rel) {
				continue
			}
			if data, ok := readText(f); ok {
				s.rel = rel
				s.data(f, data)
			}
		}
	}
	if p.n > 0 {
		os.Exit(1)
	}
}

func runDiff(c *common, m *Model, r io.Reader, uniq bool) int {
	allow := c.allowList
	if allow == nil {
		allow = loadAllow(c.allow, !c.noDef)
	}
	p := c.printer(uniq)
	s := &fileScan{sc: NewScanner(m, c.o), allow: allow, out: p.add}
	last := ""
	err := scanDiff(r, func(commit, file string, line int, text []byte) {
		if key := commit + "\x00" + file; key != last {
			last = key
			s.pem = pemState{}
		}
		if allow.skipPath(file) || bytes.IndexByte(text, 0) >= 0 {
			return
		}
		s.line(commit, file, line, text)
	})
	if err != nil {
		die(err)
	}
	p.flush()
	return p.n
}

func cmdDiff(args []string, r io.Reader, _ bool) {
	fs, c := flags("diff")
	all := fs.Bool("all", false, "print every occurrence instead of unique findings")
	fs.Parse(args)
	c.finish(fs)
	if runDiff(c, mustModel(c), r, !*all) > 0 {
		os.Exit(1)
	}
}

// fromIndex makes the hook follow the staged .sec/ files, not the working
// tree: an unstaged edit of .sec/config (hook_scan = off), .sec/allow or the
// model must not weaken the check of what is being committed. Flags given on
// the command line still win. It reports whether the model must come from
// the index (stagedModel) instead of any file on disk.
// stagedRegular exits unless .sec/<p> in the index is absent or one regular
// file (a path below it means a directory in its place).
func (c *common) stagedRegular(p string) {
	out, _ := exec.Command("git", "-C", c.top, "ls-files", "-s", "-z", "--", secDir+"/"+p).Output()
	for _, rec := range strings.Split(string(out), "\x00") {
		meta, path, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		if f := strings.Fields(meta); path != secDir+"/"+p || len(f) == 0 || f[0] != "100644" && f[0] != "100755" {
			die(fmt.Errorf("staged %s/%s is not a regular file", secDir, p))
		}
	}
}

// stagedModel returns the staged model's bytes, nil if none is staged. It is
// called only when the scan runs: with hook_scan = off the model is not
// looked at, whatever is staged in its place.
func (c *common) stagedModel() []byte {
	c.stagedRegular("segscan.model")
	out, err := exec.Command("git", "-C", c.top, "show", ":"+secDir+"/segscan.model").Output()
	if err != nil {
		return nil
	}
	return out
}

func (c *common) fromIndex() bool {
	if out, _ := exec.Command("git", "-C", c.top, "ls-files", "-z", "--", secDir).Output(); strings.Contains("\x00"+string(out), "\x00"+secDir+"\x00") {
		die(fmt.Errorf("staged %s is not a directory", secDir))
	}
	for _, p := range []string{"config", "allow"} {
		c.stagedRegular(p)
	}
	show := func(p string) ([]byte, bool) {
		out, err := exec.Command("git", "-C", c.top, "show", ":"+secDir+"/"+p).Output()
		return out, err == nil
	}
	data, _ := show("config")
	cfg, err := parseSecConfig(data, filepath.Base(c.top))
	if err != nil {
		die(fmt.Errorf("staged %s/config: %v", secDir, err))
	}
	c.sec = cfg
	c.applySec(cfg)
	if !c.set["allow"] {
		a := loadAllow("", !c.noDef)
		if data, ok := show("allow"); ok {
			a.add(data)
		}
		c.allowList = a
	}
	// true: the model is the staged one (or the built-in one if none is
	// staged), never the working-tree file.
	return !c.set["m"] && os.Getenv("SEGSCAN_MODEL") == ""
}

func cmdHook(args []string) {
	fs, c := flags("hook")
	warn := fs.Bool("warn", false, "print the findings but do not block the commit")
	push := fs.String("push", "", "the pre-push hook: check and scan what git is about to push to this remote (refs on stdin)")
	fs.Parse(args)
	if *push != "" {
		c.set = map[string]bool{}
		fs.Visit(func(f *flag.Flag) { c.set[f.Name] = true })
		cmdPrePush(c, *push)
		return
	}
	c.fromStaged = true
	c.finish(fs)
	indexOnly := false
	if c.sec != nil {
		indexOnly = c.fromIndex()
	}
	// fromIndex has put the staged config into c.sec; -m and
	// $SEGSCAN_MODEL choose the model of the scan, not whether the model
	// being committed is checked.
	if c.sec != nil && c.sec.HookModel != "off" {
		c.hookModelCheck()
	}
	block := !*warn
	if !c.set["warn"] && c.sec != nil {
		switch c.sec.HookScan {
		case "off":
			return
		case "warn":
			block = false
		}
	}
	path := modelPath(c.model)
	var m *Model
	var err error
	var staged []byte
	if indexOnly {
		staged = c.stagedModel()
	}
	if indexOnly && staged != nil {
		if m, err = decodeModel(bytes.NewReader(staged), "staged "+secDir+"/segscan.model"); err != nil {
			die(err)
		}
	} else if indexOnly {
		m = nil
	} else {
		m, err = loadModel(path)
	}
	if os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "segscan: no model, training on git ls-files -> %s\n", path)
		files, gerr := gitFiles()
		if gerr != nil {
			die(gerr)
		}
		m = train(files, loadAllow(c.allow, !c.noDef), 0, c.o.Skip, nil)
		if err := m.save(path); err != nil {
			die(err)
		}
	} else if err != nil {
		die(err)
	}
	m = combine(m, baseModel)
	cmd := exec.Command("git", "-c", "core.quotepath=off", "diff", "--cached", "-U0",
		"--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT",
		"--src-prefix=a/", "--dst-prefix=b/") // whatever diff.noprefix or diff.mnemonicPrefix say
	out, err := cmd.StdoutPipe()
	if err != nil {
		die(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		die(err)
	}
	n := runDiff(c, m, out, false)
	if err := cmd.Wait(); err != nil {
		die(err)
	}
	if n > 0 && !block {
		fmt.Fprintf(os.Stderr, "\nsegscan: %d suspicious fragment(s), not blocking.\n"+
			"False positive? Add its fp to the allowlist or put \"segscan:allow\" on the line.\n", n)
		return
	}
	if n > 0 {
		fmt.Fprintf(os.Stderr, "\nsegscan: %d suspicious fragment(s), commit blocked.\n"+
			"False positive? Add its fp to .segscan-allow or put \"segscan:allow\" on the line.\n", n)
		os.Exit(1)
	}
}

func cmdInstall() {
	gd := gitDir()
	if gd == "" {
		die(fmt.Errorf("not a git repository"))
	}
	exe, err := os.Executable()
	if err != nil {
		die(err)
	}
	hook := filepath.Join(gd, "hooks", "pre-commit")
	if _, err := os.Stat(hook); err == nil {
		die(fmt.Errorf("%s already exists: add this line to it: %s hook || exit 1", hook, exe))
	}
	os.MkdirAll(filepath.Dir(hook), 0o755)
	body := fmt.Sprintf("#!/bin/sh\nexec '%s' hook\n", exe)
	if err := os.WriteFile(hook, []byte(body), 0o755); err != nil {
		die(err)
	}
	fmt.Fprintln(os.Stderr, "segscan: installed", hook)
}

// ---------- calibration ----------

func cmdCalib(args []string) {
	fs, c := flags("calib")
	n := fs.Int("n", 300, "synthetic strings per cell")
	fs.Parse(args)
	c.finish(fs)
	m := mustModel(c)
	sc := NewScanner(m, c.o)

	// 1. Noise: findings on the given files (assumed to hold no secrets).
	lines, found := 0, 0
	s := &fileScan{sc: sc, allow: loadAllow("", false), out: func(Finding) { found++ }}
	for _, f := range expand(fs.Args()) {
		if data, ok := readText(f); ok {
			lines += bytes.Count(data, []byte{'\n'})
			s.data(f, data)
		}
	}
	if lines > 0 {
		fmt.Printf("noise: %d findings in %d lines (%.2f per 1000 lines)\n\n", found, lines, 1000*float64(found)/float64(lines))
	}

	// 2. Recall: random strings of various alphabets and lengths in typical config lines.
	const lower, upper, digits = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	alpha := []struct{ name, chars string }{
		{"hex", digits + "abcdef"},
		{"base32", upper + "234567"},
		{"a-z0-9", lower + digits},
		{"a-z", lower},
		{"base58", "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"},
		{"base62", digits + upper + lower},
		{"base64", upper + lower + digits + "+/"},
		{"password", digits + upper + lower + "!@#$%^&*-_"},
	}
	lens := []int{8, 10, 12, 16, 20, 24, 32, 40}
	sets := []struct {
		name string
		tmpl []string
	}{
		{"keyword on the line", []string{"X-API-Key: %s", "  password: \"%s\"", "TOKEN=%s", "\"secret\":\"%s\",", "    api_key = '%s'  # prod"}},
		{"no keyword", []string{"    - %s", "  value: \"%s\"", "%s", "\"id\":\"%s\",", "url = https://example.org/v1/%s"}},
	}
	rng := rand.New(rand.NewSource(1))
	for _, set := range sets {
		tmpl := set.tmpl
		fmt.Printf("recall, %%, %s (tau=%.1f, excess=%.0f, minlen=%d, kw=%.2f)\n%-10s", set.name, c.o.Tau, c.o.MinExcess, c.o.MinLen, c.o.KwFactor, "")
		for _, l := range lens {
			fmt.Printf("%6d", l)
		}
		fmt.Println()
		for _, a := range alpha {
			fmt.Printf("%-10s", a.name)
			for _, l := range lens {
				hit := 0
				for i := 0; i < *n; i++ {
					sec := make([]byte, l)
					for k := range sec {
						sec[k] = a.chars[rng.Intn(len(a.chars))]
					}
					line := fmt.Sprintf(tmpl[i%len(tmpl)], sec)
					at := strings.Index(line, string(sec))
					ok := false
					sc.Line([]byte(line), func(col int, text []byte, _, _ float64) {
						lo, hi := max(col, at), min(col+len(text), at+l)
						if hi-lo >= (l+1)/2 {
							ok = true
						}
					})
					if ok {
						hit++
					}
				}
				fmt.Printf("%6.0f", 100*float64(hit)/float64(*n))
			}
			fmt.Println()
		}
		fmt.Println()
	}
}

// cmdExplain prints how a string was segmented and what each piece costs.
func cmdExplain(args []string) {
	fs, c := flags("explain")
	fs.Parse(args)
	c.finish(fs)
	sc := NewScanner(mustModel(c), c.o)
	for _, line := range fs.Args() {
		sc.explain = func(piece []byte, bits float32, word bool) {
			kind := "char"
			if word {
				kind = "word"
			}
			fmt.Printf("  %-24q %-5s %5.1f bits  %4.1f bits/char\n", piece, kind, bits, bits/float32(len(piece)))
		}
		fmt.Println(line)
		sc.Line([]byte(line), func(col int, text []byte, bits, excess float64) {
			fmt.Printf("  => finding: col %d, %q, %.1f bits/char, excess %.0f bits\n", col+1, text, bits, excess)
		})
	}
}
