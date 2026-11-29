package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// segscan tui: the terminal side. The state and the keys are in tui.go.

// dieHook restores the terminal before die exits.
var dieHook func()

type tuiParams struct {
	paths        string // as typed: split by splitPaths, quoted by quotePaths
	bpc, minlen  string
	showAllowed  bool
	previewLines int
	llm          bool   // scores from a local LLM, in the background
	llmURL       string // llama-server
	llmJobs      string // requests in flight (llama-server -np)
}

func defaultTUIParams() tuiParams {
	return tuiParams{previewLines: 3, llmURL: "http://127.0.0.1:8080", llmJobs: "2"}
}

func cmdTUI(args []string) {
	fs, c := flags("tui")
	now := fs.Bool("now", false, "scan at once, without the launch screen")
	llm := fs.Bool("llm", false, "score the findings with a local LLM in the background")
	llmURL := fs.String("llm-url", "", "llama-server address (default: the last one used, or http://127.0.0.1:8080)")
	fs.Parse(args)
	c.finish(fs)
	if !isTerminal(0) || !isTerminal(1) {
		die(fmt.Errorf("tui: stdin and stdout must be a terminal"))
	}
	top := repoTop()
	if top == "" {
		die(fmt.Errorf("tui: not a git repository"))
	}
	allowPath := allowFilePath(c.allow)
	m := mustModel(c) // before the screen: it may print a note
	p := loadTUIParams()
	if fs.NArg() > 0 {
		p.paths = quotePaths(fs.Args())
	}
	if c.set["bpc"] || (p.bpc == "" && c.o.MinBpc > 0) {
		p.bpc = strconv.FormatFloat(c.o.MinBpc, 'f', -1, 64)
	}
	if c.set["minlen"] {
		p.minlen = strconv.Itoa(c.o.MinLen)
	}
	if *llm {
		p.llm = true
	}
	if *llmURL != "" {
		p.llmURL = *llmURL
	}

	t, err := openTTY()
	if err != nil {
		die(err)
	}
	dieHook = t.close
	defer t.close()

	if !*now {
		var ok bool
		if p, ok = t.launch(p); !ok {
			return
		}
	}
	saveTUIParams(p)
	app := &tuiApp{c: c, m: m, top: top, allowPath: allowPath, p: p, t: t, llmCh: make(chan llmResult, 64)}
	if p.llm {
		var err error
		if app.llmCache, err = openLLMCache(gitPathOf("segscan-llm.cache")); err != nil {
			app.llmCacheErr = "cache not kept: " + err.Error()
		}
	}
	app.run()
	app.stopLLM()
}

// ---------- the terminal ----------

type tty struct {
	old   *termState
	keys  chan string
	winch chan os.Signal
	done  bool
	// The reader stops while the editor has the terminal: suspend sends
	// on pause and waits for paused; resume sends on resumed.
	pause, paused, resumed chan struct{}
	gone                   chan struct{} // closed when the reader has ended
	readerPaused           bool          // the editor has the terminal
}

func openTTY() (*tty, error) {
	old, err := makeRaw(0)
	if err != nil {
		return nil, fmt.Errorf("tui: %v", err)
	}
	t := &tty{old: old, keys: make(chan string, 256), winch: make(chan os.Signal, 1),
		pause: make(chan struct{}), paused: make(chan struct{}), resumed: make(chan struct{}), gone: make(chan struct{})}
	if sig := winchSignal(); sig != nil {
		signal.Notify(t.winch, sig)
	}
	os.Stdout.WriteString("\x1b[?1049h\x1b[?25l")
	go t.read()
	return t, nil
}

func (t *tty) close() {
	if t.done {
		return
	}
	t.done = true
	t.stopReader() // what is typed from now on is the shell's
	os.Stdout.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
	restoreTerm(0, t.old)
}

// stopReader waits until the reader reads no more: it is paused, and
// stays so unless resume restarts it.
func (t *tty) stopReader() {
	if t.readerPaused {
		return
	}
	select {
	case t.pause <- struct{}{}:
		<-t.paused
	case <-t.gone:
	}
	t.readerPaused = true
}

// suspend gives the terminal back (for the editor): the reader stops
// first, so no key typed in the editor reaches the TUI. resume takes the
// terminal again and restarts the reader.
func (t *tty) suspend() {
	t.stopReader()
	os.Stdout.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
	restoreTerm(0, t.old)
}

func (t *tty) resume() {
	makeRaw(0)
	os.Stdout.WriteString("\x1b[?1049h\x1b[?25l")
	select {
	case t.resumed <- struct{}{}:
	case <-t.gone:
	}
	t.readerPaused = false
}

// read turns the bytes of stdin into key names. A read returns after
// 0.1 s without input (VTIME), so the loop sees a pause request soon, and
// a key cut between two reads (ESC [ A, a UTF-8 character) is kept until
// the rest comes; what is still pending after a quiet read is final.
func (t *tty) read() {
	defer close(t.gone)
	buf := make([]byte, 64)
	var pending []byte
	for {
		select {
		case <-t.pause:
			pending = nil
			t.paused <- struct{}{}
			<-t.resumed
			continue
		default:
		}
		n, err := os.Stdin.Read(buf)
		if n == 0 && err != nil && err != io.EOF {
			close(t.keys)
			return
		}
		pending = append(pending, buf[:n]...)
		keys, rest := decodeKeysPartial(pending, n == 0)
		pending = append(pending[:0], rest...)
		for _, k := range keys {
			select {
			case t.keys <- k:
			default: // 256 keys behind: drop
			}
		}
	}
}

var escKeys = map[string]string{
	"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left",
	"\x1bOA": "up", "\x1bOB": "down", "\x1bOC": "right", "\x1bOD": "left",
	"\x1b[5~": "pgup", "\x1b[6~": "pgdn",
	"\x1b[H": "home", "\x1b[1~": "home", "\x1bOH": "home", "\x1b[7~": "home",
	"\x1b[F": "end", "\x1b[4~": "end", "\x1bOF": "end", "\x1b[8~": "end",
	"\x1b[3~": "delete",
}

// decodeKeys splits the bytes of the terminal into keys, all of them: a
// lone ESC is "esc".
func decodeKeys(b []byte) []string {
	k, _ := decodeKeysPartial(b, true)
	return k
}

// decodeKeysPartial is decodeKeys for input that may go on: unless final,
// an ESC that may start a sequence not complete yet, or the first bytes of
// a UTF-8 character, are left in rest.
func decodeKeysPartial(b []byte, final bool) (out []string, rest []byte) {
	for len(b) > 0 {
		if !final && escPrefix(b) {
			return out, b
		}
		if !final && b[0] >= 0x80 && !utf8.FullRune(b) {
			return out, b
		}
		if b[0] == 0x1b {
			matched := false
			for seq, name := range escKeys {
				if bytes.HasPrefix(b, []byte(seq)) {
					out = append(out, name)
					b = b[len(seq):]
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			if len(b) > 1 && (b[1] == '[' || b[1] == 'O') {
				// an unknown sequence: skip to its final byte
				k := 2
				for k < len(b) && (b[k] < 0x40 || b[k] > 0x7e) {
					k++
				}
				b = b[min(k+1, len(b)):]
				continue
			}
			out = append(out, "esc")
			b = b[1:]
			continue
		}
		switch b[0] {
		case '\r', '\n':
			out = append(out, "enter")
		case 0x7f, 0x08:
			out = append(out, "backspace")
		case 0x03:
			out = append(out, "ctrl-c")
		case '\t':
			out = append(out, "tab")
		default:
			if b[0] < 0x20 {
				break
			}
			// the bytes the character took: an invalid byte is one, and
			// stands for nothing
			r, size := utf8.DecodeRune(b)
			if r != utf8.RuneError || size > 1 {
				out = append(out, string(r))
			}
			b = b[max(size, 1):]
			continue
		}
		b = b[1:]
	}
	return out, nil
}

// escPrefix reports b starting with an escape sequence not complete yet:
// ESC alone, ESC [ or ESC O, or a CSI without its final byte.
func escPrefix(b []byte) bool {
	if b[0] != 0x1b {
		return false
	}
	if len(b) == 1 {
		return true
	}
	if b[1] != '[' && b[1] != 'O' {
		return false
	}
	for k := 2; k < len(b); k++ {
		if b[k] >= 0x40 && b[k] <= 0x7e {
			return false
		}
	}
	return true
}

func (t *tty) draw(lines []string) {
	var b strings.Builder
	b.WriteString("\x1b[H")
	for i, l := range lines {
		b.WriteString(l)
		b.WriteString("\x1b[0m\x1b[K")
		if i < len(lines)-1 {
			b.WriteString("\r\n")
		}
	}
	os.Stdout.WriteString(b.String())
}

func (t *tty) size() (int, int) {
	w, h, err := termSize(1)
	if err != nil || w < 20 || h < 8 {
		return 80, 24
	}
	return w, h
}

// next waits for a key; a resize gives "resize".
func (t *tty) next() (string, bool) {
	select {
	case k, ok := <-t.keys:
		return k, ok
	case <-t.winch:
		return "resize", true
	}
}

// ---------- the launch screen ----------

func (t *tty) launch(p tuiParams) (tuiParams, bool) {
	type field struct {
		name string
		val  *string
		flag *bool
		help string
	}
	pl := strconv.Itoa(p.previewLines)
	fields := []field{
		{"paths", &p.paths, nil, `files and directories; "a b" or a\ b for a name with a space; empty: what git would commit`},
		{"bpc", &p.bpc, nil, "report only findings of at least N bits per char; empty: none"},
		{"minlen", &p.minlen, nil, "minimum length of a finding; empty: the default"},
		{"show allowed", nil, &p.showAllowed, "also list findings whose fp is in the allowlist, dimmed"},
		{"preview lines", &pl, nil, "lines shown above and below the finding"},
		{"llm", nil, &p.llm, "score the findings with a local LLM (llama-server), in the background"},
		{"llm server", &p.llmURL, nil, "address of llama-server (contrib/llm-review has a docker-compose.yml)"},
		{"llm jobs", &p.llmJobs, nil, "requests in flight: llama-server's -np"},
	}
	cur, editing := 0, false
	for {
		w, h := t.size()
		var lines []string
		lines = append(lines, ansiBold+fit(" segscan tui: what to scan", w)+ansiReset, "")
		for i, f := range fields {
			v := ""
			if f.flag != nil {
				v = "no"
				if *f.flag {
					v = "yes"
				}
			} else {
				v = *f.val
			}
			if editing && i == cur {
				v += "█"
			}
			l := fit(fmt.Sprintf("  %-14s %s", f.name, v), w)
			if i == cur {
				l = ansiReverse + l + ansiReset
			}
			lines = append(lines, l)
		}
		scan := "  [ scan ]"
		if cur == len(fields) {
			scan = ansiReverse + fit(scan, w) + ansiReset
		}
		lines = append(lines, "", scan, "")
		if cur < len(fields) {
			lines = append(lines, ansiDim+fit("  "+fields[cur].help, w)+ansiReset)
		}
		for len(lines) < h-1 {
			lines = append(lines, "")
		}
		lines = append(lines, fit(" up/down choose   enter edit, toggle or scan   esc quit", w))
		t.draw(lines[:h])

		k, ok := t.next()
		if !ok {
			return p, false
		}
		if editing {
			f := fields[cur]
			switch k {
			case "enter", "esc":
				editing = false
			case "backspace":
				if r := []rune(*f.val); len(r) > 0 {
					*f.val = string(r[:len(r)-1])
				}
			default:
				if len([]rune(k)) == 1 {
					*f.val += k
				}
			}
			continue
		}
		switch k {
		case "up", "k":
			if cur > 0 {
				cur--
			}
		case "down", "j", "tab":
			if cur < len(fields) {
				cur++
			}
		case "enter", " ":
			if cur == len(fields) {
				p.previewLines, _ = strconv.Atoi(pl)
				if p.previewLines <= 0 {
					p.previewLines = 3
				}
				return p, true
			}
			if fields[cur].flag != nil {
				*fields[cur].flag = !*fields[cur].flag
			} else if k == "enter" {
				editing = true
			}
		case "esc", "q", "ctrl-c":
			return p, false
		}
	}
}

// ---------- the session ----------

type tuiApp struct {
	c         *common
	m         *Model
	top       string
	allowPath string
	p         tuiParams
	t         *tty
	s         *tuiState
	lines     map[string][]string

	// The llm column: runLLM in the background, one generation per scan.
	llmCh                      chan llmResult
	llmGen                     int
	llmCancel                  func()
	llmCache                   *llmCache
	llmTotal, llmDone, llmErrs int
	llmFatal                   string
	llmCacheErr                string // the cache works in memory only, and why
}

// next waits for a key, a resize or an llm score; a score is applied here
// and gives "llm", for a redraw.
func (a *tuiApp) next() (string, bool) {
	select {
	case k, ok := <-a.t.keys:
		return k, ok
	case <-a.t.winch:
		return "resize", true
	case r := <-a.llmCh:
		a.llmApply(r)
		return "llm", true
	}
}

// startLLM scores the rows of a new scan; the run of the scan before stops.
func (a *tuiApp) startLLM(prompts [][]llmMessage) {
	a.stopLLM()
	a.llmGen++
	a.llmTotal, a.llmDone, a.llmErrs, a.llmFatal = 0, 0, 0, ""
	if !a.p.llm || a.llmCache == nil {
		return
	}
	for _, p := range prompts {
		if p != nil {
			a.llmTotal++
		}
	}
	if a.llmTotal > 0 {
		ctx, cancel := context.WithCancel(context.Background())
		a.llmCancel = cancel
		jobs, _ := strconv.Atoi(strings.TrimSpace(a.p.llmJobs))
		go runLLM(ctx, a.p.llmURL, jobs, a.llmGen, prompts, a.llmCache, a.llmCh)
	}
	a.llmStatus()
}

func (a *tuiApp) stopLLM() {
	if a.llmCancel != nil {
		a.llmCancel()
		a.llmCancel = nil
	}
}

func (a *tuiApp) llmApply(r llmResult) {
	if r.gen != a.llmGen {
		return // from the scan before
	}
	switch {
	case r.index < 0:
		a.llmFatal = r.err.Error()
	case r.err != nil:
		a.llmErrs++
	default:
		a.llmDone++
		if r.index < len(a.s.rows) {
			a.s.rows[r.index].llm, a.s.rows[r.index].hasLLM = r.score, true
			if a.s.sortMode == sortLLM {
				a.s.rebuild()
			}
		}
	}
	a.llmStatus()
}

func (a *tuiApp) llmStatus() {
	switch {
	case !a.p.llm || a.llmTotal == 0:
		a.s.llmStatus = ""
	case a.llmFatal != "":
		a.s.llmStatus = "llm: " + a.llmFatal
	default:
		a.s.llmStatus = fmt.Sprintf("llm %d/%d", a.llmDone, a.llmTotal)
		if a.llmErrs > 0 {
			a.s.llmStatus += fmt.Sprintf(" (%d failed)", a.llmErrs)
		}
	}
	if a.s.llmStatus != "" && a.llmCacheErr != "" {
		a.s.llmStatus += "; " + a.llmCacheErr
	}
}

func (a *tuiApp) run() {
	a.scan()
	for {
		a.s.w, a.s.h = a.t.size()
		a.s.clamp()
		a.t.draw(a.s.render())
		k, ok := a.next()
		if !ok {
			return
		}
		if k != "resize" {
			a.s.key(k)
		}
		switch {
		case a.s.quit:
			acts := a.s.planActions()
			if a.s.applyOnQuit && len(acts) > 0 {
				// Applied with the screen still ours: on an error the
				// session stays, with its marks, as after w.
				p := &plan{top: a.top, allowPath: a.allowPath, actions: acts}
				r, err := p.apply(false)
				if err != nil {
					lines := append(applyLines(r), "error: "+err.Error(), "",
						"the marks are kept: fix the error, then save (w) or quit (q) again")
					a.s.quit, a.s.applyOnQuit = false, false
					a.scan()
					a.s.dialog = &tuiDialog{title: "Not saved", lines: lines, keys: "any key", on: func(*tuiState, string) bool { return true }}
					continue
				}
				check := a.check() // as after w
				a.t.close()
				printApply(r, nil)
				for _, l := range check {
					fmt.Println(show(l))
				}
				return
			}
			a.t.close()
			return
		case a.s.saveNow:
			a.s.saveNow = false
			a.save()
		case a.s.editFile != "":
			a.edit(a.s.editFile, a.s.editLine)
			a.s.editFile = ""
		case a.s.rescan:
			a.s.rescan = false
			a.scan()
		}
	}
}

// scan (re)builds the list. Marks on a file that has not changed are kept;
// those on a changed file are dropped and said so.
func (a *tuiApp) scan() {
	o := a.c.o
	if v, err := strconv.ParseFloat(strings.TrimSpace(a.p.bpc), 64); err == nil && v >= 0 {
		o.MinBpc = v
	} else if strings.TrimSpace(a.p.bpc) == "" {
		o.MinBpc = 0
	}
	if v, err := strconv.Atoi(strings.TrimSpace(a.p.minlen)); err == nil && v > 0 {
		o.MinLen = v
	}
	allow := loadAllow(a.c.allow, !a.c.noDef)
	var rows []*tuiRow
	var prompts [][]llmMessage // the llm prompt of each row, nil: no question
	hashes := map[string]string{}
	pem := map[string]bool{}
	outside := 0
	fpFiles := map[string]map[string]int{}
	// The scan sees every fingerprint (path: lines still skip files); the
	// rows are the ones not allowed, or all in "show allowed" mode. A
	// needs every file with the fingerprint, shown or not.
	noFP := &allowList{fp: map[string]bool{}, paths: allow.paths, words: allow.words}
	sc := &fileScan{sc: NewScanner(a.m, o), allow: noFP}
	for _, f := range scanFiles(splitPaths(a.p.paths), false) {
		rp := repoPath(f)
		// The actions name repository paths: a file outside the checkout
		// cannot take one.
		if filepath.IsAbs(rp) || rp == ".." || strings.HasPrefix(rp, "../") {
			outside++
			continue
		}
		if allow.skipPath(rp) {
			continue
		}
		data, ok := readText(f)
		if !ok {
			continue
		}
		hashes[rp] = fileHash(data)
		// A private key, allowed or not: F (path:) would hide it.
		if bytes.Contains(data, []byte("-----BEGIN ")) && bytes.Contains(data, []byte("PRIVATE KEY")) {
			pem[rp] = true
		}
		var lines [][]byte // split once a row of the file needs a prompt
		sc.out = func(x Finding) {
			fp := x.FP()
			if fpFiles[fp] == nil {
				fpFiles[fp] = map[string]int{}
			}
			fpFiles[fp][rp]++
			allowed := allow.allowFP(fp, rp)
			if allowed && !a.p.showAllowed {
				return
			}
			row := &tuiRow{f: x, file: rp, fp: fp, allowed: allowed}
			var prompt []llmMessage
			switch {
			case !a.p.llm:
			case x.Kind == kindPEM:
				row.llm, row.hasLLM = 1, true // a private key: nothing to ask
			default:
				if lines == nil {
					lines = bytes.Split(data, []byte("\n"))
				}
				var line []byte
				if x.Line >= 1 && x.Line <= len(lines) {
					line = bytes.TrimRight(lines[x.Line-1], "\r")
				}
				prompt = llmPrompt(rp, x, line)
			}
			rows = append(rows, row)
			prompts = append(prompts, prompt)
		}
		sc.rel = rp
		sc.data(f, data)
	}
	old := a.s
	a.s = newTUIState(rows)
	a.s.hashes = hashes
	a.s.pemFiles = pem
	a.s.fpFiles = fpFiles
	a.s.previewLines = a.p.previewLines
	a.lines = map[string][]string{}
	a.s.source = a.source
	a.s.ignore = func(f string) bool { _, inHead, _ := (&plan{top: a.top}).gitState(f); return inHead }
	var msgs []string
	if old != nil {
		if dropped := a.s.carryMarks(old); dropped > 0 {
			msgs = append(msgs, fmt.Sprintf("%d mark(s) dropped: their files changed", dropped))
		}
	}
	if outside > 0 {
		msgs = append(msgs, fmt.Sprintf("%d file(s) outside the repository left out", outside))
	}
	a.s.msg = strings.Join(msgs, "; ")
	a.startLLM(prompts) // the scores fill in as they come
}

func (a *tuiApp) source(f string) []string {
	if l, ok := a.lines[f]; ok {
		return l
	}
	data, _ := os.ReadFile(f)
	l := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	a.lines[f] = l
	return l
}

// save shows what the plan will do, applies it on y, checks the tree and
// rescans.
func (a *tuiApp) save() {
	p := &plan{top: a.top, allowPath: a.allowPath, actions: a.s.planActions()}
	r, err := p.apply(true)
	lines := applyLines(r)
	if err != nil {
		lines = append(lines, "error: "+err.Error())
	}
	apply := false
	a.s.dialog = &tuiDialog{title: "Save: apply these changes?", lines: lines, keys: "y apply   n back",
		on: func(s *tuiState, k string) bool {
			switch k {
			case "y":
				apply = true
				return true
			case "n", "esc":
				return true
			}
			return false
		}}
	for a.s.dialog != nil {
		a.s.w, a.s.h = a.t.size()
		a.t.draw(a.s.render())
		k, ok := a.next()
		if !ok {
			return
		}
		if k != "resize" {
			a.s.key(k)
		}
	}
	if !apply {
		return
	}
	r, err = p.apply(false)
	lines = applyLines(r)
	if err != nil {
		lines = append(lines, "error: "+err.Error())
	}
	lines = append(lines, "")
	lines = append(lines, a.check()...)
	if err == nil {
		a.s.clearMarks()
	} else {
		// Stopped half way: the marks stay for another try (every action
		// is idempotent); the rescan drops those on files that changed.
		lines = append(lines, "", "the marks are kept: fix the error and save again")
	}
	a.scan()
	a.s.dialog = &tuiDialog{title: "Saved", lines: lines, keys: "any key", on: func(*tuiState, string) bool { return true }}
}

// check runs the working-tree checks of segscan check, as cmdCheck does
// without flags, in a .sec/ repository.
func (a *tuiApp) check() []string {
	top := secRoot()
	if top == "" {
		return []string{"(no .sec/: segscan check not run)"}
	}
	finds, why, err := checkWorktree(top) // what segscan check prints
	if err != nil {
		return []string{"segscan check: " + err.Error()}
	}
	note := ""
	if why != "" {
		note = " (known values not checked: " + why + ")"
	}
	if len(finds) == 0 {
		return []string{"segscan check: clean" + note}
	}
	out := []string{fmt.Sprintf("segscan check: %d problem(s)%s", len(finds), note)}
	for _, f := range finds {
		out = append(out, fmt.Sprintf("  %s:%d  %s  %s", f.File, f.Line, f.Check, f.Msg))
	}
	return out
}

func (a *tuiApp) edit(file string, line int) {
	ed := os.Getenv("VISUAL")
	if ed == "" {
		ed = os.Getenv("EDITOR")
	}
	if ed == "" {
		ed = "vi"
	}
	a.t.suspend()
	// "./" before a relative name: a file named -Ssession.vim must not
	// be an option of the editor (not every editor knows "--")
	if !filepath.IsAbs(file) {
		file = "./" + file
	}
	// Through the shell, as git runs its editor: $VISUAL may quote a path
	// with spaces or hold arguments; the line and the file go in as "$@".
	cmd := exec.Command("sh", "-c", ed+` "$@"`, "sh", fmt.Sprintf("+%d", line), file)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	a.t.resume()
	a.scan()
	if err != nil {
		a.s.msg = "editor: " + err.Error()
	}
}

func applyLines(r applyResult) []string {
	var out []string
	out = append(out, r.Done...)
	for _, w := range r.Warn {
		out = append(out, "warning: "+w)
	}
	for _, s := range r.Skipped {
		out = append(out, "not done: "+s)
	}
	if len(out) == 0 {
		out = append(out, "nothing to do")
	}
	return out
}

func printApply(r applyResult, err error) {
	for _, l := range applyLines(r) {
		fmt.Println(show(l)) // file names may hold control characters
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "segscan:", show(err.Error())) // it may name a file
	}
}

// ---------- settings: segscan-tui in the git directory ----------

func tuiParamsPath() string { return gitPathOf("segscan-tui") }

// gitPathOf is a file in the git directory (local, never committed; in a
// linked worktree .git is a file), "" outside git.
func gitPathOf(name string) string {
	p, err := gitOut("rev-parse", "--git-path", name)
	if err != nil {
		return ""
	}
	return p
}

func loadTUIParams() tuiParams {
	data, err := os.ReadFile(tuiParamsPath())
	if err != nil {
		return defaultTUIParams()
	}
	return parseTUIParams(data)
}

// parseTUIParams reads segscan-tui. The paths value is taken as written
// after "= ": a trailing "\ " is an escaped space of a name.
func parseTUIParams(data []byte) tuiParams {
	p := defaultTUIParams()
	for _, l := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		raw := strings.TrimSuffix(strings.TrimPrefix(v, " "), "\r")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "paths":
			p.paths = raw
		case "bpc":
			p.bpc = v
		case "minlen":
			p.minlen = v
		case "show_allowed":
			p.showAllowed = v == "yes"
		case "preview_lines":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				p.previewLines = n
			}
		case "llm":
			p.llm = v == "yes"
		case "llm_url":
			p.llmURL = v
		case "llm_jobs":
			p.llmJobs = v
		}
	}
	return p
}

func saveTUIParams(p tuiParams) {
	path := tuiParamsPath()
	if path == "" {
		return
	}
	atomicWrite(path, []byte(encodeTUIParams(p)), 0o644)
}

func encodeTUIParams(p tuiParams) string {
	yes := "no"
	if p.showAllowed {
		yes = "yes"
	}
	paths := p.paths
	if strings.ContainsAny(paths, "\r\n") {
		paths = "" // a line of its own would end the value: not kept
	}
	clean := func(s string) string { return strings.NewReplacer("\r", "", "\n", "").Replace(s) }
	llm := "no"
	if p.llm {
		llm = "yes"
	}
	return fmt.Sprintf("# segscan tui settings\npaths = %s\nbpc = %s\nminlen = %s\nshow_allowed = %s\npreview_lines = %d\nllm = %s\nllm_url = %s\nllm_jobs = %s\n",
		paths, clean(p.bpc), clean(p.minlen), yes, p.previewLines, llm, clean(p.llmURL), clean(p.llmJobs))
}

// splitPaths splits the paths field at white space; "..." and a backslash
// keep a space (or a quote) in a name.
func splitPaths(s string) []string {
	var out []string
	var cur strings.Builder
	in, quoted := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			in = true
		case c == '"':
			quoted, in = !quoted, true
		case (c == ' ' || c == '\t') && !quoted:
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// quotePaths is the inverse of splitPaths.
func quotePaths(ps []string) string {
	q := make([]string, len(ps))
	for i, p := range ps {
		var b strings.Builder
		for _, c := range []byte(p) {
			if c == ' ' || c == '\t' || c == '"' || c == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		}
		q[i] = b.String()
	}
	return strings.Join(q, " ")
}
