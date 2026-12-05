//go:build linux

package main

// segscan import with a quarantine (DESIGN.md 6.3):
//
//	sudo segscan import (-node N | -map SRC=DST...) [-list FILE] [-secret NAME] PATH...
//	                                  live files -> .git/segscan-import, as they are
//	segscan import [-status] [PATH...]  what -apply would do, and what blocks it
//	segscan import -apply [PATH...]     known values -> placeholders, checks, into the tree
//	segscan import -drop [PATH...]      forget quarantined files
//
// A value in the working tree is the ordinary state of an import; one in a
// commit is a leak. So the live files land first where git cannot reach
// them: inside .git, which no git add (not even -f) and no git clean
// touches. A copy of the whole clone (tar, rsync) still takes them along;
// MANUAL.md 9.1 says so. They are reviewed there with the usual tools, keys are added,
// noise is allowlisted, and -apply moves them into the tree only when the
// known values are replaced and nothing the statistical scanner or check 6
// finds is left unresolved.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const quarDir = "segscan-import"

// qEntry is one quarantined file: index line
// rp TAB type TAB mode TAB owner TAB group TAB source [TAB secret=NAME].
type qEntry struct {
	RP, Type, Mode, Owner, Group, Src, Secret string
}

type quarantine struct {
	fd      int // .git/segscan-import, -1 when there is none yet
	entries []*qEntry
}

// openQuarantine opens .git/segscan-import through descriptors of the
// repository top; with create it is made (mode 0700, the invoker's).
func openQuarantine(r *repoView, create bool) *quarantine {
	q := &quarantine{fd: -1}
	gfd, err := walkDirs(r.fd, ".git", false)
	if err != nil {
		die(fmt.Errorf("the quarantine lives in .git/%s, and .git is not a directory here (%v); a worktree or submodule checkout is not supported", quarDir, err))
	}
	defer syscall.Close(gfd)
	fd, err := openSubdir(gfd, quarDir, create)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return q
		}
		die(fmt.Errorf(".git/%s: %v", quarDir, err))
	}
	if err := checkOwned(".git/"+quarDir, fd, true); err != nil {
		syscall.Close(fd)
		die(err)
	}
	q.fd = fd
	data, _, err := readAt(fd, "index")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		die(fmt.Errorf(".git/%s/index: %v", quarDir, err))
	}
	for no, l := range strings.Split(string(data), "\n") {
		if l == "" || l[0] == '#' {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) < 6 || len(f) > 7 {
			die(fmt.Errorf(".git/%s/index:%d: bad line", quarDir, no+1))
		}
		e := &qEntry{RP: f[0], Type: f[1], Mode: f[2], Owner: f[3], Group: f[4], Src: f[5]}
		if len(f) == 7 {
			e.Secret = strings.TrimPrefix(f[6], "secret=")
		}
		q.entries = append(q.entries, e)
	}
	return q
}

func (q *quarantine) close() {
	if q.fd >= 0 {
		syscall.Close(q.fd)
	}
}

func (q *quarantine) save() error {
	sort.Slice(q.entries, func(i, j int) bool { return q.entries[i].RP < q.entries[j].RP })
	var b strings.Builder
	b.WriteString("# segscan quarantine: repository path, type, mode, owner, group, source[, secret=name]\n")
	for _, e := range q.entries {
		f := []string{e.RP, e.Type, e.Mode, e.Owner, e.Group, e.Src}
		if e.Secret != "" {
			f = append(f, "secret="+e.Secret)
		}
		b.WriteString(strings.Join(f, "\t") + "\n")
	}
	return writeAt(q.fd, "index", []byte(b.String()), 0o600)
}

func (q *quarantine) find(rp string) int {
	for i, e := range q.entries {
		if e.RP == rp {
			return i
		}
	}
	return -1
}

// put stores one file (a symlink as a symlink) under files/<rp>.
func (q *quarantine) put(e *qEntry, data []byte) error {
	pfd, err := walkDirs(q.fd, path.Join("files", path.Dir(e.RP)), true)
	if err != nil {
		return err
	}
	defer syscall.Close(pfd)
	base := path.Base(e.RP)
	if st, err := lstatAt(pfd, base); err == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		// An empty directory left from earlier entries goes; one with
		// quarantined files below it is in the way.
		if err := rmdirAt(pfd, base); err != nil {
			return fmt.Errorf("%s: quarantined files are below it; segscan import -drop %s first", e.RP, e.RP)
		}
	}
	if e.Type == "l" {
		err = symlinkAt(pfd, string(data), base)
	} else {
		err = writeAt(pfd, base, data, 0o600)
	}
	if err != nil {
		return err
	}
	if i := q.find(e.RP); i >= 0 {
		q.entries[i] = e
	} else {
		q.entries = append(q.entries, e)
	}
	return nil
}

// read returns a quarantined file as it is now: the user may have edited it.
func (q *quarantine) read(e *qEntry) ([]byte, error) {
	pfd, err := walkDirs(q.fd, path.Join("files", path.Dir(e.RP)), false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(pfd)
	if e.Type == "l" {
		t, err := readlinkAt(pfd, path.Base(e.RP))
		return []byte(t), err
	}
	data, _, err := readAt(pfd, path.Base(e.RP))
	return data, err
}

func (q *quarantine) remove(e *qEntry) {
	if pfd, err := walkDirs(q.fd, path.Join("files", path.Dir(e.RP)), false); err == nil {
		syscall.Unlinkat(pfd, path.Base(e.RP))
		syscall.Close(pfd)
	}
	// Prune the directories this left empty, up to files/.
	for dir := path.Dir(e.RP); dir != "." && dir != "/"; dir = path.Dir(dir) {
		pfd, err := walkDirs(q.fd, path.Join("files", path.Dir(dir)), false)
		if err != nil {
			break
		}
		err = rmdirAt(pfd, path.Base(dir))
		syscall.Close(pfd)
		if err != nil {
			break // not empty: neither is anything above it
		}
	}
	if i := q.find(e.RP); i >= 0 {
		q.entries = append(q.entries[:i], q.entries[i+1:]...)
	}
}

// selected: no filter, or rp is a filter path or lies below one.
func selected(rp string, filter []string) bool {
	if len(filter) == 0 {
		return true
	}
	for _, f := range filter {
		f = strings.Trim(cleanRel(f), "/")
		if rp == f || strings.HasPrefix(rp, f+"/") {
			return true
		}
	}
	return false
}

// ---------- live paths -> repository paths ----------

type pathMap struct{ src, dst string }

func parseMap(v string) (pathMap, error) {
	src, dst, ok := strings.Cut(v, "=")
	src = path.Clean(src)
	dst = strings.Trim(cleanRel(dst), "/")
	switch {
	case !ok || !path.IsAbs(src):
		return pathMap{}, fmt.Errorf("-map %q: expected /SOURCE=REPO/PATH", v)
	case dst == "." || dst == "" || dst == ".." || strings.HasPrefix(dst, "../"):
		return pathMap{}, fmt.Errorf("-map %q: the destination must be a directory inside the repository", v)
	case dst == ".git" || strings.HasPrefix(dst, ".git/") || dst == secDir || strings.HasPrefix(dst, secDir+"/"):
		return pathMap{}, fmt.Errorf("-map %q: not into .git or %s", v, secDir)
	}
	return pathMap{src, dst}, nil
}

// mapPath maps an absolute live path by the longest matching source.
func mapPath(maps []pathMap, abs string) (string, bool) {
	best := -1
	for i, m := range maps {
		if (m.src == "/" || abs == m.src || strings.HasPrefix(abs, m.src+"/")) && (best < 0 || len(m.src) > len(maps[best].src)) {
			best = i
		}
	}
	if best < 0 || abs == maps[best].src {
		return "", false
	}
	return path.Join(maps[best].dst, strings.TrimPrefix(abs, maps[best].src)), true
}

// readList: one path per line, # comments, "-" for stdin.
func readList(name string) []string {
	var data []byte
	var err error
	if name == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(name)
	}
	if err != nil {
		die(err)
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			out = append(out, l)
		}
	}
	return out
}

// walkLive lists the regular files and symlinks below the live directory
// abs, never through a symlink.
func walkLive(abs string, out *[]string) error {
	fd, err := openDirPinned(abs, false)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	names, err := listDir(fd)
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		p := path.Join(abs, n)
		st, err := lstatAt(fd, n)
		if err != nil {
			return err
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			if err := walkLive(p, out); err != nil {
				return err
			}
		case syscall.S_IFREG, syscall.S_IFLNK:
			*out = append(*out, p)
		default:
			fmt.Fprintf(os.Stderr, "segscan: %s: not a regular file or symlink, skipped\n", p)
		}
	}
	return nil
}

// ---------- the command ----------

func cmdImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	status := fs.Bool("status", false, "show what -apply would do and what blocks it (the default without paths)")
	apply := fs.Bool("apply", false, "replace known values, check, and move quarantined files into the tree")
	drop := fs.Bool("drop", false, "forget quarantined files (all, or those under the paths given)")
	dry := fs.Bool("n", false, "with paths: print where the files would go, write nothing")
	node := fs.String("node", "", "short for -map /=<the node's root>")
	list := fs.String("list", "", "read live paths from this file, one per line (- for stdin)")
	secret := fs.String("secret", "", "the one file given is a secret file of this name: into the keystore on -apply, never into the tree")
	var maps, accept, forms multiFlag
	fs.Var(&maps, "map", "SOURCE=DEST: live path prefix -> repository directory (repeatable; the longest source wins)")
	fs.Var(&accept, "accept", "on -status/-apply: replace this key although its value is short or common (repeatable, or comma-separated)")
	fs.Var(&forms, "form", "on -status/-apply: FILE:LINE=TRANSFORM for an occurrence that fits several (bare for none; repeatable)")
	fs.Parse(args)
	modes := 0
	for _, b := range []bool{*status, *apply, *drop} {
		if b {
			modes++
		}
	}
	paths := fs.Args()
	importing := len(maps) > 0 || *node != "" || *list != ""
	switch {
	case modes > 1 || modes == 1 && importing:
		die(fmt.Errorf("import: -status, -apply and -drop take repository paths only, one of them at a time"))
	case modes == 0 && !importing && len(paths) > 0:
		die(fmt.Errorf("import: give -node or -map to say where the files go in the repository"))
	}
	r := openRepo()
	defer syscall.Close(r.fd)
	if modes == 0 && !importing {
		*status = true
	}
	if *drop {
		q := openQuarantine(r, false)
		defer q.close()
		n := 0
		for _, e := range append([]*qEntry{}, q.entries...) {
			if selected(e.RP, paths) {
				q.remove(e)
				fmt.Println("dropped", e.RP)
				n++
			}
		}
		if n > 0 {
			if err := q.save(); err != nil {
				die(err)
			}
		}
		fmt.Fprintf(os.Stderr, "segscan: %d file(s) dropped, %d left in quarantine\n", n, len(q.entries))
		return
	}
	if *status || *apply {
		reviewQuarantine(r, paths, parseImportOpts(accept, forms), *apply)
		return
	}

	// Into the quarantine.
	var pm []pathMap
	if *node != "" {
		pm = append(pm, pathMap{"/", nodeRootMaybe(r, *node, true)})
	}
	for _, m := range maps {
		x, err := parseMap(m)
		if err != nil {
			die(err)
		}
		pm = append(pm, x)
	}
	if len(pm) == 0 {
		die(fmt.Errorf("import: give -node or -map to say where the files go in the repository"))
	}
	if *list != "" {
		paths = append(paths, readList(*list)...)
	}
	if len(paths) == 0 {
		die(fmt.Errorf("import: no live paths given"))
	}
	var files []string
	for _, p := range paths {
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
			die(fmt.Errorf("%s: give a clean absolute path", p))
		}
		fd, err := openDirPinned(p, false)
		if err == nil {
			syscall.Close(fd)
			if err := walkLive(p, &files); err != nil {
				die(err)
			}
			continue
		}
		files = append(files, p)
	}
	if *secret != "" && (len(files) != 1 || !validName(*secret)) {
		die(fmt.Errorf("import -secret: give a valid name and exactly one file"))
	}
	var q *quarantine
	if !*dry {
		q = openQuarantine(r, true)
		defer q.close()
	}
	var problems []string
	type staged struct {
		e    *qEntry
		data []byte
	}
	var todo []staged
	for _, abs := range files {
		rp, ok := mapPath(pm, abs)
		if !ok {
			problems = append(problems, abs+": no -map source covers it")
			continue
		}
		if strings.ContainsAny(rp, "\t\n\r") || strings.ContainsAny(abs, "\t\n\r") {
			problems = append(problems, abs+": TAB or line break in the path")
			continue
		}
		lf, err := readLive(abs)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		e := &qEntry{RP: rp, Type: "f", Mode: fmt.Sprintf("%04o", lf.mode), Owner: lf.owner, Group: lf.group, Src: abs}
		switch {
		case *secret != "":
			if lf.link || len(lf.data) == 0 {
				problems = append(problems, abs+": a secret file must be a non-empty regular file")
				continue
			}
			if _, under := r.cfg.nodeRoot(rp); !under {
				problems = append(problems, rp+": a secret file needs a manifest entry, so it must go under a node root ("+strings.Join(r.cfg.Roots, ", ")+")")
				continue
			}
			e.Type, e.Secret = "s", *secret
		case lf.link:
			e.Type = "l"
		}
		todo = append(todo, staged{e, lf.data})
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "segscan:", p)
		}
		fmt.Fprintf(os.Stderr, "segscan: %d problem(s); nothing quarantined\n", len(problems))
		os.Exit(1)
	}
	for _, t := range todo {
		verb := "quarantined"
		if *dry {
			verb = "would quarantine"
		}
		fmt.Printf("%s %s -> %s (%s %s %s:%s)\n", verb, t.e.Src, t.e.RP, t.e.Type, t.e.Mode, t.e.Owner, t.e.Group)
		if *dry {
			continue
		}
		if err := q.put(t.e, t.data); err != nil {
			// The copies made so far stay, and stay listed: put records an
			// entry only once its copy is written.
			if serr := q.save(); serr != nil {
				fmt.Fprintln(os.Stderr, "segscan:", serr)
			}
			die(err)
		}
	}
	if *dry {
		return
	}
	if err := q.save(); err != nil {
		die(err)
	}
	fmt.Fprintf(os.Stderr, "segscan: %d file(s) in .git/%s (as they are, values included; git cannot reach them there)\n", len(todo), quarDir)
	fmt.Fprintln(os.Stderr, "segscan: next: segscan import -status, add keys or allowlist the noise, then segscan import -apply")
}

func parseImportOpts(accept, forms []string) importOpts {
	o := importOpts{accept: map[string]bool{}, forms: map[string]string{}}
	for _, a := range accept {
		for _, n := range splitList(a) {
			o.accept[n] = true
		}
	}
	for _, f := range forms {
		left, chain, ok := strings.Cut(f, "=")
		i := strings.LastIndexByte(left, ':')
		if !ok || i <= 0 {
			die(fmt.Errorf("-form %q: expected FILE:LINE=TRANSFORM", f))
		}
		if _, err := strconv.Atoi(left[i+1:]); err != nil {
			die(fmt.Errorf("-form %q: bad line number", f))
		}
		if chain == "bare" {
			chain = ""
		}
		for _, t := range strings.Split(chain, ":") {
			if chain != "" && !knownTransforms[t] {
				die(fmt.Errorf("-form %q: unknown transform %s", f, t))
			}
		}
		// The file may be named by its repository path (with or without a
		// leading /) or by its live path; both are kept without the /, and
		// the review matches either (formsFor).
		o.forms[strings.TrimLeft(cleanRel(left[:i]), "/")+left[i:]] = chain
	}
	return o
}

// formsFor gives the -form choices of one quarantined file under its
// repository path, whichever way the user named it.
func formsFor(o importOpts, e *qEntry) importOpts {
	out := importOpts{accept: o.accept, forms: map[string]string{}}
	live := strings.TrimLeft(e.Src, "/")
	for k, v := range o.forms {
		i := strings.LastIndexByte(k, ':')
		switch k[:i] {
		case e.RP, live:
			out.forms[e.RP+k[i:]] = v
		}
	}
	return out
}

// ---------- review and apply ----------

type qProblem struct {
	line, col int
	kind, msg string
}

type qResult struct {
	e        *qEntry
	out      []byte // what goes into the tree (f), the link target (l), the secret (s)
	note     string
	problems []qProblem
}

func reviewQuarantine(r *repoView, filter []string, o importOpts, apply bool) {
	q := openQuarantine(r, false)
	defer q.close()
	var todo []*qEntry
	hasSecret := false
	for _, e := range q.entries {
		if selected(e.RP, filter) {
			todo = append(todo, e)
			hasSecret = hasSecret || e.Type == "s"
		}
	}
	if len(todo) == 0 {
		fmt.Fprintln(os.Stderr, "segscan: the quarantine is empty (sudo segscan import -node N /etc/...)")
		return
	}
	write := apply && hasSecret
	ks := mustKeystore(r.top, r.cfg, write, false)
	defer ks.close()

	extra := map[string]bool{}
	man := map[string]*mEntry{}
	for _, e := range r.man {
		man[e.Path] = e
	}
	// The chains in use anywhere in the tree, as check collects them: not
	// only the manifest's files, -map puts files outside the node roots.
	if err := walkTree(r.fd, "", func(data []byte) { chainsUsed(data, extra) }); err != nil {
		die(err)
	}
	// Chains used in the quarantined copies count too (a placeholder written
	// by hand with three or four transforms).
	for _, e := range q.entries {
		if e.Type == "f" {
			if data, err := q.read(e); err == nil {
				chainsUsed(data, extra)
			}
		}
	}
	chains := searchChains(extra)
	kfs := buildKeyForms(r.names, ks, chains)
	// Secret files waiting in the quarantine are searched as if they were
	// in the keystore already, selected or not: none of their values may
	// reach the tree, in this -apply or in one before them.
	pending := *ks
	pending.files = append([]ksFile{}, ks.files...)
	for _, e := range q.entries {
		if e.Type == "s" {
			if data, err := q.read(e); err == nil && len(data) > 0 {
				pending.files = append(pending.files, ksFile{Name: e.Secret + " (quarantined)", Data: data})
			}
		}
	}
	matcher := buildMatcher(&pending, extra)
	// The statistical scan keeps its default exclusions; a binary that
	// cannot be read fully is allowed only by .sec/allow itself, as check
	// does.
	allow := loadAllow("", true)
	explicit := &allowList{fp: map[string]bool{}}
	if data, link, err := r.read(secDir + "/allow"); err == nil && !link {
		allow.add(data)
		explicit.add(data)
	}
	var model *Model
	if raw, link, err := r.read(secDir + "/segscan.model"); err == nil && !link {
		model, _ = decodeModel(bytes.NewReader(raw), secDir+"/segscan.model")
	}
	model = combine(model, baseModel)
	opts := defaultOpts
	opts.Skip = r.cfg.SkipUUIDs
	if opts.Skip == skipOff {
		opts.Skip = skipPlaceholders // our own placeholders are never findings
	}
	if r.cfg.ScanBpc > 0 {
		opts.MinBpc = r.cfg.ScanBpc
	}
	if r.cfg.ScanMinLen > 0 {
		opts.MinLen = r.cfg.ScanMinLen
	}

	var results []*qResult
	for _, e := range todo {
		res := &qResult{e: e}
		results = append(results, res)
		add := func(line, col int, kind, format string, a ...any) {
			res.problems = append(res.problems, qProblem{line, col, kind, fmt.Sprintf(format, a...)})
		}
		data, err := q.read(e)
		if err != nil {
			add(0, 0, "quarantine", "%v", err)
			continue
		}
		if err := treeDirsOK(r, path.Dir(e.RP)); err != nil {
			add(0, 0, "tree", "%v", err)
		}
		if fd, err := walkDirs(r.fd, e.RP, false); err == nil {
			syscall.Close(fd)
			add(0, 0, "tree", "a directory is in the way in the tree")
		}
		existing, exLink, exErr := r.read(e.RP)
		switch e.Type {
		case "s":
			if exErr == nil {
				add(0, 0, "tree", "a secret file must not be in the tree (git rm it first)")
			}
			res.out, res.note = data, "secret file "+e.Secret+" -> keystore"
		case "l":
			res.out, res.note = data, "symlink -> "+string(data)
			found, _ := matcher.knownFindings(e.RP, data)
			for _, f := range found {
				add(0, 0, ckKnown, "the symlink target holds a %s", f.Msg)
			}
		default:
			if exErr != nil || exLink {
				existing = nil
			}
			if !isTextFile(data) {
				res.out, res.note = data, "binary, copied as is"
				found, why := matcher.knownFindings(e.RP, data)
				for _, f := range found {
					add(0, 0, ckKnown, "%s; a binary file with a value belongs in the keystore (import -secret)", f.Msg)
				}
				if why != "" && !allowedBinary(explicit, e.RP) {
					add(0, 0, ckKnown, "binary file not fully scanned (%s); allow it with segscan allow path %s, or import it with -secret", why, e.RP)
				}
				break
			}
			rep := replaceValues(data, e.RP, e.RP, kfs, existing, r, ks, formsFor(o, e))
			for _, p := range rep.problems {
				// "rp:LINE:COL: message" puts the place into its columns.
				line, col := 0, 0
				if rest, ok := strings.CutPrefix(p, e.RP+":"); ok {
					if f := strings.SplitN(rest, ":", 3); len(f) == 3 {
						l, err1 := strconv.Atoi(f[0])
						c, err2 := strconv.Atoi(f[1])
						if err1 == nil && err2 == nil {
							line, col, p = l, c, strings.TrimSpace(f[2])
						}
					}
				}
				add(line, col, "replace", "%s", p)
			}
			if len(rep.problems) > 0 {
				break
			}
			// Placeholders written into the copy by hand count: the
			// result must expand to what the copy expands to, and those
			// placeholders must be valid themselves.
			want, perrs := expandText(data, e.RP, r.names, ks.keys)
			for _, pe := range perrs {
				add(0, 0, "placeholder", "%s", strings.TrimPrefix(pe, e.RP+":"))
			}
			if len(perrs) > 0 {
				break
			}
			back, errs := expandText(rep.out, e.RP, r.names, ks.keys)
			if len(errs) > 0 || !bytes.Equal(back, want) {
				add(0, 0, "roundtrip", "the result does not expand back to the quarantined file")
				break
			}
			// Every placeholder in the result, hand-written ones included,
			// must be used inside its key's scope, as check requires.
			for no, line := range bytes.Split(rep.out, []byte("\n")) {
				good, _ := parsePlaceholders(line)
				for _, ph := range good {
					if k := r.names.ByName[ph.Name]; k != nil && len(k.Scope) > 0 {
						if _, ok := matchAny(k.Scope, e.RP); !ok {
							add(no+1, ph.Col+1, "names", "key %s used outside its scope (%s)", ph.Name, strings.Join(k.Scope, ","))
						}
					}
				}
			}
			found, _ := matcher.knownFindings(e.RP, rep.out)
			for _, f := range found {
				add(f.Line, f.Col, ckKnown, "%s is left after replacement", f.Msg)
			}
			if model != nil && !allow.skipPath(e.RP) {
				fs := &fileScan{sc: NewScanner(model, opts), allow: allow, rel: e.RP, out: func(f Finding) {
					text := f.Text
					if f.Kind == kindPEM {
						text = f.Label
					} else if len(text) > 10 {
						text = text[:10] + "..."
					}
					add(f.Line, f.Col, "statistical", "fp %s %q %.1f bits/char: a secret? segscan key add/set and -status again; not one? segscan allow fp -path /%s %s",
						f.FP(), text, f.Bits, globEscape(e.RP), f.FP())
				}}
				fs.data(e.RP, rep.out)
			}
			res.out = rep.out
			var parts []string
			for _, n := range sortedKeys(rep.perKey) {
				parts = append(parts, fmt.Sprintf("%s x%d", n, rep.perKey[n]))
			}
			res.note = "no known values"
			if len(parts) > 0 {
				res.note = strings.Join(parts, ", ")
			}
		}
	}

	// Blocked is decided from every result's problems, after the loop, so
	// no early exit from it (a copy that cannot be read) can be missed.
	blocked := 0
	for _, res := range results {
		state := "ready"
		if len(res.problems) > 0 {
			state = "blocked"
			blocked++
		}
		fmt.Printf("%s\t%s\t%s\t%s\n", state, res.e.RP, res.e.Src, res.note)
		for _, p := range res.problems {
			fmt.Printf("\t%d\t%d\t%s\t%s\n", p.line, p.col, p.kind, escape(p.msg))
		}
	}
	if blocked > 0 {
		fmt.Fprintf(os.Stderr, "segscan: %d of %d file(s) blocked; nothing moved into the tree\n", blocked, len(results))
		os.Exit(1)
	}
	if !apply {
		fmt.Fprintf(os.Stderr, "segscan: %d file(s) ready: segscan import -apply\n", len(results))
		return
	}

	// Everything checked: write the tree and the keystore, then the
	// manifest, then forget what was moved.
	changed := false
	for _, res := range results {
		e := res.e
		var err error
		switch e.Type {
		case "s":
			err = ks.setFile(e.Secret, res.out)
		default:
			err = writeTreeEntry(r, e, res.out)
		}
		if err != nil {
			die(fmt.Errorf("%s: %v", e.RP, err))
		}
		if _, under := r.cfg.nodeRoot(e.RP); under {
			me := &mEntry{Path: e.RP, Type: e.Type, Mode: e.Mode, Owner: e.Owner, Group: e.Group}
			if old := man[e.RP]; old != nil {
				for _, a := range old.Attrs {
					if !strings.HasPrefix(a, "secret=") {
						me.Attrs = append(me.Attrs, a)
					}
				}
			}
			if e.Type == "s" {
				me.Attrs = append(me.Attrs, "secret="+e.Secret)
			}
			man[e.RP] = me
			changed = true
		}
		fmt.Println("applied", e.RP)
	}
	if changed {
		var es []*mEntry
		for _, e := range man {
			es = append(es, e)
		}
		mfd, err := walkDirs(r.fd, secDir, false)
		if err != nil {
			die(err)
		}
		err = writeAt(mfd, "manifest", formatManifest(es), 0o644)
		syscall.Close(mfd)
		if err != nil {
			die(err)
		}
	}
	for _, res := range results {
		q.remove(res.e)
	}
	if err := q.save(); err != nil {
		die(err)
	}
	fmt.Fprintf(os.Stderr, "segscan: %d file(s) in the tree; review them, then git add (and %s/manifest)\n", len(results), secDir)
}

// walkTree reads every regular file of the working tree below dir (".git"
// left out), never through a symlink, and hands its content to fn.
func walkTree(dfd int, dir string, fn func([]byte)) error {
	fd, err := walkDirs(dfd, dir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	names, err := listDir(fd)
	if err != nil {
		return err
	}
	for _, n := range names {
		if dir == "" && n == ".git" {
			continue
		}
		st, err := lstatAt(fd, n)
		if err != nil {
			continue
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			if err := walkTree(dfd, path.Join(dir, n), fn); err != nil {
				return err
			}
		case syscall.S_IFREG:
			if data, _, err := readAt(fd, n); err == nil {
				fn(data)
			}
		}
	}
	return nil
}

// writeTreeEntry writes one file or symlink into the tree through
// directory descriptors only.
func writeTreeEntry(r *repoView, e *qEntry, data []byte) error {
	pfd, err := walkDirs(r.fd, path.Dir(e.RP), true)
	if err != nil {
		return err
	}
	defer syscall.Close(pfd)
	base := path.Base(e.RP)
	if e.Type == "l" {
		return symlinkAt(pfd, string(data), base)
	}
	mode := uint32(0o644)
	if m, err := strconv.ParseUint(e.Mode, 8, 32); err == nil && m&0o111 != 0 {
		mode = 0o755
	}
	return writeAt(pfd, base, data, mode)
}
