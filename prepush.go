package main

// segscan hook -push REMOTE: the pre-push hook (DESIGN.md 9). For every ref
// git is about to push (stdin, as git gives it to the hook) it runs the
// blocking checks (check -range) and the statistical scan of the lines the
// pushed commits add, with push_scan deciding whether findings block. The
// commits the destination already advertises are left out; anything else,
// remote-tracking refs included, is checked.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// remoteKnown lists the commits the remote advertises and this clone has,
// as ^oid arguments. If ls-remote fails, nothing counts as known.
func remoteKnown(top, remote string) []string {
	out, err := exec.Command("git", "-C", top, "ls-remote", remote).Output()
	if err != nil {
		return nil
	}
	var known []string
	seen := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		if exec.Command("git", "-C", top, "cat-file", "-e", f[0]+"^{commit}").Run() == nil {
			known = append(known, "^"+f[0])
		}
	}
	return known
}

func cmdPrePush(c *common, remote string) {
	top := secRoot()
	if top == "" {
		die(fmt.Errorf("hook -push: no %s/ in this repository", secDir))
	}
	known := remoteKnown(top, remote)
	self, err := os.Executable()
	if err != nil {
		die(err)
	}
	failed := false
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 4 {
			continue
		}
		lref, loid := f[0], f[1]
		if strings.Trim(loid, "0") == "" {
			continue // a deleted ref
		}
		// A tag on a blob or tree pushes that object, and check only reads
		// commits: refuse rather than let it through unchecked.
		if exec.Command("git", "-C", top, "cat-file", "-e", loid+"^{commit}").Run() != nil {
			fmt.Fprintf(os.Stderr, "pre-push: %s is not a commit; segscan cannot check it (git push --no-verify to push anyway)\n", lref)
			os.Exit(1)
		}
		revs := append([]string{loid}, known...)
		chk := exec.Command(self, "check", "-range", strings.Join(revs, " "))
		chk.Dir, chk.Stdout, chk.Stderr = top, os.Stdout, os.Stderr
		if err := chk.Run(); err != nil {
			failed = true
			continue
		}
		if pushScan(c, top, lref, loid, revs) {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

// pushScan runs the statistical scan on the lines the commits of revs add,
// with the .sec/ settings of the pushed tip. It reports whether the push is
// to be blocked.
func pushScan(c *common, top, lref, tip string, revs []string) bool {
	show := func(p string) ([]byte, bool) {
		out, err := exec.Command("git", "-C", top, "show", tip+":"+secDir+"/"+p).Output()
		return out, err == nil
	}
	data, _ := show("config")
	cfg, err := parseSecConfig(data, filepath.Base(top))
	if err != nil {
		// check -range has reported it already; scan with the defaults.
		cfg, _ = parseSecConfig(nil, filepath.Base(top))
	}
	if cfg.PushScan == "off" {
		return false
	}
	cc := *c
	cc.sec, cc.top = cfg, top
	cc.applySec(cfg)
	if !cc.set["allow"] {
		a := loadAllow("", !cc.noDef)
		if data, ok := show("allow"); ok {
			a.add(data)
		}
		cc.allowList = a
	}
	var m *Model
	if raw, ok := show("segscan.model"); ok && !cc.set["m"] {
		if m, err = decodeModel(bytes.NewReader(raw), tip+":"+secDir+"/segscan.model"); err != nil {
			fmt.Fprintln(os.Stderr, "segscan:", err, "(scanning with the built-in model)")
			m = nil
		}
	} else if cc.set["m"] {
		if m, err = loadModel(cc.model); err != nil {
			die(err)
		}
	}
	m = combine(m, baseModel)
	if m == nil {
		return false
	}
	args := append([]string{"-C", top, "-c", "core.quotepath=off", "log", "-p", "-U0", "--no-color",
		// T: a symlink replaced by a file brings the file's lines in.
		// --no-textconv: the committed bytes, not a filter's view of them.
		"--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", "--format=commit %H",
		// The output must not depend on the user's git configuration: the
		// root commit's patch (log.showRoot), the path prefixes the scan
		// strips (diff.noprefix, diff.mnemonicPrefix).
		"--root", "--src-prefix=a/", "--dst-prefix=b/",
		// A merge shows its diff against the first parent, so a line written
		// while resolving it is scanned too (git log shows none by default).
		"--diff-merges=first-parent"}, revs...)
	cmd := exec.Command("git", args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		die(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		die(err)
	}
	n := runDiff(&cc, m, out, true)
	if err := cmd.Wait(); err != nil {
		die(err)
	}
	if n == 0 {
		return false
	}
	hint := "False positive? Add its fp to .sec/allow (segscan allow fp FP) in a new commit, or put \"segscan:allow\" on the line."
	if cfg.PushScan == "warn" {
		fmt.Fprintf(os.Stderr, "\nsegscan: %s: %d suspicious fragment(s) in the pushed commits, not blocking (push_scan = warn).\n%s\n", lref, n, hint)
		return false
	}
	fmt.Fprintf(os.Stderr, "\nsegscan: %s: %d suspicious fragment(s) in the pushed commits, push blocked (push_scan = block).\n%s\n"+
		"A real key in a commit: rewrite that commit before pushing, and rotate the key if it left this machine.\n", lref, n, hint)
	return true
}
