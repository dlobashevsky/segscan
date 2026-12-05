//go:build linux

package main

// Tests of the keystore, transforms, check 6, import and expand -to.

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransforms(t *testing.T) {
	cases := []struct{ chain, in, out string }{
		{"sha256", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"dsha1", "abc", "0d3ced9bec10a777aec23ccc353a8c08a633045e"},
		{"b64", "ab?", "YWI/"},
		{"b64nl", "abc", "YWJjCg=="},
		{"b64url", "ab?", "YWI_"},
		{"urlenc", "a b/c~", "a%20b%2Fc~"},
		{"dq", "a\"b\\c\td\x01", `a\"b\\c\td\u0001`},
		{"nginxq", "a\"b", `a\"b`},
		{"sq", "it's", `it'\''s`},
		{"xml", "a<b&'\"\n", "a&lt;b&amp;&apos;&quot;&#10;"},
		{"sha256:urlenc", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
	}
	for _, c := range cases {
		got, err := applyChain(strings.Split(c.chain, ":"), []byte(c.in), true)
		if err != nil || string(got) != c.out {
			t.Errorf("%s(%q) = %q, %v; want %q", c.chain, c.in, got, err, c.out)
		}
	}
	for _, c := range []struct{ t, in string }{{"nginxq", "a$b"}, {"nginxq", "a\x01"}, {"sq", "a\x00"}, {"dq", "\xff"}, {"xml", "\x01"}} {
		if _, err := applyTransform(c.t, []byte(c.in)); err == nil {
			t.Errorf("%s(%q): no error", c.t, c.in)
		}
	}
	// Singles and pairs always, longer chains only when used.
	if n := len(searchChains(nil)); n != 1+10+100 {
		t.Errorf("chains: %d", n)
	}
	if n := len(searchChains(map[string]bool{"b64:sha256:urlenc": true, "b64": true})); n != 112 {
		t.Errorf("chains with one long one: %d", n)
	}
}

func TestRedundantChain(t *testing.T) {
	for _, c := range []struct {
		chain  string
		base58 bool
		want   bool
	}{
		{"sha256:urlenc", false, true},
		{"dq:sha256", false, true}, // a keystore value has nothing dq escapes
		{"urlenc:sha256", false, false},
		{"urlenc", false, false},
		{"urlenc", true, true},
		{"b64:urlenc", false, false},
		{"b64:xml", false, true},
		{"b64url:urlenc", false, true},
		{"sha256", false, false},
	} {
		if got := redundantChain(strings.Split(c.chain, ":"), c.base58); got != c.want {
			t.Errorf("redundantChain(%s, base58=%v) = %v", c.chain, c.base58, got)
		}
	}
}

func TestWeakForm(t *testing.T) {
	for s, want := range map[string]bool{
		"0": true, "admin": true, "password": true, "aaaaaaaaaaaa": true,
		"8f3Kq2mZbW9xLp4R": false,
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad": false,
	} {
		if baseModel == nil && len(s) >= 8 && want {
			continue // the built-in model decides these
		}
		if got := weakForm([]byte(s)); got != want {
			t.Errorf("weakForm(%q) = %v", s, got)
		}
	}
}

func TestSecretPatterns(t *testing.T) {
	whole, lines, values := secretPatterns([]byte("A=1\nTOKEN=\"Zx81\"\n\n  x y  \nEMPTY=\n"))
	if whole == nil {
		t.Error("no whole")
	}
	got := func(xs [][]byte) string {
		var s []string
		for _, x := range xs {
			s = append(s, string(x))
		}
		return strings.Join(s, "|")
	}
	if g := got(lines); g != `A=1|TOKEN="Zx81"|x y|EMPTY=` {
		t.Errorf("lines %s", g)
	}
	if g := got(values); g != `1|"Zx81"|Zx81` {
		t.Errorf("values %s", g)
	}
}

// ---------- end to end ----------

func newKSRepo(t *testing.T) (*repo, string) {
	r := newRepo(t)
	ks := filepath.Join(t.TempDir(), "ks")
	for i, e := range r.env {
		if strings.HasPrefix(e, "SEGSCAN_KEYSTORE=") {
			r.env[i] = "SEGSCAN_KEYSTORE=" + ks
		}
	}
	r.must("segscan", "init")
	return r, ks
}

func (r *repo) runIn(stdin, name string, args ...string) (string, string, int) {
	r.t.Helper()
	cmd := exec.Command(filepath.Join(r.bin, "segscan"), args...)
	if name != "segscan" {
		cmd = exec.Command(name, args...)
	}
	cmd.Dir, cmd.Env, cmd.Stdin = r.dir, r.env, strings.NewReader(stdin)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		r.t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

// setKey adds name if needed and gives it value.
func (r *repo) setKey(name, value string, addArgs ...string) {
	r.t.Helper()
	if !strings.Contains(r.read(".sec/names"), name+"\t") {
		r.must("segscan", append([]string{"key", "add", name}, addArgs...)...)
	}
	if out, errs, code := r.runIn(value+"\n", "segscan", "key", "set", name); code != 0 {
		r.t.Fatalf("key set %s: exit %d %s%s", name, code, out, errs)
	}
}

// imp quarantines with importArgs, then runs import -apply with applyArgs;
// it returns what -apply printed and its exit code (or the first step's).
// A failed -apply leaves nothing in the quarantine for the next case.
func (r *repo) imp(importArgs []string, applyArgs ...string) (string, int) {
	r.t.Helper()
	if out, errs, code := r.run("segscan", append([]string{"import"}, importArgs...)...); code != 0 {
		return out + errs, code
	}
	out, errs, code := r.run("segscan", append([]string{"import", "-apply"}, applyArgs...)...)
	if code != 0 {
		r.run("segscan", "import", "-drop")
	}
	return out + errs, code
}

func (r *repo) mustImp(importArgs []string, applyArgs ...string) {
	r.t.Helper()
	if out, code := r.imp(importArgs, applyArgs...); code != 0 {
		r.t.Fatalf("import %v, -apply %v: exit %d\n%s", importArgs, applyArgs, code, out)
	}
}

func placeholderOf(r *repo, name string) string {
	for _, l := range strings.Split(r.read(".sec/names"), "\n") {
		if f := strings.Split(l, "\t"); len(f) >= 2 && f[0] == name {
			return placeholderText(name, f[1])
		}
	}
	r.t.Fatalf("no key %s", name)
	return ""
}

func TestCLIKeystoreModes(t *testing.T) {
	r, ks := newKSRepo(t)
	// init made an empty keystore; without one, check skips check 6.
	if st, err := os.Stat(ks); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("init did not create the keystore: %v %v", st, err)
	}
	os.RemoveAll(ks)
	r.must("segscan", "key", "add", "a", "-base58")
	if _, errs, code := r.run("segscan", "key", "check"); code != 2 || !strings.Contains(errs, "no keystore at "+ks) {
		t.Errorf("key check without keystore: exit %d %s", code, errs)
	}
	if _, errs, _ := r.run("segscan", "check"); !strings.Contains(errs, "known values not checked: no keystore") {
		t.Errorf("check without keystore: %s", errs)
	}
	if _, _, code := r.runIn("not base58 0OIl\n", "segscan", "key", "set", "a"); code != 2 {
		t.Errorf("non-base58 value for a base58 key: exit %d", code)
	}
	if _, _, code := r.runIn("has space\n", "segscan", "key", "set", "b"); code != 2 {
		t.Errorf("unknown key: exit %d", code)
	}
	r.must("segscan", "key", "set", "a", "-gen", "20")
	st, err := os.Stat(ks)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("keystore dir: %v %v", st, err)
	}
	st, _ = os.Stat(filepath.Join(ks, "keys"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("keys mode %v", st.Mode())
	}
	r.must("segscan", "key", "check")
	os.Chmod(filepath.Join(ks, "keys"), 0o644)
	if _, errs, code := r.run("segscan", "key", "check"); code != 2 || !strings.Contains(errs, "must be 0600") {
		t.Errorf("keys 0644: exit %d %s", code, errs)
	}
	if _, _, code := r.run("segscan", "check"); code != 2 {
		t.Errorf("check with an untrusted keystore must fail: exit %d", code)
	}
	os.Chmod(filepath.Join(ks, "keys"), 0o600)
	// The keystore through a symlink is refused.
	alias := filepath.Join(t.TempDir(), "alias")
	os.Symlink(ks, alias)
	for i, e := range r.env {
		if strings.HasPrefix(e, "SEGSCAN_KEYSTORE=") {
			r.env[i] = "SEGSCAN_KEYSTORE=" + alias
		}
	}
	if _, errs, code := r.run("segscan", "key", "check"); code != 2 || !strings.Contains(errs, "symlink") {
		t.Errorf("keystore through a symlink: exit %d %s", code, errs)
	}
}

func TestCLIKeyCheck(t *testing.T) {
	r, ks := newKSRepo(t)
	r.setKey("a", "Zx81kq9PmW3vT7bR")
	r.must("segscan", "key", "add", "b")
	r.setKey("gone", "Qw7ErT9yUi3OpLk2")
	r.must("segscan", "key", "rm", "gone")
	out, _, code := r.run("segscan", "key", "check")
	if code != 1 || !strings.Contains(out, "key\tb\tno value") || !strings.Contains(out, "key\tgone\tnot in .sec/names") {
		t.Errorf("key check: exit %d\n%s", code, out)
	}
	r.must("segscan", "key", "retire", "gone")
	if !strings.Contains(readKS(t, ks, "retired"), "\tQw7ErT9yUi3OpLk2") {
		t.Error("retire did not keep the value in retired")
	}
	r.setKey("b", "admin")
	out, _, code = r.run("segscan", "key", "check", "-weak")
	if code != 0 || !strings.Contains(out, "key\tb\tweak forms, not searched by check: bare") || strings.Contains(out, "key\ta\t") {
		t.Errorf("key check -weak: exit %d\n%s", code, out)
	}
	if _, errs, code := r.runIn("Zx81kq9PmW3vT7bR\n", "segscan", "key", "set", "b"); code != 2 || !strings.Contains(errs, "same value") {
		t.Errorf("two keys with one value: exit %d %s", code, errs)
	}
}

func readKS(t *testing.T, ks, name string) string {
	data, err := os.ReadFile(filepath.Join(ks, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCLIRotationAndJournal(t *testing.T) {
	r, ks := newKSRepo(t)
	r.setKey("a", "Ol7dVq2Xz9Lk4Mn8Bv")
	r.setKey("a", "Nw3Ev5Qa8Zx1Rt6Yp4")
	if !strings.Contains(readKS(t, ks, "retired"), "\tOl7dVq2Xz9Lk4Mn8Bv") {
		t.Fatal("old value not retired")
	}
	r.write("nodes/n1/etc/x.conf", "pass=Ol7dVq2Xz9Lk4Mn8Bv\n")
	r.must("segscan", "manifest", "fix")
	out, _, code := r.run("segscan", "check")
	if code != 1 || !strings.Contains(out, "retired value of key a") {
		t.Errorf("retired value: exit %d\n%s", code, out)
	}
	// An interrupted rotation: the journal holds the new files whole. A
	// reader uses it; the next writer finishes it.
	keys := readKS(t, ks, "keys")
	retired := readKS(t, ks, "retired")
	uuid := strings.Split(strings.Split(keys, "\n")[1], "\t")[1]
	j, _ := json.Marshal(journal{"r1", strings.Replace(keys, "Nw3Ev5Qa8Zx1Rt6Yp4", "Th9Rd2Wq7Ek4Zm8Xc5", 1),
		retired + "a\t" + uuid + "\tr1\t2026-01-01T00:00:00Z\tNw3Ev5Qa8Zx1Rt6Yp4\n"})
	os.WriteFile(filepath.Join(ks, "pending"), j, 0o600)
	r.write("nodes/n1/etc/x.conf", "pass=Nw3Ev5Qa8Zx1Rt6Yp4\n")
	out, _, _ = r.run("segscan", "check")
	if !strings.Contains(out, "retired value of key a") {
		t.Errorf("reader ignored the journal:\n%s", out)
	}
	r.must("segscan", "key", "set", "a", "-gen", "16")
	if _, err := os.Stat(filepath.Join(ks, "pending")); !os.IsNotExist(err) {
		t.Error("pending left behind")
	}
	if got := readKS(t, ks, "retired"); !strings.Contains(got, "\tNw3Ev5Qa8Zx1Rt6Yp4") || !strings.Contains(got, "\tTh9Rd2Wq7Ek4Zm8Xc5") {
		t.Errorf("retired after recovery:\n%s", got)
	}
}

func TestCLICheckKnownValues(t *testing.T) {
	r, ks := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v)
	r.setKey("w", "admin")
	sha, _ := applyTransform("sha256", []byte(v))
	b64, _ := applyTransform("b64", []byte(v))
	wsha, _ := applyTransform("sha256", []byte("admin"))
	r.write("nodes/n1/etc/bare.conf", "x = "+v+"\n")
	r.write("nodes/n1/etc/sha.conf", "h: "+string(sha)+"\n")
	r.write("nodes/n1/etc/b64.conf", "\n\nk "+string(b64)+"\n")
	r.write("nodes/n1/etc/weak.conf", "user admin\nlisten 0\n")
	r.write("nodes/n1/etc/weaksha.conf", string(wsha)+"\n")
	r.write("nodes/n1/etc/utf16.bin", string(utf16([]byte("pre "+v), false)))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("inside " + v))
	zw.Close()
	r.write("nodes/n1/etc/self.sh", "#!/bin/sh\nexit 0\n"+gz.String())
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	f, _ := z.Create("conf/a.txt")
	f.Write([]byte("k=" + v))
	z.Close()
	r.write("nodes/n1/etc/a.zip", zb.String())
	r.write("nodes/n1/etc/pic.png", "\x89PNG\r\n\x1a\n\x00\x00binary")
	r.write("nodes/n1/etc/ok.png", "\x89PNG\r\n\x1a\n\x00\x00binary2")
	r.write(".sec/allow", "path:nodes/*/etc/ok.png\n")
	// A secret file: its lines and values are searched too.
	os.MkdirAll(filepath.Join(ks, "files"), 0o700)
	os.WriteFile(filepath.Join(ks, "files", "app.env"), []byte("PORT=8080\nAPI_TOKEN=\"Hy7Gt5Rf4Ed3Ws2Qa1\"\n"), 0o600)
	r.write("nodes/n1/etc/other.env", "TOKEN=Hy7Gt5Rf4Ed3Ws2Qa1\nPORT=8080\n")
	r.must("segscan", "manifest", "fix")
	out, _, code := r.run("segscan", "check")
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	want := []string{
		"nodes/n1/etc/bare.conf\t1\t5\tknown_value\tvalue of key a",
		"nodes/n1/etc/sha.conf\t1\t4\tknown_value\tvalue of key a (form sha256)",
		"nodes/n1/etc/b64.conf\t3\t3\tknown_value\tvalue of key a (form b64)",
		"nodes/n1/etc/weaksha.conf\t1\t1\tknown_value\tvalue of key w (form sha256)",
		"nodes/n1/etc/utf16.bin\t0\t9\tknown_value\tvalue of key a in UTF-16LE",
		"nodes/n1/etc/self.sh\t0\t0\tknown_value\tvalue of key a inside gzip@",
		"nodes/n1/etc/a.zip\t0\t0\tknown_value\tvalue of key a inside conf/a.txt",
		"nodes/n1/etc/pic.png\t0\t0\tknown_value\tbinary file not fully scanned",
		"nodes/n1/etc/other.env\t1\t7\tknown_value\ta value of secret file app.env",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	for _, bad := range []string{"weak.conf", "ok.png", v, "Hy7Gt5"} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %q in\n%s", bad, out)
		}
	}
	// Committed history: -all finds it once, in the oldest commit.
	r.must("git", "add", "-A")
	r.must("git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "x")
	out, _, code = r.run("segscan", "check", "-all")
	if code != 1 || strings.Count(out, "bare.conf\t1\t5\tknown_value") != 1 {
		t.Errorf("check -all: exit %d\n%s", code, out)
	}
}

func TestCLITrainGuard(t *testing.T) {
	r, _ := newKSRepo(t)
	r.setKey("a", "Zx81kq9PmW3vT7bRq2")
	r.write("corpus.txt", "some text Zx81kq9PmW3vT7bRq2 more\n")
	if _, errs, code := r.run("segscan", "train", "corpus.txt"); code != 2 || !strings.Contains(errs, "value of key a") {
		t.Errorf("train with a known value: exit %d %s", code, errs)
	}
}

// mkLive makes a fake live system under a temporary directory; import
// maps its absolute paths under the node root as they are.
func mkLive(t *testing.T, dir, p, data string) string {
	full := filepath.Join(dir, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestCLIImportExpand(t *testing.T) {
	r, _ := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("ch", v, "-base58")
	sha, _ := applyTransform("sha256", []byte(v))
	live := t.TempDir()
	src := mkLive(t, live, "etc/ch/users.xml", "<password>"+v+"</password>\n<sha>"+string(sha)+"</sha>\nport 9000\n")
	link := filepath.Join(live, "etc/ch/current.xml")
	os.Symlink("users.xml", link)
	os.MkdirAll(filepath.Join(r.dir, "nodes/n1"), 0o755)

	out := r.must("segscan", "import", "-n", "-node", "n1", src, link)
	if !strings.Contains(out, "would quarantine "+src+" -> nodes/n1"+src) {
		t.Errorf("import -n:\n%s", out)
	}
	rp := "nodes/n1" + src
	if _, err := os.Stat(filepath.Join(r.dir, ".git", quarDir)); !os.IsNotExist(err) {
		t.Fatal("import -n made the quarantine")
	}
	// Into the quarantine only: nothing in the tree, git sees nothing.
	r.must("segscan", "import", "-node", "n1", src, link)
	if _, err := os.Stat(filepath.Join(r.dir, rp)); !os.IsNotExist(err) {
		t.Fatal("import wrote into the tree")
	}
	if st, err := os.Stat(filepath.Join(r.dir, ".git", quarDir)); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("quarantine: %v %v", st, err)
	}
	if out := r.must("git", "status", "--porcelain", "--untracked-files=all"); strings.Contains(out, "users.xml") {
		t.Errorf("git sees the quarantine:\n%s", out)
	}
	if out := r.must("segscan", "import", "-status"); !strings.Contains(out, "ready\t"+rp+"\t"+src+"\tch x2") {
		t.Errorf("import -status:\n%s", out)
	}
	r.must("segscan", "import", "-apply")
	if out := r.must("segscan", "import", "-status"); out != "" {
		t.Errorf("the quarantine is not empty after -apply:\n%s", out)
	}
	got := r.read(rp)
	ph := placeholderOf(r, "ch")
	if want := "<password>" + ph + "</password>\n<sha>" + strings.TrimSuffix(ph, "!") + ":sha256!</sha>\nport 9000\n"; got != want {
		t.Errorf("imported:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(r.read(".sec/manifest"), rp+"\tf\t0640\t") || !strings.Contains(r.read(".sec/manifest"), "nodes/n1"+link+"\tl\t0777\t") {
		t.Errorf("manifest:\n%s", r.read(".sec/manifest"))
	}
	if out, errs, code := r.run("segscan", "check"); code != 0 {
		t.Errorf("check after import: exit %d\n%s%s", code, out, errs)
	}
	to := filepath.Join(t.TempDir(), "stage")
	out = r.must("segscan", "expand", "-node", "n1", "-to", to)
	if !strings.Contains(out, src) {
		t.Errorf("expand did not list the file:\n%s", out)
	}
	data, err := os.ReadFile(filepath.Join(to, src))
	if err != nil || string(data) != "<password>"+v+"</password>\n<sha>"+string(sha)+"</sha>\nport 9000\n" {
		t.Errorf("expanded: %q %v", data, err)
	}
	if st, _ := os.Stat(filepath.Join(to, src)); st.Mode().Perm() != 0o600 {
		t.Errorf("expanded mode %v", st.Mode())
	}
	if l, err := os.Readlink(filepath.Join(to, link)); err != nil || l != "users.xml" {
		t.Errorf("expanded link %q %v", l, err)
	}
	if out := r.must("segscan", "expand", "-node", "n1", "-to", to); out != "" {
		t.Errorf("second expand changed:\n%s", out)
	}
	// Into the repository: refused.
	if _, _, code := r.run("segscan", "expand", "-node", "n1", "-to", filepath.Join(r.dir, "out")); code != 2 {
		t.Errorf("expand into the repository: exit %d", code)
	}
	// A missing value: reported, nothing written.
	r.must("segscan", "key", "add", "nv")
	r.write(rp, r.read(rp)+placeholderOf(r, "nv")+"\n")
	to2 := filepath.Join(t.TempDir(), "stage")
	if _, errs, code := r.run("segscan", "expand", "-node", "n1", "-to", to2); code != 1 || !strings.Contains(errs, "no value for nv") {
		t.Errorf("missing value: exit %d %s", code, errs)
	}
	if _, err := os.Stat(to2); !os.IsNotExist(err) {
		t.Error("expand wrote despite a missing value")
	}
	// The staging directory through a symlink is refused.
	r.write(rp, strings.Replace(r.read(rp), placeholderOf(r, "nv")+"\n", "", 1))
	alias := filepath.Join(t.TempDir(), "alias")
	os.Symlink(to, alias)
	if _, _, code := r.run("segscan", "expand", "-node", "n1", "-to", alias); code != 2 {
		t.Errorf("expand -to through a symlink: exit %d", code)
	}
}

func TestCLIImportRefusals(t *testing.T) {
	r, _ := newKSRepo(t)
	live := t.TempDir()
	os.MkdirAll(filepath.Join(r.dir, "nodes/n1"), 0o755)
	r.setKey("scoped", "Pq8Wn3Ld6Kj2Hg5Fz9", "-base58", "-scope", "nodes/*/etc/app/**")
	src := mkLive(t, live, "etc/other/x.conf", "k="+"Pq8Wn3Ld6Kj2Hg5Fz9\n")
	if out, code := r.imp([]string{"-node", "n1", src}); code != 1 || !strings.Contains(out, "outside its scope") {
		t.Errorf("out of scope: exit %d %s", code, out)
	}
	// A short value: listed, and replaced only with -accept.
	r.setKey("short", "on", "-base58")
	src = mkLive(t, live, "etc/s.conf", "ssl on;\nonline=yes\n")
	if out, code := r.imp([]string{"-node", "n1", src}); code != 1 || !strings.Contains(out, "-accept short") || !strings.Contains(out, "nodes/n1"+src+":1:5") {
		t.Errorf("weak value: exit %d %s", code, out)
	}
	r.mustImp([]string{"-node", "n1", src}, "-accept", "short")
	if got := r.read("nodes/n1" + src); !strings.HasPrefix(got, "ssl "+placeholderOf(r, "short")+";\n") || !strings.Contains(got, "\nonline=yes") {
		t.Errorf("accepted:\n%s", got)
	}
	// A value that fits several transforms: refused, then -form, then kept.
	r.setKey("alnum", "abcDEF123ghiJKL456")
	src = mkLive(t, live, "etc/a.conf", "x=abcDEF123ghiJKL456\n")
	if out, code := r.imp([]string{"-node", "n1", src}); code != 1 || !strings.Contains(out, "1\t3\treplace\talnum could be any of bare, urlenc, xml") {
		t.Errorf("ambiguous: exit %d %s", code, out)
	}
	r.mustImp([]string{"-node", "n1", src}, "-form", src+":1=urlenc") // by the live path
	if got := r.read("nodes/n1" + src); got != "x="+strings.TrimSuffix(placeholderOf(r, "alnum"), "!")+":urlenc!\n" {
		t.Errorf("-form:\n%s", got)
	}
	r.mustImp([]string{"-node", "n1", src}) // the existing placeholder decides now
	// -form by the repository path works too.
	src2 := mkLive(t, live, "etc/a2.conf", "x=abcDEF123ghiJKL456\n")
	r.mustImp([]string{"-node", "n1", src2}, "-form", "/nodes/n1"+src2+":1=xml")
	if got := r.read("nodes/n1" + src2); !strings.Contains(got, ":xml!") {
		t.Errorf("-form by repository path:\n%s", got)
	}
	// Two keys whose forms overlap.
	r.setKey("k1", "Rt5Yu8Ko2Pa4Sd7Fg1", "-base58")
	r.setKey("k2", "Rt5Yu8Ko2Pa4Sd7Fg1Hj3Kk6", "-base58")
	src = mkLive(t, live, "etc/o.conf", "v=Rt5Yu8Ko2Pa4Sd7Fg1Hj3Kk6\n")
	if out, code := r.imp([]string{"-node", "n1", src}); code != 1 || !strings.Contains(out, "forms of k2 and k1 overlap") {
		t.Errorf("overlap: exit %d %s", code, out)
	}
	// A secret file goes to the keystore, the manifest gets type s, and
	// expand -to writes it.
	src = mkLive(t, live, "etc/nginx/.htpasswd", "u:$apr1$x$Yh7Tg5Rf4Ed3Ws2Qa1Zx\n")
	r.mustImp([]string{"-node", "n1", "-secret", "htpasswd", src})
	if _, err := os.Stat(filepath.Join(r.dir, "nodes/n1"+src)); !os.IsNotExist(err) {
		t.Error("secret file copied into the tree")
	}
	if !strings.Contains(r.read(".sec/manifest"), "nodes/n1"+src+"\ts\t0640\t") {
		t.Errorf("manifest:\n%s", r.read(".sec/manifest"))
	}
	r.write("nodes/n1/etc/leak.conf", "u:$apr1$x$Yh7Tg5Rf4Ed3Ws2Qa1Zx\n")
	r.must("segscan", "manifest", "fix")
	if out, _, code := r.run("segscan", "check"); code != 1 || !strings.Contains(out, "a line of secret file htpasswd") {
		t.Errorf("secret file line in the tree: exit %d\n%s", code, out)
	}
	os.Remove(filepath.Join(r.dir, "nodes/n1/etc/leak.conf"))
	r.must("segscan", "manifest", "fix")
	to := filepath.Join(t.TempDir(), "stage")
	r.must("segscan", "expand", "-node", "n1", "-to", to, "/"+strings.TrimPrefix(filepath.Dir(src), "/"))
	if data, _ := os.ReadFile(filepath.Join(to, src)); string(data) != "u:$apr1$x$Yh7Tg5Rf4Ed3Ws2Qa1Zx\n" {
		t.Errorf("expanded secret file: %q", data)
	}
	// A binary file with a value in it belongs in the keystore.
	src = mkLive(t, live, "etc/b.bin", "\x00\x01Rt5Yu8Ko2Pa4Sd7Fg1")
	if out, code := r.imp([]string{"-node", "n1", src}); code != 1 || !strings.Contains(out, "-secret") {
		t.Errorf("binary with a value: exit %d %s", code, out)
	}
}

func TestCLIImportPreflightAndLinks(t *testing.T) {
	r, _ := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v, "-base58")
	live := t.TempDir()
	// The node directory does not exist yet: import makes it.
	good := mkLive(t, live, "etc/app/good.conf", "k="+v+"\n")
	r.mustImp([]string{"-node", "n9", good})
	if !strings.Contains(r.read("nodes/n9"+good), placeholderOf(r, "a")) {
		t.Fatal("import into a new node")
	}
	// A symlink in the tree where a directory is needed stops the whole
	// import before anything is written.
	other := mkLive(t, live, "etc/zzz/x.conf", "x=1\n")
	first := mkLive(t, live, "etc/aaa/y.conf", "y=1\n")
	os.MkdirAll(filepath.Join(r.dir, "nodes/n9"+filepath.Dir(filepath.Dir(other))), 0o755)
	os.Symlink(t.TempDir(), filepath.Join(r.dir, "nodes/n9"+filepath.Dir(other)))
	if _, code := r.imp([]string{"-node", "n9", first, other}); code != 1 {
		t.Errorf("symlinked directory in the tree: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "nodes/n9"+first)); !os.IsNotExist(err) {
		t.Error("import wrote a file before failing")
	}
	os.Remove(filepath.Join(r.dir, "nodes/n9"+filepath.Dir(other)))
	// expand: an entry below a declared link lands where the link points.
	r.write("nodes/n9/etc/real/z.conf", "z="+placeholderOf(r, "a")+"\n")
	os.Symlink("real", filepath.Join(r.dir, "nodes/n9/etc/alias"))
	r.must("segscan", "manifest", "fix")
	m := r.read(".sec/manifest") + "nodes/n9/etc/alias/w.conf\ts\t0600\troot\troot\tsecret=w\n"
	r.write(".sec/manifest", m)
	if _, errs, code := r.run("segscan", "expand", "-node", "n9", "-to", filepath.Join(t.TempDir(), "s")); code != 1 || !strings.Contains(errs, "no secret file w") {
		t.Errorf("missing secret file: exit %d %s", code, errs)
	}
	src := mkLive(t, live, "w", "W=Qa1Ws2Ed3Rf4Tg5Yh6\n")
	r.mustImp([]string{"-node", "n9", "-secret", "w", src})
	// import -secret added its own entry; drop it again
	var keep []string
	for _, l := range strings.Split(r.read(".sec/manifest"), "\n") {
		if !strings.HasPrefix(l, "nodes/n9"+src+"\t") {
			keep = append(keep, l)
		}
	}
	r.write(".sec/manifest", strings.Join(keep, "\n"))
	to := filepath.Join(t.TempDir(), "s")
	r.must("segscan", "expand", "-node", "n9", "-to", to)
	if data, err := os.ReadFile(filepath.Join(to, "etc/real/w.conf")); err != nil || string(data) != "W=Qa1Ws2Ed3Rf4Tg5Yh6\n" {
		t.Errorf("entry below a declared link: %q %v", data, err)
	}
	if l, _ := os.Readlink(filepath.Join(to, "etc/alias")); l != "real" {
		t.Errorf("link %q", l)
	}
}

// Findings of the stage 3 review, one case each.
func TestCLIReviewFindings(t *testing.T) {
	r, ks := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v, "-base58")
	// A ZIP whose first member is binary: the later text member is searched.
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	f, _ := z.Create("a.class")
	f.Write([]byte("\xca\xfe\xba\xbe\x00\x00binary"))
	f, _ = z.Create("conf.properties")
	f.Write([]byte("password=" + v))
	z.Close()
	r.write("nodes/n1/app.jar", zb.String())
	r.write(".sec/allow", "path:nodes/n1/app.jar\n")
	// A secret file with "name = value", a value found elsewhere.
	os.MkdirAll(filepath.Join(ks, "files"), 0o700)
	os.WriteFile(filepath.Join(ks, "files", "mycnf"), []byte("[client]\npassword = Qm7Rt2Wx9Lp4Kz8Nv3\n"), 0o600)
	r.write("nodes/n1/etc/db.env", "DB_PASS=Qm7Rt2Wx9Lp4Kz8Nv3\n")
	// A value in a symlink target.
	os.MkdirAll(filepath.Join(r.dir, "nodes/n1/etc"), 0o755)
	os.Symlink("/run/"+v, filepath.Join(r.dir, "nodes/n1/etc/tok"))
	r.must("segscan", "manifest", "fix")
	out, _, _ := r.run("segscan", "check")
	for _, w := range []string{
		"nodes/n1/app.jar\t0\t0\tknown_value\tvalue of key a inside conf.properties",
		"nodes/n1/etc/db.env\t1\t9\tknown_value\ta value of secret file mycnf",
		"nodes/n1/etc/tok\t1\t6\tknown_value\tvalue of key a in the symlink target",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	// A bad line in keys is a key check row, not a failure of every check.
	keys := readKS(t, ks, "keys")
	os.WriteFile(filepath.Join(ks, "keys"), []byte(keys+"bad\t"+newUUID()+"\thas space\n"), 0o600)
	out, _, code := r.run("segscan", "key", "check")
	if code != 1 || !strings.Contains(out, "key\tbad\tvalue outside the allowed characters") {
		t.Errorf("invalid value: exit %d\n%s", code, out)
	}
	if _, _, code := r.run("segscan", "check"); code != 1 {
		t.Errorf("check with an invalid keystore value: exit %d", code)
	}
	r.must("segscan", "key", "add", "bad")
	r.must("segscan", "key", "set", "bad", "-gen", "12")
	if !strings.Contains(readKS(t, ks, "retired"), "\thas space") {
		t.Error("the invalid value was dropped, not retired")
	}
	// Nothing written when a directory is in the way.
	live := t.TempDir()
	a := mkLive(t, live, "etc/aaa.conf", "x=1\n")
	z2 := mkLive(t, live, "etc/zzz.conf", "y=1\n")
	os.MkdirAll(filepath.Join(r.dir, "nodes/n1"+z2), 0o755)
	if _, code := r.imp([]string{"-node", "n1", a, z2}); code != 1 {
		t.Errorf("import with a directory in the way: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "nodes/n1"+a)); !os.IsNotExist(err) {
		t.Error("import wrote before failing")
	}
	os.Remove(filepath.Join(r.dir, "nodes/n1"+z2))
	r.write("nodes/n1/etc/aaa.conf", "a\n")
	r.write("nodes/n1/etc/zzz.conf", "z\n")
	os.Remove(filepath.Join(r.dir, "nodes/n1/etc/tok"))
	os.Remove(filepath.Join(r.dir, "nodes/n1/etc/db.env"))
	r.must("segscan", "manifest", "fix")
	to := filepath.Join(t.TempDir(), "s")
	os.MkdirAll(filepath.Join(to, "etc/zzz.conf"), 0o700)
	if _, _, code := r.run("segscan", "expand", "-node", "n1", "-to", to); code != 1 {
		t.Errorf("expand with a directory in the way: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(to, "etc/aaa.conf")); !os.IsNotExist(err) {
		t.Error("expand wrote before failing")
	}
	// "/" selects the whole node.
	os.RemoveAll(to)
	if out := r.must("segscan", "expand", "-node", "n1", "-to", to, "/"); !strings.Contains(out, "/etc/aaa.conf") {
		t.Errorf("expand /:\n%s", out)
	}
}

func TestCLIKnownBeforeSec(t *testing.T) {
	r := newRepo(t)
	r.write("logo.png", "\x89PNG\r\n\x1a\n\x00\x00binary")
	r.write("old.conf", "pass=Zx81kq9PmW3vT7bRq2\n")
	r.must("git", "add", "-A")
	r.must("git", "commit", "-qm", "before sec")
	ks := filepath.Join(t.TempDir(), "ks")
	for i, e := range r.env {
		if strings.HasPrefix(e, "SEGSCAN_KEYSTORE=") {
			r.env[i] = "SEGSCAN_KEYSTORE=" + ks
		}
	}
	r.must("segscan", "init")
	r.must("git", "rm", "-q", "logo.png", "old.conf")
	r.setKey("a", "Zx81kq9PmW3vT7bRq2")
	r.write(".sec/allow", "path:logo.png\n")
	r.must("git", "add", "-A")
	r.must("git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "sec")
	out, _, _ := r.run("segscan", "check", "-all")
	if !strings.Contains(out, "old.conf\t1\t6\tknown_value\tvalue of key a") {
		t.Errorf("an old leak before .sec/ is still found:\n%s", out)
	}
	if strings.Contains(out, "logo.png") {
		t.Errorf("a binary before .sec/ cannot be allowlisted, so it is not reported:\n%s", out)
	}
}

func TestBigSecretFile(t *testing.T) {
	big := make([]byte, 1<<20)
	for i := range big {
		big[i] = byte(i*7919 + i>>8)
	}
	ks := &keystore{keys: map[string]ksKey{}, files: []ksFile{{Name: "p12", Data: big}}}
	m := buildMatcher(ks, nil)
	if len(m.pats) > 20 {
		t.Errorf("%d patterns for one binary secret file", len(m.pats))
	}
	found, _ := m.knownFindings("x.bin", append([]byte("prefix\x00"), big...))
	if len(found) == 0 {
		t.Error("the secret file itself is not found")
	}
}

func TestCLIKeystoreNotADirectory(t *testing.T) {
	r, ks := newKSRepo(t)
	os.RemoveAll(ks)
	os.WriteFile(ks, nil, 0o664) // what a hand-made "keystore" looks like
	_, errs, code := r.run("segscan", "check")
	if code != 2 || !strings.Contains(errs, ks+" is an empty regular file, not a directory") || !strings.Contains(errs, "segscan init") {
		t.Errorf("empty file as keystore: exit %d %s", code, errs)
	}
	if _, errs, code := r.run("segscan", "init"); code != 2 || !strings.Contains(errs, "not a directory") {
		t.Errorf("init over a file: exit %d %s", code, errs)
	}
	os.Remove(ks)
	_, errs, _ = r.run("segscan", "init")
	if !strings.Contains(errs, "keystore "+ks+": created, empty") {
		t.Errorf("init: %s", errs)
	}
	_, errs, _ = r.run("segscan", "init")
	if !strings.Contains(errs, "keystore "+ks+": 0 key(s)") {
		t.Errorf("init again: %s", errs)
	}
	if _, errs, code := r.run("segscan", "check"); code != 0 || strings.Contains(errs, "not checked") {
		t.Errorf("check with an empty keystore: exit %d %s", code, errs)
	}
}

// A keystore that cannot be read is an error of checkWorktree, not an exit:
// the TUI shows it with the terminal still its own.
func TestCheckWorktreeKeystoreError(t *testing.T) {
	r, ks := newKSRepo(t)
	os.RemoveAll(ks)
	os.WriteFile(ks, nil, 0o664)
	t.Setenv("SEGSCAN_KEYSTORE", ks)
	_, _, err := checkWorktree(r.dir)
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("checkWorktree with a broken keystore: %v", err)
	}
}

func TestCLIImportQuarantine(t *testing.T) {
	r, _ := newKSRepo(t)
	live := t.TempDir()
	// A docker configuration: -map, a directory walked, -list from stdin.
	mkLive(t, live, "srv/app/etc/app.ini", "debug = 1\nworkers = 4\n")
	tokFile := mkLive(t, live, "srv/app/etc/secrets.ini", "token = Qm7Rt2Wx9Lp4Kz8Nv3Hy6\nmode = fast\n")
	os.Symlink("app.ini", filepath.Join(live, "srv/app/etc/current.ini"))
	nodeFile := mkLive(t, live, "etc/x.conf", "listen 80\n")
	r.mustImp([]string{"-map", live + "/srv/app/etc=dockers/app/.etc", live + "/srv/app/etc"}, "dockers/app/.etc/app.ini", "dockers/app/.etc/current.ini")
	if r.read("dockers/app/.etc/app.ini") != "debug = 1\nworkers = 4\n" {
		t.Error("app.ini")
	}
	if l, _ := os.Readlink(filepath.Join(r.dir, "dockers/app/.etc/current.ini")); l != "app.ini" {
		t.Errorf("symlink %q", l)
	}
	if strings.Contains(r.read(".sec/manifest"), "dockers/") {
		t.Error("a file outside the node roots got a manifest entry")
	}
	// The unknown token blocks -apply, with the fp and the commands.
	out, _, code := r.run("segscan", "import", "-status")
	if code != 1 || !strings.Contains(out, "blocked\tdockers/app/.etc/secrets.ini") || !strings.Contains(out, "\tstatistical\tfp ") {
		t.Fatalf("status: exit %d\n%s", code, out)
	}
	if _, _, code := r.run("segscan", "import", "-apply"); code != 1 {
		t.Errorf("-apply with a blocked file: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "dockers/app/.etc/secrets.ini")); !os.IsNotExist(err) {
		t.Fatal("a blocked file reached the tree")
	}
	// A key for it, its value piped from the quarantined file.
	r.must("segscan", "key", "add", "app_token")
	q := filepath.Join(r.dir, ".git", quarDir, "files/dockers/app/.etc/secrets.ini")
	if _, errs, code := r.runIn("Qm7Rt2Wx9Lp4Kz8Nv3Hy6\n", "segscan", "key", "set", "app_token"); code != 0 {
		t.Fatal(errs)
	}
	out, _, code = r.run("segscan", "import", "-status", "-form", "dockers/app/.etc/secrets.ini:1=bare")
	if code != 0 || !strings.Contains(out, "ready\tdockers/app/.etc/secrets.ini\t"+tokFile+"\tapp_token x1") {
		t.Fatalf("status after key set: exit %d\n%s", code, out)
	}
	// Noise is allowlisted with the command -status prints; an edit in
	// the quarantine (segscan:allow) counts too.
	os.WriteFile(q, []byte("token = Qm7Rt2Wx9Lp4Kz8Nv3Hy6\nmode = fast\nbuild = Xk9Pm2Qw7Lz4Rt8Vb3Nc6 # segscan:allow\n"), 0o600)
	r.must("segscan", "import", "-apply", "-form", tokFile+":1=bare")
	if got := r.read("dockers/app/.etc/secrets.ini"); !strings.HasPrefix(got, "token = "+placeholderOf(r, "app_token")+"\n") {
		t.Errorf("secrets.ini:\n%s", got)
	}
	// -drop forgets; paths select.
	r.must("segscan", "import", "-node", "n1", nodeFile)
	other := mkLive(t, live, "etc/y.conf", "secret = Hy7Gt5Rf4Ed3Ws2Qa1Zx9\n")
	r.must("segscan", "import", "-node", "n1", other)
	out, _, _ = r.run("segscan", "import", "-status")
	fp := ""
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, "\tstatistical\tfp "); i >= 0 {
			fp = strings.Fields(l[i+len("\tstatistical\tfp "):])[0]
		}
	}
	if fp == "" {
		t.Fatalf("no fp:\n%s", out)
	}
	r.must("segscan", "allow", "fp", "-path", "/nodes/n1"+other, fp)
	r.must("segscan", "import", "-apply", "nodes/n1"+other)
	if out := r.must("segscan", "import", "-status"); !strings.Contains(out, "ready\tnodes/n1"+nodeFile) || strings.Contains(out, "y.conf") {
		t.Errorf("after a partial -apply:\n%s", out)
	}
	r.must("segscan", "import", "-drop", "nodes/n1")
	if out := r.must("segscan", "import"); out != "" {
		t.Errorf("not empty after -drop:\n%s", out)
	}
	// Refusals.
	if _, errs, code := r.run("segscan", "import", nodeFile); code != 2 || !strings.Contains(errs, "-node or -map") {
		t.Errorf("no map: exit %d %s", code, errs)
	}
	if _, errs, code := r.run("segscan", "import", "-map", "/etc=.sec/x", nodeFile); code != 2 || !strings.Contains(errs, "not into .git") {
		t.Errorf("map into .sec: exit %d %s", code, errs)
	}
	if _, errs, code := r.run("segscan", "import", "-map", live+"=dockers/s", "-secret", "s", nodeFile); code != 1 || !strings.Contains(errs, "under a node root") {
		t.Errorf("secret outside the node roots: exit %d %s", code, errs)
	}
	if _, errs, code := r.run("segscan", "import", "-node", "n1", "-list", "-"); code != 2 || !strings.Contains(errs, "no live paths") {
		t.Errorf("empty list: exit %d %s", code, errs)
	}
	listed := mkLive(t, live, "etc/z.conf", "z=1\n")
	if _, errs, code := r.runIn("# files\n"+listed+"\n", "segscan", "import", "-node", "n1", "-list", "-"); code != 0 {
		t.Errorf("-list -: exit %d %s", code, errs)
	}
	if out := r.must("segscan", "import"); !strings.Contains(out, "nodes/n1"+listed) {
		t.Errorf("-list:\n%s", out)
	}
}

// Findings of the review of the quarantine.
func TestCLIImportQuarantineReview(t *testing.T) {
	r, _ := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v, "-base58")
	live := t.TempDir()
	// A placeholder written into the copy by hand is accepted; a broken one
	// is reported.
	src := mkLive(t, live, "etc/h.conf", "x=abcDEF123ghiJKL456\ny="+v+"\n")
	r.setKey("alnum", "abcDEF123ghiJKL456")
	r.must("segscan", "import", "-node", "n1", src)
	q := filepath.Join(r.dir, ".git", quarDir, "files/nodes/n1"+src)
	os.WriteFile(q, []byte("x="+strings.TrimSuffix(placeholderOf(r, "alnum"), "!")+":urlenc!\ny="+v+"\n"), 0o600)
	r.must("segscan", "import", "-apply")
	if got := r.read("nodes/n1" + src); got != "x="+strings.TrimSuffix(placeholderOf(r, "alnum"), "!")+":urlenc!\ny="+placeholderOf(r, "a")+"\n" {
		t.Errorf("hand-written placeholder:\n%s", got)
	}
	src2 := mkLive(t, live, "etc/h2.conf", "y=1\n")
	r.must("segscan", "import", "-node", "n1", src2)
	q2 := filepath.Join(r.dir, ".git", quarDir, "files/nodes/n1"+src2)
	os.WriteFile(q2, []byte("y=!SECKEY_nosuch_"+newUUID()+"!\n"), 0o600)
	if out, _, code := r.run("segscan", "import", "-status"); code != 1 || !strings.Contains(out, "\tplaceholder\t") {
		t.Errorf("broken hand-written placeholder: exit %d\n%s", code, out)
	}
	r.must("segscan", "import", "-drop")
	// A copy that disappeared blocks -apply, and the tree file is kept.
	r.write("nodes/n1"+src2, "kept\n")
	r.must("segscan", "import", "-node", "n1", src2)
	os.Remove(q2)
	if _, _, code := r.run("segscan", "import", "-apply"); code != 1 {
		t.Errorf("-apply with a missing copy: exit %d", code)
	}
	if got := r.read("nodes/n1" + src2); got != "kept\n" {
		t.Errorf("the tree file was overwritten: %q", got)
	}
}

func TestCLIImportPendingSecret(t *testing.T) {
	r, _ := newKSRepo(t)
	live := t.TempDir()
	sec := mkLive(t, live, "etc/app/app.env", "password=Qm7Rt2Wx9Lp4Kz8Nv3Hy6\n")
	cp := mkLive(t, live, "etc/app/copy.conf", "password=Qm7Rt2Wx9Lp4Kz8Nv3Hy6 # segscan:allow\n")
	r.must("segscan", "import", "-node", "n1", "-secret", "appenv", sec)
	r.must("segscan", "import", "-node", "n1", cp)
	// Applying the copy alone, or both together: the quarantined secret
	// file is searched before it is in the keystore.
	for _, args := range [][]string{{"-apply", "nodes/n1" + cp}, {"-apply"}} {
		out, _, code := r.run("segscan", append([]string{"import"}, args...)...)
		if code != 1 || !strings.Contains(out, "a value of secret file appenv (quarantined)") {
			t.Errorf("import %v: exit %d\n%s", args, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(r.dir, "nodes/n1"+cp)); !os.IsNotExist(err) {
		t.Error("the copy reached the tree")
	}
}

func TestCLIImportQuarantineDirs(t *testing.T) {
	r, _ := newKSRepo(t)
	live := t.TempDir()
	mkLive(t, live, "etc/dir/x.conf", "x=1\n")
	r.must("segscan", "import", "-node", "n1", live+"/etc/dir")
	r.must("segscan", "import", "-drop")
	if _, err := os.Stat(filepath.Join(r.dir, ".git", quarDir, "files/nodes")); !os.IsNotExist(err) {
		t.Error("empty directories left in the quarantine")
	}
	// The live directory became a file: it imports to the same place.
	os.RemoveAll(filepath.Join(live, "etc/dir"))
	mkLive(t, live, "etc/dir", "now a file\n")
	r.must("segscan", "import", "-node", "n1", live+"/etc/dir")
	// An empty directory left in the way (by an older segscan) is removed.
	mkLive(t, live, "etc/old", "old\n")
	os.MkdirAll(filepath.Join(r.dir, ".git", quarDir, "files/nodes/n1"+live+"/etc/old"), 0o700)
	r.must("segscan", "import", "-node", "n1", live+"/etc/old")
	// A directory with a quarantined file below it is still in the way.
	mkLive(t, live, "etc/sub/y.conf", "y=1\n")
	r.must("segscan", "import", "-node", "n1", live+"/etc/sub")
	os.RemoveAll(filepath.Join(live, "etc/sub"))
	mkLive(t, live, "etc/sub", "file\n")
	if _, errs, code := r.run("segscan", "import", "-node", "n1", live+"/etc/sub"); code == 0 || !strings.Contains(errs, "import -drop") {
		t.Errorf("a non-empty quarantined directory in the way: exit %d %s", code, errs)
	}
}

func TestCLIImportHandPlaceholderScope(t *testing.T) {
	r, _ := newKSRepo(t)
	r.setKey("n2only", "Zx81kq9PmW3vT7bRq2", "-base58", "-scope", "nodes/n2/**")
	live := t.TempDir()
	src := mkLive(t, live, "etc/s.conf", "x=1\n")
	r.must("segscan", "import", "-node", "n1", src)
	q := filepath.Join(r.dir, ".git", quarDir, "files/nodes/n1"+src)
	os.WriteFile(q, []byte("x="+placeholderOf(r, "n2only")+"\n"), 0o600)
	out, _, code := r.run("segscan", "import", "-apply")
	if code != 1 || !strings.Contains(out, "1\t3\tnames\tkey n2only used outside its scope") {
		t.Errorf("hand-written placeholder outside its scope: exit %d\n%s", code, out)
	}
}

func TestCLIImportAgreesWithCheck(t *testing.T) {
	r, _ := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v, "-base58")
	live := t.TempDir()
	// A binary that matches a default statistical exclusion (*.lock) still
	// needs .sec/allow to go in.
	bin := mkLive(t, live, "data/data.lock", "\x00\x01\x02\x03")
	r.must("segscan", "import", "-map", live+"/data=dockers/d", bin)
	if out, _, code := r.run("segscan", "import", "-apply"); code != 1 || !strings.Contains(out, "not fully scanned") {
		t.Errorf("binary *.lock without .sec/allow: exit %d\n%s", code, out)
	}
	r.must("segscan", "import", "-drop")
	// A three-transform chain written by hand is searched in its literal form.
	src := mkLive(t, live, "etc/c.conf", "x=1\n")
	r.must("segscan", "import", "-node", "n1", src)
	form, _ := applyChain([]string{"sha256", "b64", "sha256"}, []byte(v), true)
	q := filepath.Join(r.dir, ".git", quarDir, "files/nodes/n1"+src)
	os.WriteFile(q, []byte("h="+strings.TrimSuffix(placeholderOf(r, "a"), "!")+":sha256:b64:sha256!\nleak="+string(form)+" # segscan:allow\n"), 0o600)
	out, _, code := r.run("segscan", "import", "-apply")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got := r.read("nodes/n1" + src); strings.Contains(got, string(form)) {
		t.Errorf("the literal sha256:b64:sha256 form reached the tree:\n%s", got)
	}
	r.must("segscan", "manifest", "fix")
	if out, _, code := r.run("segscan", "check"); code != 0 {
		t.Errorf("check after -apply: exit %d\n%s", code, out)
	}
}

func TestCLIImportBatchFailureKeepsIndex(t *testing.T) {
	r, _ := newKSRepo(t)
	live := t.TempDir()
	mkLive(t, live, "etc/dir/x.conf", "x=1\n")
	r.must("segscan", "import", "-node", "n1", live+"/etc/dir")
	good := mkLive(t, live, "etc/good.conf", "g=1\n")
	os.RemoveAll(filepath.Join(live, "etc/dir"))
	mkLive(t, live, "etc/dir", "now a file\n")
	if _, _, code := r.run("segscan", "import", "-node", "n1", good, live+"/etc/dir"); code == 0 {
		t.Fatal("the batch with a conflict succeeded")
	}
	if out := r.must("segscan", "import"); !strings.Contains(out, "nodes/n1"+good) {
		t.Errorf("the copy made before the failure is not listed:\n%s", out)
	}
}

func TestCLIImportChainsOutsideNodeRoots(t *testing.T) {
	r, _ := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v, "-base58")
	// A three-transform placeholder already in the tree, outside the node
	// roots (no manifest entry).
	r.write("dockers/app/h.conf", "h="+strings.TrimSuffix(placeholderOf(r, "a"), "!")+":sha256:b64:sha256!\n")
	live := t.TempDir()
	form, _ := applyChain([]string{"sha256", "b64", "sha256"}, []byte(v), true)
	src := mkLive(t, live, "srv/x.conf", "leak="+string(form)+" # segscan:allow\n")
	r.mustImp([]string{"-map", live + "/srv=dockers/app2", src})
	if got := r.read("dockers/app2/x.conf"); strings.Contains(got, string(form)) {
		t.Errorf("the literal form reached the tree:\n%s", got)
	}
	if out, _, code := r.run("segscan", "check"); code != 0 {
		t.Errorf("check after -apply: exit %d\n%s", code, out)
	}
}

func TestCLIExpandFrom(t *testing.T) {
	r, _ := newKSRepo(t)
	v := "Zx81kq9PmW3vT7bRq2"
	r.setKey("a", v, "-base58")
	ph := placeholderOf(r, "a")
	r.write("dockers/app/.etc/app.ini", "token = "+ph+"\nmode = fast\n")
	r.write("dockers/app/.etc/sub/b.ini", "x = 1\n")
	os.Symlink("app.ini", filepath.Join(r.dir, "dockers/app/.etc/current.ini"))
	r.write("dockers/app/.etc/blob.bin", "\x00\x01\x02")
	to := filepath.Join(t.TempDir(), "stage")
	out := r.must("segscan", "expand", "-from", "dockers/app/.etc", "-to", to)
	if !strings.Contains(out, "/app.ini") || !strings.Contains(out, "/sub/b.ini") {
		t.Errorf("expand -from listed:\n%s", out)
	}
	if data, _ := os.ReadFile(filepath.Join(to, "app.ini")); string(data) != "token = "+v+"\nmode = fast\n" {
		t.Errorf("app.ini: %q", data)
	}
	if l, _ := os.Readlink(filepath.Join(to, "current.ini")); l != "app.ini" {
		t.Errorf("link %q", l)
	}
	if data, _ := os.ReadFile(filepath.Join(to, "blob.bin")); string(data) != "\x00\x01\x02" {
		t.Errorf("binary: %q", data)
	}
	if st, _ := os.Stat(filepath.Join(to, "sub/b.ini")); st == nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st)
	}
	if out := r.must("segscan", "expand", "-from", "dockers/app/.etc", "-to", to); out != "" {
		t.Errorf("second run changed:\n%s", out)
	}
	// A path selects part of it.
	to2 := filepath.Join(t.TempDir(), "s2")
	if out := r.must("segscan", "expand", "-from", "dockers/app/.etc", "-to", to2, "/sub"); strings.Contains(out, "app.ini") || !strings.Contains(out, "/sub/b.ini") {
		t.Errorf("selected:\n%s", out)
	}
	// Problems are collected and nothing is written.
	r.must("segscan", "key", "add", "nv")
	r.write("dockers/app/.etc/c.ini", "y = "+placeholderOf(r, "nv")+"\n")
	to3 := filepath.Join(t.TempDir(), "s3")
	if _, errs, code := r.run("segscan", "expand", "-from", "dockers/app/.etc", "-to", to3); code != 1 || !strings.Contains(errs, "no value for nv") {
		t.Errorf("missing value: exit %d %s", code, errs)
	}
	if _, err := os.Stat(to3); !os.IsNotExist(err) {
		t.Error("written despite a problem")
	}
	// A path that leaves the broken file out is not stopped by it.
	to4 := filepath.Join(t.TempDir(), "s4")
	if out, errs, code := r.run("segscan", "expand", "-from", "dockers/app/.etc", "-to", to4, "/sub/b.ini"); code != 0 || !strings.Contains(out, "/sub/b.ini") {
		t.Errorf("selected part with a broken file elsewhere: exit %d\n%s%s", code, out, errs)
	}
	// Refusals: a node tree, .sec, outside the repository, both -node and -from.
	r.write("nodes/n1/etc/x.conf", "x\n")
	for _, args := range [][]string{
		{"-from", "nodes/n1"}, {"-from", "nodes/n1/etc"}, {"-from", ".sec"}, {"-from", "../x"}, {"-from", "dockers", "-node", "n1"},
	} {
		if _, _, code := r.run("segscan", append(append([]string{"expand"}, args...), "-to", filepath.Join(t.TempDir(), "x"))...); code != 2 {
			t.Errorf("expand %v: exit %d", args, code)
		}
	}
}
