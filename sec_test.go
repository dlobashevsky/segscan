package main

import (
	"reflect"
	"strings"
	"testing"
)

const testUUID = "19cb3a1b-749b-4af9-86b2-da0f8dd8b1f7"

func TestParsePlaceholders(t *testing.T) {
	ph := func(name string, tr ...string) string { return placeholderText(name, testUUID, tr...) }
	for _, c := range []struct {
		line  string
		names []string
		trans [][]string
		bad   []string
	}{
		{"key " + ph("ch_sts") + ";", []string{"ch_sts"}, [][]string{nil}, nil},
		{"Basic " + ph("ch.sts_2", "b64", "urlenc"), []string{"ch.sts_2"}, [][]string{{"b64", "urlenc"}}, nil},
		{ph("a") + ph("b"), []string{"a", "b"}, [][]string{nil, nil}, nil},
		{"!SECKEY_a_" + strings.ToUpper(testUUID) + "!", nil, nil, []string{"lower-case"}},
		{"!SECKEY_" + testUUID + "!", nil, nil, []string{"no name"}},
		{"!SECKEY__" + testUUID + "!", nil, nil, []string{"no name"}},
		{"!SECKEY_a-b_" + testUUID + "!", nil, nil, []string{"'-' in the name"}},
		{"!SECKEY_a" + testUUID + "!", nil, nil, []string{"no '_'"}},
		{"!SECKEY_a_" + testUUID, nil, nil, []string{"no closing"}},
		{"!SECKEY_a_" + testUUID + ":!", nil, nil, []string{"empty transform"}},
		{"!SECKEY_.._" + testUUID + "!", nil, nil, []string{"starts with '.'"}},
		{ph("k", "b64", "b64", "b64", "b64"), []string{"k"}, [][]string{{"b64", "b64", "b64", "b64"}}, nil},
		{ph("k", "b64", "b64", "b64", "b64", "b64"), nil, nil, []string{"more than 4 transforms"}},
		{"!SECKEY_bad! and " + ph("ok"), []string{"ok"}, [][]string{nil}, []string{"no uuid"}},
	} {
		good, bad := parsePlaceholders([]byte(c.line))
		var names []string
		var trans [][]string
		for _, p := range good {
			names = append(names, p.Name)
			trans = append(trans, p.Transforms)
			if p.UUID != testUUID || c.line[p.Col] != '!' || c.line[p.End-1] != '!' {
				t.Errorf("%q: bad span or uuid: %+v", c.line, p)
			}
		}
		if !reflect.DeepEqual(names, c.names) || !reflect.DeepEqual(trans, c.trans) {
			t.Errorf("%q: got %v %v, want %v %v", c.line, names, trans, c.names, c.trans)
		}
		if len(bad) != len(c.bad) {
			t.Errorf("%q: bad = %+v, want %v", c.line, bad, c.bad)
			continue
		}
		for i := range bad {
			if !strings.Contains(bad[i].Why, c.bad[i]) {
				t.Errorf("%q: why %q, want %q", c.line, bad[i].Why, c.bad[i])
			}
		}
	}
}

func TestBlankSpans(t *testing.T) {
	ph := placeholderText("k", testUUID, "b64")
	bare := "3fa85f64-5717-4562-b3fc-2c963f66afa6"
	line := "a " + ph + " b " + bare + " c"
	var buf []byte
	if got := string(blankSpans([]byte(line), &buf, skipOff)); got != line {
		t.Errorf("off changed the line: %q", got)
	}
	got := string(blankSpans([]byte(line), &buf, skipPlaceholders))
	if want := "a " + strings.Repeat(" ", len(ph)) + " b " + bare + " c"; got != want {
		t.Errorf("placeholders: %q", got)
	}
	got = string(blankSpans([]byte(line), &buf, skipAll))
	if want := "a " + strings.Repeat(" ", len(ph)) + " b " + strings.Repeat(" ", len(bare)) + " c"; got != want {
		t.Errorf("all: %q", got)
	}
	// A UUID glued to other alphanumerics is not a UUID.
	glued := "x" + bare
	if got := string(blankSpans([]byte(glued), &buf, skipAll)); got != glued {
		t.Errorf("glued uuid blanked: %q", got)
	}
}

func TestScannerSkip(t *testing.T) {
	if baseModel == nil {
		t.Skip("no built-in model")
	}
	scan := func(line string, skip int) []string {
		o := defaultOpts
		o.Skip = skip
		var out []string
		NewScanner(baseModel, o).Line([]byte(line), func(_ int, text []byte, _, _ float64) {
			out = append(out, string(text))
		})
		return out
	}
	ph := placeholderText("ch_sts", testUUID)
	line := "proxy_set_header X-ClickHouse-key " + ph + ";"
	if f := scan(line, skipOff); len(f) == 0 {
		t.Errorf("without skip the uuid should be found: %s", line)
	}
	if f := scan(line, skipPlaceholders); len(f) != 0 {
		t.Errorf("placeholder scored: %q", f)
	}
	secret := "5KJvsngHeMpm884wtkJNzQGaCErckhHJBGFsvd3VyK5q"
	if f := scan("key "+ph+" "+secret, skipAll); len(f) != 1 || f[0] != secret {
		t.Errorf("a secret next to a placeholder: %q", f)
	}
	bare := `"token":"3fa85f64-5717-4562-b3fc-2c963f66afa6",`
	if f := scan(bare, skipPlaceholders); len(f) == 0 {
		t.Errorf("placeholders mode should keep bare uuids")
	}
	if f := scan(bare, skipAll); len(f) != 0 {
		t.Errorf("all mode scored a bare uuid: %q", f)
	}
}

func TestParseSecConfig(t *testing.T) {
	cfg, err := parseSecConfig(nil, "cluster")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keystore != "~/.secshell/cluster" || cfg.SkipUUIDs != skipAll || cfg.HookScan != "warn" || !reflect.DeepEqual(cfg.Roots, []string{"nodes/*"}) {
		t.Errorf("defaults: %+v", cfg)
	}
	cfg, err = parseSecConfig([]byte("# c\nproject = p # inline\nroots = a/*, b/*\nskip_uuids=placeholders\nforbid = .htpasswd*,*.key\n"), "x")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Project != "p" || cfg.Keystore != "~/.secshell/p" || cfg.SkipUUIDs != skipPlaceholders ||
		!reflect.DeepEqual(cfg.Roots, []string{"a/*", "b/*"}) || !reflect.DeepEqual(cfg.Forbid, []string{".htpasswd*", "*.key"}) {
		t.Errorf("parsed: %+v", cfg)
	}
	cfg, err = parseSecConfig([]byte("keystore = vault#prod # local path\n"), "x")
	if err != nil || cfg.Keystore != "vault#prod" {
		t.Errorf("a # inside a value: %q %v", cfg.Keystore, err)
	}
	for _, bad := range []string{"nokey\n", "colour = red\n", "skip_uuids = some\n", "hook_scan = maybe\n", "forbid = [\n"} {
		if _, err := parseSecConfig([]byte(bad), "x"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{
		{".htpasswd*", "nodes/n1/etc/nginx/.htpasswd.subs", true},
		{"*.key", "a/b/c.key", true},
		{"*.key", "a/b/c.keys", false},
		{"nodes/*/etc/nginx/**", "nodes/n1/etc/nginx/conf.d/x.conf", true},
		{"nodes/*/etc/nginx/**", "nodes/n1/etc/nginx", true},
		{"nodes/*/etc/nginx/**", "nodes/n1/etc/telegraf/t.conf", false},
		{"nodes/**/users.xml", "nodes/n1/etc/clickhouse-server/users.xml", true},
		{"nodes/*", "nodes/n1/etc", false},
	} {
		if got := matchPath(c.pat, c.path); got != c.want {
			t.Errorf("matchPath(%q, %q) = %v", c.pat, c.path, got)
		}
	}
	cfg := &secConfig{Roots: []string{"nodes/*", "extra/root"}}
	for p, want := range map[string]string{"nodes/n1/etc/x": "nodes/n1", "extra/root/y": "extra/root", "README.md": "", "nodes/top": ""} {
		if got, _ := cfg.nodeRoot(p); got != want {
			t.Errorf("nodeRoot(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestNames(t *testing.T) {
	u2 := "3fa85f64-5717-4562-b3fc-2c963f66afa6"
	l, probs := parseNames([]byte(namesHeader + "b\t" + u2 + "\tnodes/**\na\t" + testUUID + "\n"))
	if len(probs) != 0 {
		t.Fatal(probs)
	}
	if got := string(l.format()); got != namesHeader+"a\t"+testUUID+"\nb\t"+u2+"\tnodes/**\n" {
		t.Errorf("format: %q", got)
	}
	// Flags: base58 with and without a scope.
	l, probs = parseNames([]byte("a\t" + testUUID + "\t\tbase58\nb\t" + u2 + "\tnodes/**\tbase58\n"))
	if len(probs) != 0 || !l.ByName["a"].Base58 || !l.ByName["b"].Base58 || len(l.ByName["a"].Scope) != 0 {
		t.Fatal(l.ByName, probs)
	}
	if got := string(l.format()); got != namesHeader+"a\t"+testUUID+"\t\tbase58\nb\t"+u2+"\tnodes/**\tbase58\n" {
		t.Errorf("format with flags: %q", got)
	}
	_, probs = parseNames([]byte("a\t" + testUUID + "\na\t" + u2 + "\nb\t" + testUUID + "\nc-d\t" + u2 + "\ne\tnot-a-uuid\nf\ng\t" + u2 + "\t\thex\n..\t" + u2 + "\n"))
	if len(probs) != 7 {
		t.Errorf("problems: %+v", probs)
	}
}

func TestManifest(t *testing.T) {
	data := manifestHeader + "nodes/n1/etc/x\tf\t0640\troot\tadm\tacl=u:www:r\n" +
		"nodes/n1/etc/.htpasswd\ts\t0640\troot\twww-data\tsecret=htpasswd\n"
	es, probs := parseManifest([]byte(data))
	if len(probs) != 0 || len(es) != 2 {
		t.Fatal(es, probs)
	}
	if got := string(formatManifest(es)); got != manifestHeader+"nodes/n1/etc/.htpasswd\ts\t0640\troot\twww-data\tsecret=htpasswd\n"+
		"nodes/n1/etc/x\tf\t0640\troot\tadm\tacl=u:www:r\n" {
		t.Errorf("format: %q", got)
	}
	for _, bad := range []string{
		"nodes/n1/../../etc/shadow\ts\t0600\troot\troot\tsecret=shadow",
		"nodes/n1/./etc\td\t0755\troot\troot",
		"nodes/n1//etc\td\t0755\troot\troot",
		"nodes/n1/etc/\td\t0755\troot\troot",
		"a\ts\t0600\troot\troot\tsecret=..",
		"a\ts\t0600\troot\troot\tsecret=../../etc/shadow",
		"a\ts\t0600\troot\troot\tsecret=.env",
		"/abs\tf\t0644\troot\troot",
		"a/../b\tf\t0644\troot\troot",
		"a\tx\t0644\troot\troot",
		"a\tf\t644x\troot\troot",
		"a\tf\t0644\t\troot",
		"a\ts\t0600\troot\troot",
		"a\tf\t0644\troot\troot\tnoequals",
		"a\tf\t0644\troot\troot\tsecret=k",
		"a\tf\t0644\troot\troot\tselinuxx=x",
		"a\tf\t0644\troot\troot\r",
		"a\tf\t0644\troot\troot\xff",
		"a\ts\t0600\troot\troot\tsecret=k\tsecret=j",
		"a\tf\t0644\troot\troot\tacl=u:a:r\tacl=u:b:r",
		"a\tf\t0644\troot\troot\txattr.=x",
		"a\td\t0755\troot\troot\tsecret=k",
		"a\tf\t0644",
	} {
		if _, probs := parseManifest([]byte(bad)); len(probs) == 0 {
			t.Errorf("accepted %q", bad)
		}
	}
	for dir, want := range map[string]string{"0755": "0644", "2770": "0660", "0700": "0600", "1777": "0666"} {
		if got := fileMode(dir); got != want {
			t.Errorf("fileMode(%s) = %s, want %s", dir, got, want)
		}
	}
}

func TestPrivateKeyAfterUnterminatedBlock(t *testing.T) {
	data := "-----BEGIN CERTIFICATE-----\nMIIB\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
	fi := analyzeFile([]byte(data))
	if len(fi.finds) != 1 || fi.finds[0].Check != ckPrivate || fi.finds[0].Line != 3 {
		t.Errorf("finds: %+v", fi.finds)
	}
	var p pemState
	for i, l := range strings.Split(data, "\n") {
		if _, private := p.feed([]byte(l)); private != (i == 2) {
			t.Errorf("line %d: private = %v", i+1, private)
		}
	}
}

func TestPrivateKeyInBinary(t *testing.T) {
	data := "\x00\x01bin\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n"
	fi := analyzeFile([]byte(data))
	if len(fi.finds) != 1 || fi.finds[0].Check != ckPrivate || fi.finds[0].Line != 2 {
		t.Errorf("finds: %+v", fi.finds)
	}
}

func TestNewUUID(t *testing.T) {
	a, b := newUUID(), newUUID()
	if !isUUID([]byte(a), false) || a == b || a[14] != '4' || !strings.ContainsRune("89ab", rune(a[19])) {
		t.Errorf("uuids %s %s", a, b)
	}
}

// .sec/ files are UTF-8 with LF line ends: a CRLF line or invalid UTF-8 is
// an error, not part of a group, a name or a config value.
func TestSecFilesTextOnly(t *testing.T) {
	if _, probs := parseNames([]byte("db_pass\t" + testUUID + "\r\n")); len(probs) == 0 {
		t.Error("names accepted a CRLF line")
	}
	if _, probs := parseManifest([]byte("a\tf\t0644\troot\troot\r\n")); len(probs) == 0 {
		t.Error("manifest accepted a CRLF line")
	}
	if _, err := parseSecConfig([]byte("hook_scan = warn\r\n"), "p"); err == nil {
		t.Error("config accepted a CRLF line")
	}
}

// The statistical scan skips the structured .sec/ files, not node files.
func TestDefaultExcludesSec(t *testing.T) {
	a := loadAllow("", true)
	for _, p := range []string{".sec/config", ".sec/names", ".sec/manifest", ".sec/allow", ".sec/hooks/pre-commit"} {
		if !a.skipPath(p) {
			t.Errorf("%s is scanned", p)
		}
	}
	for _, p := range []string{"nodes/n1/etc/nginx/nginx.conf", ".sec/leak.pem"} {
		if a.skipPath(p) {
			t.Errorf("%s is skipped", p)
		}
	}
}

func TestSecConfigScanThresholds(t *testing.T) {
	if cfg, err := parseSecConfig(nil, "p"); err != nil || cfg.PushScan != "block" {
		t.Fatalf("push_scan default: %+v %v", cfg, err)
	}
	if _, err := parseSecConfig([]byte("push_scan = sometimes\n"), "p"); err == nil {
		t.Error("push_scan = sometimes accepted")
	}
	cfg, err := parseSecConfig([]byte("scan_bpc = 4.5\nscan_minlen = 12\n"), "p")
	if err != nil || cfg.ScanBpc != 4.5 || cfg.ScanMinLen != 12 {
		t.Fatalf("%+v %v", cfg, err)
	}
	for _, bad := range []string{"scan_bpc = 0", "scan_bpc = 9", "scan_bpc = x", "scan_bpc = NaN", "scan_bpc = nan", "scan_bpc = Inf", "scan_minlen = 0", "scan_minlen = 1.5"} {
		if _, err := parseSecConfig([]byte(bad+"\n"), "p"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	a := &allowList{fp: map[string]bool{}}
	a.add([]byte("path:data/**/*.json\n"))
	if !a.skipPath("data/ban/x/streets.json") || a.skipPath("other/streets.json") {
		t.Error("** in path:")
	}
}

func TestAllowPathGitignoreStyle(t *testing.T) {
	cases := []struct {
		pat, p string
		want   bool
	}{
		{"data/", "data/ban/x/streets.csv", true},
		{"data/ban/*", "data/ban/x/streets.csv", true}, // the glob matches the directory data/ban/x
		{"data/ban/*", "data/ban/streets.csv", true},
		{"data/ban", "data/ban/x/streets.csv", true},
		{"data/**/*.csv", "data/ban/x/streets.csv", true},
		{"*.csv", "data/ban/x/streets.csv", true},
		{"ban", "data/ban/x/streets.csv", true}, // a name anywhere on the path
		{"./data/", "data/x.csv", true},
		{"data/", "./data/x.csv", true},
		{"data/", "data", false}, // a directory pattern never names a file
		{"data/ban/*", "data/other.csv", false},
		{"*.csv", "data/x.json", false},
		{"dat", "data/x.json", false},
		{"other/", "data/other.csv", false},
		{"/data/", "data/ban/x.csv", true},
		{"/data/", "sub/data/x.csv", false}, // anchored at the top
		{"/ban", "data/ban/x.csv", false},
		{"/*.csv", "x.csv", true},
		{"/*.csv", "data/x.csv", false},
	}
	for _, c := range cases {
		a := &allowList{fp: map[string]bool{}}
		a.add([]byte("path:" + c.pat + "\n"))
		if got := a.skipPath(c.p); got != c.want {
			t.Errorf("path:%s on %s = %v", c.pat, c.p, got)
		}
	}
}
