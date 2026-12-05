//go:build linux

package main

// Replacing known values by placeholders (DESIGN.md 6.3), used by import
// -status and -apply (quarantine.go): reading a live file, the forms of the
// keys, the choice of transform, the refusals.

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// liveFile is one source path, read through descriptors from /.
type liveFile struct {
	abs   string
	link  bool
	data  []byte // content, or the link target
	mode  uint32
	owner string
	group string
}

func readLive(abs string) (*liveFile, error) {
	if !path.IsAbs(abs) || path.Clean(abs) != abs || abs == "/" {
		return nil, fmt.Errorf("%s: give a clean absolute path of a file", abs)
	}
	dfd, err := openDirPinned(path.Dir(abs), false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dfd)
	base := path.Base(abs)
	st, err := lstatAt(dfd, base)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", abs, err)
	}
	lf := &liveFile{abs: abs}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		t, err := readlinkAt(dfd, base)
		if err != nil {
			return nil, err
		}
		lf.link, lf.data, lf.mode = true, []byte(t), 0o777
	case syscall.S_IFREG:
		data, fst, err := readAt(dfd, base)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", abs, err)
		}
		st = fst // the attributes of the descriptor that was read
		lf.data, lf.mode = data, st.Mode&0o7777
	case syscall.S_IFDIR:
		return nil, fmt.Errorf("%s is a directory: give its files (find %s -type f)", abs, abs)
	default:
		return nil, fmt.Errorf("%s: not a regular file or symlink", abs)
	}
	lf.owner = strconv.Itoa(int(st.Uid))
	if u, err := user.LookupId(lf.owner); err == nil {
		lf.owner = u.Username
	}
	lf.group = strconv.Itoa(int(st.Gid))
	if g, err := user.LookupGroupId(lf.group); err == nil {
		lf.group = g.Name
	}
	return lf, nil
}

// ---------- replacement ----------

type keyForms struct {
	key    *keyName
	value  string
	weak   bool                // the value itself is weak: replacements need -accept
	chains map[string][]string // form -> every chain that gives it
	weakF  map[string]bool     // form -> weak
}

func buildKeyForms(names *nameList, ks *keystore, chains [][]string) []*keyForms {
	var out []*keyForms
	for _, k := range names.Keys {
		v, ok := ks.keys[k.Name]
		if !ok || v.UUID != k.UUID {
			continue // key check reports these; check 6 still finds the value
		}
		kf := &keyForms{key: k, value: v.Value, weak: weakForm([]byte(v.Value)), chains: map[string][]string{}, weakF: map[string]bool{}}
		// A chain with a step that can never change its input (an escape
		// of hex, of base58, dq of a keystore value) gives the same text as
		// the chain without it, for every value the key can ever have: it
		// is no candidate of its own unless nothing else gives that form.
		for _, pass := range []bool{false, true} {
			for _, c := range chains {
				if redundantChain(c, k.Base58) != pass {
					continue
				}
				d, err := applyChain(c, []byte(v.Value), true)
				if err != nil || len(d) == 0 {
					continue
				}
				if pass && kf.chains[string(d)] != nil {
					continue
				}
				kf.chains[string(d)] = append(kf.chains[string(d)], strings.Join(c, ":"))
				kf.weakF[string(d)] = weakForm(d)
			}
		}
		out = append(out, kf)
	}
	return out
}

// redundantChain: some step of c leaves every possible input unchanged.
// The input of the first step is a keystore value (4.3: no quotes,
// backslash or control bytes), or base58 for a base58 key.
func redundantChain(c []string, base58 bool) bool {
	class := "value"
	if base58 {
		class = "safe"
	}
	for _, t := range c {
		if escaping[t] {
			switch {
			case class == "safe", // hex, base58, base64url: nothing to escape
				t == "dq" || t == "sq" || t == "nginxq": // no quote, backslash, control byte or $ to escape that can stay
				return true
			case t == "xml" && (class == "b64" || class == "urlenc"):
				return true
			}
		}
		switch t {
		case "sha256", "dsha1", "b64url":
			class = "safe"
		case "b64", "b64nl":
			class = "b64"
		case "urlenc":
			class = "urlenc"
		}
	}
	return false
}

type occ struct {
	start, end int
	kf         *keyForms
	chains     []string
}

func isTokenByte(b byte) bool { return isAlnum(b) || b == '_' || b == '-' }

type importOpts struct {
	accept map[string]bool
	forms  map[string]string // "<file>:<line>" -> chain ("" for the bare value)
}

type replaced struct {
	out      []byte
	perKey   map[string]int
	problems []string
}

// replaceValues rewrites data (the live file going to repository path rp).
// existing is the current repository file, used to keep the transform of a
// placeholder that is already there.
func replaceValues(data []byte, abs, rp string, kfs []*keyForms, existing []byte, r *repoView, ks *keystore, o importOpts) replaced {
	res := replaced{perKey: map[string]int{}}
	prob := func(format string, a ...any) { res.problems = append(res.problems, fmt.Sprintf(format, a...)) }
	lineCol := func(off int) (int, int) {
		return bytes.Count(data[:off], []byte("\n")) + 1, off - bytes.LastIndexByte(data[:off], '\n')
	}
	var occs []occ
	for _, kf := range kfs {
		inScope := true
		if len(kf.key.Scope) > 0 {
			_, inScope = matchAny(kf.key.Scope, rp)
		}
		for f, chains := range kf.chains {
			weak := kf.weakF[f]
			for off := 0; ; {
				i := bytes.Index(data[off:], []byte(f))
				if i < 0 {
					break
				}
				s, e := off+i, off+i+len(f)
				off = s + 1
				if weak {
					// A weak form counts only as a whole token inside the scope.
					if !inScope || s > 0 && isTokenByte(data[s-1]) || e < len(data) && isTokenByte(data[e]) {
						continue
					}
				}
				if !inScope {
					l, c := lineCol(s)
					prob("%s:%d:%d: value of %s outside its scope (%s)", abs, l, c, kf.key.Name, strings.Join(kf.key.Scope, ","))
					continue
				}
				occs = append(occs, occ{s, e, kf, chains})
			}
		}
	}
	// Longest first; an overlap of two keys cannot be decided.
	sort.Slice(occs, func(i, j int) bool {
		if li, lj := occs[i].end-occs[i].start, occs[j].end-occs[j].start; li != lj {
			return li > lj
		}
		return occs[i].start < occs[j].start
	})
	var sel []occ
next:
	for _, x := range occs {
		for _, y := range sel {
			if x.start < y.end && y.start < x.end {
				if x.kf != y.kf {
					l, c := lineCol(x.start)
					prob("%s:%d:%d: forms of %s and %s overlap; write the placeholder by hand", abs, l, c, y.kf.key.Name, x.kf.key.Name)
				}
				continue next
			}
		}
		sel = append(sel, x)
	}
	sort.Slice(sel, func(i, j int) bool { return sel[i].start < sel[j].start })

	// Placeholders the repository already has, by where their value lands.
	have := map[[2]int]string{} // line, col -> name + "\x00" + chain
	haveKey := map[string]bool{}
	if existing != nil {
		expandTextAt(existing, rp, r.names, ks.keys, func(line, col int, name, chain string) {
			have[[2]int{line, col}] = name + "\x00" + chain
			haveKey[name] = true
		})
	}
	var out bytes.Buffer
	last := 0
	weakPlaces := map[string][]string{}
	for _, x := range sel {
		l, c := lineCol(x.start)
		chain, ok := "", false
		// Of the chains that give this text, only the shortest are
		// candidates: nobody writes urlenc:urlenc where urlenc fits.
		// The bare value counts as one step (chainLen).
		x.chains = shortest(x.chains)
		if len(x.chains) == 1 {
			chain, ok = x.chains[0], true
		}
		if !ok {
			if f, given := o.forms[abs+":"+strconv.Itoa(l)]; given && contains(x.chains, f) {
				chain, ok = f, true
			} else if f, given := o.forms[rp+":"+strconv.Itoa(l)]; given && contains(x.chains, f) {
				chain, ok = f, true
			}
		}
		if !ok {
			if h, there := have[[2]int{l, c}]; there {
				name, ch, _ := strings.Cut(h, "\x00")
				if name == x.kf.key.Name && contains(x.chains, ch) {
					chain, ok = ch, true
				}
			}
		}
		if !ok && x.kf.key.Base58 && contains(x.chains, "") {
			chain, ok = "", true
		}
		if !ok {
			var cs []string
			for _, ch := range x.chains {
				if ch == "" {
					ch = "bare"
				}
				cs = append(cs, ch)
			}
			prob("%s:%d:%d: %s could be any of %s; write the placeholder by hand or give -form %s:%d=<transform>",
				abs, l, c, x.kf.key.Name, strings.Join(cs, ", "), abs, l)
			continue
		}
		if x.kf.weak && !o.accept[x.kf.key.Name] {
			weakPlaces[x.kf.key.Name] = append(weakPlaces[x.kf.key.Name], fmt.Sprintf("%s:%d:%d", abs, l, c))
		}
		var ts []string
		if chain != "" {
			ts = strings.Split(chain, ":")
		}
		out.Write(data[last:x.start])
		out.WriteString(placeholderText(x.kf.key.Name, x.kf.key.UUID, ts...))
		last = x.end
		res.perKey[x.kf.key.Name]++
	}
	out.Write(data[last:])
	for _, name := range sortedKeys(weakPlaces) {
		prob("%s has a short or common value, which matches ordinary text too: check these places, then give -accept %s (or narrow its scope, or write the placeholders by hand): %s",
			name, name, strings.Join(weakPlaces[name], " "))
	}
	for name := range res.perKey {
		if existing != nil && !haveKey[name] {
			fmt.Fprintf(os.Stderr, "segscan: warning: %s: %s is new in this file\n", rp, name)
		}
	}
	res.out = out.Bytes()
	return res
}

func shortest(chains []string) []string {
	n := -1
	for _, c := range chains {
		if l := chainLen(c); n < 0 || l < n {
			n = l
		}
	}
	var out []string
	for _, c := range chains {
		if chainLen(c) == n {
			out = append(out, c)
		}
	}
	return out
}

// chainLen counts the bare value as one step: bare, urlenc and xml stay
// candidates together, since a rotation can give them different texts.
func chainLen(c string) int {
	return strings.Count(c, ":") + 1
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
