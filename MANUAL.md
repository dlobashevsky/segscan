# segscan manual

This manual describes what segscan does **today**. The design of the parts
that are not built yet is in [DESIGN.md](DESIGN.md); the statistical
scanner itself is described in [README.md](README.md).

segscan has two jobs:

1. **Statistical scan.** It flags strings that look random (keys, tokens,
   hashes) in files, diffs and staged changes. It warns; it cannot be sure.
2. **Configuration repositories.** A repository with a `.sec/` directory
   keeps no credentials at all. Files hold placeholders such as
   `!SECKEY_ch_sts_<uuid>!`, and `segscan check` blocks every commit and
   push that breaks the rules.

## 1. Install

    go build -o segscan .
    install -m 0755 segscan /usr/local/bin/

The hooks call `segscan` from `$PATH`; every machine that commits to a
configuration repository needs it there.

The keystore and the commands that need it (`key set/check/retire`,
`import`, `expand`, check 6) are Linux only. Elsewhere (macOS, a planning
laptop) everything else works, and `check` runs without check 6.

## 2. Status

| Part | State |
|---|---|
| Statistical scan: `scan`, `diff`, `hook`, `train`, `calib`, `explain` | works |
| `.sec/` repositories: `init`, `key add/rm/list`, `manifest fix`, `check` checks 1-5, hooks | works |
| Keystore, `key set/check/retire`, `import`, `expand -to`, known-value check (check 6), `train` guard | works |
| `check -all` state (incremental runs), `key forget` | not yet: `-all` always checks the whole history |
| `manifest pull/check/apply`, `expand -install` with owners and modes | not yet (stage 4) |
| Binary files in the statistical scan, `drift`, `keys sync` | not yet (stage 5) |

What this means in practice: the repository holds placeholders instead of
values, nothing that breaks the rules gets committed or pushed, and on the
deploy machine (the one with the keystore) `expand -to` writes the real
files into a staging directory, from which your deploy tool copies them.
Owners and modes on the node are still your deploy tool's job; the manifest
records them already.

Without the keystore (a laptop that only plans changes), `check` says once
per run that check 6 was skipped:

    segscan: known values not checked: no keystore at /home/me/.secshell/cluster

## 3. Quick start: a configuration repository

    git init cluster && cd cluster
    segscan init

`init` creates `.sec/`, sets `git config core.hooksPath .sec/hooks`, and
creates an empty keystore (`~/.secshell/<project>`, mode 0700) unless one
is there: check 6 then runs from the first commit, and values are added
with `key add` and `key set` whenever they are found. `-no-keystore` skips
that on a machine that only plans changes. Run `segscan init` again in
every fresh clone: it creates nothing that exists already, it only sets
the hooks path again (git does not clone that setting).

Do not make the keystore by hand (`touch ~/.secshell/<project>`): it is a
directory, and anything else in its place stops every `check`, so every
commit, with a message saying what is there.

Put the configuration of each node under `nodes/<node>/` at its host path:

    nodes/n1/etc/nginx/nginx.conf
    nodes/n1/etc/clickhouse-server/users.xml

For every credential, add a key name and use the printed placeholder in
place of the value:

    $ segscan key add ch_sts -scope 'nodes/*/etc/clickhouse-server/**'
    !SECKEY_ch_sts_bb40c92c-18bf-46cf-96df-5b7d8f9b3749!

    <password_sha256_hex>!SECKEY_ch_sts_bb40c92c-18bf-46cf-96df-5b7d8f9b3749:sha256!</password_sha256_hex>

Record owner, group and mode of the files:

    $ segscan manifest fix
    + nodes/n1/etc/clickhouse-server/users.xml  f 0600 root:root  (default, review)
    + nodes/n1/etc/nginx/nginx.conf             f 0600 root:root  (default, review)

then correct `.sec/manifest` by hand (section 7).

Check and commit:

    segscan check
    git add -A && git commit

Train the statistical model on the repository once it has some content, and
commit the model, so everyone's hook uses the same one:

    segscan train -guard   # writes .sec/segscan.model
    segscan model check    # no dictionary word may look like a key
    git add .sec/segscan.model && git commit -m 'segscan model'

On the deploy machine, give the keys their values and build the files of a
node:

    segscan key check                      # which values are missing
    segscan key set ch_sts                 # type it, or: key set ch_sts -gen 32
    segscan check -all                     # also searches the known values now
    segscan expand -node n1 -to /srv/stage/n1

Then your deploy tool copies the files from the staging tree and sets
owner, group and mode from `.sec/manifest`. Do not `rsync -a` the staging
tree onto `/` as it is: every file there is `0600` and every directory
`0700`, and `rsync -a` would give `/etc` those modes.

Files from a node come in through a quarantine:
`sudo segscan import -node n1 -list etc.list`, review with `segscan import`,
then `segscan import -apply` (section 9).

## 4. The `.sec/` directory

| File | Contents |
|---|---|
| `config` | settings (section 6) |
| `names` | key names and uuids; never values (section 5) |
| `manifest` | type, mode, owner, group of every file under a node root (section 7) |
| `allow` | allowlist of the statistical scan: fingerprints (everywhere or with `path:glob`) and `path:glob` |
| `segscan.model` | the trained model (optional, from `segscan train`) |
| `hooks/pre-commit`, `hooks/pre-push` | the hooks (section 12) |
| `.gitignore` | ignores `.sec/keys`, an optional link to the keystore |

`.sec/` must be a real directory, and `config`, `names`, `manifest` and
`allow` regular files (no symlinks, no submodules), in the working tree and
in every commit. They are UTF-8 text with LF line ends; a CR or invalid
UTF-8 is an error. segscan writes them through a temporary file and a
rename and never follows a symlink inside `.sec/`.

## 5. Keys and placeholders

### 5.1 Names

    segscan key add <name> [-scope GLOB,...] [-base58]
    segscan key rm <name>
    segscan key list [-no-header]

- A name is letters, digits, `_` and `.`, not starting with `.`
  (`ch_sts`, `nginx.play`).
- `key add` gives the name a fresh uuid and prints its placeholder. The
  uuid ties placeholders to this repository: the same name elsewhere has
  another uuid.
- `-scope` limits where the key may be used (path globs, comma-separated).
  Without it the key may be used anywhere.
- `-base58` marks our own generated keys.
- `key rm` refuses while a placeholder still uses the key, and names one
  such file.
- `key list` prints `name uuid scope flags uses files`.

`.sec/names` lines are `name<TAB>uuid[<TAB>scope[<TAB>flags]]`. You can edit
the file by hand; `check` validates it.

### 5.2 Placeholders

    !SECKEY_<name>_<uuid>!
    !SECKEY_<name>_<uuid>:<transform>[:<transform>...]!

The transforms say in which form the value appears in the file, at most 4
in a chain, applied left to right:

| Transform | Form |
|---|---|
| `sha256` | SHA-256, lowercase hex (ClickHouse `password_sha256_hex`) |
| `dsha1` | SHA-1 of SHA-1, hex (ClickHouse `password_double_sha1_hex`) |
| `b64`, `b64nl`, `b64url` | base64; with a final newline; URL-safe |
| `urlenc` | percent-encoded (a password inside a URL) |
| `dq`, `sq` | inside a double- / single-quoted string |
| `nginxq` | inside an nginx string |
| `xml` | XML-escaped |

Example, a password inside a URL in an nginx config:

    proxy_pass http://play:!SECKEY_web_play_4ffa...:urlenc!@127.0.0.1:8123;

A placeholder of a key that is a `user:password` pair in
`Authorization: Basic`: make the whole `user:password` the key's value and
use `:b64`. segscan cannot see a value inside a base64 of a longer string.

Every form a chain produces is at most 64 KiB.

## 6. `.sec/config`

    project     = cluster
    keystore    = ~/.secshell/cluster
    roots       = nodes/*
    skip_uuids  = all
    binary      = scan
    hook_scan   = warn
    push_scan   = block
    scan_bpc    = 4.5
    scan_minlen = 12
    forbid      = .htpasswd*, *.key, id_rsa*, id_ed25519*, id_ecdsa*

| Key | Meaning |
|---|---|
| `project` | name, default the directory name |
| `keystore` | where the values live (section 8). `$SEGSCAN_KEYSTORE` overrides it. Must be outside the repository and contain no `.` or `..` components; `check` reports a keystore inside the repository and forbids its path |
| `roots` | globs of node roots; `nodes/n1/etc/x` is `/etc/x` on node `n1` |
| `skip_uuids` | `all` (placeholders and bare UUIDs are not scored by the statistical scan), `placeholders`, `off` |
| `binary` | `scan` or `skip`, for the statistical scan (stage 5); check 6 always reads binary files |
| `hook_scan` | the statistical part of the pre-commit hook: `warn` (print, do not block), `block`, `off` |
| `push_scan` | the statistical part of the pre-push hook: `block` (the default), `warn`, `off` (section 12) |
| `hook_model` | `segscan model check` of a staged `.sec/segscan.model` that differs from `HEAD`'s: `off` (default), `warn`, `block` |
| `scan_bpc` | statistical scan (`scan`, `diff`, `hook`, `calib`): report only findings with at least this many bits per char; `-bpc` wins. Our base58 keys score 5 and more; pick the value from the `bits_per_char` column of `segscan scan` on your repository. Default: no limit |
| `scan_minlen` | statistical scan: ignore random-looking strings shorter than this; `-minlen` wins. Short demo passwords go with 10-12. Default 6 |
| `forbid` | globs of paths that may never be committed |

`#` starts a comment at the beginning of a line or after a space or TAB.
Unknown keys and bad values are errors.

## 7. `.sec/manifest`

    <path> TAB <type> TAB <mode> TAB <owner> TAB <group> [TAB <attr>...]

| Field | Values |
|---|---|
| `path` | repository path, normalized (`nodes/n1/etc/nginx/nginx.conf`) |
| `type` | `f` file, `l` symlink, `d` directory, `s` secret file from the keystore |
| `mode` | octal, 3 or 4 digits (`0640`, `2750`) |
| `owner`, `group` | names, not numbers; they may differ between nodes |
| `attr` | `secret=<name>` (required, once, on `s` only), `acl=...`, `selinux=...`, `xattr.<name>=<base64>`; each at most once |

Rules that `check` enforces:

- every file under a node root has an entry, of the right type (`f` for a
  file, `l` for a symlink);
- every `f`/`l` entry has a file; an `s` path must not exist in the tree;
- no entry lies below an `f` or `s` entry;
- a node root itself (`nodes/n1`) must be a directory, and no submodule may
  sit under a node root.

`segscan manifest fix` adds entries for new files and drops `f`/`l` entries
whose file is gone. A new file gets the owner and group of the nearest
parent `d` entry and that directory's mode without execute and special bits
(`2750` gives `0640`); with no parent entry, `root:root 0600`. Every added
entry is printed for review. `d` and `s` entries are never dropped: git
keeps no empty directory, and a secret file is never in the tree. Declaring
a directory once gives sane defaults to everything added below it:

    nodes/n1/etc/nginx	d	2750	root	www-data

## 8. The keystore

The values live outside the repository, on the deploy machine only:

    ~/.secshell/<project>/      (keystore in .sec/config, or $SEGSCAN_KEYSTORE)
      keys                      name<TAB>uuid<TAB>value
      retired                   values replaced by key set or key retire, still searched
      files/<name>              secret files: .htpasswd, .env, PEM keys
      retired-files/            replaced secret files, still searched

- The directory must be mode `0700` and owned by you, every file `0600`
  with one link, owned by you or root; segscan refuses anything else, like
  ssh. Under `sudo`, "you" is `$SUDO_UID`, and `~` is that user's home.
  Files segscan writes under sudo are given to that user.
- segscan opens it component by component and never follows a symlink,
  neither to the keystore nor inside it. A link `.sec/keys -> ~/.secshell/x`
  for convenience is fine (`.sec/.gitignore` ignores it), but the keystore
  path in the config must be the real one.
- A value is printable ASCII without spaces, quotes (`" ' \``), backslash
  and `#`. Anything else (a multi-line or binary secret) is a secret file.
- Commands that change it hold an exclusive lock, readers a shared one. A
  rotation goes through a journal (`pending`), so a crash never loses the
  old value; the next command finishes it.

Back it up like ssh keys. Two deploy machines: copy it with the modes kept
(`keys sync` is stage 5).

### 8.1 Values

    segscan key set <name>            # the value from stdin, no echo on a terminal
    segscan key set <name> -gen 32    # 32 random base58 characters (our own keys)
    segscan key check [-weak]
    segscan key retire <name>         # after key rm: the value stays searchable
    segscan key retire -secret <name> # a secret file no type s entry names any more

- `key set` needs the name in `.sec/names` and takes its uuid from there. A
  `-base58` key accepts only base58. Two keys with the same value are
  refused. The value replaced goes to `retired`.
- `key check` compares `.sec/names` with the keystore and lists, as TSV
  `kind name problem`: keys without a value, values without a name, uuid
  mismatches (another project's keystore), secret files without a type `s`
  entry and type `s` entries without a file. Exit 1 if there is any.
- A line of `keys` whose value is outside the allowed characters (edited
  by hand) is listed by `key check`; check 6 still searches it, `expand`
  treats the key as having no value, and `key set` retires it.
- `key check -weak` also lists keys whose value has weak forms (below):
  check 6 does not search those forms, so these values are only partly
  protected. Weak or default passwords as such are not segscan's job; use a
  dictionary or a leak scanner before deployment.
- There is no `key forget` yet: retired values stay searched forever.

Rotation: `key set <name>` (the placeholders in the repository stay the
same), `expand`, deploy, restart the services. The old value keeps being
searched by `check`.

## 9. `segscan import`: live files into the repository

### 9.1 Why a quarantine

A key can leak at three levels:

1. it is in the working tree: the ordinary state of an import, local;
2. it is in a commit: the local repository has to be made again;
3. it is pushed: a failure, the key has to be rotated.

Which values a set of live files holds is mostly found out only after
looking at them, so `import` does not put them into the tree at once. It
copies them, as they are, into a quarantine inside `.git`
(`.git/segscan-import/`, mode 0700): git cannot add anything from there,
not even with `git add -f`, so nothing quarantined reaches a commit or a
push, and `git clean -fdx` leaves it alone. It is still a file on disk in
the clone: a copy of the whole clone (`tar`, `rsync -a`, a backup, a copy
to another machine) takes `.git` and the quarantine with it. Finish the
import (`-apply` or `-drop`) before copying the clone, or exclude it:
`tar --exclude=.git/segscan-import`, `rsync --exclude=/.git/segscan-import`.
There you review them with the usual tools, add the keys
you find and allowlist the noise; `import -apply` moves a file into the
tree only when every known value in it is replaced by its placeholder and
nothing the statistical scanner or check 6 finds is left unresolved.

### 9.2 The procedure

    # 1. live files -> quarantine (sudo: they are root's); nothing in the tree yet
    sudo segscan import -node n1 -list etc.list
    sudo segscan import -map /srv/app/etc=dockers/app/.etc /srv/app/etc

    # 2. what blocks, file by file
    segscan import                     # the same as import -status

    # 3. for each finding: a key, or noise
    segscan key add ch_sts -base58
    sed -n 's|.*<password>\(.*\)</password>.*|\1|p' \
        .git/segscan-import/files/nodes/n1/etc/clickhouse-server/users.d/sts.xml | segscan key set ch_sts
    segscan allow fp -path /nodes/n1/etc/clickhouse-server/config.xml 3fa9c01b77e2
    segscan import                     # again, until every file is ready

    # 4. into the tree, then commit
    segscan import -apply
    git add -A && git commit

Steps 2 to 4 need no sudo. Keys added in step 3 are used by the next
`-status` and `-apply` without importing again: the replacement happens at
`-apply`, from the quarantined copy.

**Where a file goes.** `-map SOURCE=DEST` maps a live path prefix to a
directory of the repository; the rest of the path is kept. `-node n1` is
short for `-map /=nodes/n1` (the node's root from `roots`):

| Command | `/etc/nginx/nginx.conf` goes to |
|---|---|
| `-node n1` | `nodes/n1/etc/nginx/nginx.conf` |
| `-map /etc=nodes/n1/etc` | the same |
| `-map /srv/app/etc=dockers/app/.etc` | (`/srv/app/etc/app.ini` -> `dockers/app/.etc/app.ini`) |

Several `-map` can be given; the longest matching source wins. The
destination cannot be `.git` or `.sec`.

**Which files.** Paths on the command line and in `-list FILE` (one per
line, `#` comments, `-` for stdin), absolute. A directory is walked: its
regular files and symlinks, never through a symlink. A symlink is imported
as a symlink. Live files are only read, never changed; they are opened
from `/` one component at a time, without following a symlink on the way.
`-n` prints where each file would go and writes nothing.

**Rights.** The live mode, owner and group are kept in the quarantine and
go into `.sec/manifest` on `-apply`, for files under a node root
(`roots`). Files elsewhere (`dockers/`) get no manifest entry: their rights
are not segscan's to deploy. In the tree a file is 0644 (0755 if it was
executable) and belongs to the user who ran `sudo`.

**Reviewing.** The quarantined copies are under
`.git/segscan-import/files/<repository path>`. You may read them, pipe a
value from them into `key set`, or edit them: write a placeholder by hand,
or `segscan:allow` on a line that is not a secret. `-apply` takes the copy
as it is then.

### 9.3 `-status` and what blocks a file

    segscan import [-status] [-accept NAME] [-form FILE:LINE=T] [PATH...]

One line per file, `ready` or `blocked`, its repository path, its live
path and the keys replaced; below a blocked file one line per problem:
`line col kind message`. Exit 1 if any file is blocked. The kinds:

| Kind | Meaning | What to do |
|---|---|---|
| `statistical` | looks random after the known values are replaced; the line gives the fp, the start of the text and the bits per char | a secret: `key add` and `key set`, then `-status` again. Not one: the `segscan allow fp -path ...` it prints, a `path:` line, or `segscan:allow` on the line |
| `known_value` | a retired value, a line of a secret file, a value in a binary file or a symlink target | a leak on the node; a binary that holds a key goes in with `-secret` |
| `replace` | a value outside the key's scope; two keys whose forms overlap; a text that fits several transforms; a short or common value | widen the scope; write the placeholder into the quarantined copy by hand; `-form FILE:LINE=urlenc` (or `=bare`); `-accept NAME` after checking the places |
| `roundtrip` | the result does not expand back to the quarantined file byte for byte | write the placeholders by hand |
| `tree` | a directory or symlink in the way in the tree, a secret file that is in the tree | fix the tree |

In `-form`, FILE is the repository path or the live path. For a `-base58`
key the choice of transform is never ambiguous for escapes, so mark our own
keys `-base58`. A short value counts only as a whole token (no letter,
digit, `_` or `-` next to it) and only inside the key's scope. A binary
file is not scanned statistically yet; it is blocked if it holds a known
value or cannot be read fully, until `segscan allow path FILE`.

### 9.4 `-apply` and `-drop`

    segscan import -apply [-accept NAME] [-form FILE:LINE=T] [PATH...]
    segscan import -drop [PATH...]

`-apply` checks every selected file as `-status` does and, only if none is
blocked, writes them into the tree, secret files into the keystore, and the
manifest; then they leave the quarantine. With paths (repository paths, or
directories of them) it takes those files only, so the ready ones can go in
while others are still being reviewed. `-drop` forgets quarantined files
(all of them without paths). The quarantine is local to this clone and is
never pushed.

### 9.5 Secret files

    sudo segscan import -node n1 -secret htpasswd /etc/nginx/.htpasswd

The one file given is a secret file: on `-apply` it goes to the keystore
(`files/<name>`) with a type `s` entry in the manifest, and never into the
tree. Use it for `.htpasswd` (salted hashes cannot be placeholders), `.env`
files, PEM keys. It must go under a node root, since only the manifest
says where it is deployed. A PKCS#12 bundle deployed by hand can live in
`files/` too: check 6 keeps searching for it.

## 10. `segscan expand -to`: from the repository to a node or a container

    segscan expand -node n1 -to /srv/stage/n1 [/etc/nginx ...]
    segscan expand -n -node n1 -to /srv/stage/n1

`expand` writes every manifest entry of the node under the staging
directory at its host path, with every placeholder resolved: type `f` with
the values, type `s` from `files/`, type `l` as symlinks, type `d` as
directories. Files are `0600`, directories `0700`; the real owners and modes
are in `.sec/manifest` for your deploy tool (`expand -install`, which sets
them, is stage 4). Paths after the flags select a part of the node.

- Every problem is collected first (missing value, uuid mismatch, malformed
  placeholder, a transform that cannot represent the value, two entries on
  the same target) and reported together; then nothing is written.
- The staging directory must be outside the repository, and no symlink
  under it is followed. Entries below a declared symlink (type `l`) land
  where the link points on the node.
- A file that is already right is not touched. The changed paths are
  printed, never the values. `-n` only lists them.
- It reads the repository without following symlinks and refuses a type `f`
  file with several hard links.

### 10.1 `-from`: a directory outside the node trees

    segscan expand -from dockers/app/.etc -to /srv/stage/app-etc [/sub ...]

For files that are not in a node tree and have no manifest entries, such as
a container's `.etc` brought in with `import -map`: every regular file and
symlink below the repository directory is written under the staging
directory at its path relative to it, placeholders resolved, binary files
as they are. The same rules as for `-node`: files `0600`, directories
`0700`, problems collected first and nothing written if there is any, no
symlink followed in the staging directory, unchanged files untouched.
`-from` refuses `.sec`, `.git` and a directory in a node tree (use `-node`
there, it has a manifest). The owners and modes are your deploy tool's
(docker's) business.

## 11. `segscan check`

    segscan check                 # the working tree
    segscan check -staged         # the index (what the next commit holds)
    segscan check -range 'A..B'   # every commit given by git rev-list arguments
    segscan check -all            # every commit reachable from any ref
    -json, -no-header

Each snapshot (the working tree, the index, a commit) is checked with its
own `.sec/` files. With the keystore available, check 6 runs too; the
pre-commit hook on the deploy machine runs it on every commit, and
`check -all` there finds values committed elsewhere. A problem found in many commits is reported once, at the
oldest one. Commits from before `.sec/` existed get only the grammar,
forbidden-path and private-key checks.

Output is TSV `commit file line col check message`, or JSON Lines. Exit
code 0 clean, 1 problems, 2 error.

| `check` | What it means | Fix |
|---|---|---|
| `grammar` | a malformed `!SECKEY_` placeholder, an unknown transform, a placeholder in a binary file | correct the placeholder |
| `names` | unknown key, wrong uuid, key used outside its scope, a bad line in `.sec/names` | `key add`, fix the uuid, widen `-scope` |
| `manifest` | missing or stale entry, wrong type, bad line in `.sec/manifest` (section 7) | `manifest fix`, edit the manifest |
| `forbidden` | a path that matches `forbid`, `.sec/keys`, or lies in the keystore | remove the file |
| `private_key` | a `-----BEGIN ... PRIVATE KEY-----` block, also in binary files and in `.sec/` | remove the key; a deliberate test key goes into `.sec/allow` by fp with `path:` of its file (the fp is the same for every key with that marker) |
| `config` | an invalid `.sec/config`; a `.sec/` file that is not a regular file; `.sec` not a directory; a keystore inside the repository | fix the file |
| `known_value` | check 6, only with the keystore: a value of a key (current or retired) or of a secret file is in the file, in some form; or a binary file could not be read completely | remove the value and rotate it if it was pushed; a harmless binary goes into `.sec/allow` as `path:<glob>` |

Check 6 in detail:

- It searches every **strong** form of every value: bare, under each
  transform and pair of transforms, and longer chains used in the
  repository. A form shorter than 8 bytes or one that looks like ordinary
  text (a word, a version, a path) is weak and not searched: `0` is in every
  `0600`. The strong forms of a weak value, such as its `sha256`, are still
  searched (`key check -weak` lists the weak ones).
- Scopes do not matter here: a strong form is a finding under any path,
  `.sec/` included.
- Secret files: their whole content, each line (trimmed of spaces) and the
  value of each `name=value` line, with and without one pair of quotes,
  each in all its strong forms. So `TOKEN=Zx81...` from `app.env` is found
  under another name too.
- Binary files (not valid UTF-8, or a NUL anywhere): the raw bytes, also in
  UTF-16LE/BE, plus what gzip members (also behind a text prefix, as in a
  self-extracting script) and ZIP archives hold, two levels deep, 64 MiB at
  most. Any other binary (PNG, PDF, tar, ...) is reported as "not fully
  scanned" until `.sec/allow` has `path:<glob>` for it; the raw bytes are
  still searched. One unreadable member of a ZIP (a `.class` in a JAR)
  does not stop the search of the others. `.sec/segscan.model` is read in
  full.
- Symlink targets are searched too.
- A binary secret file (a PKCS#12 bundle) is searched by its whole content
  only; one larger than 64 KiB only bare and under single transforms, so
  even a large one costs little on every hook.
- Commits from before `.sec/` existed are still searched for known values
  (a repository you take over carries its old leaks there), but their
  binary files are not reported as "not fully scanned": an allowlist can no
  longer be added to such a commit.
- The message names the key or secret file and the form, never the value.

Example:

    commit  file                           line col check  message
            nodes/n1/etc/nginx/nginx.conf  3    1   names  key ch_sts used outside its scope
            nodes/n1/etc/nginx/nginx.conf  4    1   names  unknown key nope (segscan key add)

## 12. Hooks

`init` points `core.hooksPath` at `.sec/hooks`:

- **pre-commit**: `segscan check -staged` (blocking), then `segscan hook`,
  the statistical scan of the added lines. With `hook_scan = warn` it only
  prints suspicious fragments:

        segscan: 1 suspicious fragment(s), not blocking.
        False positive? Add its fp to the allowlist or put "segscan:allow" on the line.

  The hook reads `.sec/config`, `.sec/allow` and `.sec/segscan.model` from
  the index, not the working tree, so it judges exactly what is committed.

- **pre-push**: for every pushed commit that the destination does not
  have yet (it asks the remote with `git ls-remote`, and checks the whole
  history if that fails):
  - `segscan check -range`, the blocking checks;
  - the statistical scan of the lines those commits add, with the
    `.sec/config`, `.sec/allow` and `.sec/segscan.model` of the pushed tip.
    With `push_scan = block`, the default, a finding stops the push:

        segscan: refs/heads/main: 1 suspicious fragment(s) in the pushed commits, push blocked (push_scan = block).

    A key in a commit (level 2) is still local; pushed (level 3) it has to
    be rotated. So the pre-commit hook may only warn while the allowlist
    is being built up, but the push is where an unexamined finding stops.
    Not a secret: add its fp to `.sec/allow` (`segscan allow fp FP`) in a
    new commit and push again; the tip's allowlist counts. A secret:
    rewrite the commit that added it before pushing (`git rebase -i`, or
    `git reset` and commit again), and rotate the key if it left the
    machine. `push_scan = warn` only prints, `off` skips the scan.

  Deleting a remote ref is not checked. A pushed ref that is not a commit
  (a tag on a blob) is refused, because it cannot be checked.

The hooks are thin: the pre-push hook is `exec segscan hook -push "$1"`, the
logic is in segscan. After upgrading segscan, run `segscan init -hooks` in
each repository and commit `.sec/hooks/`: it rewrites the hooks that differ
from the current ones and touches nothing else. A repository whose pre-push
hook still calls `segscan check -range` itself gets only the blocking
checks at push time.

`git commit --no-verify` and `git push --no-verify` skip the hooks. Do that
only knowingly; `segscan check -all` finds afterwards what slipped through.

The old `segscan install` (a single `.git/hooks/pre-commit`) still works for
repositories without `.sec/`; with `core.hooksPath` set, git ignores
`.git/hooks`.

## 13. The statistical scan in a `.sec/` repository

`scan`, `diff`, `hook`, `train`, `calib` and `explain` use
`.sec/segscan.model` and `.sec/allow` by default (`-m`, `-allow` and
`$SEGSCAN_MODEL` still win) and follow `skip_uuids`. They do not scan
`.sec/config`, `names`, `manifest`, `allow` and `hooks/`: those are
structured, validated by `check`, and full of paths and uuids.

False positives:

- add the `fp` column of the finding to `.sec/allow`, one per line, or
  run `segscan allow fp FP` (also `allow path FILE` and `segscan ignore
  FILE`; see the README);
- `fp path:<glob>...` allows the fingerprint only in the files the globs
  cover (the same globs as below): `afb85ea41001 path:/nodes/*/nginx.conf`.
  The same value in another file is still reported. `segscan allow fp
  -file FILE FP` or `-path GLOB` writes it. `check` honours it for private
  keys too: a test key allowed in its own file, not every key;
- `path:<glob>` in `.sec/allow` skips whole files, the way `.gitignore`
  does. The glob is matched against the path from the repository top,
  wherever you run segscan and however you name the files (`scan .`,
  `scan ./data`, from a subdirectory); one that matches a directory covers
  everything below it. A symlink is matched by its own name, not by its
  target:

  | Line | Skips |
  |---|---|
  | `path:data/` or `path:data` | everything under `data/` |
  | `path:data/ban/*` | everything under `data/ban/`, at any depth |
  | `path:data/**/*.csv` | `.csv` files at any depth under `data/` |
  | `path:*.csv` | `.csv` files anywhere |
  | `path:fixtures` | every file or directory named `fixtures`, anywhere |
  | `path:/data/` | `data/` at the repository top only |

  Use it for files full of ids (a list of UUIDs, a dump with alphanumeric
  codes). It does not hide anything from check 6: known values are
  searched there too;
- `segscan:allow` on a line skips that line.

`segscan train` with the keystore available first runs check 6 on its
input and stops on any finding, so a value never becomes a dictionary word
of the model.

The model, `.sec/segscan.model`, is committed with the rest of `.sec/`, so
every clone and every hook scores the same way; the hook reads the staged
one. It holds letter statistics and a dictionary of lowercase letter
fragments seen at least 3 times in at least 2 files. Those fragments are
text of the tree: a key copied into several files becomes a word, in
clear, and the scan with that model no longer reports it. Check 6 above
catches only values the keystore already knows. Hence:

- train with `-guard`: a fragment inside a finding of the built-in model
  is not learnt unless the finding's fp is in `.sec/allow` (for an fp
  with `path:` globs, only from the files they cover). It uses the
  default thresholds, not `scan_bpc` or `scan_minlen` (`-guard-bpc N`:
  only findings of at least N bits per char count). Review the findings of
  the built-in model first, or the guarded model keeps reporting them;
- run `segscan model check` before committing a model: it lists the
  dictionary words of 6 letters or more that look random under the
  built-in model (`-maxbpc`, default 4.0; names and glued words of a repository reach
  about 4.9, so expect a few harmless ones), and, with the keystore, the
  words that are letter fragments of a value, current or retired. Exit 1
  if there are any. `word:<word>` in `.sec/allow` accepts a harmless word;
  `-since REV` also lists the words added since that revision's model;
- `hook_model = block` in `.sec/config` makes the pre-commit hook run the
  same check on a changed staged model.

Retrain when the repository has grown, and commit the new model. `-m` or
`$SEGSCAN_MODEL` point elsewhere for a one-off.

Useful one-offs on a repository you take over:

    segscan scan | sort -t$'\t' -k5,5nr | head -50    # most random first
    git log -p --all -U0 | segscan diff                # the whole history
    segscan check -all                                 # rules over the whole history

## 14. Taking over an existing repository

Credentials that are already in the history stay there; placeholders only
protect what comes next. The safe order:

1. Scan the old repository: `git log -p --all -U0 | segscan diff` and the
   statistical findings sorted by bits per char; list every credential
   found.
2. Rotate those credentials. A value that was ever pushed is not secret any
   more.
3. Start a new repository (or rewrite the history, which does not remove
   copies already fetched elsewhere), `segscan init`, `key add` every
   credential (`-base58` for our own), `key set` the new values on the
   deploy machine, and bring the files in with `sudo segscan import` from
   the nodes, or by hand with placeholders.
4. Put the old, rotated values into the keystore too, as retired values
   (`key set` the old value first, then the new one), so check 6 keeps
   them out of the new repository.
5. `segscan check -all` before the first push.

## 15. Exit codes

| Code | Meaning |
|---|---|
| 0 | clean |
| 1 | findings (`scan`, `diff`, `hook`) or problems (`check`, `key check`, `import`, `expand`); `import -apply` and `expand` wrote nothing |
| 2 | error: bad arguments, invalid `.sec/` files where they are needed, a refused `key rm` or `key set`, a missing or untrusted keystore, git failures |
