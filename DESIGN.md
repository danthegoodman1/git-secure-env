# git-secure-env (gse) design

gse lets you commit `.env*` files to git with each value encrypted. Plaintext
files stay gitignored. Global git hooks encrypt them into `.gse/` on commit
and decrypt them on pull, checkout, and rebase, merging when both sides
changed.

Each developer gets a personal copy readable only by them, so everyone keeps
their own `.env.local` without path conflicts. Shared scopes (`team`, `ci`, …)
hold files encrypted to a group, and stacks layer personal values over shared
ones.

## Concepts

- **Tracked file:** a gitignored plaintext file matched by a pattern in
  `.gse/config.toml`, such as `.env.local`.
- **Scope:** the owner of an encrypted copy. The `user` scope gives each
  developer a directory of their own; a shared scope (`team`, `ci`) has one
  directory and a member list.
- **Keyring:** a scope's member list and every symmetric key it has used,
  encrypted with age to the members. The last key encrypts new values.
- **Recipient:** a public key that can open a keyring: a post-quantum age key
  (`age1pq1…`) or an `ssh-rsa` key.
- **Identity:** a private key on this machine: the gse age key, an RSA key
  file in `~/.ssh`, or the `GSE_IDENTITY` environment variable.
- **Stack:** an ordered list of plaintext files that `gse run` and
  `gse export` layer, with later files overriding earlier ones.

## Repository layout

```
.gse/
  README.md                    # explains the directory to humans and agents
  config.toml                  # tracked patterns, scopes, stacks
  .gitattributes               # gse merge and diff drivers, LF endings
  users/
    dan/
      keyring.age              # dan's keys, encrypted to his machines
      recipients.txt           # dan's public keys
      .env.local.jsonl
      apps/web/.env.local.jsonl
    alice/
      keyring.age
      recipients.txt
      .env.local.jsonl
  shared/
    team/
      keyring.age              # the team's keys, encrypted to its members
      recipients.txt           # team members' public keys
      .env.jsonl
    ci/
      keyring.age
      recipients.txt           # CI key + maintainers
      .env.ci.jsonl
```

An encrypted copy lives at `.gse/<users/handle | shared/scope>/<repo-relative
path>.jsonl`. Nested paths handle monorepos.

### Keyrings

`keyring.age` is an age file with ASCII armor, encrypted to every member's
key. Decrypted, it holds the scope's keys, oldest first, then the member list
in `recipients.txt` format:

```
gse-keyring v1
key 3f9a0c71d2e4a5b6 <base64 of 32 random bytes>
key 9b8e7d6c5b4a3f21 <base64 of 32 random bytes>

# @key:dan (added 2026-11-24)
age1pq1pf782h6fvedl4ynex5xq599a90ghn9nc4uhw29v7k6...

# @github:alice (refreshed 2026-11-24)
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB...
```

A key's id is the first 8 bytes of SHA-256 over `gse-key-id-v1\0` and the
key, in hex. The last key encrypts new values. Earlier keys stay so every
version in git history, and every branch, still decrypts. A personal keyring's
list also carries revoked keys, one `# revoked: <key> @key:<name>` line each
(see [Recipient lists](#recipient-lists)).

Each post-quantum member adds about 5 KB to the keyring, which changes only
when the members do.

### Encrypted env files

Each `.jsonl` file is [JSON Lines](https://jsonlines.org): a header, then one
line per item of the plaintext.

```
{"gse":1,"scope":"shared/team","path":".env","key":"9b8e7d6c5b4a3f21"}
["#","X46tYF0qS28RWCc6Ppn2hVWke1zU4NDy/igFxpHEDUexwgKMbzEDb+vLLEGqErSP6iFa1pMrLOo"]
["STRIPE_KEY","RQzRxQ2XNIEaSa5AFjD+VmIREyBpNUanMxWqAA5POzZIChFzst2zMa5AWlzE/7AFV5C9NuSEw3+R…"]
[]
["DEBUG","qcOWo0oeFXmzjx7fN4AC2tWk5u3dNJOi0+OWKxlxfLmcCTErGUjsILGJL+CquKHQuMRihNT0+Zc…"]
```

- The header names the scope, the plaintext path, and the key id. A merge can
  write an id that joins two with `+` (see [Merge driver](#merge-driver)).
  `"newline":false` marks a plaintext without a final newline.
- `[]` is an empty line, and `["<whitespace>"]` a whitespace-only line, stored
  as is.
- `[name, sealed]` is any other item: `name` is the variable an assignment
  sets, or `#` for a comment or any line that sets nothing. `sealed` encrypts
  the item's exact text, including `export`, quotes, inline comments, and the
  lines a quoted value continues onto.

Decrypting joins the items with `\n`, so the plaintext round-trips byte for
byte. gse groups lines with the same parser `gse run` uses.

`sealed` is base64 (no padding) of a 24-byte random nonce and the
XChaCha20-Poly1305 ciphertext. The plaintext is padded to a multiple of 16
bytes (a `0x80` byte, then zeros), so lengths show only roughly. The
associated data is `gse-env v1\0<scope>\0<path>\0<name>`, which binds each
value to its scope, file, and variable: a value moved elsewhere fails to
decrypt.

Re-encrypting keeps the ciphertext of every item whose name and text are
unchanged, so a diff shows exactly which variables changed. A new key
re-encrypts every item.

JSON Lines keeps each item on its own line with no trailing commas, so adding
a variable at the end changes only that line, and git's own line merge works
on clones without gse.

### `.gse/config.toml`

```toml
version = 1

# Each developer's own copy → .gse/users/<handle>/
[[file]]
path = "**/.env.local"
scope = "user"

# Shared with the team → .gse/shared/team/
[[file]]
path = ".env"
scope = "team"

[[file]]
path = ".env.ci"
scope = "ci"

# Later files override earlier ones. Paths resolve against the current directory.
[stacks]
default = [".env", ".env.local"]
ci = [".env", ".env.ci"]
```

`path` is a glob relative to the repository root, and the first matching
`[[file]]` decides a file's scope. `user` is a reserved scope name.
`gse track` and `gse untrack` edit this file. Moving a pattern to another
scope with `gse track` removes its copies from the old scope, and `gse track`
warns when an earlier rule keeps a file in a different scope. gse parses
tracked files as dotenv.

### `recipients.txt`

A valid age recipients file. Owner comments group keys:

```
# Keys that can read .gse/shared/team/. Change them with gse grant, revoke, and refresh.
# A valid age recipients file. gse rewrites it from keyring.age; edits here change nothing.

# @key:dan (added 2026-11-24)
age1pq1pf782h6fvedl4ynex5xq599a90ghn9nc4uhw29v7k6...

# @github:alice (refreshed 2026-11-24)
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB...
# unsupported by gse: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
# unsupported by gse: ecdsa-sha2-nistp256 AAAAE2VjZHNh...

# @key:github-actions (added 2026-11-24)
age1pq1q8v5ksgp3xf7mzc4lzctw6a3djpe0ws2yfqkuvy8...
```

Post-quantum keys run to about 1,950 characters (shortened above).

An owner line has the form `# @<kind>:<name>`, where `kind` is `github` or
`key`. Keys below it belong to that owner until the next owner line. gse
records unsupported GitHub keys as comments so `gse refresh` reports only real
changes. Personal lists end with their revoked keys, as
`# revoked: <key> @key:<name>` comments.

`recipients.txt` mirrors the list inside the scope's keyring (see
[Recipient lists](#recipient-lists)). Editing it by hand changes nothing gse
encrypts to.

### `.gse/.gitattributes`

```
*.jsonl text eol=lf merge=gse diff=gse
keyring.age text eol=lf merge=gse diff=gse
recipients.txt text eol=lf merge=gse
```

LF endings keep `core.autocrlf` on Windows from changing a file's bytes, which
would break the comparison with the sync base.

Attributes in a subdirectory apply only to that subtree, so gse needs no global
attributes file. Clones without gse fall back to git's built-in diff and merge.

### `.gse/README.md`

`gse init` writes this file and later versions of gse refresh it. It tells
humans and LLM agents what the directory is and how to work with it:

```markdown
<!-- Managed by gse. `gse init` regenerates this file. -->
# .gse: encrypted env files

This directory holds encrypted copies of gitignored env files such as
`.env.local`. [git-secure-env](https://github.com/danthegoodman1/git-secure-env)
(`gse`) manages it: git hooks encrypt the files on commit and decrypt them on
pull, checkout, and rebase.

## Working here (humans and agents)

- Edit the plaintext file (for example `.env.local`). gse rewrites the
  `.jsonl` files here.
- Keep plaintext env files out of git; they are gitignored on purpose.
- Keep secret values out of logs, commit messages, and chat transcripts.
- `gse status` lists tracked files, their scopes, and pending changes.
- `gse sync` encrypts and stages changed env files. `gse commit` also commits
  them, which you need when an env file is the only change.
- `gse run -- <cmd>` runs a command with the layered environment.
- `gse --help` and `gse <command> --help` document every command. The
  [gse README](https://github.com/danthegoodman1/git-secure-env#readme) covers
  installation, using several machines, and sharing with a team.

## Layout

- `config.toml`: which files gse tracks and the scope each belongs to.
- `users/<handle>/`: one developer's personal files, readable only by them.
- `shared/<scope>/`: files shared with a group, such as `team` or `ci`.
- `*/keyring.age`: each scope's keys, encrypted with
  [age](https://age-encryption.org) to the scope's members.
- `*/recipients.txt`: the members' public keys, grouped by owner.
- `*.jsonl`: one encrypted env file each. Variable names stay readable, so
  diffs show which variables changed; values and comments are encrypted.
```

## Agent setup

An agent can set gse up from one pasted prompt, and every repository using gse
tells future agents about it in `AGENTS.md`.

### Setup prompt in the project README

The [README](README.md#set-up-with-an-agent) carries a prompt for users to
paste into Claude or another coding agent on their own machine. It has the
agent install gse after asking (the prebuilt binary, or `cargo install` when
cargo is available), run `gse install` and `gse doctor`, import or create the
identity without reading it (on a second machine, either importing the
identity or granting the new key from the first), run `gse init`, and ask
before committing. It names the README as the reference for every step.

### `AGENTS.md` section

`gse init` writes this section to `AGENTS.md`, creating the file if needed, or
to `CLAUDE.md` when that is the repository's only agent file. Markers let later
runs of `gse init` refresh it in place:

```markdown
<!-- gse:start (managed by `gse init`) -->
## Environment variables

This repo uses [git-secure-env](https://github.com/danthegoodman1/git-secure-env)
(`gse`) to store env files encrypted in `.gse/`. Plaintext files such as
`.env.local` stay gitignored; git hooks encrypt them on commit and decrypt them
after pull, checkout, and rebase. [gse's README](https://github.com/danthegoodman1/git-secure-env#readme)
documents installation and every command.

- Before working with env files, run `gse --version`. If gse is missing, ask
  the user before installing it as the README describes, then run
  `gse install`, `gse doctor`, and `gse sync`.
- Edit the plaintext env files; gse rewrites the encrypted files in `.gse/`.
- When env files are the only change, commit with `gse commit`.
- Keep secret values out of logs, commits, and chat.
- More: `.gse/README.md` and `gse --help`.
<!-- gse:end -->
```

`gse init` in a repository that already has `.gse/` refreshes `.gse/README.md`
and the `AGENTS.md` section, then runs `gse sync`. `gse doctor` ends with a
round-trip self-test: it commits an env file in a temporary repository, clones
it, and checks that the clone decrypts the same content.

## Machine layout

```
~/.config/gse/                 # $GSE_CONFIG_DIR, else $XDG_CONFIG_HOME/gse, on macOS too
  config.toml                  # handle, optional GitHub username
  identity.txt                 # age secret key, mode 0600
  recipients.txt               # personal recipients (same format as above)
  install.toml                 # hook mode and any core.hooksPath gse replaced
  hooks/                       # hook shims, git < 2.54 only
```

```toml
# ~/.config/gse/config.toml
handle = "dan"                 # defaults to $USER; `gse keygen --handle` overrides
github = "danthegoodman1"      # optional; adds your GitHub ssh-rsa keys as personal recipients
```

Per-worktree state lives at `$(git rev-parse --git-path gse)`, so each worktree
tracks its own plaintext files:

```
.git/gse/
  base/<scope path>            # last-synced encrypted files and keyrings, the merge base
  conflicts                    # plaintext files waiting for conflict resolution
  backup/                      # unsynced edits a conflicting merge replaced
  tmp/                         # staging for atomic plaintext writes
  lock                         # serializes concurrent gse runs
```

gse stores the merge base as ciphertext, so `.git/` holds no extra plaintext.

## Keys and identities

### Personal identity

`gse keygen` creates a post-quantum age identity (`AGE-SECRET-KEY-PQ-1…`) in
`~/.config/gse/identity.txt` and writes `~/.config/gse/config.toml`. It prompts for a handle, defaulting to
`$USER`; `--handle` sets it directly. Handles match `[a-z0-9._-]+`.

Run on a machine that already has an identity, `gse keygen --handle` or
`--github` updates the configuration and keeps the key; `--force` replaces the
key.

A person either copies one identity to each machine
(`gse keygen --import <file|->`), the same way they would copy an SSH key, or
gives each machine a key of its own and grants it from a machine that already
has access (`gse grant --key <key> --name <machine> --scope user`). Back the
identity up in a password manager: losing every key on your list loses your
personal files.

Personal recipients come from `~/.config/gse/recipients.txt`: the identity's
public key, your GitHub `ssh-rsa` keys when `github` is set, and keys added with
`gse grant --scope user`. Any machine with one of those private keys can open
your personal keyring and decrypt your files. Replacing the identity (`--force`, or `--import` of a
different key) revokes the old key.

### Identity discovery

To decrypt, gse tries these identities in order:

1. `GSE_IDENTITY`: one or more secret keys in the variable's value.
2. `GSE_IDENTITY_FILE`: path to an identity file.
3. `~/.config/gse/identity.txt`.
4. Each `~/.ssh/*` RSA private key whose `.pub` matches a recipient of the
   keyring.

gse tries the keys that need no passphrase first. It loads an SSH key only
when those fail and the key's tag matches a stanza in the keyring's header, so
a passphrase prompt appears only for a keyring that key can open. gse opens
each keyring once per run. Prompts go to the
terminal; with none (GUI git clients), gse skips that key and warns.
`GSE_NO_SSH=1` turns SSH keys off.

### Key types

gse encrypts keyrings to two key types:

- **Post-quantum age keys** (`age1pq1…`): hybrid ML-KEM-768 and X25519, from
  `gse keygen` and `gse grant --new-key`. They protect committed keyrings
  from an attacker who stores them now and decrypts them with a future quantum
  computer.
- **`ssh-rsa` keys**, so teammates can use the RSA keys on their GitHub
  accounts and in `~/.ssh`.

gse leaves out the 256-bit elliptic-curve keys age also supports (X25519
`age1…` keys and `ssh-ed25519`), because
[recent research](https://words.filippo.io/nsa-advisory/) suggests quantum
computers will break them before RSA. It records them, and other unusable
GitHub keys such as ECDSA, as `# unsupported by gse:` comments.

Values use XChaCha20-Poly1305 under 256-bit scope keys. Symmetric ciphers
with 256-bit keys keep their strength against quantum computers, so a scope
is as strong as its keyring.

age refuses to encrypt one file to both post-quantum and classical keys,
because the file is then only as strong as its classical keys. gse allows the
mix so a scope can hold RSA keys beside gse keys: `crypto::age_encrypt` strips
age's recipient labels. `gse grant` warns when it adds an RSA key, and
`gse status` and `gse doctor` name the owners of RSA keys in each scope.

Keys held by an agent (1Password, Secretive, YubiKey `sk-` keys) cannot
decrypt: the agent protocol only signs, and age needs the private key. Their
owners need a gse key. Hardware-backed keys come later through age plugins
(`age-plugin-yubikey`, `age-plugin-se`).

### Granting and revoking access

- `gse grant --key <pubkey> --name <label> --scope team` adds a key directly:
  a gse key (`age1pq1...`) or an `ssh-rsa` public key (a full `.pub` line
  works; gse drops the comment).
- `gse grant <github-user>... --scope team` fetches
  `https://github.com/<user>.keys` and writes an owner block with the
  `ssh-rsa` keys.
- `gse grant --new-key github-actions --scope ci` generates a post-quantum key
  pair, adds the public key, and prints the secret key once, for another machine or a CI secret.
- `gse revoke <name> --scope team` removes the owner block.
- `gse refresh [--scope team]` re-fetches every `@github` owner, updates the
  blocks, and reports added and removed keys.

Each re-encrypts the scope's keyring to the new member list and stages it.
Adding members leaves the env files alone, and a new member receives every key
the scope has used, so they can read its history. Removing members also adds a
fresh key to the keyring and re-encrypts every file in the scope with it, so
removed members cannot read new versions.

With `--scope user` they change your personal list and your personal keyring
in the current repository:

- `gse grant --key <pubkey> --name desktop --scope user` adds a key, such as
  another machine's. `--new-key <name>` works too.
- `gse revoke <name|key> --scope user` removes a key and records it as
  revoked. gse refuses to revoke a key this machine holds, which would lock it
  out; revoke it from another machine.
- `gse refresh --me` re-fetches your GitHub keys, revoking ones gone from
  GitHub, and adds the keys and revocations on your personal keyring in the
  current repository to this machine's list.

A new shared scope's keyring starts with your own keys, when you grant someone
or when its first file encrypts. Git history keeps the versions a removed
member could read, so gse warns after every removal: rotate the secrets.

Only these explicit commands touch the network. Hooks never do.

## Recipient lists

Hooks encrypt automatically, so the keys they encrypt with must come from
someone who can already decrypt. gse takes them from the scope's keyring:

- **Shared scopes:** hooks encrypt with the keyring's current key. Only
  `gse grant`, `gse revoke`, and `gse refresh` change the members, and each
  re-encrypts the keyring, which requires decrypting it. Someone who can push
  but cannot decrypt can edit `recipients.txt`, and hooks ignore the edit and
  warn that the mirror drifted.
- **Personal scope:** each machine keeps its own list in
  `~/.config/gse/recipients.txt`. Before encrypting a personal file, hooks
  bring your personal keyring to the union of its list and this machine's
  list, minus revoked keys, so a machine whose list lacks a key you granted
  elsewhere keeps it on the keyring. That machine warns when it encrypts a
  personal file, until `gse refresh --me` adds the key to its list. A removed
  key rotates the personal key, and outbound sync re-encrypts each file under
  the new one.
- **Personal revocations:** a revoked key stays on every list as a
  `# revoked:` line and off every keyring that carries the revocation. A
  machine that reads a revocation copies it into its own list, so its other
  repositories drop the key at their next commit. gse ignores a revocation of
  a key this machine holds: a revoked machine cannot read the keyring that
  revokes it, so only someone else could have written one.
- **Spreading keys:** a key reaches a machine's own list only through
  `gse grant` or `gse refresh --me`. A key slipped into one repository stays on
  your keyring there until you revoke it, and cannot spread to your other
  repositories by itself.
- **Handle collisions:** gse refuses to write into a user directory it cannot
  decrypt, and points to `gse grant --scope user` for your own other machines
  and to `gse keygen --handle` for a taken handle. The committed
  `users/<handle>/recipients.txt` shows others which keys can read it.
- **Reporting:** inbound sync compares each changed keyring's member list
  with the last-synced one and prints each added or removed key with the
  commit and author that changed it.
- **Replaced keyrings:** gse keeps every key, so a keyring always holds the
  keys of the versions it replaced: HEAD's when the working tree differs from
  it, else those in the parents of the commit that last changed it. Inbound
  sync checks each changed keyring against them, on fresh clones too, and
  warns when one lacks a key.

Push access stays trusted, as it is for the rest of the repository. Someone
with push access but no key can still replace a keyring outright: keep the
member list, encrypt it to the public keys in `recipients.txt`, and put in a
scope key of their own. Members' hooks would then encrypt new files in that
scope with that key. gse warns on pull and clone that the keyring lacks keys
its previous version held, and the scope's existing files fail to decrypt
rather than move to the new key. A key someone slips into your personal
keyring stays until you revoke it, and gse warns about it whenever it
encrypts one of your files. Someone with push access can also delete or
reorder lines in an env file, or restore an older version of one. Verifying
commit signatures on `.gse/` changes would close these gaps and can come
later.

## Sync

### Outbound: pre-commit and `gse sync`

For each tracked plaintext file `P` in a scope you can write:

1. If `P` contains conflict markers, block the commit.
2. If the committed ciphertext changed since the base (pulled but not yet
   synced), run inbound sync for `P` first.
3. Load the scope's keyring. A new shared scope gets one for your own keys;
   your personal keyring takes in this machine's list (see
   [Recipient lists](#recipient-lists)). Either change stages the keyring and
   `recipients.txt`.
4. If `P` matches the decrypted file and the file uses the keyring's current
   key, skip it.
5. Otherwise encrypt `P` with the current key, keeping the ciphertext of
   unchanged items, write the `.jsonl` file, `git add` it, and update the
   base.

A plaintext file that disappears stays in git: inbound sync restores it.
`gse untrack` removes a file from gse.

`git commit` runs pre-commit and then reports "nothing to commit" when the
ciphertext is the only change: the hook's staging lands in the next commit.
`gse commit` runs `gse sync` and then `git commit -- .gse/` to cover that case.

gse shells out to `git` for index and object access. `git commit -a` and
`git commit <path>` give hooks a temporary index through `GIT_INDEX_FILE`, and
the `git` binary honors it automatically. With `git commit <path>`, ciphertext
staged in that temporary index reaches the commit but not the real index, so a
post-commit hook stages it again; otherwise the next commit would revert it.

### Inbound: post-checkout, post-merge, post-rewrite

First, for each keyring in your user directory and each shared scope that
changed since its base, report member changes (see
[Recipient lists](#recipient-lists)) and update the base. Then, for each
encrypted file `C` there that you can decrypt:

1. If `C` equals the base, skip it.
2. Decrypt `C` and the base.
3. If `P` is missing or matches the base, write the decrypted `C` to `P`.
4. If `P` matches the decrypted `C`, only update the base.
5. Otherwise run a 3-way line merge (base, `P`, `C`). A clean merge writes `P`.
   A conflict writes `P` with markers and sets the conflict flag; outbound sync
   blocks until you resolve it.
6. Set the base to `C`.

gse writes plaintext with mode 0600 through a temporary file in `.git/gse/` and
a rename. Post-checkout skips inbound sync while a rebase, merge, or cherry-pick
is in progress, because it fires mid-rebase; post-rewrite handles the end.
Post-merge always syncs: git still holds `MERGE_HEAD` while it runs.

Inbound sync runs on branch switches too, so a tracked plaintext file follows
the checked-out branch the way a tracked file would.

Observed hook events (git 2.53):

| Operation | Hooks |
|---|---|
| `git clone` | post-checkout |
| `git pull` (merge or fast-forward) | post-merge |
| `git pull --rebase` with nothing to replay | post-merge |
| `git pull --rebase` replaying local commits | post-checkout, then post-rewrite |
| `git switch`, `git checkout` | post-checkout |
| `git commit` | pre-commit, then post-commit |

### Merge driver

`gse install` sets these in global config:

```
merge.gse.name = gse encrypted env merge
merge.gse.driver = g='/Users/alice/.local/bin/gse'; [ -x "$g" ] || g=$(command -v gse) || g=gse; "$g" merge-driver %O %A %B %P
diff.gse.textconv = g='/Users/alice/.local/bin/gse'; [ -x "$g" ] || g=$(command -v gse) || g=gse; "$g" textconv
```

Like the hooks, they run the gse binary `gse install` recorded, falling back
to the gse on PATH ([Hook installation](#hook-installation)).

Git calls the driver when both sides changed the same file during a merge,
rebase, or cherry-pick. It handles three kinds of file.

**Encrypted env files.** The driver decrypts all three versions and merges
them line by line. When the other side's key rotated, the working tree's
keyring lacks that key, so the driver also reads the scope's keyring in the
200 most recent commits that changed it, reachable from any ref or from
`HEAD`, `FETCH_HEAD`, `ORIG_HEAD`, `MERGE_HEAD`, `REBASE_HEAD`, or
`CHERRY_PICK_HEAD`.

- **Clean:** encrypt the result into `%A` and exit 0, keeping the ciphertext
  of items unchanged from either side. When the sides used different keys,
  the result uses both combined: SHA-256 over `gse-combined-key-v1\0` and the
  keys in id order, with the ids joined by `+`. Only someone who held both
  keys can read it, so a member that one side revoked never sees the other
  side's changes. The post-merge or post-rewrite hook then decrypts it into
  `P`, merging any unsynced edits, and the next outbound sync re-encrypts it
  with the merged keyring's current key.
- **Conflict:** write `P` with markers, leave "ours" in `%A`, record it as the
  base, exit 1, and print the next steps: resolve `P`, run `gse sync` (staging
  the `.jsonl` file resolves the index conflict), then `git commit` or
  `git rebase --continue`. Unsynced edits in `P` go to `.git/gse/backup/`
  first.
- **Not a recipient:** keep "ours", exit 1, and name who can merge it.

**Keyrings.** The merged keyring holds every key from all three versions.
Its members, as when two members granted access to different people, apply
both sides' additions and removals to the base list; a personal keyring
merges to the union of both sides' lists and this machine's list, minus
revoked keys. The current key is:

- the shared current key, when neither side rotated or both chose the same
  key;
- the rotating side's new key, when only one side rotated;
- a fresh key, when both sides rotated, or when the merged list drops a member
  who could read the chosen key.

The driver refuses to merge a keyring whose base version this machine cannot
read: without it, a member one side removed looks like one the other side
added. A member who could read the base merges it instead.

**`recipients.txt`.** The mirror merges its lists the same way, so it matches
the merged keyring.

`gse textconv` decrypts env files for `git diff` and `git log -p`, and shows a
keyring as its key ids and member list, never its keys. For files you cannot
decrypt, it prints `<encrypted; not a recipient>`. `git diff --no-textconv`
shows what a pull request shows: which variables changed.

### Safety checks

Hooks block a commit only to stop a plaintext leak:

- A staged path matches a tracked plaintext pattern (`git add -f .env.local`).
- A tracked plaintext file contains conflict markers.

Everything else warns and lets the commit through: a missing identity, a
decrypt failure, a `recipients.txt` that drifted from the keyring, a
tracked file that is not gitignored, a `#personal` key given a value in a
shared file. `GSE_SKIP=1` skips gse for one command.
`gse init` and `gse track` add ignore rules; `gse doctor` reports gaps.

Hooks exit within a millisecond or two in repositories without
`.gse/config.toml`.

## Hook installation

`gse install` runs once per machine. It checks `git version` and picks a mode.

Every hook and driver runs the gse binary `gse install` recorded, by its full
path, so they work in git clients whose PATH lacks gse, such as IDEs. When
that binary is gone, they fall back to the gse on PATH. `gse install` records
the gse on PATH when that is the running binary, so a package manager's link
there survives upgrades; otherwise it records the running binary itself.

### Git 2.54 and later: config-based hooks

```
hook.gse-pre-commit.command = g='/Users/alice/.local/bin/gse'; [ -x "$g" ] || g=$(command -v gse) || exit 0; "$g" hook pre-commit
hook.gse-pre-commit.event = pre-commit
```

and the same for `post-commit`, `post-checkout`, `post-merge`, and
`post-rewrite`. Git runs the command through `sh -c` and appends `"$@"` when
the hook has arguments, which this form accepts. With no gse to run, the hook
exits 0, which lets commits through if gse is removed without
`gse uninstall`.

Config hooks run alongside husky, lefthook, and repository hooks; the
traditional hook script runs last. Friendly names cannot equal an event name,
hence the `gse-` prefix.

### Before 2.54: global `core.hooksPath`

`gse install` sets `core.hooksPath = ~/.config/gse/hooks` and writes a shim for
every hook event git supports, because a global hooks path replaces each
repository's `.git/hooks`. Each shim runs gse (for the five gse events) and then
chains to the hook that would have run without gse:

```sh
#!/bin/sh
g='/Users/alice/.local/bin/gse'; [ -x "$g" ] || g=$(command -v gse) || g=
if [ -n "$g" ]; then
  "$g" hook pre-commit "$@" || exit $?
fi
hook="$(git rev-parse --git-common-dir 2>/dev/null)/hooks/pre-commit"
if [ -x "$hook" ]; then exec "$hook" "$@"; fi
exit 0
```

If a global `core.hooksPath` existed before, `gse install` records it and the
shims chain there instead. gse leaves stdin unread so chained hooks such as
post-rewrite still receive it.

A repository-local `core.hooksPath` (husky sets one) overrides the global one,
so gse hooks never run there. `gse doctor` detects this and prints the line to
add to the repository's hooks, or recommends git 2.54.

`gse doctor` also suggests `gse install` after a git upgrade past 2.54, which
migrates from shims to config hooks; when the recorded binary is gone; and
when the installed hooks or drivers differ from what the running gse would
write, as after an upgrade that changes them. `gse uninstall` restores the previous
configuration.

## Layering

Stacks layer plaintext files at read time; gse never writes a merged file:

```
gse run -- npm run dev             # stack "default": .env, then .env.local
gse run --stack ci -- npm test     # .env, then .env.ci
gse export --stack default         # print the layered result (dotenv, shell, json)
```

Name the team file `.env` and the personal file `.env.local` when possible.
Next.js, Vite, and dotenv-flow already load `.env.local` over `.env`, so they
get the same layering without `gse run`.

A shared file can mark keys each developer must supply, as EpicEnv does:

```
DATABASE_URL= #personal
AWS_PROFILE= #personal
```

Dotenv loaders read these as empty values. `gse run` and `gse export` warn when
no later layer sets a `#personal` key, and gse warns when it encrypts a shared
file that gives a `#personal` key a value.

## CI

CI is a member like any other:

```
gse track .env.ci --scope ci                    # the scope's first file
gse grant --new-key github-actions --scope ci   # prints AGE-SECRET-KEY-PQ-1...
```

Store the secret key as the `GSE_IDENTITY` repository secret, then:

```yaml
- uses: actions/checkout@v5
- run: curl -fsSL https://github.com/danthegoodman1/git-secure-env/releases/latest/download/install.sh | sh
- run: gse decrypt --scope ci
  env:
    GSE_IDENTITY: ${{ secrets.GSE_IDENTITY }}
```

`gse run --stack ci -- <cmd>` decrypts in memory instead, for a stack declared
in `.gse/config.toml`. CI needs no hooks: these commands read `.gse/` directly.

## CLI

| Command | Purpose |
|---|---|
| `gse install`, `gse uninstall` | Set up or remove global hooks and drivers |
| `gse doctor` | Check git version, hooks, ignore rules, identities, RSA keys; run a round-trip self-test |
| `gse keygen [--handle h] [--github u] [--import f]` | Create or import the personal identity |
| `gse init` | Create `.gse/`, track untracked `.env*` files and gitignore them, write `.gse/README.md` and the `AGENTS.md` section; re-run to refresh them and sync |
| `gse track <glob> [--scope s]`, `gse untrack <glob>` | Edit tracked patterns |
| `gse status` | Tracked files, scopes, pending changes, files on an older key, conflicts, recipient drift, RSA keys |
| `gse sync` | Inbound then outbound sync; stages `.gse/` changes |
| `gse commit [-m msg]` | `gse sync`, then commit only `.gse/` |
| `gse grant`, `gse revoke`, `gse refresh` | Manage shared-scope members and, with `--scope user` or `--me`, your personal list |
| `gse run [--stack s] -- <cmd>` | Run a command with the layered environment |
| `gse export [--stack s] [--format f]` | Print the layered environment |
| `gse decrypt [--scope s]` | Write plaintext files (CI, recovery) |
| `gse hook <event>` | Hook entry point (plumbing) |
| `gse merge-driver %O %A %B %P` | Merge driver (plumbing) |
| `gse textconv <file>` | Diff text conversion (plumbing) |

## Implementation

### Crates

- `age` with `ssh` and `armor` features (pure Rust; `plugin` later), and
  `age-core` for the recipient wrapper that allows mixed key types
- `chacha20poly1305` for values
- `clap` (derive), `anyhow`
- `serde`, `serde_json`, `toml`
- `globset` for tracked patterns
- `diffy` for 3-way line merges with conflict markers
- `ureq` with rustls for GitHub key fetches
- `rpassword` for SSH key passphrases
- `sha2`, `base64` for key ids, combined keys, and RSA stanza tags
- Tests: `tempfile`

File locking uses `std::fs::File::lock`.

### Modules

```
src/
  main.rs          CLI definition and dispatch
  config.rs        .gse/config.toml and ~/.config/gse/config.toml
  recipients.rs    recipients.txt parsing and writing, owner blocks, key types
  identity.rs      identity discovery and lazy RSA keys
  crypto.rs        age for keyrings; scope keys and XChaCha20-Poly1305 for values
  keyring.rs       keyring format, rotation, and merges
  envfile.rs       encrypted env file format
  github.rs        github.com/<user>.keys fetch and filtering
  git.rs           git subprocess helpers
  state.rs         .git/gse state, base copies, lock
  sync.rs          inbound and outbound sync, status
  merge.rs         3-way merge, merge drivers, textconv
  access.rs        grant, revoke, refresh
  setup.rs         keygen, init, track, untrack, commit, decrypt
  dotenv.rs        line scanning and parsing, stacks, run, export
  hooks.rs         install, uninstall, doctor, shims, hook dispatch
  templates.rs     .gse/README.md, AGENTS.md section, .gitattributes
  ui.rs, util.rs   messages and file helpers
```

### Testing

Integration tests (`tests/integration.rs`) drive the real `git` binary in
temporary directories. Each simulated machine has its own `HOME` and
`GIT_CONFIG_GLOBAL`. Scenarios cover clones of one bare remote (one person on
two machines, two people, CI) through commit, partial commit, pull (merge,
rebase), conflicts, grants by GitHub username with RSA keys, CI keys,
revocation and key rotation, merges across a rotation, concurrent grants,
diffs that name changed variables, `recipients.txt` edits by someone outside
the scope, handle collisions, stacks, textconv, and the doctor self-test.
Unit tests cover the env file format's byte-exact round trip, values moved
between variables or files, and keyring merges.

CI runs them on Linux x86_64, Linux arm64, and macOS with each runner's git:
config-based hooks on git 2.54 and later, shims before, and one test that
always covers the shims. The harness is Unix-only; Windows CI builds gse and
runs its unit tests.

### Release

Every merge to `main` releases: `bump.yml` tests, bumps the patch version
(`#minor` or `#major` in the merge title bumps more), commits, and tags with a
deploy key that bypasses the `main` ruleset. The tag starts `release.yml`,
which builds on native runners:

| Target | Runner |
|---|---|
| `x86_64-unknown-linux-musl` (static) | `ubuntu-24.04` |
| `aarch64-unknown-linux-musl` (static) | `ubuntu-24.04-arm` |
| `aarch64-apple-darwin` | `macos-latest` |
| `x86_64-pc-windows-msvc` | `windows-latest` |

The release carries the archives, their SHA-256 checksums, `install.sh`, and
`install.ps1`. `RELEASING.md` covers the repository settings, which
`scripts/setup-github.sh` applies. The crate is `git-secure-env` with binary
`gse`.

## Status

Implemented: everything above.

Planned:

- Hardware-backed keys through age plugins (`age-plugin-yubikey`,
  `age-plugin-se`).
- Commit signature checks on `.gse/` changes.
- A Homebrew tap and crates.io publishing.
- Integration tests on Windows.
