# git-secure-env

git-secure-env (`gse`) commits your `.env` files to git with each value
encrypted. Plaintext env files stay gitignored. Global git hooks encrypt them
into `.gse/` on commit, and decrypt them on pull, checkout, and rebase,
merging when both sides changed. Your secrets follow the repository to every
machine and teammate that should have them, and pull requests show which
variables changed.

```
      laptop                          git                         desktop
 ┌──────────────┐   commit   ┌───────────────────┐    pull    ┌──────────────┐
 │ .env.local   │ ─────────> │ .gse/users/alice/ │ ─────────> │ .env.local   │
 │ (gitignored) │  encrypt   │  .env.local.jsonl │  decrypt   │ (gitignored) │
 │              │            │ (encrypted)       │  + merge   │              │
 └──────────────┘            └───────────────────┘            └──────────────┘
```

**Project status: early.** gse works on macOS, Linux, and Windows; its
end-to-end tests run on macOS and Linux. Commands and the `.gse/` layout may
change before 1.0.

## Set up with an agent

Most people set gse up through their coding agent. Paste this into Claude
Code, Codex, or any other coding agent:

````text
Set up git-secure-env (gse) in this repository. Its README documents every step:
https://github.com/danthegoodman1/git-secure-env

1. Run `gse --version`. If gse is missing, ask me before installing it with:
   - macOS/Linux: curl -fsSL https://github.com/danthegoodman1/git-secure-env/releases/latest/download/install.sh | sh
   - Windows: irm https://github.com/danthegoodman1/git-secure-env/releases/latest/download/install.ps1 | iex
   If `cargo` is installed, offer to build from source instead:
   cargo install --locked --git https://github.com/danthegoodman1/git-secure-env
   If `gse` is not found right after installing, run it by the full path the
   installer printed.
2. Run `gse doctor`. If it reports missing hooks, run `gse install`, which adds
   global git hooks, and run `gse doctor` again.
3. If it reports no identity, ask whether I use gse on another machine.
   - If I do, either have me copy my identity here and run
     `gse keygen --import <file>`, or run `gse keygen --handle <my handle>`,
     have me grant the key it prints from the other machine, then pull and run
     `gse refresh --me`, as the README's "Use several machines" section
     describes.
   - If not, ask me for a handle (default: my username) and run
     `gse keygen --handle <handle>`.
   Never read or print the identity's contents. Remind me to back up
   ~/.config/gse/identity.txt in a password manager.
4. Run `gse init`. It tracks the repository's untracked `.env*` files as my
   personal files, gitignores them, and adds a short gse section to AGENTS.md.
5. Run `gse status` to confirm each file is encrypted. Show me the staged
   changes and ask before committing.
````

The section `gse init` adds to `AGENTS.md` tells later agent sessions how the
repository's env files work.

Run the agent on your own machine. For an agent in a cloud VM, treat the VM
as another machine: grant its key as [Use several
machines](#use-several-machines) describes, and revoke the key when you
finish.

## Features

**Plain git.** Commit, push, and pull as usual. The hooks do the encrypting,
decrypting, and staging.

**Personal files.** Each developer's `.env.local` lives in
`.gse/users/<handle>/`, readable only by their keys and synced across their
machines. Each machine can share one key or have its own. Teammates' files
never collide.

**Team and CI scopes.** Shared scopes such as `.gse/shared/team/` hold files
encrypted to a group. Grant each teammate's gse key, or a GitHub username to
use their `ssh-rsa` keys. CI gets a scope and a key of its own.

**Readable diffs.** Variable names stay readable in `.gse/`, so a pull
request shows which variables changed. Values and comments stay encrypted,
and unchanged lines keep their ciphertext. Locally, `git diff` shows the
plaintext.

**Merges.** When both sides change an env file, gse merges the plaintext and
leaves conflict markers where edits overlap.

**Layering.** Personal values override team values. `gse run -- <cmd>` runs a
command with `.env` layered under `.env.local`.

**Fails safe.** Hooks block a commit that stages an env file in plaintext or
one with unresolved conflict markers. Anything else warns and lets the commit
through.

**Post-quantum encryption.** Each scope's keys live in a keyring encrypted
with [age](https://age-encryption.org) to the scope's members' hybrid
post-quantum keys (ML-KEM-768 with X25519). Values use XChaCha20-Poly1305
with 256-bit keys. The ciphertexts git keeps forever stay safe from future
quantum computers.

**Small files.** Each member adds about 5 KB to their scope's keyring, once.
Env files grow by about 100 bytes per line, whatever the team size, and
granting access rewrites only the keyring.

**Cross-platform.** One binary for macOS (Apple Silicon), Linux (x86_64,
arm64), and Windows (x86_64).

## Example

On your laptop, edit an env file, then commit and push with your code:

```sh
$ echo 'STRIPE_KEY=sk_test_123' >> .env.local
$ git commit -am "Add billing"
gse: encrypted .env.local -> .gse/users/alice/.env.local.jsonl
$ git push
```

On your desktop, pull:

```sh
$ git pull
gse: updated .env.local
$ grep STRIPE .env.local
STRIPE_KEY=sk_test_123
```

When an env file is the only change, run `gse commit`. Git decides there is
nothing to commit before the hook stages the ciphertext.

## Installation

macOS (Apple Silicon) and Linux (x86_64, arm64):

```sh
curl -fsSL https://github.com/danthegoodman1/git-secure-env/releases/latest/download/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://github.com/danthegoodman1/git-secure-env/releases/latest/download/install.ps1 | iex
```

The installer puts gse in `~/.local/bin` and, when that directory is missing
from PATH, adds it in your shell's startup file. `GSE_NO_MODIFY_PATH=1` prints
the line to add instead. The Windows installer uses `%LOCALAPPDATA%\gse\bin`
and adds it to your user PATH.

From source, on any platform Rust supports:

```sh
cargo install --locked --git https://github.com/danthegoodman1/git-secure-env
```

Then, once per machine:

```sh
gse install   # global git hooks, merge driver, and diff textconv
gse keygen    # create your identity, or `--import <file>` to reuse one
gse doctor    # check the setup and run a round-trip self-test
```

Back up `~/.config/gse/identity.txt` in a password manager. Losing it loses
your personal files.

## Usage

### Track a repository

```sh
cd my-repo
gse init                            # track the .env* files it finds
git commit -m "Track env files with gse"
```

`gse init` writes `.gse/` (config, a README for humans and agents, git
attributes), gitignores the env files it tracks, and adds a gse section to
`AGENTS.md`. Templates such as `.env.example` stay as they are. On a
new clone, the checkout hook decrypts your files.

### Use several machines

Your personal keyring encrypts to your personal key list. A machine gets
access in one of three ways:

- **Copy your identity.** Run `gse keygen --import <file>` with
  `~/.config/gse/identity.txt` from a machine you already use.
- **Use your GitHub RSA keys.** `gse keygen --github <you>` adds the `ssh-rsa`
  keys on your GitHub account to the list. Run it on each machine;
  `gse refresh --me` picks up keys you add to GitHub later. RSA keys limit
  your personal keyring to RSA strength.
- **Grant the machine's own key.** On the new machine, `gse keygen` prints its
  key; an `ssh-rsa` public key works too. On a machine that already has
  access:

```sh
gse grant --key age1pq1... --name desktop --scope user    # its gse key
gse grant --key "$(cat id_rsa.pub)" --name desktop --scope user   # or its RSA key
gse commit -m "Add my desktop's key" && git push
```

Then pull on the new machine and run `gse refresh --me`, which adds your other
machines' keys to its list. Each of your repositories gets a new key at its
next commit from a machine whose list has it.

To remove a machine, revoke its key from another machine, then rotate the
secrets it could read. Revoking rotates your personal key and re-encrypts
your files; your other machines drop the key when they next sync.

```sh
gse revoke desktop --scope user
```

### Share with a team

Each teammate runs `gse keygen` and sends you the public key it prints
(`age1pq1...`). Grant it with a name for its owner:

```sh
gse track .env --scope team         # .env becomes the team's file
gse sync                            # encrypt it to you, the scope's first member
gse grant --key age1pq1... --name alice --scope team
git commit -m "Share .env with the team"

gse revoke alice --scope team       # rotate the scope key without alice, then rotate the secrets
```

Granting re-encrypts only the scope's keyring. A new member receives every
key the scope has used, so they can read its history too. Revoking adds a key
the revoked member never sees and re-encrypts the scope's files with it.

gse also encrypts to `ssh-rsa` keys. Grant a GitHub username to use the RSA
keys on their account, or pass an RSA public key to `--key`; members decrypt
with the private key file in `~/.ssh`:

```sh
gse grant bob --scope team          # bob's GitHub ssh-rsa keys
gse grant --key "$(cat carol_id_rsa.pub)" --name carol --scope team
gse refresh                         # re-fetch GitHub keys
```

A keyring is only as strong as its weakest key, so RSA keys limit a scope to
RSA strength; `gse status` and `gse doctor` name their owners. gse skips
`ssh-ed25519` and X25519 keys, which
[recent research](https://words.filippo.io/nsa-advisory/) suggests quantum
computers will break before RSA. A member whose RSA key lives only in an agent
(1Password, Secretive, a YubiKey) needs a gse key.

### CI

```sh
gse track .env.ci --scope ci
gse sync
gse grant --new-key github-actions --scope ci   # prints AGE-SECRET-KEY-PQ-1...
git commit -m "Add CI env"
```

Store the printed key as the `GSE_IDENTITY` repository secret, then:

```yaml
- run: curl -fsSL https://github.com/danthegoodman1/git-secure-env/releases/latest/download/install.sh | sh
- run: gse decrypt --scope ci   # writes .env.ci
  env:
    GSE_IDENTITY: ${{ secrets.GSE_IDENTITY }}
```

### Layering

Stacks layer files, later ones overriding earlier ones. The default stack is
`.env` then `.env.local`, the order Next.js, Vite, and dotenv-flow use.

```sh
gse run -- npm run dev              # run with the layered environment
gse export --format shell           # or dotenv, json
```

Declare more stacks in `.gse/config.toml`:

```toml
[stacks]
ci = [".env", ".env.ci"]
```

A shared file can mark keys each developer must supply. `gse run` warns when
no later layer sets them:

```sh
DATABASE_URL= #personal
```

### Commands

| Command | Purpose |
| --- | --- |
| `gse install`, `gse uninstall` | Set up or remove global hooks and drivers |
| `gse doctor` | Check the setup; run a round-trip self-test |
| `gse keygen` | Create or import your identity; set your handle |
| `gse init` | Set up `.gse/`; re-run to refresh its managed files and sync |
| `gse track`, `gse untrack` | Change which files gse tracks, and in which scope |
| `gse status` | Each tracked file's scope and sync state |
| `gse sync` | Decrypt incoming changes, encrypt and stage local ones |
| `gse commit` | Sync, then commit only `.gse/` |
| `gse grant`, `gse revoke`, `gse refresh` | Manage who can read a shared scope or your personal files |
| `gse run`, `gse export` | Use a stack's layered environment |
| `gse decrypt` | Write plaintext files from `.gse/` (CI, recovery) |

`gse <command> --help` documents each one.

### Environment variables

| Variable | Effect |
| --- | --- |
| `GSE_CONFIG_DIR` | Directory for your identity, handle, and personal recipients. Default: `$XDG_CONFIG_HOME/gse`, else `~/.config/gse` |
| `GSE_IDENTITY` | Secret keys for CI, such as one from `gse grant --new-key` |
| `GSE_IDENTITY_FILE` | An identity file gse loads alongside your own |
| `GSE_NO_SSH=1` | Leave `~/.ssh` RSA keys out |
| `GSE_SKIP=1` | Skip gse's hooks for one command |
| `GSE_GITHUB_URL` | Base URL for `<user>.keys`, such as a GitHub Enterprise host |
| `GSE_NO_MODIFY_PATH=1` | The installer prints the PATH line instead of adding it |

`GSE_CONFIG_DIR` gives you a second identity, for example to test as
another member. Set it on every gse and git command that should use it,
since hooks read it too:

```sh
GSE_CONFIG_DIR=~/.config/gse-alice gse keygen --handle alice
GSE_CONFIG_DIR=~/.config/gse-alice GSE_NO_SSH=1 git pull
```

`gse install` records its global hook setup in the config directory, so run
`gse install` and `gse uninstall` without `GSE_CONFIG_DIR`.

## How it works

### Hooks

On git 2.54 and later, `gse install` adds config-based hooks (`hook.gse-*`),
which run alongside husky, lefthook, and repository hooks. Older git gets a
global `core.hooksPath` of shims that run gse, then chain to each
repository's own hooks. A repository-local `core.hooksPath` (husky sets one)
overrides the global shims; `gse doctor` reports it.

The hooks and drivers run gse by the full path `gse install` recorded, so
they work in git clients whose PATH lacks gse, such as IDEs. If gse moves,
they use the gse on PATH; `gse doctor` reports the change.

Hooks block a commit in two cases: an env file staged in plaintext, or one
with unresolved conflict markers. `GSE_SKIP=1` skips gse for one command.

### Security model

- Plaintext stays gitignored. A machine without gse syncs nothing and leaks
  nothing.
- Anyone who can read the repository sees variable names, the number of
  lines, and each value's length rounded up to 16 bytes. Values and comments
  stay encrypted.
- Each scope's keyring holds its member list and keys, encrypted to its
  members. Hooks encrypt with the keyring's current key, so editing
  `recipients.txt` changes nothing; only `grant`, `revoke`, and `refresh`,
  which require decrypting the keyring, change the members.
- Each value is bound to its variable, file, and scope. Moving a ciphertext to
  another variable, such as one a build ships to browsers, makes it fail to
  decrypt.
- Your personal keyring holds the keys already on it plus this machine's
  list, so no machine drops a key you added on another. A key someone else
  adds stays until you revoke it, and gse warns about it whenever it encrypts
  one of your files.
- gse keys are post-quantum, and values use 256-bit symmetric keys. A keyring
  encrypted to an `ssh-rsa` key is only as strong as RSA; `gse status` and
  `gse doctor` name the owners of RSA keys.
- New members can read the scope's history. Revoking rotates the scope key,
  but git history keeps old versions: rotate the secrets.
- Pulls report member changes with the commit and author.
- Push access stays trusted. Someone who can push can replace a keyring
  outright. gse warns on pull and clone, because the replacement lacks the
  scope's earlier keys; check that commit before syncing secrets into the
  scope. Someone who can push can also delete, reorder, or roll back lines in
  an env file.

[DESIGN.md](DESIGN.md) covers the design in depth.

## Development

```sh
cargo test   # unit tests, plus end-to-end tests that drive real git
```

[RELEASING.md](RELEASING.md) describes releases.

## License

[MIT](LICENSE)
