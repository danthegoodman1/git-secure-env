//! End-to-end tests: real `git`, real hooks, one bare remote, and "machines"
//! that each have their own home directory and global git config. They run on
//! Unix; Windows CI builds gse and runs its unit tests.
#![cfg(unix)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

struct World {
    dir: TempDir,
}

struct Machine {
    name: String,
    home: PathBuf,
    root: PathBuf,
    github: PathBuf,
}

fn gse_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gse"))
}

fn path_env() -> OsString {
    let mut paths = vec![gse_bin().parent().unwrap().to_path_buf()];
    if let Some(p) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&p));
    }
    std::env::join_paths(paths).unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

impl World {
    fn new() -> World {
        let w = World {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(w.dir.path().join("github")).unwrap();
        let out = Command::new("git")
            .args(["init", "-q", "--bare", "--initial-branch=main"])
            .arg(w.remote())
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        w
    }

    fn remote(&self) -> PathBuf {
        self.dir.path().join("remote.git")
    }

    /// A machine whose user is `name`, with gse installed in `mode`.
    fn machine(&self, id: &str, name: &str) -> Machine {
        let root = self.dir.path().join(id);
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let m = Machine {
            name: name.to_string(),
            home,
            root,
            github: self.dir.path().join("github"),
        };
        m.git(
            &m.root,
            &["config", "--global", "init.defaultBranch", "main"],
        );
        m
    }
}

impl Machine {
    fn env(&self, cmd: &mut Command) {
        cmd.env_clear()
            .env("PATH", path_env())
            .env("HOME", &self.home)
            .env("USER", &self.name)
            .env("LANG", "C")
            .env("GIT_CONFIG_GLOBAL", self.home.join(".gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", &self.name)
            .env("GIT_AUTHOR_EMAIL", format!("{}@example.com", self.name))
            .env("GIT_COMMITTER_NAME", &self.name)
            .env("GIT_COMMITTER_EMAIL", format!("{}@example.com", self.name))
            .env(
                "GSE_GITHUB_URL",
                format!("file://{}", self.github.display()),
            );
        if let Some(tmp) = std::env::var_os("TMPDIR") {
            cmd.env("TMPDIR", tmp);
        }
    }

    fn run_raw(&self, program: &Path, cwd: &Path, args: &[&str], extra: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(program);
        self.env(&mut cmd);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.current_dir(cwd).args(args).output().unwrap()
    }

    fn git_out(&self, cwd: &Path, args: &[&str]) -> Output {
        self.run_raw(Path::new("git"), cwd, args, &[])
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.git_out(cwd, args);
        assert!(out.status.success(), "git {args:?}\n{}", text(&out));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn gse_out(&self, cwd: &Path, args: &[&str]) -> Output {
        self.run_raw(&gse_bin(), cwd, args, &[])
    }

    fn gse(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.gse_out(cwd, args);
        assert!(out.status.success(), "gse {args:?}\n{}", text(&out));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn setup(&self) -> &Self {
        self.gse(&self.root, &["install"]);
        self.gse(&self.root, &["keygen", "--handle", &self.name]);
        self
    }

    /// Installs gse and imports another machine's identity.
    fn setup_as(&self, other: &Machine) -> &Self {
        self.gse(&self.root, &["install"]);
        let id = other.home.join(".config/gse/identity.txt");
        self.gse(
            &self.root,
            &[
                "keygen",
                "--handle",
                &other.name,
                "--import",
                id.to_str().unwrap(),
            ],
        );
        self
    }

    fn clone(&self, world: &World, dir: &str) -> PathBuf {
        let out = self.git_out(
            &self.root,
            &["clone", "-q", world.remote().to_str().unwrap(), dir],
        );
        assert!(out.status.success(), "{}", text(&out));
        let repo = self.root.join(dir);
        if self.git_out(&repo, &["rev-parse", "HEAD"]).status.success() {
            return repo;
        }
        self.git(&repo, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        repo
    }

    fn public_key(&self) -> String {
        let text = std::fs::read_to_string(self.home.join(".config/gse/identity.txt")).unwrap();
        text.lines()
            .find_map(|l| l.strip_prefix("# public key: "))
            .unwrap()
            .to_string()
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn write(path: &Path, content: &str) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

/// dan's laptop creates the repo with an encrypted .env.local and pushes it.
fn start(world: &World, laptop: &Machine, content: &str) -> PathBuf {
    let repo = laptop.clone(world, "repo");
    write(&repo.join(".env.local"), content);
    laptop.gse(&repo, &["init", "--no-agents"]);
    laptop.git(&repo, &["commit", "-q", "-m", "init"]);
    laptop.git(&repo, &["push", "-q", "origin", "main"]);
    repo
}

#[test]
fn personal_round_trip_between_machines() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");

    let files = laptop.git(&a, &["ls-files"]);
    assert!(files.contains(".gse/users/dan/.env.local.jsonl"), "{files}");
    assert!(files.contains(".gse/users/dan/keyring.age"), "{files}");
    assert!(files.contains(".gse/users/dan/recipients.txt"), "{files}");
    assert!(!files.lines().any(|l| l == ".env.local"), "{files}");
    let keyring = read(&a.join(".gse/users/dan/keyring.age"));
    assert!(keyring.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    let cipher = read(&a.join(".gse/users/dan/.env.local.jsonl"));
    assert!(cipher.starts_with("{\"gse\":1,"), "{cipher}");
    assert!(cipher.contains("\n[\"A\",\""), "{cipher}");
    assert!(!cipher.contains("A=1"));

    let desktop = world.machine("desktop", "dan");
    desktop.setup_as(&laptop);
    let b = desktop.clone(&world, "repo");
    assert_eq!(read(&b.join(".env.local")), "A=1\n");

    // An env-only change: plain `git commit` finds nothing; `gse commit` commits it.
    write(&a.join(".env.local"), "A=2\n");
    assert!(
        !laptop
            .git_out(&a, &["commit", "-q", "-m", "x"])
            .status
            .success()
    );
    laptop.gse(&a, &["commit", "-m", "update env"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    desktop.git(&b, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&b.join(".env.local")), "A=2\n");
    assert!(desktop.gse(&b, &["status"]).contains("in sync"));
}

#[test]
fn unchanged_files_keep_their_ciphertext() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    let before = read(&a.join(".gse/users/dan/.env.local.jsonl"));
    write(&a.join("README"), "hi\n");
    laptop.git(&a, &["add", "README"]);
    laptop.git(&a, &["commit", "-q", "-m", "readme"]);
    assert_eq!(read(&a.join(".gse/users/dan/.env.local.jsonl")), before);
}

#[test]
fn partial_commits_keep_the_index_level_with_head() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    write(&a.join(".env.local"), "A=2\n");
    write(&a.join("README"), "hi\n");
    laptop.git(&a, &["add", "README"]);
    write(&a.join("README"), "hello\n");
    // `git commit <path>` gives hooks a temporary index.
    laptop.git(&a, &["commit", "-q", "-m", "readme", "README"]);
    let shown = laptop.git(&a, &["show", "HEAD:.gse/users/dan/.env.local.jsonl"]);
    assert_eq!(shown, read(&a.join(".gse/users/dan/.env.local.jsonl")));
    let status = laptop.git(&a, &["status", "--porcelain", "--", ".gse"]);
    assert_eq!(status, "", "the index lags HEAD:\n{status}");
}

#[test]
fn pull_merges_local_edits() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\nB=1\nC=1\n");
    let desktop = world.machine("desktop", "dan");
    desktop.setup_as(&laptop);
    let b = desktop.clone(&world, "repo");

    write(&a.join(".env.local"), "A=2\nB=1\nC=1\n");
    laptop.gse(&a, &["commit"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    // An unsynced local edit on another line survives the pull.
    write(&b.join(".env.local"), "A=1\nB=1\nC=3\n");
    desktop.git(&b, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&b.join(".env.local")), "A=2\nB=1\nC=3\n");
}

fn concurrent_edits(rebase: bool) {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\nB=1\nC=1\n");
    let desktop = world.machine("desktop", "dan");
    desktop.setup_as(&laptop);
    let b = desktop.clone(&world, "repo");

    write(&a.join(".env.local"), "A=2\nB=1\nC=1\n");
    laptop.gse(&a, &["commit"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    write(&b.join(".env.local"), "A=1\nB=1\nC=3\n");
    desktop.gse(&b, &["commit"]);
    let flag = if rebase { "--rebase" } else { "--no-rebase" };
    desktop.git(&b, &["pull", "-q", flag]);
    assert_eq!(read(&b.join(".env.local")), "A=2\nB=1\nC=3\n");
    desktop.git(&b, &["push", "-q", "origin", "main"]);

    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&a.join(".env.local")), "A=2\nB=1\nC=3\n");
}

#[test]
fn concurrent_commits_merge_through_the_driver() {
    concurrent_edits(false);
}

#[test]
fn concurrent_commits_rebase_through_the_driver() {
    concurrent_edits(true);
}

#[test]
fn conflicting_edits_leave_markers_until_resolved() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    let desktop = world.machine("desktop", "dan");
    desktop.setup_as(&laptop);
    let b = desktop.clone(&world, "repo");

    write(&a.join(".env.local"), "A=laptop\n");
    laptop.gse(&a, &["commit"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    write(&b.join(".env.local"), "A=desktop\n");
    desktop.gse(&b, &["commit"]);
    let out = desktop.git_out(&b, &["pull", "-q", "--no-rebase"]);
    assert!(!out.status.success(), "{}", text(&out));
    let conflicted = read(&b.join(".env.local"));
    assert!(conflicted.contains("<<<<<<< ours"), "{conflicted}");
    assert!(conflicted.contains("A=laptop") && conflicted.contains("A=desktop"));
    assert!(desktop.gse(&b, &["status"]).contains("conflict"));
    assert!(!desktop.gse_out(&b, &["sync"]).status.success());

    write(&b.join(".env.local"), "A=both\n");
    desktop.gse(&b, &["sync"]);
    desktop.git(&b, &["commit", "-q", "--no-edit"]);
    desktop.git(&b, &["push", "-q", "origin", "main"]);

    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&a.join(".env.local")), "A=both\n");
}

#[test]
fn staged_plaintext_blocks_the_commit() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    laptop.git(&a, &["add", "-f", ".env.local"]);
    let out = laptop.git_out(&a, &["commit", "-q", "-m", "oops"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stderr).contains("staged in plaintext"));
}

#[test]
fn conflict_markers_block_the_commit() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    write(
        &a.join(".env.local"),
        "<<<<<<< ours\nA=1\n=======\nA=2\n>>>>>>> theirs\n",
    );
    write(&a.join("README"), "hi\n");
    laptop.git(&a, &["add", "README"]);
    assert!(
        !laptop
            .git_out(&a, &["commit", "-q", "-m", "x"])
            .status
            .success()
    );
}

#[test]
fn init_writes_managed_files_once() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let repo = laptop.clone(&world, "repo");
    write(&repo.join(".env.local"), "A=1\n");
    write(&repo.join(".env.example"), "A=\n");
    laptop.gse(&repo, &["init"]);
    let agents = read(&repo.join("AGENTS.md"));
    assert!(agents.contains("<!-- gse:start"));
    assert!(agents.contains("https://github.com/danthegoodman1/git-secure-env"));
    assert!(read(&repo.join(".gse/README.md")).contains("Working here (humans and agents)"));
    assert!(read(&repo.join(".gitignore")).contains("/.env.local"));
    let cfg = read(&repo.join(".gse/config.toml"));
    assert!(
        cfg.contains("path = \".env.local\"") && !cfg.contains(".env.example"),
        "{cfg}"
    );

    laptop.gse(&repo, &["init"]);
    assert_eq!(read(&repo.join("AGENTS.md")), agents);
    assert_eq!(
        read(&repo.join(".gitignore"))
            .matches("/.env.local")
            .count(),
        1
    );
}

#[test]
fn shims_chain_to_repository_hooks() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.gse(&laptop.root, &["install", "--mode", "shims"]);
    laptop.gse(&laptop.root, &["keygen", "--handle", "dan"]);
    let repo = laptop.clone(&world, "repo");
    write(
        &repo.join(".git/hooks/commit-msg"),
        "#!/bin/sh\necho ran > \"$(git rev-parse --git-dir)/commit-msg-ran\"\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            repo.join(".git/hooks/commit-msg"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    write(&repo.join(".env.local"), "A=1\n");
    laptop.gse(&repo, &["init", "--no-agents"]);
    laptop.git(&repo, &["commit", "-q", "-m", "init"]);
    assert!(repo.join(".git/commit-msg-ran").exists());
    assert!(
        laptop
            .git(&repo, &["ls-files"])
            .contains(".gse/users/dan/.env.local.jsonl")
    );

    laptop.gse(&laptop.root, &["uninstall"]);
    let hooks_path = laptop.git_out(
        &laptop.root,
        &["config", "--global", "--get", "core.hooksPath"],
    );
    assert!(!hooks_path.status.success());
}

#[test]
fn shared_scope_with_a_ci_key() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    write(&a.join(".env.ci"), "TOKEN=ci-secret\n");
    laptop.gse(&a, &["track", ".env.ci", "--scope", "ci"]);
    let secret = laptop.gse(
        &a,
        &["grant", "--new-key", "github-actions", "--scope", "ci"],
    );
    let secret = secret.trim().to_string();
    assert!(secret.starts_with("AGE-SECRET-KEY-PQ-"), "{secret}");
    let mirror = read(&a.join(".gse/shared/ci/recipients.txt"));
    assert!(mirror.contains("# @key:github-actions"), "{mirror}");
    assert!(mirror.contains("# @key:dan"), "{mirror}");
    laptop.git(&a, &["commit", "-q", "-m", "ci env"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    // CI: no hooks, no gse identity, only GSE_IDENTITY.
    let ci = world.machine("ci", "runner");
    let c = ci.clone(&world, "repo");
    assert!(!c.join(".env.ci").exists());
    let env = [("GSE_IDENTITY", secret.as_str())];
    let out = ci.run_raw(&gse_bin(), &c, &["decrypt", "--scope", "ci"], &env);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(read(&c.join(".env.ci")), "TOKEN=ci-secret\n");
    assert!(!c.join(".env.local").exists());

    // Revoking rotates the scope key and re-encrypts the scope's files: the
    // old CI key cannot read new versions.
    let header = |repo: &Path| {
        read(&repo.join(".gse/shared/ci/.env.ci.jsonl"))
            .lines()
            .next()
            .unwrap()
            .to_string()
    };
    let before = header(&a);
    laptop.gse(&a, &["revoke", "github-actions", "--scope", "ci"]);
    assert_ne!(header(&a), before);
    laptop.git(&a, &["commit", "-q", "-m", "revoke ci"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    ci.git(&c, &["pull", "-q", "--no-rebase"]);
    let out = ci.run_raw(
        &gse_bin(),
        &c,
        &["decrypt", "--scope", "ci", "--force"],
        &env,
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("decrypted nothing"),
        "{}",
        text(&out)
    );
}

#[cfg(unix)]
#[test]
fn stacks_layer_personal_over_shared() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=2\nDB=postgres://me\n");
    write(&a.join(".env"), "A=1\nB=1\nDB= #personal\nAWS= #personal\n");
    laptop.gse(&a, &["track", ".env", "--scope", "team"]);
    let out = laptop.gse_out(&a, &["export", "--format", "json"]);
    assert!(out.status.success(), "{}", text(&out));
    let json = String::from_utf8_lossy(&out.stdout);
    assert!(json.contains("\"A\": \"2\""), "{json}");
    assert!(json.contains("\"B\": \"1\""), "{json}");
    assert!(json.contains("\"DB\": \"postgres://me\""), "{json}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("AWS"),
        "{}",
        text(&out)
    );
    let got = laptop.gse(&a, &["run", "--", "sh", "-c", "printf %s \"$DB-$B\""]);
    assert_eq!(got, "postgres://me-1");

    // A #personal key given a value in the shared file draws a warning.
    write(&a.join(".env"), "A=1\nDB=postgres://mine #personal\n");
    let out = laptop.gse_out(&a, &["commit"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("gives #personal keys a value: DB"),
        "{}",
        text(&out)
    );
}

#[test]
fn textconv_shows_plaintext_diffs() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    write(&a.join(".env.local"), "A=2\n");
    laptop.gse(&a, &["commit"]);
    let log = laptop.git(
        &a,
        &[
            "-c",
            "core.pager=cat",
            "log",
            "-p",
            "-1",
            "--",
            ".gse/users",
        ],
    );
    assert!(log.contains("-A=1") && log.contains("+A=2"), "{log}");
}

#[test]
fn doctor_self_test_passes() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let out = laptop.gse_out(&laptop.root, &["doctor"]);
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(report.contains("self-test"), "{report}");
}

#[test]
fn doctor_fails_without_hooks() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.gse(&laptop.root, &["keygen", "--handle", "dan"]);
    let out = laptop.gse_out(&laptop.root, &["doctor"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("run `gse install`"));
}

#[test]
fn outsiders_edit_of_recipients_is_ignored() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    write(&a.join(".env.team"), "T=1\n");
    laptop.gse(&a, &["track", ".env.team", "--scope", "team"]);
    laptop.git(&a, &["commit", "-q", "-m", "team"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    // mallory can push but cannot read the team scope; she adds her key to the mirror.
    let mallory = world.machine("mallory", "mallory");
    mallory.setup();
    let m = mallory.clone(&world, "repo");
    assert!(!m.join(".env.team").exists());
    let mirror = m.join(".gse/shared/team/recipients.txt");
    let mut text_ = read(&mirror);
    text_.push_str(&format!("\n# @key:mallory\n{}\n", mallory.public_key()));
    write(&mirror, &text_);
    mallory.git(&m, &["add", ".gse/shared/team/recipients.txt"]);
    mallory.git(&m, &["commit", "-q", "-m", "add me"]);
    mallory.git(&m, &["push", "-q", "origin", "main"]);

    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    write(&a.join(".env.team"), "T=2\n");
    let out = laptop.gse_out(&a, &["commit"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("restored it"),
        "{}",
        text(&out)
    );
    assert!(!read(&a.join(".gse/shared/team/recipients.txt")).contains("mallory"));
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    mallory.git(&m, &["pull", "-q", "--no-rebase"]);
    assert!(!m.join(".env.team").exists());
    assert!(
        mallory
            .gse(&m, &["status"])
            .contains("not a recipient of team")
    );
}

#[test]
fn a_taken_handle_is_refused() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let _a = start(&world, &laptop, "A=1\n");

    // Another person picks the same handle.
    let other = world.machine("other", "dan");
    other.setup();
    let o = other.clone(&world, "repo");
    let before = read(&o.join(".gse/users/dan/.env.local.jsonl"));
    write(&o.join(".env.local"), "MINE=1\n");
    write(&o.join("README"), "hi\n");
    other.git(&o, &["add", "README"]);
    let out = other.git_out(&o, &["commit", "-q", "-m", "x"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("your keys cannot open .gse/users/dan"),
        "{}",
        text(&out)
    );
    assert_eq!(read(&o.join(".gse/users/dan/.env.local.jsonl")), before);
}

#[test]
fn untrack_removes_encrypted_copies() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    laptop.gse(&a, &["untrack", ".env.local"]);
    laptop.git(&a, &["commit", "-q", "-m", "untrack"]);
    assert!(!laptop.git(&a, &["ls-files"]).contains(".env.local.jsonl"));
    assert_eq!(read(&a.join(".env.local")), "A=1\n");
}

fn ssh_keygen_available() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .output()
        .map(|_| true)
        .unwrap_or(false)
}

/// Creates an unencrypted SSH key pair in `dir` and returns its public key.
fn ssh_keygen(dir: &Path, kind: &str) -> String {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(format!("id_{kind}"));
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", kind, "-N", "", "-C", "test", "-f"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    read(&path.with_file_name(format!("id_{kind}.pub")))
}

#[test]
fn grant_a_github_user_who_decrypts_with_an_rsa_key() {
    if !ssh_keygen_available() {
        eprintln!("skipping: ssh-keygen is not installed");
        return;
    }
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");

    // alice's GitHub account lists an ed25519 key, an RSA key, and an ECDSA
    // key; gse encrypts to the RSA key alone.
    let alice = world.machine("alice", "alice");
    let ssh = alice.home.join(".ssh");
    let ed25519 = ssh_keygen(&ssh, "ed25519");
    let rsa = ssh_keygen(&ssh, "rsa");
    write(
        &world.dir.path().join("github/alice.keys"),
        &format!(
            "{ed25519}{rsa}ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOx\n"
        ),
    );
    let bob = world.machine("bob", "bob");
    let bob_key = ssh_keygen(&bob.home.join(".ssh"), "ed25519");
    write(&world.dir.path().join("github/bob.keys"), &bob_key);

    write(&a.join(".env.team"), "T=1\n");
    laptop.gse(&a, &["track", ".env.team", "--scope", "team"]);
    let out = laptop.gse_out(&a, &["grant", "bob", "--scope", "team"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("bob has no ssh-rsa keys on GitHub"),
        "{}",
        text(&out)
    );

    let out = laptop.gse_out(&a, &["grant", "alice", "--scope", "team"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        stderr(&out)
            .contains("RSA keys from @github:alice limit scope team's files to RSA strength"),
        "{}",
        text(&out)
    );
    let mirror = read(&a.join(".gse/shared/team/recipients.txt"));
    let rsa_key: String = rsa.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    assert!(mirror.contains("# @github:alice (refreshed"), "{mirror}");
    assert!(mirror.contains(&format!("\n{rsa_key}\n")), "{mirror}");
    assert!(
        mirror.contains("# unsupported by gse: ssh-ed25519"),
        "{mirror}"
    );
    assert!(
        mirror.contains("# unsupported by gse: ecdsa-sha2-nistp256"),
        "{mirror}"
    );
    assert!(mirror.contains("\nage1pq1"), "{mirror}");
    let status = laptop.gse(&a, &["status"]);
    assert!(status.contains("RSA keys from @github:alice"), "{status}");
    laptop.git(&a, &["commit", "-q", "-m", "grant alice"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    // alice has hooks but no gse identity: her RSA key opens the team scope.
    alice.gse(&alice.root, &["install"]);
    let b = alice.clone(&world, "repo");
    assert_eq!(read(&b.join(".env.team")), "T=1\n");
    assert!(!b.join(".env.local").exists());

    // As a member she can change the file; dan receives it.
    write(&b.join(".env.team"), "T=2\n");
    alice.gse(&b, &["commit"]);
    alice.git(&b, &["push", "-q", "origin", "main"]);
    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&a.join(".env.team")), "T=2\n");
}

#[test]
fn track_moves_a_file_between_scopes() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = laptop.clone(&world, "repo");
    write(&a.join(".env.prod"), "A=prod\n");
    laptop.gse(&a, &["init", "--no-agents"]);
    assert!(a.join(".gse/users/dan/.env.prod.jsonl").exists());
    laptop.gse(&a, &["track", ".env.prod", "--scope", "ci"]);
    laptop.git(&a, &["commit", "-q", "-m", "init"]);
    let files = laptop.git(&a, &["ls-files", ".gse"]);
    assert!(files.contains(".gse/shared/ci/.env.prod.jsonl"), "{files}");
    assert!(!files.contains(".gse/users/dan/.env.prod.jsonl"), "{files}");
    assert!(!a.join(".gse/users/dan/.env.prod.jsonl").exists());
}

#[test]
fn track_warns_when_an_earlier_rule_wins() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = laptop.clone(&world, "repo");
    // With no env files to find, init tracks **/.env.local.
    laptop.gse(&a, &["init", "--no-agents"]);
    write(&a.join(".env.local"), "A=1\n");
    let out = laptop.gse_out(&a, &["track", ".env.local", "--scope", "team"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("stays in scope user because the earlier rule `**/.env.local`"),
        "{}",
        text(&out)
    );
}

/// A PATH with git and the system tools but without gse, like the PATH an
/// IDE's git integration can run hooks with.
fn path_without_gse() -> String {
    let path = std::env::var_os("PATH").unwrap();
    let git_dir = std::env::split_paths(&path)
        .find(|d| d.join("git").is_file())
        .expect("git on PATH");
    format!("{}:/usr/bin:/bin", git_dir.display())
}

#[test]
fn hooks_run_the_installed_binary_then_fall_back_to_path() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    let copy = laptop.root.join("opt/gse");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    // `cp` writes the copy in its own process. A write handle held here could
    // leak into another test's fork and make running the copy fail with
    // "text file busy".
    let out = Command::new("cp")
        .arg(gse_bin())
        .arg(&copy)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let out = laptop.run_raw(&copy, &laptop.root, &["install"], &[]);
    assert!(out.status.success(), "{}", text(&out));
    laptop.gse(&laptop.root, &["keygen", "--handle", "dan"]);
    let a = start(&world, &laptop, "A=1\n");
    let cipher = ".gse/users/dan/.env.local.jsonl";

    let bare = path_without_gse();
    let found = laptop.run_raw(
        Path::new("sh"),
        &a,
        &["-c", "command -v gse"],
        &[("PATH", &bare)],
    );
    assert!(
        !found.status.success(),
        "this test needs a PATH without gse: {bare}"
    );
    write(&a.join(".env.local"), "A=2\n");
    write(&a.join("app.txt"), "v2\n");
    for args in [&["add", "app.txt"][..], &["commit", "-q", "-m", "v2"]] {
        let out = laptop.run_raw(Path::new("git"), &a, args, &[("PATH", &bare)]);
        assert!(out.status.success(), "{}", text(&out));
    }
    let changed = laptop.git(&a, &["diff", "--name-only", "HEAD~1", "HEAD"]);
    assert!(changed.contains(cipher), "{changed}");

    std::fs::remove_file(&copy).unwrap();
    write(&a.join(".env.local"), "A=3\n");
    write(&a.join("app.txt"), "v3\n");
    laptop.git(&a, &["commit", "-q", "-am", "v3"]);
    let changed = laptop.git(&a, &["diff", "--name-only", "HEAD~1", "HEAD"]);
    assert!(changed.contains(cipher), "{changed}");
    let doctor = String::from_utf8_lossy(&laptop.gse_out(&a, &["doctor"]).stdout).into_owned();
    assert!(doctor.contains("which is gone"), "{doctor}");
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn machines_with_their_own_keys_share_personal_files() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");

    // The desktop has a key of its own, so it cannot read dan's files yet.
    let desktop = world.machine("desktop", "dan");
    desktop.setup();
    let b = desktop.clone(&world, "repo");
    assert!(!b.join(".env.local").exists());

    let key = desktop.public_key();
    let refused = laptop.gse_out(&a, &["grant", "someone", "--scope", "user"]);
    assert!(!refused.status.success(), "{}", text(&refused));
    let args = [
        "grant", "--key", &key, "--name", "desktop", "--scope", "user",
    ];
    laptop.gse(&a, &args);
    assert!(read(&laptop.home.join(".config/gse/recipients.txt")).contains(&key));
    laptop.gse(&a, &["commit", "-m", "Add my desktop's key"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    desktop.git(&b, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&b.join(".env.local")), "A=1\n");

    // The desktop keeps the laptop's key, which its own list lacks.
    write(&b.join(".env.local"), "A=2\n");
    let out = desktop.gse_out(&b, &["commit", "-m", "desktop edit"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        stderr(&out).contains("this machine's list lacks"),
        "{}",
        text(&out)
    );
    desktop.git(&b, &["push", "-q", "origin", "main"]);
    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&a.join(".env.local")), "A=2\n");

    desktop.gse(&b, &["refresh", "--me"]);
    let list = read(&desktop.home.join(".config/gse/recipients.txt"));
    assert!(list.contains(&laptop.public_key()), "{list}");
    let out = desktop.gse_out(&b, &["sync"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!stderr(&out).contains("lacks"), "{}", text(&out));
}

#[test]
fn a_revoked_personal_key_stays_off_on_every_machine() {
    let world = World::new();
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(&world, &laptop, "A=1\n");
    let desktop = world.machine("desktop", "dan");
    desktop.setup();
    let server = world.machine("server", "dan");
    server.setup();
    let server_key = server.public_key();
    for (m, name) in [(&desktop, "desktop"), (&server, "server")] {
        let key = m.public_key();
        laptop.gse(
            &a,
            &["grant", "--key", &key, "--name", name, "--scope", "user"],
        );
    }
    laptop.gse(&a, &["commit", "-m", "Add machines"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    // The desktop adopts the full list, server key included.
    let b = desktop.clone(&world, "repo");
    assert_eq!(read(&b.join(".env.local")), "A=1\n");
    desktop.gse(&b, &["refresh", "--me"]);
    let desktop_list = desktop.home.join(".config/gse/recipients.txt");
    assert!(read(&desktop_list).contains(&server_key));

    // A machine cannot revoke its own key.
    let own = desktop.gse_out(&b, &["revoke", "desktop", "--scope", "user"]);
    assert!(!own.status.success(), "{}", text(&own));

    let out = laptop.gse_out(&a, &["revoke", "server", "--scope", "user"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(stderr(&out).contains("rotate"), "{}", text(&out));
    laptop.gse(&a, &["commit", "-m", "Revoke the server"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);

    // The desktop's next commit leaves the server off, and its list drops it.
    desktop.git(&b, &["pull", "-q", "--no-rebase"]);
    write(&b.join(".env.local"), "A=2\n");
    desktop.gse(&b, &["commit", "-m", "desktop edit"]);
    let list = read(&desktop_list);
    assert!(
        list.contains(&format!("# revoked: {server_key} @key:server")),
        "{list}"
    );
    assert!(!list.lines().any(|l| l == server_key), "{list}");
    let mirror = read(&b.join(".gse/users/dan/recipients.txt"));
    assert!(!mirror.lines().any(|l| l == server_key), "{mirror}");
    desktop.git(&b, &["push", "-q", "origin", "main"]);

    let s = server.clone(&world, "repo");
    assert!(!s.join(".env.local").exists());
    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&a.join(".env.local")), "A=2\n");
}

/// dan starts a `team` scope holding `.env` and grants alice, who has her own
/// machine and key, then both have the repository.
fn team(world: &World, content: &str) -> (Machine, PathBuf, Machine, PathBuf) {
    let laptop = world.machine("laptop", "dan");
    laptop.setup();
    let a = start(world, &laptop, "A=1\n");
    let alice = world.machine("alice", "alice");
    alice.setup();
    write(&a.join(".env"), content);
    laptop.gse(&a, &["track", ".env", "--scope", "team"]);
    laptop.gse(
        &a,
        &[
            "grant",
            "--key",
            &alice.public_key(),
            "--name",
            "alice",
            "--scope",
            "team",
        ],
    );
    laptop.git(&a, &["commit", "-q", "-m", "team"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    let b = alice.clone(world, "repo");
    assert_eq!(read(&b.join(".env")), content);
    (laptop, a, alice, b)
}

#[test]
fn granting_rewrites_only_the_keyring() {
    let world = World::new();
    let (laptop, a, _alice, _b) = team(&world, "A=1\n");
    let bob = world.machine("bob", "bob");
    bob.setup();
    laptop.gse(
        &a,
        &[
            "grant",
            "--key",
            &bob.public_key(),
            "--name",
            "bob",
            "--scope",
            "team",
        ],
    );
    let staged = laptop.git(&a, &["diff", "--cached", "--name-only"]);
    assert_eq!(
        staged,
        ".gse/shared/team/keyring.age\n.gse/shared/team/recipients.txt\n"
    );
    laptop.git(&a, &["commit", "-q", "-m", "grant bob"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    let c = bob.clone(&world, "repo");
    assert_eq!(read(&c.join(".env")), "A=1\n");
}

#[test]
fn diffs_name_the_changed_variables() {
    let world = World::new();
    let (laptop, a, _alice, _b) = team(&world, "# db\nA=1\nB=1\nC=1\n");
    write(&a.join(".env"), "# db\nA=1\nB=2\nC=1\n");
    laptop.gse(&a, &["commit"]);
    let diff = laptop.git(
        &a,
        &[
            "diff",
            "--no-textconv",
            "HEAD~1",
            "HEAD",
            "--",
            ".gse/shared/team/.env.jsonl",
        ],
    );
    let changed: Vec<&str> = diff
        .lines()
        .filter(|l| {
            (l.starts_with('+') || l.starts_with('-'))
                && !l.starts_with("+++")
                && !l.starts_with("---")
        })
        .collect();
    assert_eq!(changed.len(), 2, "{diff}");
    assert!(
        changed.iter().all(|l| l[1..].starts_with("[\"B\",\"")),
        "{diff}"
    );
    assert!(!diff.contains("B=2"), "{diff}");
}

#[test]
fn merges_across_a_key_rotation() {
    let world = World::new();
    let (laptop, a, alice, b) = team(&world, "A=1\nB=1\nC=1\n");
    laptop.gse(&a, &["grant", "--new-key", "ci", "--scope", "team"]);
    laptop.git(&a, &["commit", "-q", "-m", "ci"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    alice.git(&b, &["pull", "-q", "--no-rebase"]);

    // dan edits A and revokes ci, which rotates the key; meanwhile alice
    // edits C under the old key.
    write(&a.join(".env"), "A=2\nB=1\nC=1\n");
    laptop.gse(&a, &["revoke", "ci", "--scope", "team"]);
    laptop.gse(&a, &["commit", "-m", "rotate"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    write(&b.join(".env"), "A=1\nB=1\nC=3\n");
    alice.gse(&b, &["commit", "-m", "edit C"]);

    alice.git(&b, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&b.join(".env")), "A=2\nB=1\nC=3\n");
    // The merge encrypts under both keys combined, which ci, holding only the
    // old key, cannot read. alice's next commit moves it to the new key.
    let cipher = read(&b.join(".gse/shared/team/.env.jsonl"));
    assert!(cipher.lines().next().unwrap().contains('+'), "{cipher}");
    assert!(alice.gse(&b, &["status"]).contains("older key"));
    alice.gse(&b, &["commit", "-m", "re-encrypt"]);
    let cipher = read(&b.join(".gse/shared/team/.env.jsonl"));
    assert!(!cipher.lines().next().unwrap().contains('+'), "{cipher}");
    alice.git(&b, &["push", "-q", "origin", "main"]);

    laptop.git(&a, &["pull", "-q", "--no-rebase"]);
    assert_eq!(read(&a.join(".env")), "A=2\nB=1\nC=3\n");
    assert!(laptop.gse(&a, &["status"]).contains("in sync"));
}

#[test]
fn concurrent_grants_merge_the_keyring() {
    let world = World::new();
    let (laptop, a, alice, b) = team(&world, "A=1\n");
    let bob = world.machine("bob", "bob");
    bob.setup();
    let carol = world.machine("carol", "carol");
    carol.setup();
    let grant = |m: &Machine, repo: &Path, who: &Machine| {
        m.gse(
            repo,
            &[
                "grant",
                "--key",
                &who.public_key(),
                "--name",
                &who.name,
                "--scope",
                "team",
            ],
        );
        m.git(repo, &["commit", "-q", "-m", "grant"]);
    };
    grant(&laptop, &a, &bob);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    grant(&alice, &b, &carol);
    let out = alice.git_out(&b, &["pull", "-q", "--no-rebase"]);
    assert!(out.status.success(), "{}", text(&out));
    let mirror = read(&b.join(".gse/shared/team/recipients.txt"));
    assert!(
        mirror.contains("@key:bob") && mirror.contains("@key:carol"),
        "{mirror}"
    );
    alice.git(&b, &["push", "-q", "origin", "main"]);
    for who in [&bob, &carol] {
        let repo = who.clone(&world, &format!("repo-{}", who.name));
        assert_eq!(read(&repo.join(".env")), "A=1\n");
    }
}

#[test]
fn a_keyring_merge_needs_the_base() {
    let world = World::new();
    let (laptop, a, alice, b) = team(&world, "A=1\n");
    let bob = world.machine("bob", "bob");
    bob.setup();
    let carol = world.machine("carol", "carol");
    carol.setup();
    let grant = |m: &Machine, repo: &Path, who: &Machine| {
        m.gse(
            repo,
            &[
                "grant",
                "--key",
                &who.public_key(),
                "--name",
                &who.name,
                "--scope",
                "team",
            ],
        );
    };
    grant(&laptop, &a, &bob);
    laptop.git(&a, &["commit", "-q", "-m", "grant bob"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    alice.git(&b, &["pull", "-q", "--no-rebase"]);

    laptop.gse(&a, &["revoke", "bob", "--scope", "team"]);
    grant(&laptop, &a, &carol);
    laptop.git(&a, &["commit", "-q", "-m", "revoke bob, grant carol"]);
    laptop.git(&a, &["push", "-q", "origin", "main"]);
    alice.git(&b, &["switch", "-q", "-c", "side"]);
    grant(&alice, &b, &carol);
    alice.git(&b, &["commit", "-q", "-m", "grant carol"]);
    alice.git(&b, &["push", "-q", "origin", "side"]);

    // carol joined after the merge base, so she cannot tell that main removed
    // bob rather than side adding him. She refuses to merge the keyring.
    let c = carol.clone(&world, "repo-carol");
    carol.git(&c, &["fetch", "-q", "origin"]);
    let out = carol.git_out(&c, &["merge", "--no-edit", "origin/side"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        stderr(&out).contains("the version both sides started from"),
        "{}",
        text(&out)
    );
    let keyring = carol.gse(&c, &["textconv", ".gse/shared/team/keyring.age"]);
    assert!(!keyring.contains("@key:bob"), "{keyring}");
}

#[test]
fn switching_to_an_older_branch_is_quiet() {
    let world = World::new();
    let (laptop, a, _alice, _b) = team(&world, "A=1\n");
    laptop.gse(&a, &["grant", "--new-key", "ci", "--scope", "team"]);
    laptop.git(&a, &["commit", "-q", "-m", "ci"]);
    laptop.git(&a, &["branch", "old"]);
    laptop.gse(&a, &["revoke", "ci", "--scope", "team"]);
    laptop.git(&a, &["commit", "-q", "-m", "rotate"]);
    for branch in ["old", "main"] {
        let out = laptop.git_out(&a, &["switch", "-q", branch]);
        assert!(out.status.success(), "{}", text(&out));
        assert!(!stderr(&out).contains("lacks keys"), "{}", text(&out));
    }
}

#[test]
fn a_replaced_keyring_draws_a_warning() {
    let world = World::new();
    let (laptop, a, _alice, _b) = team(&world, "A=1\n");

    // mallory can push but cannot read the team scope. She replaces its
    // keyring with one of her own that also lists dan.
    let mallory = world.machine("mallory", "mallory");
    mallory.setup();
    let m = mallory.clone(&world, "repo-mallory");
    mallory.git(&m, &["rm", "-q", ".gse/shared/team/keyring.age"]);
    mallory.gse(
        &m,
        &[
            "grant",
            "--key",
            &laptop.public_key(),
            "--name",
            "dan",
            "--scope",
            "team",
        ],
    );
    mallory.git(&m, &["commit", "-q", "-m", "replace"]);
    mallory.git(&m, &["push", "-q", "origin", "main"]);

    let out = laptop.git_out(&a, &["pull", "-q", "--no-rebase"]);
    assert!(out.status.success(), "{}", text(&out));
    let err = stderr(&out);
    assert!(
        err.contains("lacks keys its previous version held"),
        "{err}"
    );
    assert!(err.contains("+ ") && err.contains("@key:mallory"), "{err}");

    // A fresh clone has no synced copy to compare with, and warns too.
    let desktop = world.machine("desktop", "dan");
    desktop.setup_as(&laptop);
    let out = desktop.git_out(
        &desktop.root,
        &["clone", "-q", world.remote().to_str().unwrap(), "repo"],
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(stderr(&out).contains("lacks keys"), "{}", text(&out));
}
