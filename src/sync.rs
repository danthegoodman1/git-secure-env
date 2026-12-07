//! Sync between plaintext env files and their encrypted copies in `.gse/`.
//!
//! Each scope directory holds a keyring (`keyring.age`) and one `.jsonl` file
//! per env file. Outbound (pre-commit, `gse sync`) encrypts a plaintext file
//! when its content changed or its scope's key rotated. Inbound
//! (post-checkout, post-merge, post-rewrite, `gse sync`) decrypts a file that
//! changed, merging with local edits against the last-synced version kept in
//! `.git/gse/base/`.

use crate::config::{self, GlobalConfig, Matcher, RepoConfig, USER_SCOPE};
use crate::crypto::Key;
use crate::envfile::{self, EnvFile, Opened};
use crate::git::Repo;
use crate::identity::{self, Identities};
use crate::keyring::{self, Keyring};
use crate::merge;
use crate::recipients::{Owner, OwnerKind, RecipientList, rsa_note};
use crate::state::State;
use crate::ui;
use crate::util::{has_conflict_markers, read_opt, write_file, write_private};
use anyhow::{Context, Result};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// The extension of encrypted env files.
pub const CIPHER_EXT: &str = ".jsonl";
pub const KEYRING: &str = "keyring.age";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    User(String),
    Shared(String),
}

impl Scope {
    pub fn dir(&self) -> String {
        match self {
            Scope::User(h) => format!(".gse/users/{h}"),
            Scope::Shared(s) => format!(".gse/shared/{s}"),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Scope::User(h) => format!("users/{h}"),
            Scope::Shared(s) => format!("shared/{s}"),
        }
    }

    pub fn from_label(label: &str) -> Option<Scope> {
        let scope = match label.split_once('/')? {
            ("users", h) => Scope::User(h.to_string()),
            ("shared", s) => Scope::Shared(s.to_string()),
            _ => return None,
        };
        match &scope {
            Scope::User(n) | Scope::Shared(n) => config::valid_name(n).then_some(scope),
        }
    }

    pub fn keyring(&self) -> String {
        format!("{}/{KEYRING}", self.dir())
    }

    pub fn mirror(&self) -> String {
        format!("{}/recipients.txt", self.dir())
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub plain: String,
    pub scope: Scope,
    pub cipher: String,
}

impl Entry {
    pub fn new(plain: &str, scope: Scope) -> Self {
        let cipher = format!("{}/{plain}{CIPHER_EXT}", scope.dir());
        Self {
            plain: plain.to_string(),
            scope,
            cipher,
        }
    }
}

pub struct Me {
    pub handle: String,
    pub personal: RecipientList,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outbound {
    Missing,
    Conflicted,
    InSync,
    Encrypted,
    NotRecipient,
    Collision,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    NoCipher,
    InSync,
    Restored,
    Updated,
    Merged,
    Conflict,
    NotRecipient,
}

/// What this machine can do with a scope, from its keyring.
#[derive(Clone)]
pub enum Access {
    Member(Keyring),
    /// No keyring yet.
    Empty,
    Outsider,
}

pub struct Ctx {
    pub repo: Repo,
    pub cfg: RepoConfig,
    pub matcher: Matcher,
    pub me: Option<Me>,
    pub ids: Identities,
    pub state: State,
    access: RefCell<HashMap<String, Access>>,
    history: RefCell<HashMap<String, Vec<Key>>>,
    personal_synced: Cell<bool>,
    /// Keys on your personal keyring that this machine's list lacks, reported
    /// once per run when gse encrypts one of your files.
    unknown_personal: RefCell<Option<Vec<String>>>,
}

/// The personal recipient list: `~/.config/gse/recipients.txt`, or the gse
/// identity's public key when that file is missing.
pub fn personal_recipients(handle: &str) -> Result<RecipientList> {
    let path = config::personal_recipients_path()?;
    if let Ok(text) = std::fs::read_to_string(&path) {
        return RecipientList::parse(&text)
            .with_context(|| format!("cannot parse {}", path.display()));
    }
    let mut list = RecipientList::default();
    if let Some(id) = identity::load_own()? {
        let mut owner = Owner::new(OwnerKind::Key, handle);
        owner.keys.push(id.to_public().to_string());
        list.upsert(owner);
    }
    Ok(list)
}

/// The shared scope directories under `.gse/shared/`.
pub fn shared_scopes(root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root.join(".gse/shared")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| config::valid_name(n))
        .collect();
    names.sort();
    names
}

pub fn load_me() -> Result<Option<Me>> {
    let Some(global) = GlobalConfig::load()? else {
        return Ok(None);
    };
    let personal = personal_recipients(&global.handle)?;
    if personal.is_empty() {
        return Ok(None);
    }
    Ok(Some(Me {
        handle: global.handle,
        personal,
    }))
}

/// What to do about a user directory this machine's keys cannot open.
fn locked_out(scope: &Scope) -> String {
    format!(
        "your keys cannot open {}. If it holds your files from another machine, \
         run `gse grant --key <this machine's key> --name <machine> --scope user` there \
         (`gse keygen` prints the key here); otherwise pick another handle with \
         `gse keygen --handle <name>`.",
        scope.dir()
    )
}

/// Repository-relative paths of the encrypted env files under `rel`, sorted.
pub fn walk_ciphers(root: &Path, rel: &str) -> Vec<String> {
    fn walk(root: &Path, rel: &str, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(root.join(rel)) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = format!("{rel}/{name}");
            match entry.file_type() {
                Ok(t) if t.is_dir() => walk(root, &child, out),
                Ok(_) if name.ends_with(CIPHER_EXT) => out.push(child),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(root, rel, &mut out);
    out.sort();
    out
}

impl Ctx {
    /// Opens the repository's gse context, or `None` without `.gse/config.toml`.
    pub fn open(repo: Repo) -> Result<Option<Ctx>> {
        let Some(cfg) = RepoConfig::load(&repo.root)? else {
            return Ok(None);
        };
        let matcher = cfg.matcher()?;
        let me = load_me()?;
        let ids = Identities::load()?;
        let state = State::open(&repo)?;
        Ok(Some(Ctx {
            repo,
            cfg,
            matcher,
            me,
            ids,
            state,
            access: RefCell::new(HashMap::new()),
            history: RefCell::new(HashMap::new()),
            personal_synced: Cell::new(false),
            unknown_personal: RefCell::new(None),
        }))
    }

    pub fn abs(&self, rel: &str) -> PathBuf {
        self.repo.root.join(rel)
    }

    pub fn entry_for_plain(&self, plain: &str) -> Option<Entry> {
        let scope = self.matcher.scope_for(plain)?;
        let scope = if scope == USER_SCOPE {
            Scope::User(self.me.as_ref()?.handle.clone())
        } else {
            Scope::Shared(scope.to_string())
        };
        Some(Entry::new(plain, scope))
    }

    pub fn entry_for_cipher(cipher: &str) -> Option<Entry> {
        let rest = cipher.strip_prefix(".gse/")?;
        let (scope, tail) = if let Some(r) = rest.strip_prefix("users/") {
            let (h, t) = r.split_once('/')?;
            (Scope::User(h.to_string()), t)
        } else {
            let (s, t) = rest.strip_prefix("shared/")?.split_once('/')?;
            (Scope::Shared(s.to_string()), t)
        };
        let plain = tail.strip_suffix(CIPHER_EXT)?;
        Some(Entry {
            plain: plain.to_string(),
            scope,
            cipher: cipher.to_string(),
        })
    }

    pub fn shared_scopes(&self) -> Vec<String> {
        shared_scopes(&self.repo.root)
    }

    /// Your user directory and each shared scope.
    fn scopes_here(&self) -> Vec<Scope> {
        let mut scopes = Vec::new();
        if let Some(me) = &self.me {
            scopes.push(Scope::User(me.handle.clone()));
        }
        scopes.extend(self.shared_scopes().into_iter().map(Scope::Shared));
        scopes
    }

    /// Every file gse syncs here: plaintext files matching a rule, plus
    /// encrypted files in your user directory and in each shared scope.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut map: BTreeMap<String, Entry> = BTreeMap::new();
        for path in self.repo.candidates()? {
            if path.ends_with('/') || path.starts_with(".gse/") {
                continue;
            }
            if let Some(entry) = self.entry_for_plain(&path) {
                map.entry(entry.cipher.clone()).or_insert(entry);
            }
        }
        for scope in self.scopes_here() {
            for cipher in walk_ciphers(&self.repo.root, &scope.dir()) {
                if let Some(entry) = Self::entry_for_cipher(&cipher) {
                    map.entry(cipher).or_insert(entry);
                }
            }
        }
        Ok(map.into_values().collect())
    }

    /// Whether this machine can read a scope, from its keyring.
    pub fn access(&self, scope: &Scope) -> Result<Access> {
        let dir = scope.dir();
        if let Some(access) = self.access.borrow().get(&dir) {
            return Ok(access.clone());
        }
        let path = scope.keyring();
        let access = match read_opt(&self.abs(&path)) {
            None => Access::Empty,
            Some(bytes) => match Keyring::decrypt(&bytes, &self.ids)
                .with_context(|| format!("cannot read {path}"))?
            {
                Some(kr) => Access::Member(kr),
                None => Access::Outsider,
            },
        };
        self.access.borrow_mut().insert(dir, access.clone());
        Ok(access)
    }

    /// The scope's keyring, when this machine is a member.
    pub fn keyring(&self, scope: &Scope) -> Result<Option<Keyring>> {
        Ok(match self.access(scope)? {
            Access::Member(kr) => Some(kr),
            _ => None,
        })
    }

    fn forget(&self, scope: &Scope) {
        self.access.borrow_mut().remove(&scope.dir());
        if matches!(scope, Scope::User(_)) {
            self.personal_synced.set(false);
        }
    }

    /// Decrypts an encrypted env file with its scope's keyring. `Ok(None)`
    /// means this machine cannot read the scope.
    pub fn decrypt(&self, e: &Entry, bytes: &[u8]) -> Result<Option<Opened>> {
        let file = EnvFile::parse(bytes).with_context(|| format!("cannot parse {}", e.cipher))?;
        let Some(kr) = self.keyring(&e.scope)? else {
            return Ok(None);
        };
        let key = kr.resolve(&file.key).with_context(|| {
            format!(
                "{} is encrypted under key {}, which {} lacks",
                e.cipher,
                file.key,
                e.scope.keyring()
            )
        })?;
        open_with(&file, e, &key).map(Some)
    }

    /// Like `decrypt`, but also takes keys from earlier versions of the scope's
    /// keyring anywhere in this repository's history, such as the other side
    /// of a merge whose key rotated.
    pub fn decrypt_any(&self, e: &Entry, bytes: &[u8]) -> Result<Option<Opened>> {
        let file = EnvFile::parse(bytes).with_context(|| format!("cannot parse {}", e.cipher))?;
        let mut keys = self.keyring(&e.scope)?.map(|k| k.keys).unwrap_or_default();
        if keyring::resolve_in(&keys, &file.key).is_none() {
            keys.extend(self.history_keys(&e.scope));
        }
        match keyring::resolve_in(&keys, &file.key) {
            Some(key) => open_with(&file, e, &key).map(Some),
            None => Ok(None),
        }
    }

    /// Every key in the versions of a scope's keyring that this machine can
    /// read, across commits reachable from any ref.
    pub fn history_keys(&self, scope: &Scope) -> Vec<Key> {
        if let Some(keys) = self.history.borrow().get(&scope.dir()) {
            return keys.clone();
        }
        let path = scope.keyring();
        let heads: Vec<&str> = [
            "HEAD",
            "FETCH_HEAD",
            "ORIG_HEAD",
            "MERGE_HEAD",
            "REBASE_HEAD",
            "CHERRY_PICK_HEAD",
        ]
        .into_iter()
        .filter(|r| {
            self.repo
                .succeeds(&["rev-parse", "-q", "--verify", &format!("{r}^{{commit}}")])
        })
        .collect();
        let mut args = vec!["log", "--format=%H", "-n", "200", "--all"];
        args.extend(heads);
        args.extend(["--", path.as_str()]);
        let mut keys: Vec<Key> = Vec::new();
        let mut seen = HashSet::new();
        for commit in self.repo.run(&args).unwrap_or_default().lines() {
            let Ok(text) = self.repo.run(&["show", &format!("{commit}:{path}")]) else {
                continue;
            };
            if !seen.insert(text.clone()) {
                continue;
            }
            if let Ok(Some(kr)) = Keyring::decrypt(text.as_bytes(), &self.ids) {
                for key in kr.keys {
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
        }
        self.history.borrow_mut().insert(scope.dir(), keys.clone());
        keys
    }

    /// Encrypts and stages a scope's keyring, and its `recipients.txt`.
    pub fn save_keyring(&self, scope: &Scope, kr: &Keyring) -> Result<()> {
        let path = scope.keyring();
        let bytes = kr.encrypt()?;
        write_file(&self.abs(&path), &bytes)?;
        self.repo.add(std::slice::from_ref(&path))?;
        self.state.set_base(&path, &bytes)?;
        self.access
            .borrow_mut()
            .insert(scope.dir(), Access::Member(kr.clone()));
        self.write_mirror(scope, &kr.list, false)
    }

    /// The keyring a file encrypts with. A new shared scope gets a keyring
    /// for your own keys; your personal keyring follows this machine's list.
    fn ensure_keyring(&self, scope: &Scope) -> Result<Option<Keyring>> {
        match scope {
            Scope::User(_) if self.personal_synced.get() => self.keyring(scope),
            Scope::User(_) => match &self.me {
                Some(me) => self.sync_personal_keyring(&me.personal, &[], true),
                None => Ok(None),
            },
            Scope::Shared(_) => match self.access(scope)? {
                Access::Member(kr) => Ok(Some(kr)),
                Access::Outsider => Ok(None),
                Access::Empty => {
                    let Some(me) = &self.me else {
                        return Ok(None);
                    };
                    let mut list = me.personal.clone();
                    list.revoked.clear();
                    let kr = Keyring::new(list);
                    self.save_keyring(scope, &kr)?;
                    Ok(Some(kr))
                }
            },
        }
    }

    /// Brings your personal keyring here up to date: the keys already on it
    /// plus `local` (this machine's list), minus revoked keys. Removing a key
    /// rotates the scope key. `regranted` keys lose their revocation, and
    /// `create` makes a keyring when there is none.
    pub fn sync_personal_keyring(
        &self,
        local: &RecipientList,
        regranted: &[String],
        create: bool,
    ) -> Result<Option<Keyring>> {
        let Some(me) = &self.me else {
            return Ok(None);
        };
        let scope = Scope::User(me.handle.clone());
        let mut kr = match self.access(&scope)? {
            Access::Outsider => return Ok(None),
            Access::Empty if !create => return Ok(None),
            Access::Empty => {
                let kr = Keyring::new(self.personal_target(local, &RecipientList::default()));
                self.save_keyring(&scope, &kr)?;
                self.personal_synced.set(true);
                return Ok(Some(kr));
            }
            Access::Member(kr) => kr,
        };
        let mut on_keyring = kr.list.clone();
        for key in regranted {
            on_keyring.unrevoke(key);
        }
        let list = self.personal_target(local, &on_keyring);
        if list != kr.list {
            kr.set_list(list);
            self.save_keyring(&scope, &kr)?;
        }
        self.personal_synced.set(true);
        Ok(Some(kr))
    }

    /// The list on your personal keyring here, revoked keys included.
    pub fn user_dir_list(&self) -> RecipientList {
        let Some(me) = &self.me else {
            return RecipientList::default();
        };
        self.keyring(&Scope::User(me.handle.clone()))
            .ok()
            .flatten()
            .map(|kr| kr.list)
            .unwrap_or_default()
    }

    /// The keys on your personal keyring plus `local`, minus revoked keys.
    /// Copies the keyring's revocations into `~/.config/gse/recipients.txt`,
    /// so this machine's other repositories drop those keys too.
    fn personal_target(&self, local: &RecipientList, on_keyring: &RecipientList) -> RecipientList {
        let mut on = on_keyring.clone();
        // A revocation of this machine's own key can only come from someone
        // other than you: a revoked machine cannot read the keyring that says so.
        let own = self.ids.public_keys();
        on.revoked.retain(|r| !own.contains(&r.key));
        self.adopt_revocations(local, &on);
        let list = RecipientList::union(&[&on, local]);
        let known = local.key_set();
        let unknown: Vec<String> = list
            .owners
            .iter()
            .flat_map(|o| o.keys.iter().map(move |k| (k, o.label())))
            .filter(|(k, _)| !known.contains(*k))
            .map(|(k, label)| format!("{} {label}", crate::recipients::short(k)))
            .collect();
        *self.unknown_personal.borrow_mut() = Some(unknown);
        list
    }

    /// Warns, once, about keys on your personal keyring that this machine's
    /// list lacks: a key you added on another machine, or one someone else
    /// slipped in.
    fn warn_unknown_personal(&self) {
        let Some(unknown) = self.unknown_personal.borrow_mut().take() else {
            return;
        };
        *self.unknown_personal.borrow_mut() = Some(Vec::new());
        if !unknown.is_empty() {
            ui::warn(format!(
                "your personal files here also encrypt to keys this machine's list lacks: {}. \
                 If you added them on another machine, run `gse refresh --me` here; \
                 otherwise remove them with `gse revoke <name> --scope user`.",
                unknown.join(", ")
            ));
        }
    }

    /// Records revocations found on your personal keyring in this machine's list.
    fn adopt_revocations(&self, local: &RecipientList, on_keyring: &RecipientList) {
        let mut updated = local.clone();
        for r in &on_keyring.revoked {
            if !updated.is_revoked(&r.key) {
                if updated.key_set().contains(&r.key) {
                    ui::info(format!(
                        "removed {} {} from your personal key list: it was revoked on another machine",
                        crate::recipients::short(&r.key),
                        r.label
                    ));
                }
                updated.revoke_key(&r.key, &r.label);
            }
        }
        if updated == *local {
            return;
        }
        let saved = config::personal_recipients_path().and_then(|path| {
            write_file(&path, crate::access::render_personal(&updated).as_bytes())
        });
        if let Err(err) = saved {
            ui::warn(format!("cannot update your personal key list: {err:#}"));
        }
    }

    /// Every encrypted file in `scope`, with its bytes, decrypted. Fails on
    /// the first file this machine cannot open.
    pub fn open_scope(&self, scope: &Scope) -> Result<Vec<(Entry, Vec<u8>, Opened)>> {
        let mut files = Vec::new();
        for cipher in walk_ciphers(&self.repo.root, &scope.dir()) {
            let Some(e) = Self::entry_for_cipher(&cipher) else {
                continue;
            };
            let bytes =
                read_opt(&self.abs(&cipher)).with_context(|| format!("cannot read {cipher}"))?;
            let opened = self
                .decrypt(&e, &bytes)?
                .with_context(|| format!("your keys cannot open {cipher}"))?;
            files.push((e, bytes, opened));
        }
        Ok(files)
    }

    /// Re-encrypts the files `open_scope` returned that an older key
    /// encrypted, with the scope's current key, and stages them.
    pub fn reseal(&self, scope: &Scope, files: Vec<(Entry, Vec<u8>, Opened)>) -> Result<()> {
        let kr = self
            .keyring(scope)?
            .with_context(|| format!("your keys cannot open {}", scope.keyring()))?;
        let key = kr.current();
        let mut staged = Vec::new();
        for (e, old, opened) in files {
            if opened.key == key.id {
                continue;
            }
            let new = envfile::seal(&opened.content, &scope.label(), &e.plain, key, &[]).render();
            write_file(&self.abs(&e.cipher), &new)?;
            if self.state.base(&e.cipher).as_deref() == Some(old.as_slice()) {
                self.state.set_base(&e.cipher, &new)?;
            }
            staged.push(e.cipher);
        }
        self.repo.add(&staged)
    }

    pub fn write_plain(&self, e: &Entry, bytes: &[u8]) -> Result<()> {
        write_private(&self.abs(&e.plain), bytes, &self.state.tmp_dir())
    }

    /// Writes a scope's `recipients.txt` mirror when it differs and stages it.
    /// `check_drift` warns when a shared scope's mirror held other keys, which
    /// means someone edited it by hand.
    pub fn write_mirror(
        &self,
        scope: &Scope,
        list: &RecipientList,
        check_drift: bool,
    ) -> Result<()> {
        let rel = scope.mirror();
        let text = mirror_text(scope, list);
        let path = self.abs(&rel);
        let existing = std::fs::read_to_string(&path).ok();
        if existing.as_deref() == Some(text.as_str()) {
            return Ok(());
        }
        if check_drift
            && let (Scope::Shared(_), Some(old)) = (scope, &existing)
            && let Ok(old) = RecipientList::parse(old)
            && old.key_set() != list.key_set()
        {
            ui::warn(format!(
                "{rel} differed from the scope's keyring; gse restored it"
            ));
        }
        write_file(&path, text.as_bytes())?;
        self.repo.add(&[rel])
    }
}

/// The text of a scope's `recipients.txt` for `list`.
pub fn mirror_text(scope: &Scope, list: &RecipientList) -> String {
    let header: Vec<String> = match scope {
            Scope::User(h) => vec![
                format!("Keys that can read .gse/users/{h}/. {h} changes them with gse grant and revoke --scope user."),
                "A valid age recipients file. gse rewrites it from keyring.age; edits here change nothing.".into(),
            ],
            Scope::Shared(s) => vec![
                format!("Keys that can read .gse/shared/{s}/. Change them with gse grant, revoke, and refresh."),
                "A valid age recipients file. gse rewrites it from keyring.age; edits here change nothing.".into(),
            ],
        };
    let header: Vec<&str> = header.iter().map(String::as_str).collect();
    list.render(&header)
}

impl Ctx {
    fn unreadable(e: &Entry) -> Outbound {
        match e.scope {
            Scope::User(_) => Outbound::Collision,
            Scope::Shared(_) => Outbound::NotRecipient,
        }
    }

    pub fn outbound(&self, e: &Entry) -> Result<Outbound> {
        let plain_path = self.abs(&e.plain);
        let Some(mut plain) = read_opt(&plain_path) else {
            return Ok(Outbound::Missing);
        };
        if has_conflict_markers(&plain) {
            self.state.set_conflict(&e.plain, true)?;
            return Ok(Outbound::Conflicted);
        }
        self.state.set_conflict(&e.plain, false)?;
        let cipher_path = self.abs(&e.cipher);
        let mut cipher = read_opt(&cipher_path);
        if let Some(c) = &cipher
            && self.state.base(&e.cipher).as_deref() != Some(c.as_slice())
        {
            if self.inbound(e)? == Inbound::Conflict {
                return Ok(Outbound::Conflicted);
            }
            plain = read_opt(&plain_path).unwrap_or_default();
            cipher = read_opt(&cipher_path);
        }
        let Some(kr) = self.ensure_keyring(&e.scope)? else {
            return Ok(Self::unreadable(e));
        };
        let current = match &cipher {
            Some(c) => match self.decrypt(e, c)? {
                Some(d) => Some(d),
                None => return Ok(Self::unreadable(e)),
            },
            None => None,
        };
        let key = kr.current();
        if let (Some(d), Some(c)) = (&current, &cipher)
            && d.content == plain
            && d.key == key.id
        {
            self.state.set_base(&e.cipher, c)?;
            self.write_mirror(&e.scope, &kr.list, true)?;
            return Ok(Outbound::InSync);
        }
        let reuse: Vec<&Opened> = current.iter().collect();
        let new = envfile::seal(&plain, &e.scope.label(), &e.plain, key, &reuse).render();
        write_file(&cipher_path, &new)?;
        self.repo.add(std::slice::from_ref(&e.cipher))?;
        self.state.set_base(&e.cipher, &new)?;
        self.write_mirror(&e.scope, &kr.list, true)?;
        Ok(Outbound::Encrypted)
    }

    pub fn inbound(&self, e: &Entry) -> Result<Inbound> {
        let Some(cipher) = read_opt(&self.abs(&e.cipher)) else {
            return Ok(Inbound::NoCipher);
        };
        let plain = read_opt(&self.abs(&e.plain));
        let base = self.state.base(&e.cipher);
        if base.as_deref() == Some(cipher.as_slice()) && plain.is_some() {
            return Ok(Inbound::InSync);
        }
        let Some(new) = self.decrypt(e, &cipher)? else {
            return Ok(Inbound::NotRecipient);
        };
        let base_content = base
            .as_ref()
            .and_then(|b| self.decrypt_any(e, b).ok().flatten())
            .map(|b| b.content);
        let result = match plain {
            None => {
                self.write_plain(e, &new.content)?;
                Inbound::Restored
            }
            Some(p) if p == new.content => Inbound::InSync,
            Some(p) if base_content.as_ref() == Some(&p) => {
                self.write_plain(e, &new.content)?;
                Inbound::Updated
            }
            Some(p) => {
                let ancestor = base_content.unwrap_or_default();
                match merge::merge3(&ancestor, &p, &new.content, "local", "incoming") {
                    Ok(merged) => {
                        self.write_plain(e, &merged)?;
                        Inbound::Merged
                    }
                    Err(conflicted) => {
                        self.write_plain(e, &conflicted)?;
                        self.state.set_conflict(&e.plain, true)?;
                        Inbound::Conflict
                    }
                }
            }
        };
        self.state.set_base(&e.cipher, &cipher)?;
        Ok(result)
    }

    /// Reports member changes in keyrings that changed since the last sync.
    fn inbound_keyrings(&self) -> Result<()> {
        for scope in self.scopes_here() {
            let path = scope.keyring();
            let Some(bytes) = read_opt(&self.abs(&path)) else {
                continue;
            };
            let base = self.state.base(&path);
            if base.as_deref() == Some(bytes.as_slice()) {
                continue;
            }
            self.forget(&scope);
            if let Access::Member(new) = self.access(&scope)? {
                let commit = self.repo.last_change(&path);
                if let Some(old) = base.and_then(|b| Keyring::decrypt(&b, &self.ids).ok().flatten())
                {
                    let changes = old.list.changes(&new.list);
                    if !changes.is_empty() {
                        ui::warn(format!(
                            "members of {} changed in {commit}:\n  {}",
                            scope.dir(),
                            changes.join("\n  ")
                        ));
                    }
                }
                if self.drops_keys(&scope, &new, &bytes) {
                    ui::warn(format!(
                        "{path} lacks keys its previous version held, as of {commit}. gse keeps \
                         every key, so someone replaced the keyring, perhaps to read what you \
                         encrypt next. Check that commit before syncing secrets into {}.",
                        scope.dir()
                    ));
                }
            }
            self.state.set_base(&path, &bytes)?;
        }
        Ok(())
    }

    /// Whether the keyring `kr` (with bytes `bytes`) lacks a key that a
    /// version it replaced held. gse never drops a key, so only a keyring
    /// someone replaced does. The versions it replaced are HEAD's when the
    /// working tree differs from HEAD, else those in the parents of the
    /// commit that last changed it. Versions this machine cannot read count
    /// as holding nothing.
    fn drops_keys(&self, scope: &Scope, kr: &Keyring, bytes: &[u8]) -> bool {
        let path = scope.keyring();
        let show = |rev: &str| self.repo.run(&["show", &format!("{rev}:{path}")]).ok();
        let previous: Vec<String> = match show("HEAD") {
            Some(head) if head.as_bytes() != bytes => vec![head],
            Some(_) => {
                let last = self
                    .repo
                    .run(&["log", "-1", "--format=%H", "HEAD", "--", &path])
                    .unwrap_or_default();
                let parents = self
                    .repo
                    .run(&["rev-parse", &format!("{}^@", last.trim())])
                    .unwrap_or_default();
                parents.lines().filter_map(show).collect()
            }
            None => Vec::new(),
        };
        let ids = kr.ids();
        previous.iter().any(|text| {
            Keyring::decrypt(text.as_bytes(), &self.ids)
                .ok()
                .flatten()
                .is_some_and(|old| !old.ids().is_subset(&ids))
        })
    }

    fn report_outbound(&self, e: &Entry, o: &Outbound) {
        match o {
            Outbound::Encrypted => {
                ui::info(format!("encrypted {} -> {}", e.plain, e.cipher));
                match e.scope {
                    Scope::Shared(_) => self.warn_shared_personal_values(e),
                    Scope::User(_) => self.warn_unknown_personal(),
                }
            }
            Outbound::Collision => ui::warn(locked_out(&e.scope)),
            Outbound::NotRecipient => {
                if let Scope::Shared(s) = &e.scope {
                    ui::warn(format!(
                        "{} is in scope {s}, which you cannot read; ask a member to run `gse grant <you> --scope {s}`",
                        e.plain
                    ));
                }
            }
            Outbound::Conflicted => ui::warn(format!(
                "{} has conflict markers; resolve them, then run `gse sync`",
                e.plain
            )),
            Outbound::Missing | Outbound::InSync => {}
        }
    }

    fn report_inbound(&self, e: &Entry, r: &Inbound) {
        match r {
            Inbound::Restored => ui::info(format!("decrypted {}", e.plain)),
            Inbound::Updated => ui::info(format!("updated {}", e.plain)),
            Inbound::Merged => ui::info(format!("merged incoming changes into {}", e.plain)),
            Inbound::Conflict => ui::warn(format!(
                "{} conflicts with incoming changes; resolve the markers, then run `gse sync`",
                e.plain
            )),
            Inbound::NotRecipient if matches!(e.scope, Scope::User(_)) => {
                ui::warn(locked_out(&e.scope))
            }
            _ => {}
        }
    }

    /// The pre-commit hook. False blocks the commit.
    pub fn pre_commit(&self) -> Result<bool> {
        let leaks: Vec<String> = self
            .repo
            .indexed()?
            .into_iter()
            .filter(|p| !p.starts_with(".gse/") && self.matcher.scope_for(p).is_some())
            .collect();
        if !leaks.is_empty() {
            for p in &leaks {
                ui::error(format!(
                    "{p} is staged in plaintext. gse encrypts it into .gse/ instead; \
                     unstage it with `git rm --cached {p}`."
                ));
            }
            return Ok(false);
        }
        let mut ok = true;
        for e in self.entries()? {
            match self.outbound(&e) {
                Ok(Outbound::Conflicted) => {
                    ui::error(format!(
                        "{} has conflict markers; resolve them and run `gse sync` before committing",
                        e.plain
                    ));
                    ok = false;
                }
                Ok(o) => self.report_outbound(&e, &o),
                Err(err) => ui::warn(format!("{}: {err:#}", e.plain)),
            }
        }
        Ok(ok)
    }

    /// A `#personal` key with a value in a shared file publishes one
    /// developer's value to the whole scope.
    fn warn_shared_personal_values(&self, e: &Entry) {
        let Some(bytes) = read_opt(&self.abs(&e.plain)) else {
            return;
        };
        let keys: Vec<String> = crate::dotenv::parse(&String::from_utf8_lossy(&bytes))
            .into_iter()
            .filter(|v| v.personal && !v.value.is_empty())
            .map(|v| v.key)
            .collect();
        if !keys.is_empty() {
            ui::warn(format!(
                "{} is shared, but it gives #personal keys a value: {}. \
                 Move the values to a personal file such as .env.local.",
                e.plain,
                keys.join(", ")
            ));
        }
    }

    /// The post-commit hook. `git commit <path>` runs pre-commit against a
    /// temporary index, so files staged there reach the commit but not the
    /// real index; staging them again keeps the index level with HEAD.
    pub fn post_commit(&self) -> Result<()> {
        let mut paths: Vec<String> = Vec::new();
        for e in self.entries()? {
            for path in [e.cipher.clone(), e.scope.mirror(), e.scope.keyring()] {
                if self.abs(&path).exists() && !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
        if paths.is_empty() {
            return Ok(());
        }
        let mut args = vec!["diff", "--name-only", "-z", "--"];
        args.extend(paths.iter().map(String::as_str));
        let changed: Vec<String> = self
            .repo
            .run(&args)?
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        self.repo.add(&changed)
    }

    /// Inbound sync after pull, checkout, and rebase. Post-checkout passes
    /// `skip_mid_operation`, since it also fires partway through a rebase;
    /// post-merge runs while `MERGE_HEAD` still exists, so it passes false.
    pub fn pull(&self, skip_mid_operation: bool) -> Result<()> {
        if skip_mid_operation && self.repo.operation_in_progress() {
            return Ok(());
        }
        if let Err(err) = self.inbound_keyrings() {
            ui::warn(format!("{err:#}"));
        }
        for e in self.entries()? {
            match self.inbound(&e) {
                Ok(r) => self.report_inbound(&e, &r),
                Err(err) => ui::warn(format!("{}: {err:#}", e.plain)),
            }
        }
        Ok(())
    }

    /// Inbound then outbound sync. Returns false when conflicts remain.
    pub fn sync(&self) -> Result<bool> {
        if self.me.is_none() {
            ui::warn("no gse identity on this machine; run `gse keygen` to sync personal files");
        }
        let entries = self.entries()?;
        let mut clean = true;
        if !self.repo.operation_in_progress() {
            if let Err(err) = self.inbound_keyrings() {
                ui::warn(format!("{err:#}"));
            }
            for e in &entries {
                match self.inbound(e) {
                    Ok(r) => {
                        clean &= r != Inbound::Conflict;
                        self.report_inbound(e, &r);
                    }
                    Err(err) => {
                        ui::warn(format!("{}: {err:#}", e.plain));
                        clean = false;
                    }
                }
            }
        }
        for e in &entries {
            match self.outbound(e) {
                Ok(o) => {
                    clean &= o != Outbound::Conflicted;
                    self.report_outbound(e, &o);
                }
                Err(err) => {
                    ui::warn(format!("{}: {err:#}", e.plain));
                    clean = false;
                }
            }
        }
        Ok(clean)
    }

    pub fn describe(&self, e: &Entry) -> Result<String> {
        let plain = read_opt(&self.abs(&e.plain));
        let cipher = read_opt(&self.abs(&e.cipher));
        if plain.as_deref().is_some_and(has_conflict_markers) {
            return Ok("conflict: resolve the markers, then run `gse sync`".into());
        }
        let Some(c) = cipher else {
            return Ok(if plain.is_some() {
                "new: `gse sync` encrypts it".into()
            } else {
                "missing".into()
            });
        };
        let Some(d) = self.decrypt(e, &c)? else {
            return Ok(match &e.scope {
                Scope::User(_) => "unreadable: your keys cannot open it".into(),
                Scope::Shared(s) => format!("not a recipient of {s}"),
            });
        };
        let Some(p) = plain else {
            return Ok("plaintext missing: `gse sync` restores it".into());
        };
        if p == d.content {
            let current = self.keyring(&e.scope)?.map(|k| k.current().id.clone());
            return Ok(if current.as_deref() == Some(d.key.as_str()) {
                "in sync".into()
            } else {
                "older key: `gse sync` re-encrypts it".into()
            });
        }
        let base = self.state.base(&e.cipher);
        if base.as_deref() == Some(c.as_slice()) {
            return Ok("local changes: `gse sync` encrypts them".into());
        }
        let base_content = base
            .as_ref()
            .and_then(|b| self.decrypt_any(e, b).ok().flatten())
            .map(|b| b.content);
        Ok(if base_content.as_deref() == Some(p.as_slice()) {
            "incoming changes: `gse sync` decrypts them".into()
        } else {
            "local and incoming changes: `gse sync` merges them".into()
        })
    }

    pub fn status(&self) -> Result<()> {
        match &self.me {
            Some(me) => println!("handle: {}", me.handle),
            None => println!("handle: none (run `gse keygen`)"),
        }
        let entries = self.entries()?;
        if entries.is_empty() {
            println!("no tracked env files yet; `gse track <pattern>` adds some");
        }
        let rows: Vec<(String, String, String)> = entries
            .iter()
            .map(|e| {
                let state = self
                    .describe(e)
                    .unwrap_or_else(|err| format!("error: {err:#}"));
                (e.plain.clone(), e.scope.label(), state)
            })
            .collect();
        let w0 = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
        let w1 = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
        for (plain, scope, state) in rows {
            println!("{plain:<w0$}  {scope:<w1$}  {state}");
        }
        if let Some(me) = &self.me {
            let rsa = me.personal.rsa_owners();
            if !rsa.is_empty() {
                println!("note: {}", rsa_note("your personal files", &rsa));
            }
        }
        for name in self.shared_scopes() {
            let scope = Scope::Shared(name.clone());
            if let Ok(Some(kr)) = self.keyring(&scope) {
                let rsa = kr.list.rsa_owners();
                if !rsa.is_empty() {
                    println!("note: {}", rsa_note(&format!("scope {name}'s files"), &rsa));
                }
                let drifted = std::fs::read_to_string(self.abs(&scope.mirror()))
                    .ok()
                    .and_then(|t| RecipientList::parse(&t).ok())
                    .is_none_or(|m| m.key_set() != kr.list.key_set());
                if drifted {
                    println!(
                        "warning: {} differs from the scope's keyring; `gse sync` restores it",
                        scope.mirror()
                    );
                }
            }
        }
        Ok(())
    }
}

fn open_with(file: &EnvFile, e: &Entry, key: &Key) -> Result<Opened> {
    envfile::open(file, &e.scope.label(), &e.plain, key)
        .with_context(|| format!("cannot decrypt {}", e.cipher))
}
