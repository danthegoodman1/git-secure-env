//! `gse grant`, `gse revoke`, and `gse refresh`: change who can read a scope.
//!
//! Each change rewrites every file in the scope, which requires decrypting
//! them, so only a member can change a scope's recipients. With `--scope user`
//! they change your personal key list, `~/.config/gse/recipients.txt`, and
//! rewrite your personal files in the current repository.

use crate::config::{self, GlobalConfig, USER_SCOPE};
use crate::crypto::{self, Decrypted};
use crate::recipients::{
    KEY_TYPES, Owner, OwnerKind, POST_QUANTUM_HINT, RecipientList, check_key, is_rsa,
    normalize_key, rsa_note, short,
};
use crate::sync::{Ctx, Scope, ScopeInfo, personal_recipients, walk_age};
use crate::ui;
use crate::util::{read_opt, write_file};
use crate::{github, identity};
use anyhow::{Context, Result, bail};

pub struct GrantArgs {
    pub scope: String,
    pub users: Vec<String>,
    pub key: Option<String>,
    pub name: Option<String>,
    pub new_key: Option<String>,
}

fn check_scope(scope: &str) -> Result<()> {
    if scope == USER_SCOPE {
        bail!(
            "your personal key list changes with `gse grant` and `gse revoke --scope user`, \
             and `gse refresh --me`"
        );
    }
    if !config::valid_name(scope) {
        bail!("invalid scope name {scope:?}: use lowercase letters, digits, `.`, `_`, and `-`");
    }
    Ok(())
}

/// The scope's files, decrypted, and its current list.
fn load_scope(ctx: &Ctx, scope: &str) -> Result<(Vec<(String, Decrypted)>, RecipientList)> {
    let files = walk_age(&ctx.repo.root, &Scope::Shared(scope.to_string()).dir());
    let mut decrypted = Vec::new();
    for file in files {
        let bytes = read_opt(&ctx.abs(&file)).with_context(|| format!("cannot read {file}"))?;
        let d = ctx.decrypt(&bytes)?.with_context(|| {
            format!("your keys cannot open {file}, so you cannot change scope {scope}")
        })?;
        decrypted.push((file, d));
    }
    let list = match ctx.scope_info(scope) {
        ScopeInfo::Member(list) => list,
        // A scope's list lives inside its files, so a scope needs one first.
        ScopeInfo::Empty => bail!(
            "scope {scope} has no files yet. Track one into it first, for example \
             `gse track .env.{scope} --scope {scope}`, then run this again."
        ),
        ScopeInfo::Outsider => bail!("your keys cannot open scope {scope}"),
    };
    Ok((decrypted, list))
}

/// Re-encrypts every file in the scope to `list` and stages the result.
fn rewrite(
    ctx: &Ctx,
    scope: &Scope,
    files: &[(String, Decrypted)],
    list: &RecipientList,
) -> Result<()> {
    if list.is_empty() {
        bail!("refusing to leave {} with no recipients", scope.dir());
    }
    let mut staged = Vec::new();
    for (file, d) in files {
        let path = ctx.abs(file);
        let old = read_opt(&path);
        let new = crypto::encrypt(list, &d.content)?;
        write_file(&path, &new)?;
        if old.is_some() && ctx.state.base(file) == old {
            ctx.state.set_base(file, &new)?;
        }
        staged.push(file.clone());
    }
    ctx.repo.add(&staged)?;
    match scope {
        Scope::Shared(name) => ctx.forget_scope(name),
        Scope::User(_) => ctx.forget_personal(),
    }
    ctx.write_mirror(scope, list, false)?;
    Ok(())
}

/// A public key from `--key`, normalized and checked.
fn checked_key(key: &str) -> Result<String> {
    let key = normalize_key(key);
    match check_key(&key) {
        Ok(()) => Ok(key),
        Err(why) => bail!("cannot use that key: {why}"),
    }
}

fn checked_name(name: &str) -> Result<&str> {
    if !config::valid_owner_name(name) {
        bail!("invalid name {name:?}");
    }
    Ok(name)
}

pub fn grant(ctx: &Ctx, args: GrantArgs) -> Result<()> {
    check_scope(&args.scope)?;
    if args.users.is_empty() && args.key.is_none() && args.new_key.is_none() {
        bail!("name GitHub users, or pass --key or --new-key");
    }
    ctx.pull(true)?;
    let (files, mut list) = load_scope(ctx, &args.scope)?;
    let before = list.clone();
    for user in &args.users {
        let owner = github::owner(user)?;
        if owner.keys.is_empty() {
            bail!(
                "{user} has no ssh-rsa keys on GitHub. Ask them to run `gse keygen` and send you \
                 the public key it prints, then run `gse grant --key <age1pq1...> --name {user} --scope {}`",
                args.scope
            );
        }
        if !owner.unsupported.is_empty() {
            ui::info(format!(
                "{user}: recorded {} other GitHub key(s) as comments; {KEY_TYPES}",
                owner.unsupported.len()
            ));
        }
        list.upsert(owner);
    }
    if let Some(key) = &args.key {
        let name = checked_name(
            args.name
                .as_deref()
                .context("--key needs --name to label the key's owner")?,
        )?;
        let key = checked_key(key)?;
        let mut owner = list
            .owners
            .iter()
            .find(|o| o.kind == OwnerKind::Key && o.name == name)
            .cloned()
            .unwrap_or_else(|| Owner::new(OwnerKind::Key, name));
        owner.note = Some(format!("added {}", crate::util::today()));
        if !owner.keys.contains(&key) {
            owner.keys.push(key);
        }
        list.upsert(owner);
    }
    let mut secret = None;
    if let Some(name) = &args.new_key {
        checked_name(name)?;
        let id = age::pq::Identity::generate();
        let mut owner = Owner::new(OwnerKind::Key, name);
        owner.note = Some(format!("added {}", crate::util::today()));
        owner.keys.push(id.to_public().to_string());
        list.upsert(owner);
        secret = Some(id);
    }
    rewrite(ctx, &Scope::Shared(args.scope.clone()), &files, &list)?;
    for line in before.changes(&list) {
        ui::info(format!("scope {}: {line}", args.scope));
    }
    let old_rsa = before.rsa_owners();
    let new_rsa: Vec<String> = list
        .rsa_owners()
        .into_iter()
        .filter(|o| !old_rsa.contains(o))
        .collect();
    if !new_rsa.is_empty() {
        ui::warn(format!(
            "{}; {POST_QUANTUM_HINT}",
            rsa_note(&format!("scope {}'s files", args.scope), &new_rsa)
        ));
    }
    ui::info("staged; commit to publish the change");
    print_secret(secret, args.new_key.as_deref());
    Ok(())
}

fn print_secret(secret: Option<age::pq::Identity>, name: Option<&str>) {
    use age::secrecy::ExposeSecret;
    if let Some(id) = secret {
        ui::info(format!(
            "secret key for {} below; store it now (for example as the GSE_IDENTITY secret in CI). \
             gse keeps no copy.",
            name.unwrap_or_default()
        ));
        println!("{}", id.to_string().expose_secret());
    }
}

fn personal_handle() -> Result<String> {
    Ok(GlobalConfig::load()?
        .context("no gse identity on this machine; run `gse keygen` first")?
        .handle)
}

fn save_personal(list: &RecipientList, before: &RecipientList) -> Result<()> {
    write_file(
        &config::personal_recipients_path()?,
        render_personal(list).as_bytes(),
    )?;
    for line in before.changes(list) {
        ui::info(format!("personal: {line}"));
    }
    Ok(())
}

/// Re-encrypts your personal files here to the keys already on them plus
/// `local`, minus revoked keys. `regranted` keys lose their revocation.
fn rewrite_personal(ctx: &Ctx, local: &RecipientList, regranted: &[String]) -> Result<()> {
    let handle = &ctx
        .me
        .as_ref()
        .context("no gse identity on this machine; run `gse keygen` first")?
        .handle;
    let scope = Scope::User(handle.clone());
    let mut files = Vec::new();
    for file in walk_age(&ctx.repo.root, &scope.dir()) {
        let bytes = read_opt(&ctx.abs(&file)).with_context(|| format!("cannot read {file}"))?;
        let d = ctx
            .decrypt(&bytes)?
            .with_context(|| format!("your keys cannot open {file}"))?;
        files.push((file, d));
    }
    if files.is_empty() {
        return Ok(());
    }
    let lists: Vec<&RecipientList> = files.iter().map(|(_, d)| &d.list).collect();
    let mut on_files = RecipientList::union(&lists);
    for key in regranted {
        on_files.unrevoke(key);
    }
    let list = RecipientList::union(&[&on_files, local]);
    rewrite(ctx, &scope, &files, &list)?;
    ui::info("staged; commit to publish the change");
    Ok(())
}

/// `gse grant --scope user`: adds keys to your personal list and to your
/// personal files here.
pub fn grant_personal(ctx: Option<&Ctx>, args: GrantArgs) -> Result<()> {
    if !args.users.is_empty() {
        bail!(
            "`--scope user` takes --key or --new-key; `gse keygen --github <you>` adds your own GitHub keys"
        );
    }
    if args.key.is_none() && args.new_key.is_none() {
        bail!("pass --key or --new-key");
    }
    let handle = personal_handle()?;
    if let Some(ctx) = ctx {
        ctx.pull(true)?;
    }
    let mut local = personal_recipients(&handle)?;
    let before = local.clone();
    let mut added = Vec::new();
    if let Some(key) = &args.key {
        let name = checked_name(
            args.name
                .as_deref()
                .context("--key needs --name to label the key, such as the machine's name")?,
        )?;
        added.push((checked_key(key)?, name.to_string()));
    }
    let mut secret = None;
    if let Some(name) = &args.new_key {
        let id = age::pq::Identity::generate();
        added.push((id.to_public().to_string(), checked_name(name)?.to_string()));
        secret = Some(id);
    }
    for (key, name) in &added {
        local.unrevoke(key);
        local.add_key(OwnerKind::Key, name, key);
        if let Some(owner) = local
            .owners
            .iter_mut()
            .find(|o| o.kind == OwnerKind::Key && o.name == *name)
        {
            owner.note = Some(format!("added {}", crate::util::today()));
        }
    }
    save_personal(&local, &before)?;
    let rsa: Vec<String> = added
        .iter()
        .filter(|(key, _)| is_rsa(key))
        .map(|(_, name)| format!("@key:{name}"))
        .collect();
    if !rsa.is_empty() {
        ui::warn(rsa_note("your personal files", &rsa));
    }
    let regranted: Vec<String> = added.into_iter().map(|(k, _)| k).collect();
    match ctx {
        Some(ctx) => rewrite_personal(ctx, &local, &regranted)?,
        None => ui::info("updated your personal key list"),
    }
    ui::info(
        "your other repositories get the key at their next commit from this machine. \
         On your other machines, run `gse refresh --me` after pulling so their repositories get it too.",
    );
    print_secret(secret, args.new_key.as_deref());
    Ok(())
}

/// `gse revoke --scope user`: removes keys, by owner name or as a key, from
/// your personal list and your personal files here, and records them as
/// revoked so your other machines drop them too.
pub fn revoke_personal(ctx: Option<&Ctx>, name: &str) -> Result<()> {
    let handle = personal_handle()?;
    if let Some(ctx) = ctx {
        ctx.pull(true)?;
    }
    let mut local = personal_recipients(&handle)?;
    let before = local.clone();
    let on_files = ctx.map(Ctx::user_dir_list).unwrap_or_default();
    let view = RecipientList::union(&[&on_files, &local]);
    let as_key = normalize_key(name);
    let label = name.trim_start_matches('@');
    let mut matches: Vec<(String, String)> = view
        .owners
        .iter()
        .filter(|o| o.name == label || format!("{}:{}", o.kind.as_str(), o.name) == label)
        .flat_map(|o| o.keys.iter().map(move |k| (k.clone(), o.label())))
        .chain(
            view.owners
                .iter()
                .flat_map(|o| o.keys.iter().map(move |k| (k.clone(), o.label())))
                .filter(|(k, _)| *k == as_key),
        )
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    matches.retain(|(key, _)| seen.insert(key.clone()));
    if matches.is_empty() {
        bail!("no key named {name} on your personal list");
    }
    let own = identity::Identities::load()?.public_keys();
    if let Some((key, _)) = matches.iter().find(|(k, _)| own.contains(k)) {
        bail!(
            "{name} includes this machine's key {}; revoke it from another of your machines",
            short(key)
        );
    }
    for (key, label) in &matches {
        local.revoke_key(key, label);
    }
    if RecipientList::union(&[&on_files, &local]).is_empty() {
        bail!("refusing to leave your personal files with no keys");
    }
    save_personal(&local, &before)?;
    for (key, label) in &matches {
        if !before.key_set().contains(key) {
            ui::info(format!("personal: - {} {label}", short(key)));
        }
    }
    if let Some(ctx) = ctx {
        rewrite_personal(ctx, &local, &[])?;
    }
    ui::warn(format!(
        "{name} can still read every version already in git history: rotate the secrets in your personal files"
    ));
    ui::info("your other machines and repositories drop the key as they sync");
    Ok(())
}

pub fn revoke(ctx: &Ctx, scope: &str, name: &str) -> Result<()> {
    check_scope(scope)?;
    ctx.pull(true)?;
    let (files, mut list) = load_scope(ctx, scope)?;
    let before = list.clone();
    if list.remove(name) == 0 {
        bail!("no owner named {name} in scope {scope}");
    }
    let mine = ctx
        .me
        .as_ref()
        .map(|m| m.personal.key_set())
        .unwrap_or_default();
    if !mine.is_empty() && list.key_set().is_disjoint(&mine) {
        ui::warn(format!("this removes your own access to scope {scope}"));
    }
    rewrite(ctx, &Scope::Shared(scope.to_string()), &files, &list)?;
    for line in before.changes(&list) {
        ui::info(format!("scope {scope}: {line}"));
    }
    ui::warn(format!(
        "{name} can still read every version already in git history: rotate the secrets in scope {scope}"
    ));
    ui::info("staged; commit to publish the change");
    Ok(())
}

/// Re-fetches every `@github` owner in a scope's list. Returns true when the
/// list changed.
pub fn refresh_scope(ctx: &Ctx, scope: &str) -> Result<bool> {
    check_scope(scope)?;
    let (files, mut list) = load_scope(ctx, scope)?;
    let before = list.clone();
    let github: Vec<String> = list
        .owners
        .iter()
        .filter(|o| o.kind == OwnerKind::Github)
        .map(|o| o.name.clone())
        .collect();
    for user in github {
        let fresh = github::owner(&user)?;
        if fresh.keys.is_empty() {
            ui::warn(format!(
                "{user} has no usable keys on GitHub now; keeping the old ones"
            ));
            continue;
        }
        list.upsert(fresh);
    }
    let changes = before.changes(&list);
    if changes.is_empty() {
        ui::info(format!("scope {scope}: no key changes"));
        return Ok(false);
    }
    rewrite(ctx, &Scope::Shared(scope.to_string()), &files, &list)?;
    for line in &changes {
        ui::info(format!("scope {scope}: {line}"));
    }
    if changes.iter().any(|c| c.starts_with('-')) {
        ui::warn(format!(
            "removed keys can still read every version already in git history: rotate the secrets in scope {scope}"
        ));
    }
    Ok(true)
}

/// Updates `~/.config/gse/recipients.txt`: re-fetches your GitHub keys, and
/// in a repository adds the keys and revocations on your personal files
/// there, such as a key you granted on another machine.
pub fn refresh_me(ctx: Option<&Ctx>) -> Result<()> {
    let global =
        GlobalConfig::load()?.context("no gse identity on this machine; run `gse keygen`")?;
    let mut list = personal_recipients(&global.handle)?;
    let before = list.clone();
    if let Some(id) = identity::load_own()? {
        let key = id.to_public().to_string();
        if !list.key_set().contains(&key) {
            let mut owner = Owner::new(OwnerKind::Key, &global.handle);
            owner.keys.push(key);
            list.upsert(owner);
        }
    }
    match &global.github {
        Some(user) => {
            let fresh = github::owner(user)?;
            let label = fresh.label();
            let old: Vec<String> = list
                .owners
                .iter()
                .filter(|o| o.label() == label)
                .flat_map(|o| o.keys.clone())
                .collect();
            if fresh.keys.is_empty() {
                ui::warn(format!(
                    "{user} has no usable keys on GitHub now; keeping the old ones"
                ));
            } else {
                list.upsert(fresh.clone());
                for key in old.iter().filter(|k| !fresh.keys.contains(k)) {
                    list.revoke_key(key, &label);
                }
            }
        }
        None => ui::info(
            "no GitHub username in ~/.config/gse/config.toml; `gse keygen --github <user>` adds one",
        ),
    }
    if let Some(ctx) = ctx {
        let on_files = ctx.user_dir_list();
        let own = identity::Identities::load()?.public_keys();
        for r in on_files.revoked.iter().filter(|r| !own.contains(&r.key)) {
            list.revoke_key(&r.key, &r.label);
        }
        for owner in &on_files.owners {
            for key in &owner.keys {
                if !list.is_revoked(key) {
                    list.add_key(owner.kind, &owner.name, key);
                }
            }
        }
    }
    save_personal(&list, &before)?;
    if before == list {
        ui::info("personal: no key changes");
    }
    Ok(())
}

pub fn render_personal(list: &RecipientList) -> String {
    list.render(&[
        "Personal recipients: gse encrypts your files in .gse/users/<handle>/ to these keys.",
        "`gse keygen`, `gse refresh --me`, and `gse grant` and `revoke --scope user` write this file.",
    ])
}
