//! Three-way merges, the git merge driver, and the diff text conversion.

use crate::crypto::Key;
use crate::envfile::{self, Opened};
use crate::git::Repo;
use crate::identity::Identities;
use crate::keyring::{self, Keyring};
use crate::recipients::RecipientList;
use crate::sync::{Ctx, Entry, KEYRING, Scope, mirror_text};
use crate::ui;
use crate::util::read_opt;
use anyhow::{Context, Result, anyhow};
use std::io::Write;
use std::path::Path;

/// Merges line by line. `Err` holds the result with conflict markers labeled
/// `ours_label` and `theirs_label`.
pub fn merge3(
    ancestor: &[u8],
    ours: &[u8],
    theirs: &[u8],
    ours_label: &str,
    theirs_label: &str,
) -> Result<Vec<u8>, Vec<u8>> {
    diffy::merge_bytes(ancestor, ours, theirs)
        .map_err(|conflicted| relabel(&conflicted, ours_label, theirs_label))
}

fn relabel(bytes: &[u8], ours: &str, theirs: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        if trimmed.starts_with(b"<<<<<<<") && trimmed.iter().skip(7).all(|&b| b != b'<') {
            out.extend_from_slice(format!("<<<<<<< {ours}").as_bytes());
        } else if trimmed.starts_with(b">>>>>>>") && trimmed.iter().skip(7).all(|&b| b != b'>') {
            out.extend_from_slice(format!(">>>>>>> {theirs}").as_bytes());
        } else {
            out.extend_from_slice(trimmed);
        }
        if line.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out
}

/// `gse merge-driver %O %A %B %P`: git calls it when both sides changed the
/// same keyring, `recipients.txt`, or encrypted env file. Exit 0 leaves the
/// merged result in `%A`; exit 1 marks a conflict.
pub fn driver(base: &Path, ours: &Path, theirs: &Path, path: &str) -> Result<i32> {
    let repo = Repo::discover()?.context("not inside a git repository")?;
    let Some(ctx) = Ctx::open(repo)? else {
        ui::error(format!(
            "cannot merge {path}: this repository has no .gse/config.toml"
        ));
        return Ok(1);
    };
    let o = std::fs::read(base).unwrap_or_default();
    let a = std::fs::read(ours).context("cannot read our side")?;
    let b = std::fs::read(theirs).context("cannot read their side")?;
    if let Some((dir, file)) = path.rsplit_once('/')
        && let Some(scope) = dir.strip_prefix(".gse/").and_then(Scope::from_label)
    {
        if file == KEYRING {
            return merge_keyring(&ctx, &scope, &o, &a, &b, ours, path);
        }
        if file == "recipients.txt" {
            return merge_mirror(&ctx, &scope, &o, &a, &b, ours, path);
        }
    }
    match Ctx::entry_for_cipher(path) {
        Some(entry) => merge_env(&ctx, &entry, &o, &a, &b, ours),
        None => {
            ui::error(format!(
                "cannot merge {path}: it is outside .gse/users and .gse/shared"
            ));
            Ok(1)
        }
    }
}

fn who_can_merge(scope: &Scope) -> String {
    match scope {
        Scope::User(h) => format!("{h}, its owner,"),
        Scope::Shared(s) => format!("a member of {s}"),
    }
}

fn cannot_open(path: &str, scope: &Scope, what: &str) -> i32 {
    ui::error(format!(
        "cannot merge {path}: your keys cannot open {what}. Ask {} to merge it, \
         or keep one side with `git checkout --ours` or `--theirs` and `git add`.",
        who_can_merge(scope)
    ));
    1
}

/// The member list of a merged keyring.
fn merged_list(
    ctx: &Ctx,
    scope: &Scope,
    o: Option<&RecipientList>,
    a: &RecipientList,
    b: &RecipientList,
) -> RecipientList {
    match scope {
        Scope::User(handle) => match &ctx.me {
            Some(me) if me.handle == *handle => RecipientList::union(&[a, b, &me.personal]),
            _ => RecipientList::union(&[a, b]),
        },
        Scope::Shared(_) => RecipientList::merge3(&o.cloned().unwrap_or_default(), a, b),
    }
}

/// Merges two versions of a scope's `recipients.txt` the way its keyring
/// merges, so the mirror matches the merged keyring.
fn merge_mirror(
    ctx: &Ctx,
    scope: &Scope,
    o: &[u8],
    a: &[u8],
    b: &[u8],
    ours: &Path,
    path: &str,
) -> Result<i32> {
    let parse = |bytes: &[u8]| RecipientList::parse(&String::from_utf8_lossy(bytes));
    let (Ok(la), Ok(lb)) = (parse(a), parse(b)) else {
        ui::error(format!(
            "cannot merge {path}: a side is not a recipients file"
        ));
        return Ok(1);
    };
    let lo = parse(o).ok();
    let list = merged_list(ctx, scope, lo.as_ref(), &la, &lb);
    std::fs::write(ours, mirror_text(scope, &list))?;
    Ok(0)
}

/// Merges two versions of a scope's keyring: their member lists, and every
/// key either side holds.
fn merge_keyring(
    ctx: &Ctx,
    scope: &Scope,
    o: &[u8],
    a: &[u8],
    b: &[u8],
    ours: &Path,
    path: &str,
) -> Result<i32> {
    let (Some(ka), Some(kb)) = (
        Keyring::decrypt(a, &ctx.ids)?,
        Keyring::decrypt(b, &ctx.ids)?,
    ) else {
        return Ok(cannot_open(path, scope, "both sides"));
    };
    // Without the base, a member one side removed looks like one the other
    // side added, and the merge would restore them.
    let ko = if o.is_empty() {
        None
    } else {
        match Keyring::decrypt(o, &ctx.ids)? {
            Some(k) => Some(k),
            None => {
                return Ok(cannot_open(
                    path,
                    scope,
                    "the version both sides started from",
                ));
            }
        }
    };
    let list = merged_list(ctx, scope, ko.as_ref().map(|k| &k.list), &ka.list, &kb.list);
    if list.is_empty() {
        ui::error(format!("cannot merge {path}: the merge leaves no members"));
        return Ok(1);
    }
    let merged = Keyring::merge(ko.as_ref(), &ka, &kb, list);
    std::fs::write(ours, merged.encrypt()?)?;
    Ok(0)
}

/// The key a merge of files under `a` and `b` encrypts with: their shared
/// key, or the combination of both, which only those who hold each can read.
fn merge_key(ctx: &Ctx, scope: &Scope, a: &str, b: &str) -> Result<Key> {
    let joined = format!("{a}+{b}");
    let mut parts: Vec<&str> = joined.split('+').collect();
    parts.sort_unstable();
    parts.dedup();
    let id = parts.join("+");
    let mut keys = ctx.keyring(scope)?.map(|k| k.keys).unwrap_or_default();
    if keyring::resolve_in(&keys, &id).is_none() {
        keys.extend(ctx.history_keys(scope));
    }
    keyring::resolve_in(&keys, &id).ok_or_else(|| anyhow!("cannot find key {id}"))
}

/// Merges two versions of an encrypted env file line by line.
fn merge_env(ctx: &Ctx, entry: &Entry, o: &[u8], a: &[u8], b: &[u8], ours: &Path) -> Result<i32> {
    let (Some(da), Some(db)) = (ctx.decrypt_any(entry, a)?, ctx.decrypt_any(entry, b)?) else {
        return Ok(cannot_open(&entry.cipher, &entry.scope, "both sides"));
    };
    let o_content = if o.is_empty() {
        Vec::new()
    } else {
        ctx.decrypt_any(entry, o)
            .ok()
            .flatten()
            .map(|d| d.content)
            .unwrap_or_default()
    };
    match merge3(&o_content, &da.content, &db.content, "ours", "theirs") {
        Ok(merged) => {
            let key = merge_key(ctx, &entry.scope, &da.key, &db.key)?;
            let reuse: Vec<&Opened> = vec![&da, &db];
            let file = envfile::seal(&merged, &entry.scope.label(), &entry.plain, &key, &reuse);
            std::fs::write(ours, file.render())?;
            Ok(0)
        }
        Err(conflicted) => {
            let plain_path = ctx.abs(&entry.plain);
            if let Some(current) = read_opt(&plain_path)
                && current != da.content
                && current != db.content
            {
                let saved = ctx.state.backup(&entry.plain, &current)?;
                ui::warn(format!(
                    "saved your unsynced {} to {}",
                    entry.plain,
                    saved.display()
                ));
            }
            ctx.write_plain(entry, &conflicted)?;
            // Git writes %A, unchanged, to the working tree; the next sync
            // treats the resolved plaintext as a local edit on top of it.
            ctx.state.set_base(&entry.cipher, a)?;
            ctx.state.set_conflict(&entry.plain, true)?;
            ui::error(format!(
                "conflict in {}: resolve the markers, run `gse sync`, then `git commit` \
                 or `git rebase --continue`",
                entry.plain
            ));
            Ok(1)
        }
    }
}

/// `gse textconv <file>`: decrypted text for `git diff` and `git log -p`. A
/// keyring shows its members and key ids, never its keys.
pub fn textconv(file: &Path) -> Result<()> {
    let bytes = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    let mut out = std::io::stdout().lock();
    if bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
        let ids = Identities::load()?;
        match Keyring::decrypt(&bytes, &ids) {
            Ok(Some(kr)) => {
                let ids: Vec<&str> = kr.keys.iter().map(|k| k.id.as_str()).collect();
                writeln!(out, "# gse keyring; current key last: {}", ids.join(", "))?;
                out.write_all(kr.list.render(&[]).as_bytes())?;
            }
            _ => writeln!(out, "<encrypted keyring; not a member>")?,
        }
        return Ok(());
    }
    let opened = (|| -> Result<Option<Opened>> {
        let header = envfile::EnvFile::parse(&bytes)?;
        let scope = Scope::from_label(&header.scope).context("unknown scope")?;
        let entry = Entry::new(&header.path, scope);
        let repo = Repo::discover()?.context("not inside a git repository")?;
        let ctx = Ctx::open(repo)?.context("no .gse/config.toml")?;
        ctx.decrypt_any(&entry, &bytes)
    })();
    match opened {
        Ok(Some(d)) => out.write_all(&d.content)?,
        _ => writeln!(out, "<encrypted; not a recipient>")?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_merge_of_different_lines() {
        let base = b"A=1\nB=1\nC=1\n";
        let ours = b"A=2\nB=1\nC=1\n";
        let theirs = b"A=1\nB=1\nC=2\n";
        assert_eq!(
            merge3(base, ours, theirs, "local", "incoming").unwrap(),
            b"A=2\nB=1\nC=2\n"
        );
    }

    #[test]
    fn conflict_markers_carry_labels() {
        let out = merge3(b"A=1\n", b"A=2\n", b"A=3\n", "local", "incoming").unwrap_err();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("<<<<<<< local\n"), "{text}");
        assert!(text.contains(">>>>>>> incoming\n"), "{text}");
        assert!(crate::util::has_conflict_markers(text.as_bytes()));
    }
}
