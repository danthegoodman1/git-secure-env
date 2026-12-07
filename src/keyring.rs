//! Scope keyrings: `.gse/<users/handle | shared/scope>/keyring.age`.
//!
//! A keyring is an age file encrypted to the scope's members. Inside are the
//! member list and every key the scope has used, oldest first:
//!
//! ```text
//! gse-keyring v1
//! key 3f9a0c71d2e4a5b6 <base64 secret>
//! key 9b8e7d6c5b4a3f21 <base64 secret>
//!
//! # @key:dan
//! age1pq1...
//! ```
//!
//! The last key encrypts new values. Older keys stay so every version in git
//! history, and every branch, still decrypts. Removing a member adds a key;
//! adding one only re-encrypts the keyring.

use crate::crypto::{self, Key};
use crate::identity::Identities;
use crate::recipients::RecipientList;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeSet;

const MAGIC: &str = "gse-keyring v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyring {
    pub list: RecipientList,
    /// Every key the scope has used, oldest first.
    pub keys: Vec<Key>,
}

impl Keyring {
    pub fn new(list: RecipientList) -> Keyring {
        Keyring {
            list,
            keys: vec![Key::generate()],
        }
    }

    /// The key that encrypts new values.
    pub fn current(&self) -> &Key {
        self.keys.last().expect("a keyring holds a key")
    }

    /// Adds a fresh key, which members removed since the last one never see.
    pub fn rotate(&mut self) {
        self.keys.push(Key::generate());
    }

    pub fn ids(&self) -> BTreeSet<String> {
        self.keys.iter().map(|k| k.id.clone()).collect()
    }

    /// The key named `id`, combining keys for a merged file's `a+b` id.
    pub fn resolve(&self, id: &str) -> Option<Key> {
        resolve_in(&self.keys, id)
    }

    /// Replaces the member list. Removing anyone rotates the key; returns
    /// true when it did.
    pub fn set_list(&mut self, list: RecipientList) -> bool {
        let removed = !self.list.key_set().is_subset(&list.key_set());
        self.list = list;
        if removed {
            self.rotate();
        }
        removed
    }

    pub fn render(&self) -> String {
        let mut out = format!("{MAGIC}\n");
        for key in &self.keys {
            out.push_str(&format!("key {} {}\n", key.id, key.secret_base64()));
        }
        out.push_str(&self.list.render(&[]));
        out
    }

    pub fn parse(text: &str) -> Result<Keyring> {
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC) {
            bail!("not a gse keyring");
        }
        let mut keys = Vec::new();
        let mut rest = String::new();
        for line in lines {
            if rest.is_empty()
                && let Some(entry) = line.strip_prefix("key ")
            {
                let (id, secret) = entry
                    .split_once(' ')
                    .ok_or_else(|| anyhow!("invalid keyring line {line:?}"))?;
                keys.push(Key::parse(id, secret)?);
                continue;
            }
            rest.push_str(line);
            rest.push('\n');
        }
        if keys.is_empty() {
            bail!("keyring holds no keys");
        }
        let list = RecipientList::parse(&rest).context("invalid keyring member list")?;
        Ok(Keyring { list, keys })
    }

    pub fn encrypt(&self) -> Result<Vec<u8>> {
        if self.list.is_empty() {
            bail!("a keyring needs at least one member");
        }
        crypto::age_encrypt(&self.list, self.render().as_bytes())
    }

    /// `Ok(None)` means no identity here is a member.
    pub fn decrypt(cipher: &[u8], ids: &Identities) -> Result<Option<Keyring>> {
        match crypto::age_decrypt(cipher, ids)? {
            Some(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| anyhow!("keyring is not text"))?;
                Keyring::parse(&text).map(Some)
            }
            None => Ok(None),
        }
    }

    /// Merges two versions of a keyring with members `list`.
    ///
    /// The result holds every key from all three versions. When one side
    /// rotated, its new key stays current; when both did, a fresh key does.
    /// A fresh key also replaces one that a member `list` drops could read.
    pub fn merge(
        base: Option<&Keyring>,
        ours: &Keyring,
        theirs: &Keyring,
        list: RecipientList,
    ) -> Keyring {
        let mut keys: Vec<Key> = Vec::new();
        for key in base
            .into_iter()
            .flat_map(|k| &k.keys)
            .chain(&ours.keys)
            .chain(&theirs.keys)
        {
            if !keys.iter().any(|k| k.id == key.id) {
                keys.push(key.clone());
            }
        }
        let (a, b) = (ours.current(), theirs.current());
        let o = base.map(|k| k.current().id.as_str());
        let chosen = if a.id == b.id || Some(b.id.as_str()) == o {
            Some(a)
        } else if Some(a.id.as_str()) == o {
            Some(b)
        } else {
            None
        };
        let members = list.key_set();
        let chosen = chosen.filter(|key| {
            base.into_iter()
                .chain([ours, theirs])
                .filter(|k| k.ids().contains(&key.id))
                .all(|k| k.list.key_set().is_subset(&members))
        });
        let current = chosen.cloned().unwrap_or_else(Key::generate);
        keys.retain(|k| k.id != current.id);
        keys.push(current);
        Keyring { list, keys }
    }
}

/// Looks up `id` in `keys`; an id joining several with `+` names their
/// combination.
pub fn resolve_in(keys: &[Key], id: &str) -> Option<Key> {
    let parts: Vec<&Key> = id
        .split('+')
        .map(|part| keys.iter().find(|k| k.id == part))
        .collect::<Option<_>>()?;
    Some(Key::combine(&parts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipients::OwnerKind;

    fn list(names: &[&str]) -> RecipientList {
        let mut l = RecipientList::default();
        for name in names {
            l.add_key(
                OwnerKind::Key,
                name,
                &age::pq::Identity::generate().to_public().to_string(),
            );
        }
        l
    }

    #[test]
    fn render_parse_round_trip() {
        let mut k = Keyring::new(list(&["dan", "ci"]));
        k.rotate();
        assert_eq!(Keyring::parse(&k.render()).unwrap(), k);
        assert!(Keyring::parse("gse-keyring v1\n").is_err());
    }

    #[test]
    fn encrypts_to_members() {
        let id = age::pq::Identity::generate();
        let mut l = RecipientList::default();
        l.add_key(OwnerKind::Key, "dan", &id.to_public().to_string());
        let k = Keyring::new(l);
        let cipher = k.encrypt().unwrap();
        let ids = Identities {
            native: vec![id],
            ..Default::default()
        };
        assert_eq!(Keyring::decrypt(&cipher, &ids).unwrap().unwrap(), k);
        assert!(
            Keyring::decrypt(&cipher, &Identities::default())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn removing_a_member_rotates() {
        let all = list(&["dan", "bob"]);
        let mut k = Keyring::new(all.clone());
        let first = k.current().clone();
        let mut more = all.clone();
        more.add_key(
            OwnerKind::Key,
            "carol",
            &age::pq::Identity::generate().to_public().to_string(),
        );
        assert!(!k.set_list(more.clone()));
        assert_eq!(k.current(), &first);
        let mut fewer = more;
        fewer.remove("bob");
        assert!(k.set_list(fewer));
        assert_ne!(k.current(), &first);
        assert!(k.resolve(&first.id).is_some());
    }

    #[test]
    fn resolves_combined_ids() {
        let mut k = Keyring::new(list(&["dan"]));
        k.rotate();
        let id = format!("{}+{}", k.keys[1].id, k.keys[0].id);
        let combined = k.resolve(&id).unwrap();
        assert_eq!(combined, Key::combine(&[&k.keys[0], &k.keys[1]]));
        assert!(k.resolve("0000000000000000").is_none());
    }

    #[test]
    fn merge_keeps_the_side_that_rotated() {
        let members = list(&["dan", "bob"]);
        let base = Keyring::new(members.clone());
        let mut ours = base.clone();
        let mut fewer = members.clone();
        fewer.remove("bob");
        ours.set_list(fewer.clone());
        let theirs = base.clone();
        let merged = Keyring::merge(Some(&base), &ours, &theirs, fewer.clone());
        assert_eq!(merged.current(), ours.current());
        assert_eq!(merged.ids(), ours.ids());

        // Both sides rotated: neither side's key is safe, so a fresh one wins.
        let mut theirs = base.clone();
        theirs.rotate();
        let merged = Keyring::merge(Some(&base), &ours, &theirs, fewer.clone());
        assert!(!ours.ids().contains(&merged.current().id));
        assert!(!theirs.ids().contains(&merged.current().id));
        assert!(merged.ids().is_superset(&ours.ids()) && merged.ids().is_superset(&theirs.ids()));

        // Neither rotated, but the merged list drops bob, who holds the key.
        let merged = Keyring::merge(Some(&base), &base, &base.clone(), fewer);
        assert_ne!(merged.current(), base.current());
    }
}
