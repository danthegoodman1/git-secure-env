//! Encrypted env files: JSON Lines with each line of the plaintext sealed
//! under the scope key.
//!
//! ```text
//! {"gse":1,"scope":"shared/team","path":".env","key":"3f9a0c71d2e4a5b6"}
//! ["#","8Jx2…"]
//! ["API_URL","q0Vb…"]
//! []
//! ["DATABASE_URL","Zk1m…"]
//! ```
//!
//! The first line names the file and the key. Each following line holds one
//! item of the plaintext: `[]` for an empty line, `["<whitespace>"]` for a
//! whitespace-only line, and `[name, sealed]` for the rest, where `name` is
//! the variable an assignment sets or `#` for a comment. `sealed` encrypts the
//! item's exact text, including `export`, quotes, inline comments, and the
//! lines a quoted value continues onto. Decrypting joins the items with `\n`.
//!
//! Each sealed text authenticates the scope, the file's path, and the name, so
//! a value moved to another variable or file fails to decrypt. Unchanged items
//! keep their ciphertext across edits, so diffs show which variables changed.

use crate::crypto::Key;
use crate::dotenv::{self, Item};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

pub const COMMENT: &str = "#";

#[derive(Serialize, Deserialize)]
struct Header {
    gse: u32,
    scope: String,
    path: String,
    key: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    newline: bool,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// An empty or whitespace-only line, stored as is.
    Blank(String),
    Sealed {
        name: String,
        value: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvFile {
    /// The scope's label, such as `shared/team` or `users/dan`.
    pub scope: String,
    /// The plaintext file's repository-relative path.
    pub path: String,
    /// The key id, which may combine several ids with `+`.
    pub key: String,
    /// Whether the plaintext ends with a newline.
    pub newline: bool,
    pub lines: Vec<Line>,
}

impl EnvFile {
    pub fn parse(bytes: &[u8]) -> Result<EnvFile> {
        let text = std::str::from_utf8(bytes).map_err(|_| anyhow!("not UTF-8"))?;
        let mut lines = text.lines();
        let header: Header =
            serde_json::from_str(lines.next().unwrap_or_default()).context("not a gse env file")?;
        if header.gse != 1 {
            bail!("gse env file version {} is newer than this gse", header.gse);
        }
        let mut out = EnvFile {
            scope: header.scope,
            path: header.path,
            key: header.key,
            newline: header.newline,
            lines: Vec::new(),
        };
        for (i, line) in lines.enumerate() {
            let fields: Vec<String> = serde_json::from_str(line)
                .with_context(|| format!("line {}: not a JSON array of strings", i + 2))?;
            out.lines.push(match <[String; 2]>::try_from(fields) {
                Ok([name, value]) => Line::Sealed { name, value },
                Err(fields) => match fields.as_slice() {
                    [] => Line::Blank(String::new()),
                    [ws] if ws.trim().is_empty() => Line::Blank(ws.clone()),
                    _ => bail!("line {}: unexpected fields", i + 2),
                },
            });
        }
        Ok(out)
    }

    pub fn render(&self) -> Vec<u8> {
        let header = Header {
            gse: 1,
            scope: self.scope.clone(),
            path: self.path.clone(),
            key: self.key.clone(),
            newline: self.newline,
        };
        let mut out = serde_json::to_string(&header).expect("a header serializes");
        out.push('\n');
        for line in &self.lines {
            let fields: Vec<&str> = match line {
                Line::Blank(ws) if ws.is_empty() => Vec::new(),
                Line::Blank(ws) => vec![ws],
                Line::Sealed { name, value } => vec![name, value],
            };
            out.push_str(&serde_json::to_string(&fields).expect("strings serialize"));
            out.push('\n');
        }
        out.into_bytes()
    }
}

/// A decrypted env file: its plaintext, and each sealed item's name,
/// plaintext, and ciphertext, so re-encrypting can keep unchanged items.
pub struct Opened {
    pub key: String,
    pub content: Vec<u8>,
    sealed: Vec<(String, Vec<u8>, String)>,
}

fn aad(scope: &str, path: &str, name: &str) -> Vec<u8> {
    format!("gse-env v1\0{scope}\0{path}\0{name}").into_bytes()
}

/// Decrypts `file`, which must belong at `scope` and `path`.
pub fn open(file: &EnvFile, scope: &str, path: &str, key: &Key) -> Result<Opened> {
    if file.scope != scope || file.path != path {
        bail!(
            "it holds the values of {}/{}, so someone moved it there",
            file.scope,
            file.path
        );
    }
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut sealed = Vec::new();
    for line in &file.lines {
        match line {
            Line::Blank(ws) => items.push(ws.clone().into_bytes()),
            Line::Sealed { name, value } => {
                let plain = key.open(&aad(scope, path, name), value).map_err(|e| {
                    anyhow!("{name}: {e}; its value was changed or moved outside gse")
                })?;
                items.push(plain.clone());
                sealed.push((name.clone(), plain, value.clone()));
            }
        }
    }
    let mut content = items.join(&b'\n');
    if file.newline && !items.is_empty() {
        content.push(b'\n');
    }
    Ok(Opened {
        key: file.key.clone(),
        content,
        sealed,
    })
}

/// Encrypts `content` under `key`. Items whose name and text match one in
/// `reuse` under the same key keep that ciphertext.
pub fn seal(content: &[u8], scope: &str, path: &str, key: &Key, reuse: &[&Opened]) -> EnvFile {
    let mut pool: HashMap<(String, Vec<u8>), VecDeque<&str>> = HashMap::new();
    for opened in reuse.iter().filter(|o| o.key == key.id) {
        for (name, plain, value) in &opened.sealed {
            pool.entry((name.clone(), plain.clone()))
                .or_default()
                .push_back(value.as_str());
        }
    }
    let raw: Vec<&[u8]> = if content.is_empty() {
        Vec::new()
    } else {
        let mut raw: Vec<&[u8]> = content.split(|&b| b == b'\n').collect();
        if content.ends_with(b"\n") {
            raw.pop();
        }
        raw
    };
    let text: Vec<String> = raw
        .iter()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    let text: Vec<&str> = text.iter().map(String::as_str).collect();
    let mut lines = Vec::new();
    let mut at = 0;
    for scanned in dotenv::scan(&text) {
        let item = raw[at..at + scanned.lines].join(&b'\n');
        at += scanned.lines;
        let name = match scanned.item {
            // A byte-order mark scans as blank but is not whitespace.
            Item::Blank if item.trim_ascii().is_empty() => {
                lines.push(Line::Blank(
                    String::from_utf8(item).expect("ASCII whitespace is UTF-8"),
                ));
                continue;
            }
            Item::Blank | Item::Comment => COMMENT.to_string(),
            Item::Var(var) => var.key,
        };
        let value = match pool
            .get_mut(&(name.clone(), item.clone()))
            .and_then(VecDeque::pop_front)
        {
            Some(value) => value.to_string(),
            None => key.seal(&aad(scope, path, &name), &item),
        };
        lines.push(Line::Sealed { name, value });
    }
    EnvFile {
        scope: scope.to_string(),
        path: path.to_string(),
        key: key.id.clone(),
        newline: content.is_empty() || content.ends_with(b"\n"),
        lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = "shared/team";
    const PATH: &str = ".env";

    fn round_trip(content: &[u8]) {
        let key = Key::generate();
        let file = seal(content, SCOPE, PATH, &key, &[]);
        let parsed = EnvFile::parse(&file.render()).unwrap();
        assert_eq!(parsed, file);
        let opened = open(&parsed, SCOPE, PATH, &key).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&opened.content),
            String::from_utf8_lossy(content)
        );
        assert_eq!(opened.content, content);
    }

    #[test]
    fn round_trips_exact_bytes() {
        for content in [
            "",
            "\n",
            "\n\n",
            "A=1",
            "A=1\n",
            "A=1\n\n",
            "# comment\nexport A=\"x\" # note\nB='lit'\n",
            "F=\"multi\nline\"\nG=1\n",
            "F=\"unterminated\nstill going",
            "\u{feff}A=1\r\nB=2\r\n\r\n  \t\n",
            "A=1\nA=1\n# dup\n# dup\n",
            " bad key=1\n=x\n",
            "\u{feff}\nA=1\n\u{3000}\n",
        ] {
            round_trip(content.as_bytes());
        }
        round_trip(b"A=\xff\xfe\n# \x80\n");
    }

    #[test]
    fn names_show_and_values_hide() {
        let key = Key::generate();
        let file = seal(
            b"# the-db\nexport DATABASE_URL=postgres://secret\n\n  \n",
            SCOPE,
            PATH,
            &key,
            &[],
        );
        let text = String::from_utf8(file.render()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].contains("\"scope\":\"shared/team\"") && lines[0].contains(&key.id));
        assert!(lines[1].starts_with("[\"#\",\""));
        assert!(lines[2].starts_with("[\"DATABASE_URL\",\""));
        assert_eq!(lines[3], "[]");
        assert_eq!(lines[4], "[\"  \"]");
        // Base64 holds no `:` or `-`.
        assert!(!text.contains("://") && !text.contains("the-db"));
    }

    #[test]
    fn unchanged_items_keep_their_ciphertext() {
        let key = Key::generate();
        let old = seal(b"A=1\nB=2\n# c\nC=3\n", SCOPE, PATH, &key, &[]);
        let opened = open(&old, SCOPE, PATH, &key).unwrap();
        let new = seal(
            b"A=1\nB=changed\n# c\nC=3\nD=4\n",
            SCOPE,
            PATH,
            &key,
            &[&opened],
        );
        assert_eq!(new.lines[0], old.lines[0]);
        assert_ne!(new.lines[1], old.lines[1]);
        assert_eq!(new.lines[2..4], old.lines[2..4]);
        let again = seal(b"A=1\nB=2\n# c\nC=3\n", SCOPE, PATH, &key, &[&opened]);
        assert_eq!(again, old);

        let other = Key::generate();
        let rotated = seal(b"A=1\nB=2\n# c\nC=3\n", SCOPE, PATH, &other, &[&opened]);
        assert_ne!(rotated.lines[0], old.lines[0]);
    }

    #[test]
    fn moved_values_fail_to_decrypt() {
        let key = Key::generate();
        let mut file = seal(b"SECRET=1\nPUBLIC=2\n", SCOPE, PATH, &key, &[]);
        let Line::Sealed { value: secret, .. } = file.lines[0].clone() else {
            panic!()
        };
        file.lines[1] = Line::Sealed {
            name: "PUBLIC".into(),
            value: secret,
        };
        let err = open(&file, SCOPE, PATH, &key).err().unwrap().to_string();
        assert!(err.contains("PUBLIC"), "{err}");

        let file = seal(b"SECRET=1\n", SCOPE, PATH, &key, &[]);
        assert!(open(&file, SCOPE, ".env.prod", &key).is_err());
        assert!(open(&file, "shared/ci", PATH, &key).is_err());
        let mut relabeled = file.clone();
        relabeled.path = ".env.prod".into();
        assert!(open(&relabeled, SCOPE, ".env.prod", &key).is_err());
    }
}
