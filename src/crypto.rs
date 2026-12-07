//! Encryption primitives: age for keyrings, and XChaCha20-Poly1305 under a
//! scope key for each line of an env file.

use crate::identity::Identities;
use crate::recipients::RecipientList;
use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age_core::format::{FileKey, Stanza};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{BufRead, Read, Write};

/// A recipient that drops age's labels, so post-quantum and RSA keys can
/// share a keyring.
///
/// age refuses that mix by default, because the file is then only as strong
/// as RSA. gse allows it so a scope can hold teammates' GitHub RSA keys beside
/// post-quantum gse keys, and `gse status`, `gse doctor`, and `gse grant`
/// name the owners of RSA keys.
struct Unlabeled<'a>(&'a dyn age::Recipient);

impl age::Recipient for Unlabeled<'_> {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let (stanzas, _labels) = self.0.wrap_file_key(file_key)?;
        Ok((stanzas, HashSet::new()))
    }
}

/// Encrypts `data` with age to every key in `list`, ASCII-armored.
pub fn age_encrypt(list: &RecipientList, data: &[u8]) -> Result<Vec<u8>> {
    let recipients = list.recipients()?;
    if recipients.is_empty() {
        bail!("no recipients to encrypt to");
    }
    let unlabeled: Vec<Unlabeled> = recipients.iter().map(|r| Unlabeled(r.as_ref())).collect();
    let encryptor =
        age::Encryptor::with_recipients(unlabeled.iter().map(|r| r as &dyn age::Recipient))
            .context("cannot encrypt to these recipients")?;
    let mut out = Vec::new();
    let armor = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)?;
    let mut writer = encryptor.wrap_output(armor)?;
    writer.write_all(data)?;
    writer.finish()?.finish()?;
    Ok(out)
}

/// Decrypts an age file with any identity that matches. `Ok(None)` means no
/// identity on this machine is a recipient.
///
/// Keys that need no passphrase go first; `~/.ssh` keys load only when they
/// are needed and their tag matches one of the file's stanzas.
pub fn age_decrypt(cipher: &[u8], ids: &Identities) -> Result<Option<Vec<u8>>> {
    let mut first: Vec<&dyn age::Identity> = Vec::new();
    for id in &ids.native {
        first.push(id);
    }
    for id in &ids.ssh_inline {
        first.push(id);
    }
    if let Some(d) = try_decrypt(cipher, first)? {
        return Ok(Some(d));
    }
    let tags = ssh_stanza_tags(cipher);
    let mut ssh: Vec<&dyn age::Identity> = Vec::new();
    for key in &ids.ssh {
        if tags.contains(&key.tag)
            && let Some(id) = key.get()
        {
            ssh.push(id);
        }
    }
    try_decrypt(cipher, ssh)
}

fn try_decrypt(cipher: &[u8], identities: Vec<&dyn age::Identity>) -> Result<Option<Vec<u8>>> {
    if identities.is_empty() {
        return Ok(None);
    }
    let decryptor =
        age::Decryptor::new_buffered(ArmoredReader::new(cipher)).context("not an age file")?;
    match decryptor.decrypt(identities.into_iter()) {
        Ok(mut reader) => {
            let mut buf = Vec::new();
            reader
                .read_to_end(&mut buf)
                .context("ciphertext is corrupt")?;
            Ok(Some(buf))
        }
        Err(age::DecryptError::NoMatchingKeys) => Ok(None),
        Err(e) => Err(e).context("cannot decrypt"),
    }
}

/// The tag of each `ssh-rsa` stanza in an age header, read without
/// decrypting, so gse loads only SSH keys that can open the file.
pub fn ssh_stanza_tags(cipher: &[u8]) -> Vec<[u8; 4]> {
    let mut reader = std::io::BufReader::new(ArmoredReader::new(cipher));
    let mut out = Vec::new();
    let mut line = Vec::new();
    for _ in 0..10_000 {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&line);
        if text.starts_with("---") {
            break;
        }
        if let Some(rest) = text.strip_prefix("-> ") {
            let mut fields = rest.split_whitespace();
            if let (Some("ssh-rsa"), Some(tag)) = (fields.next(), fields.next())
                && let Ok(bytes) = STANDARD_NO_PAD.decode(tag)
                && let Ok(tag) = <[u8; 4]>::try_from(bytes.as_slice())
            {
                out.push(tag);
            }
        }
    }
    out
}

const NONCE_LEN: usize = 24;
/// Sealed values are padded to a multiple of this, so ciphertexts show a
/// value's length only roughly.
const PAD_BLOCK: usize = 16;

/// A scope key: 32 random bytes, named by an id derived from them.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub id: String,
    secret: [u8; 32],
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({})", self.id)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Key {
    pub fn generate() -> Key {
        Key::from_secret(<[u8; 32]>::generate())
    }

    fn from_secret(secret: [u8; 32]) -> Key {
        let digest = Sha256::new()
            .chain_update(b"gse-key-id-v1\0")
            .chain_update(secret)
            .finalize();
        Key {
            id: hex(&digest[..8]),
            secret,
        }
    }

    pub fn secret_base64(&self) -> String {
        STANDARD_NO_PAD.encode(self.secret)
    }

    /// Parses a key from its base64 secret and checks it against `id`.
    pub fn parse(id: &str, secret: &str) -> Result<Key> {
        let bytes = STANDARD_NO_PAD
            .decode(secret)
            .map_err(|_| anyhow!("key {id} is not valid base64"))?;
        let secret = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| anyhow!("key {id} is not 32 bytes"))?;
        let key = Key::from_secret(secret);
        if key.id != id {
            bail!("key {id} does not match its id");
        }
        Ok(key)
    }

    /// The key for content merged from versions under different keys,
    /// derived from all of them, so reading it takes every one. Its id joins
    /// theirs with `+`.
    pub fn combine(keys: &[&Key]) -> Key {
        let mut keys: Vec<&Key> = keys.to_vec();
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        keys.dedup_by(|a, b| a.id == b.id);
        if let [one] = keys.as_slice() {
            return (*one).clone();
        }
        let mut hash = Sha256::new().chain_update(b"gse-combined-key-v1\0");
        for key in &keys {
            hash.update(key.secret);
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&hash.finalize());
        Key {
            id: keys
                .iter()
                .map(|k| k.id.as_str())
                .collect::<Vec<_>>()
                .join("+"),
            secret,
        }
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.secret).expect("a 32-byte key")
    }

    /// Encrypts `plain`, authenticating `aad`, as base64 of nonce and
    /// ciphertext.
    pub fn seal(&self, aad: &[u8], plain: &[u8]) -> String {
        let nonce = XNonce::generate();
        let msg = pad(plain);
        let sealed = self
            .cipher()
            .encrypt(&nonce, Payload { msg: &msg, aad })
            .expect("XChaCha20-Poly1305 encrypts any short message");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);
        STANDARD_NO_PAD.encode(out)
    }

    /// Decrypts what `seal` produced with the same `aad`.
    pub fn open(&self, aad: &[u8], sealed: &str) -> Result<Vec<u8>> {
        let bytes = STANDARD_NO_PAD
            .decode(sealed)
            .map_err(|_| anyhow!("not valid base64"))?;
        if bytes.len() < NONCE_LEN {
            bail!("too short");
        }
        let (nonce, msg) = bytes.split_at(NONCE_LEN);
        let nonce = XNonce::try_from(nonce).map_err(|_| anyhow!("bad nonce"))?;
        let padded = self
            .cipher()
            .decrypt(&nonce, Payload { msg, aad })
            .map_err(|_| anyhow!("authentication failed"))?;
        unpad(padded)
    }
}

/// ISO/IEC 7816-4 padding: a 0x80 byte, then zeros to the block size.
fn pad(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.push(0x80);
    while !out.len().is_multiple_of(PAD_BLOCK) {
        out.push(0);
    }
    out
}

fn unpad(mut data: Vec<u8>) -> Result<Vec<u8>> {
    while data.last() == Some(&0) {
        data.pop();
    }
    if data.pop() != Some(0x80) {
        bail!("bad padding");
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipients::OwnerKind;

    #[test]
    fn age_round_trip_with_post_quantum_and_rsa_keys() {
        let id = age::pq::Identity::generate();
        let mut list = RecipientList::default();
        list.add_key(OwnerKind::Key, "dan", &id.to_public().to_string());
        list.add_key(
            OwnerKind::Github,
            "alice",
            crate::recipients::tests::RSA_KEY,
        );
        let cipher = age_encrypt(&list, b"data").unwrap();
        assert!(cipher.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
        assert_eq!(ssh_stanza_tags(&cipher).len(), 1);
        let ids = Identities {
            native: vec![id],
            ..Default::default()
        };
        assert_eq!(age_decrypt(&cipher, &ids).unwrap().unwrap(), b"data");
        let other = Identities {
            native: vec![age::pq::Identity::generate()],
            ..Default::default()
        };
        assert!(age_decrypt(&cipher, &other).unwrap().is_none());
    }

    #[test]
    fn seal_binds_the_associated_data() {
        let key = Key::generate();
        let sealed = key.seal(b"A", b"secret");
        assert_eq!(key.open(b"A", &sealed).unwrap(), b"secret");
        assert!(key.open(b"B", &sealed).is_err());
        assert!(Key::generate().open(b"A", &sealed).is_err());
        assert_ne!(key.seal(b"A", b"secret"), sealed);
    }

    #[test]
    fn padding_hides_exact_lengths() {
        let key = Key::generate();
        let short = key.seal(b"", b"a");
        let longer = key.seal(b"", b"abcdefghijklmno");
        assert_eq!(short.len(), longer.len());
        assert_eq!(key.open(b"", &key.seal(b"", b"")).unwrap(), b"");
        assert_eq!(pad(&[0; 16]).len(), 32);
        assert_eq!(unpad(pad(b"x\0")).unwrap(), b"x\0");
    }

    #[test]
    fn keys_parse_and_combine() {
        let (a, b) = (Key::generate(), Key::generate());
        assert_eq!(Key::parse(&a.id, &a.secret_base64()).unwrap(), a);
        assert!(Key::parse(&b.id, &a.secret_base64()).is_err());
        let ab = Key::combine(&[&a, &b]);
        assert_eq!(ab, Key::combine(&[&b, &a]));
        assert!(ab.id.contains('+'));
        assert_ne!(ab.secret, a.secret);
        assert_eq!(Key::combine(&[&a, &a]), a);
    }
}
