//! Stored state under its sandbox's own keys (issue 602). Each stored frame of a delta's blob is sealed with
//! AES-256-GCM under the key of the epoch that uploaded it. The nonce is derived from the upload number, the frame's
//! index and the delta's digest, so two different frames never share one under a key. The associated data binds the frame to its object:
//! the store prefix (which names the team), the sandbox, the upload number, the frame's index and the delta's digest.
//! So a frame moved to another sandbox, another upload number or position, or under another delta fails its tag.
//! A delete erases the keys in the controller, which leaves every stored copy unreadable.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest as _, Sha256};

/// The bytes the tag adds to each sealed frame.
pub const TAG: usize = 16;

/// The algorithm name a sealed delta records.
pub const ALG: &str = "aes-256-gcm";

/// One key of a sandbox: its id and the cipher.
pub struct Key {
    pub kid: String,
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({})", self.kid) // never the key itself
    }
}

/// A key's id: the first 16 hex digits of SHA-256("blink-store key id" ‖ key). It names the key without revealing it.
pub fn kid_of(key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"blink-store key id");
    h.update(key);
    hex::encode(h.finalize())[..16].to_string()
}

impl Key {
    pub fn new(key: [u8; 32]) -> Key {
        Key {
            kid: kid_of(&key),
            cipher: Aes256Gcm::new(&key.into()),
        }
    }
}

/// Reads keys, one per line as `<kid> <64 hex digits>`; each kid must be the key's own. Blank lines are skipped.
pub fn parse_keys(text: &str) -> Result<Vec<Key>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (kid, hexkey) = line
            .split_once(' ')
            .ok_or_else(|| anyhow!("key line {}: want `<kid> <key>`", i + 1))?;
        let mut key = [0u8; 32];
        hex::decode_to_slice(hexkey.trim(), &mut key)
            .map_err(|_| anyhow!("key line {}: not 32 hex bytes", i + 1))?;
        let k = Key::new(key);
        if k.kid != kid {
            bail!("key line {}: the id {kid} is not this key's", i + 1);
        }
        out.push(k);
    }
    Ok(out)
}

/// Reads keys from an open file descriptor (a pipe from the host daemon), so a key never touches a disk or an argument.
pub fn read_keys_fd(fd: i32) -> Result<Vec<Key>> {
    let text = std::fs::read_to_string(format!("/dev/fd/{fd}"))
        .with_context(|| format!("reading keys from fd {fd}"))?;
    parse_keys(&text)
}

/// What a sealed frame is bound to.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    /// The store prefix, `state/<team>`.
    pub prefix: &'a str,
    /// The sandbox's id.
    pub name: &'a str,
    /// The upload number.
    pub seq: u64,
    /// The delta's digest (`Delta::digest`).
    pub digest: &'a str,
}

/// The nonce: the first 12 bytes of BLAKE3 over the upload number, the frame's index and the delta's digest. Two
/// different frames under one key never share a nonce, even if an upload number were ever used twice (a lost state, a
/// wake run twice): their digests differ. The same frame sealed twice gets the same nonce and the same bytes, which is
/// harmless.
fn nonce(b: &Binding<'_>, frame: u32) -> [u8; 12] {
    let mut h = blake3::Hasher::new();
    h.update(b"blink-store nonce v1\0");
    h.update(&b.seq.to_be_bytes());
    h.update(&frame.to_be_bytes());
    h.update(b.digest.as_bytes());
    let mut n = [0u8; 12];
    n.copy_from_slice(&h.finalize().as_bytes()[..12]);
    n
}

fn aad(b: &Binding<'_>, frame: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(64 + b.prefix.len() + b.name.len() + b.digest.len());
    a.extend_from_slice(b"blink-store/v1\0");
    a.extend_from_slice(b.prefix.as_bytes());
    a.push(0);
    a.extend_from_slice(b.name.as_bytes());
    a.push(0);
    a.extend_from_slice(&b.seq.to_be_bytes());
    a.extend_from_slice(&frame.to_be_bytes());
    a.extend_from_slice(b.digest.as_bytes());
    a
}

pub fn seal(key: &Key, b: &Binding<'_>, frame: u32, plain: &[u8]) -> Vec<u8> {
    key.cipher
        .encrypt(
            Nonce::from_slice(&nonce(b, frame)),
            Payload {
                msg: plain,
                aad: &aad(b, frame),
            },
        )
        .expect("AES-GCM sealing does not fail for frames this size")
}

pub fn open(key: &Key, b: &Binding<'_>, frame: u32, sealed: &[u8]) -> Result<Vec<u8>> {
    key.cipher
        .decrypt(Nonce::from_slice(&nonce(b, frame)), Payload { msg: sealed, aad: &aad(b, frame) })
        .map_err(|_| anyhow!("frame {frame} does not open: wrong key, or not this sandbox's, upload's or delta's frame"))
}

/// The key with this id, among those a host was given.
pub fn find<'k>(keys: &'k [Key], kid: &str) -> Result<&'k Key> {
    keys.iter()
        .find(|k| k.kid == kid)
        .ok_or_else(|| anyhow!("no key {kid} for this delta (keys follow the sandbox's lease)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b<'a>(name: &'a str, seq: u64, digest: &'a str) -> Binding<'a> {
        Binding {
            prefix: "state/t1",
            name,
            seq,
            digest,
        }
    }

    #[test]
    fn a_frame_opens_only_with_its_key_sandbox_upload_position_and_delta() {
        let k = Key::new([7u8; 32]);
        let other = Key::new([8u8; 32]);
        let sealed = seal(&k, &b("s1", 5, "d1"), 2, b"frame bytes");
        assert_eq!(sealed.len(), b"frame bytes".len() + TAG);
        assert_eq!(
            open(&k, &b("s1", 5, "d1"), 2, &sealed).unwrap(),
            b"frame bytes"
        );
        assert!(
            open(&other, &b("s1", 5, "d1"), 2, &sealed).is_err(),
            "another key"
        );
        assert!(
            open(&k, &b("s2", 5, "d1"), 2, &sealed).is_err(),
            "another sandbox"
        );
        assert!(
            open(&k, &b("s1", 6, "d1"), 2, &sealed).is_err(),
            "another upload number"
        );
        assert!(
            open(&k, &b("s1", 5, "d1"), 3, &sealed).is_err(),
            "another position"
        );
        assert!(
            open(&k, &b("s1", 5, "d2"), 2, &sealed).is_err(),
            "another delta"
        );
        let other_team = Binding {
            prefix: "state/t2",
            name: "s1",
            seq: 5,
            digest: "d1",
        };
        assert!(open(&k, &other_team, 2, &sealed).is_err(), "another team");
        let mut changed = sealed.clone();
        changed[0] ^= 1;
        assert!(
            open(&k, &b("s1", 5, "d1"), 2, &changed).is_err(),
            "a changed byte"
        );
    }

    #[test]
    fn a_key_id_is_the_shared_vector() {
        // The controller's SandboxKeys object (PR 615) and the host check the same value.
        assert_eq!(kid_of(&[1u8; 32]), "955bdacebb26fd68");
    }

    #[test]
    fn keys_parse_with_their_own_ids_only() {
        let key = [9u8; 32];
        let kid = kid_of(&key);
        assert_eq!(kid.len(), 16);
        let line = format!("{kid} {}\n\n", hex::encode(key));
        assert_eq!(parse_keys(&line).unwrap()[0].kid, kid);
        assert!(parse_keys(&format!("0000000000000000 {}", hex::encode(key))).is_err());
        assert!(parse_keys(&format!("{kid} abcd")).is_err());
        assert!(find(&parse_keys(&line).unwrap(), "ffffffffffffffff").is_err());
        assert_eq!(format!("{:?}", Key::new(key)), format!("Key({kid})"));
    }
}
