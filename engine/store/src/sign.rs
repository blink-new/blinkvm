//! Image signatures (architecture section 4.3, "Who may write"): a manifest that leaves its host carries the
//! controller's signature, so a compromised host cannot change what another trust domain boots.
//!
//! The signature is a token in the format of the controller's host tokens, with its own prefix:
//!
//! ```text
//! img1.<base64url(JSON claims)>.<base64url(Ed25519 signature over "img1.<base64url(JSON claims)>")>
//! claims: {"kid": "<key id>", "domain": "<trust domain>", "image": "<image name>",
//!          "manifest": "<hex BLAKE3 of manifest.json>", "iat": <unix seconds>}
//! ```
//!
//! base64url has no padding. The controller signs it with an image key of its own, never the host-token key: those
//! rotate within minutes, and a signature must verify for as long as its image lives. `kid` names the key: the first
//! 16 characters of its public key in base64url. Hosts hold the image public keys as a list (current and retired) and
//! verify with the one the token names; a retired key stays on that list while images it signed exist. The prefix is
//! inside the signed bytes, so a host token ("v1.") never passes as an image signature. The token sits next to the manifest as `manifest.sig`. It signs the exact bytes of
//! `manifest.json`, which never change after publishing, so no JSON canonicalization is needed.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const PREFIX: &str = "img1";
pub const SIG_FILE: &str = "manifest.sig";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Claims {
    pub kid: String,
    pub domain: String,
    pub image: String,
    pub manifest: String,
    pub iat: u64,
}

/// The hex BLAKE3 of an image's manifest.json, which is what a signature covers.
pub fn manifest_digest(dir: &Path) -> Result<String> {
    let bytes = std::fs::read(dir.join("manifest.json"))
        .with_context(|| format!("read {}/manifest.json", dir.display()))?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

/// A key's id: the first 16 characters of its public key in base64url.
pub fn key_id(public_key: &VerifyingKey) -> String {
    B64.encode(public_key.as_bytes())[..16].to_string()
}

/// Signs claims into a token. The controller does this in production; the store uses it for tests and for
/// deployments that sign offline. `claims.kid` must name the key.
pub fn sign(claims: &Claims, key: &SigningKey) -> Result<String> {
    if claims.kid != key_id(&key.verifying_key()) {
        bail!("claims name key {:?}, not this key", claims.kid);
    }
    let body = format!("{PREFIX}.{}", B64.encode(serde_json::to_vec(claims)?));
    let sig = key.sign(body.as_bytes());
    Ok(format!("{body}.{}", B64.encode(sig.to_bytes())))
}

/// Checks a token's signature with the key it names, from `keys`, and returns its claims. It does not check what the
/// claims say.
pub fn verify_token(token: &str, keys: &[VerifyingKey]) -> Result<Claims> {
    let mut parts = token.trim().splitn(3, '.');
    let (Some(prefix), Some(claims), Some(sig)) = (parts.next(), parts.next(), parts.next()) else {
        bail!("an image signature has three dot-separated parts");
    };
    if prefix != PREFIX {
        bail!("not an image signature (prefix {prefix:?}, want {PREFIX:?})");
    }
    let parsed: Claims =
        serde_json::from_slice(&B64.decode(claims).context("claims are not base64url")?)
            .context("claims")?;
    let key = keys
        .iter()
        .find(|k| key_id(k) == parsed.kid)
        .ok_or_else(|| {
            anyhow!(
                "signed with image key {:?}, which this host does not hold",
                parsed.kid
            )
        })?;
    let sig = B64.decode(sig).context("signature is not base64url")?;
    let sig = Signature::from_slice(&sig).map_err(|_| anyhow!("signature is not 64 bytes"))?;
    key.verify(format!("{prefix}.{claims}").as_bytes(), &sig)
        .map_err(|_| anyhow!("signature does not verify with image key {:?}", parsed.kid))?;
    Ok(parsed)
}

/// Checks an image directory's signature: it verifies with the key, it names the trust domain the image is being
/// booted for, and it covers this manifest.json byte for byte.
pub fn verify_image_signature(dir: &Path, keys: &[VerifyingKey], domain: &str) -> Result<Claims> {
    let token = std::fs::read_to_string(dir.join(SIG_FILE))
        .with_context(|| format!("{} has no {SIG_FILE}", dir.display()))?;
    let claims = verify_token(&token, keys)?;
    if claims.domain != domain {
        bail!(
            "image is signed for trust domain {:?}, not {domain:?}",
            claims.domain
        );
    }
    if claims.manifest != manifest_digest(dir)? {
        bail!("the signature covers a different manifest.json");
    }
    Ok(claims)
}

/// Writes a signature next to the manifest after checking it covers this manifest.
pub fn attach(dir: &Path, token: &str, keys: &[VerifyingKey]) -> Result<Claims> {
    let claims = if keys.is_empty() {
        let body = token
            .trim()
            .split('.')
            .nth(1)
            .ok_or_else(|| anyhow!("not a token"))?;
        serde_json::from_slice(&B64.decode(body)?)?
    } else {
        verify_token(token, keys)?
    };
    if claims.manifest != manifest_digest(dir)? {
        bail!("the signature covers a different manifest.json");
    }
    std::fs::write(dir.join(SIG_FILE), format!("{}\n", token.trim()))?;
    Ok(claims)
}

/// A public key as the controller hands it out: 32 bytes, base64url.
pub fn parse_public_key(b64: &str) -> Result<VerifyingKey> {
    let b = B64
        .decode(b64.trim())
        .context("public key is not base64url")?;
    let b: [u8; 32] = b
        .try_into()
        .map_err(|_| anyhow!("public key is not 32 bytes"))?;
    VerifyingKey::from_bytes(&b).map_err(|_| anyhow!("not an Ed25519 public key"))
}

/// A signing key from a file: a 32-byte seed, raw or base64url. For tests and offline signing only.
pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = std::fs::read(path)?;
    let seed: Vec<u8> = if raw.len() == 32 {
        raw
    } else {
        B64.decode(String::from_utf8(raw)?.trim())?
    };
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| anyhow!("a signing key file holds a 32-byte seed"))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn image(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("manifest.json"), b"{\"version\": 1}\n").unwrap();
    }

    /// A fixed vector the controller's implementation must reproduce byte for byte: Ed25519 is deterministic.
    #[test]
    fn vector() {
        let claims = Claims {
            kid: key_id(&key().verifying_key()),
            domain: "t:team_1".into(),
            image: "ci-4cpu".into(),
            manifest: "4f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5".into(),
            iat: 1_797_000_000,
        };
        let token = sign(&claims, &key()).unwrap();
        let want = include_str!("../testdata/image-signature-vector.txt").trim();
        assert_eq!(
            token, want,
            "vector changed; update testdata and tell the controller's owner"
        );
        assert_eq!(claims.kid, "6kpsY-KcUgq-9VB7");
        assert_eq!(
            verify_token(&token, &[key().verifying_key()]).unwrap(),
            claims
        );
    }

    #[test]
    fn accepts_only_the_right_domain_and_manifest() {
        let dir = std::env::temp_dir().join(format!("blink-store-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        image(&dir);
        let pk = key().verifying_key();
        let claims = Claims {
            kid: key_id(&pk),
            domain: "t:a".into(),
            image: "x".into(),
            manifest: manifest_digest(&dir).unwrap(),
            iat: 1,
        };
        attach(&dir, &sign(&claims, &key()).unwrap(), &[pk]).unwrap();
        // A host holding several image keys (a retired one first) picks the one the token names.
        let retired = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
        assert_eq!(
            verify_image_signature(&dir, &[retired, pk], "t:a").unwrap(),
            claims
        );
        assert!(
            verify_image_signature(&dir, &[retired], "t:a").is_err(),
            "a host without the key the token names refuses it"
        );
        let pk_only = [pk];
        let pk = &pk_only[..];
        assert!(
            verify_image_signature(&dir, pk, "t:b").is_err(),
            "another domain's image must not boot"
        );
        // A changed manifest no longer matches its signature.
        std::fs::write(dir.join("manifest.json"), b"{\"version\": 2}\n").unwrap();
        assert!(verify_image_signature(&dir, pk, "t:a").is_err());
        // Another key's signature is refused, also when it claims this key's id.
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let c2 = Claims {
            manifest: manifest_digest(&dir).unwrap(),
            ..claims
        };
        assert!(
            sign(&c2, &other).is_err(),
            "claims must name the signing key"
        );
        let forged = {
            let body = format!("{PREFIX}.{}", B64.encode(serde_json::to_vec(&c2).unwrap()));
            format!(
                "{body}.{}",
                B64.encode(other.sign(body.as_bytes()).to_bytes())
            )
        };
        std::fs::write(dir.join(SIG_FILE), forged).unwrap();
        assert!(verify_image_signature(&dir, pk, "t:a").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_host_token_is_not_an_image_signature() {
        let body = format!("v1.{}", B64.encode(b"{\"team\":\"t\"}"));
        let _ = key_id(&key().verifying_key());
        let token = format!(
            "{body}.{}",
            B64.encode(key().sign(body.as_bytes()).to_bytes())
        );
        assert!(verify_token(&token, &[key().verifying_key()]).is_err());
    }
}
