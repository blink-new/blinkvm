//! A small bucket client for the experiments: requests are signed locally and sent over plain HTTPS, one blocking
//! connection per worker thread. Credentials come from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
//! AWS_SESSION_TOKEN; they are never printed.

use anyhow::{anyhow, Context, Result};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::io::Read;
use std::time::Duration;

pub struct Client {
    bucket: Bucket,
    creds: Credentials,
    agent: ureq::Agent,
}

impl Client {
    pub fn from_env(bucket: &str, region: &str) -> Result<Client> {
        // STORE_CREDS_FILE names a file of `export KEY=value` lines, read on every run, so a long benchmark can be
        // handed refreshed temporary credentials; otherwise the environment.
        let file: std::collections::HashMap<String, String> =
            match std::env::var("STORE_CREDS_FILE") {
                Ok(p) => std::fs::read_to_string(&p)
                    .with_context(|| format!("STORE_CREDS_FILE {p}"))?
                    .lines()
                    .filter_map(|l| {
                        let (k, v) = l.trim().trim_start_matches("export ").split_once('=')?;
                        Some((k.to_string(), v.trim_matches(['"', '\'']).to_string()))
                    })
                    .collect(),
                Err(_) => Default::default(),
            };
        let var = |k: &str| file.get(k).cloned().ok_or(()).or_else(|_| std::env::var(k));
        let key = var("AWS_ACCESS_KEY_ID").context("AWS_ACCESS_KEY_ID")?;
        let secret = var("AWS_SECRET_ACCESS_KEY").context("AWS_SECRET_ACCESS_KEY")?;
        let creds = match var("AWS_SESSION_TOKEN") {
            Ok(token) => Credentials::new_with_token(key, secret, token),
            Err(_) => Credentials::new(key, secret),
        };
        let endpoint = format!("https://s3.{region}.amazonaws.com").parse()?;
        let bucket = Bucket::new(
            endpoint,
            UrlStyle::VirtualHost,
            bucket.to_string(),
            region.to_string(),
        )
        .map_err(|e| anyhow!("bucket: {e}"))?;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .max_idle_connections_per_host(256)
            .build();
        Ok(Client {
            bucket,
            creds,
            agent,
        })
    }

    pub fn put(&self, key: &str, body: &[u8]) -> Result<()> {
        retry(|| {
            let url = self
                .bucket
                .put_object(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            self.agent
                .put(url.as_str())
                .send_bytes(body)
                .map(|_| ())
                .map_err(describe)
        })
        .map_err(|e| anyhow!("PUT {key}: {e}"))
    }

    /// Returns the body and the time to its first byte.
    pub fn get(&self, key: &str, out: &mut Vec<u8>) -> Result<Duration> {
        let mut first = Duration::ZERO;
        retry(|| {
            let url = self
                .bucket
                .get_object(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            let t0 = std::time::Instant::now();
            let resp = self.agent.get(url.as_str()).call().map_err(describe)?;
            first = t0.elapsed();
            out.clear();
            resp.into_reader()
                .read_to_end(out)
                .map_err(|e| (true, format!("reading the body: {}", e.kind())))?;
            Ok(())
        })
        .map_err(|e| anyhow!("GET {key}: {e}"))?;
        Ok(first)
    }
}

/// One object of a listing.
pub struct Listed {
    pub key: String,
    pub size: u64,
    /// When the bucket last wrote it (RFC 3339, the bucket's clock).
    pub last_modified: String,
}

impl Client {
    /// Every object under `prefix`, page by page (ListObjectsV2), and the bucket's clock when the listing began (the
    /// first answer's `Date` header).
    pub fn list(&self, prefix: &str) -> Result<(Vec<Listed>, String)> {
        let mut out = Vec::new();
        let mut date = String::new();
        let mut token: Option<String> = None;
        loop {
            let mut page = None;
            retry(|| {
                let mut action = self.bucket.list_objects_v2(Some(&self.creds));
                action.with_prefix(prefix);
                if let Some(t) = &token {
                    action.with_continuation_token(t.as_str());
                }
                let url = action.sign(Duration::from_secs(600));
                let resp = self.agent.get(url.as_str()).call().map_err(describe)?;
                if date.is_empty() {
                    date = resp.header("date").unwrap_or("").to_string();
                }
                let body = resp
                    .into_string()
                    .map_err(|e| (true, format!("reading the body: {}", e.kind())))?;
                page = Some(
                    rusty_s3::actions::ListObjectsV2::parse_response(&body)
                        .map_err(|e| (false, format!("the listing does not parse: {e}")))?,
                );
                Ok(())
            })
            .map_err(|e| anyhow!("LIST {prefix}: {e}"))?;
            let page = page.expect("a listed page");
            for c in page.contents {
                out.push(Listed {
                    key: c.key,
                    size: c.size.unwrap_or(0),
                    last_modified: c.last_modified.unwrap_or_default(),
                });
            }
            match page.next_continuation_token {
                Some(t) => token = Some(t),
                None => return Ok((out, date)),
            }
        }
    }

    pub fn delete(&self, key: &str) -> Result<()> {
        retry(|| {
            let url = self
                .bucket
                .delete_object(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            self.agent
                .delete(url.as_str())
                .call()
                .map(|_| ())
                .map_err(describe)
        })
        .map_err(|e| anyhow!("DELETE {key}: {e}"))
    }
}

/// A conditional write's precondition: the object must hold this ETag, or must not exist.
pub enum Cond<'a> {
    IfMatch(&'a str),
    IfAbsent,
}

impl Client {
    /// Reads an object with its ETag; `None` when it does not exist.
    pub fn get_tagged(&self, key: &str) -> Result<Option<(Vec<u8>, String)>> {
        Ok(self.get_dated(key)?.map(|(body, etag, _)| (body, etag)))
    }

    /// Like `get_tagged`, with the object's `Last-Modified` header (an HTTP date, the bucket's clock).
    pub fn get_dated(&self, key: &str) -> Result<Option<(Vec<u8>, String, String)>> {
        let mut found = None;
        retry(|| {
            let url = self
                .bucket
                .get_object(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            match self.agent.get(url.as_str()).call() {
                Ok(resp) => {
                    let etag = resp.header("etag").unwrap_or("").to_string();
                    let modified = resp.header("last-modified").unwrap_or("").to_string();
                    let mut body = Vec::new();
                    resp.into_reader()
                        .read_to_end(&mut body)
                        .map_err(|e| (true, format!("reading the body: {}", e.kind())))?;
                    found = Some((body, etag, modified));
                    Ok(())
                }
                Err(ureq::Error::Status(404, _)) => {
                    found = None;
                    Ok(())
                }
                Err(e) => Err(describe(e)),
            }
        })
        .map_err(|e| anyhow!("GET {key}: {e}"))?;
        Ok(found)
    }

    /// Writes an object only if `cond` holds, as one request: `Some(etag)` when written, `None` when the precondition
    /// failed (412, or 409 for a conditional write that raced another). A retried request whose first try was written
    /// reports `None` too, so a caller reads the object again to tell its own write from another's.
    pub fn put_if(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<Option<String>> {
        let mut out = None;
        retry(|| {
            let url = self
                .bucket
                .put_object(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            let req = self.agent.put(url.as_str());
            let req = match cond {
                Cond::IfMatch(etag) => req.set("If-Match", etag),
                Cond::IfAbsent => req.set("If-None-Match", "*"),
            };
            match req.send_bytes(body) {
                Ok(resp) => {
                    out = Some(resp.header("etag").unwrap_or("").to_string());
                    Ok(())
                }
                Err(ureq::Error::Status(412 | 409, _)) => {
                    out = None;
                    Ok(())
                }
                Err(e) => Err(describe(e)),
            }
        })
        .map_err(|e| anyhow!("PUT {key}: {e}"))?;
        Ok(out)
    }
}

/// Ranged reads are cut into pieces of this size.
pub const PART: usize = 16 << 20;

impl Client {
    /// Uploads a body: one PUT up to `part` bytes, else a multipart upload of `part`-sized parts sent `workers` at a
    /// time. Returns the number of requests made.
    pub fn put_large(&self, key: &str, body: &[u8], part: usize, workers: usize) -> Result<u64> {
        let part = part.max(5 << 20);
        if body.len() <= part {
            self.put(key, body)?;
            return Ok(1);
        }
        let mut id = String::new();
        retry(|| {
            let url = self
                .bucket
                .create_multipart_upload(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            let resp = self.agent.post(url.as_str()).call().map_err(describe)?;
            let xml = resp
                .into_string()
                .map_err(|e| (true, format!("reading the body: {}", e.kind())))?;
            id = rusty_s3::actions::CreateMultipartUpload::parse_response(&xml)
                .map_err(|e| (false, format!("create multipart response: {e}")))?
                .upload_id()
                .to_string();
            Ok(())
        })
        .map_err(|e| anyhow!("create multipart {key}: {e}"))?;
        let parts: Vec<&[u8]> = body.chunks(part).collect();
        let etags: Vec<std::sync::Mutex<String>> = parts
            .iter()
            .map(|_| std::sync::Mutex::new(String::new()))
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let failed = std::sync::Mutex::new(None::<String>);
        std::thread::scope(|s| {
            for _ in 0..workers.max(1).min(parts.len()) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= parts.len() || failed.lock().unwrap().is_some() {
                        return;
                    }
                    let r = retry(|| {
                        let url = self
                            .bucket
                            .upload_part(Some(&self.creds), key, (i + 1) as u16, &id)
                            .sign(Duration::from_secs(600));
                        let resp = self
                            .agent
                            .put(url.as_str())
                            .send_bytes(parts[i])
                            .map_err(describe)?;
                        *etags[i].lock().unwrap() = resp.header("etag").unwrap_or("").to_string();
                        Ok(())
                    });
                    if let Err(e) = r {
                        *failed.lock().unwrap() = Some(format!("part {}: {e}", i + 1));
                    }
                });
            }
        });
        if let Some(e) = failed.into_inner().unwrap() {
            return Err(anyhow!("multipart {key}: {e}"));
        }
        let etags: Vec<String> = etags.into_iter().map(|m| m.into_inner().unwrap()).collect();
        retry(|| {
            let url = self
                .bucket
                .complete_multipart_upload(
                    Some(&self.creds),
                    key,
                    &id,
                    etags.iter().map(|s| s.as_str()),
                )
                .sign(Duration::from_secs(600));
            let body = self
                .bucket
                .complete_multipart_upload(
                    Some(&self.creds),
                    key,
                    &id,
                    etags.iter().map(|s| s.as_str()),
                )
                .body();
            self.agent
                .post(url.as_str())
                .send_string(&body)
                .map(|_| ())
                .map_err(describe)
        })
        .map_err(|e| anyhow!("complete multipart {key}: {e}"))?;
        Ok(parts.len() as u64 + 2)
    }

    /// Reads bytes [start, start + len) of an object into `out` (resized to len).
    pub fn get_range(&self, key: &str, start: u64, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        retry(|| {
            let url = self
                .bucket
                .get_object(Some(&self.creds), key)
                .sign(Duration::from_secs(600));
            let resp = self
                .agent
                .get(url.as_str())
                .set(
                    "Range",
                    &format!("bytes={}-{}", start, start + out.len() as u64 - 1),
                )
                .call()
                .map_err(describe)?;
            resp.into_reader()
                .read_exact(out)
                .map_err(|e| (true, format!("reading the body: {}", e.kind())))
        })
        .map_err(|e| anyhow!("GET {key} range: {e}"))
    }

    /// Reads a range in PART-sized pieces, `workers` at a time. Returns the number of requests made.
    pub fn get_range_parallel(
        &self,
        key: &str,
        start: u64,
        out: &mut [u8],
        workers: usize,
    ) -> Result<u64> {
        let pieces: Vec<(u64, &mut [u8])> = {
            let mut v = Vec::new();
            let mut off = start;
            for c in out.chunks_mut(PART) {
                let n = c.len() as u64;
                v.push((off, c));
                off += n;
            }
            v
        };
        let n = pieces.len() as u64;
        let queue = std::sync::Mutex::new(pieces);
        let failed = std::sync::Mutex::new(None::<String>);
        std::thread::scope(|s| {
            for _ in 0..workers.max(1).min(n.max(1) as usize) {
                s.spawn(|| loop {
                    let Some((off, buf)) = queue.lock().unwrap().pop() else {
                        return;
                    };
                    if let Err(e) = self.get_range(key, off, buf) {
                        *failed.lock().unwrap() = Some(e.to_string());
                        return;
                    }
                });
            }
        });
        match failed.into_inner().unwrap() {
            Some(e) => Err(anyhow!(e)),
            None => Ok(n),
        }
    }
}

/// Up to four attempts with backoff on network errors and 5xx answers. Errors are described without the request URL,
/// which carries a signature and a session token.
fn retry(mut op: impl FnMut() -> Result<(), (bool, String)>) -> Result<(), String> {
    let mut last = String::new();
    for attempt in 0..4u32 {
        match op() {
            Ok(()) => return Ok(()),
            Err((false, e)) => return Err(e),
            Err((true, e)) => last = e,
        }
        std::thread::sleep(Duration::from_millis(100 << attempt));
    }
    Err(format!("{last} (after 4 attempts)"))
}

/// (worth retrying, description without the URL)
fn describe(e: ureq::Error) -> (bool, String) {
    match e {
        ureq::Error::Status(code, _) => (code >= 500, format!("HTTP {code}")),
        ureq::Error::Transport(t) => (
            true,
            format!("{:?}: {}", t.kind(), t.message().unwrap_or("")),
        ),
    }
}
