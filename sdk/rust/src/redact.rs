//! Keeps API keys out of every text this crate shows: `Debug`, `Display` and error messages.

/// What a key is replaced with.
pub(crate) const REDACTED: &str = "[REDACTED]";

/// A secret string (the API key) whose `Debug` never shows it.
#[derive(Clone)]
pub(crate) struct Secret(String);

impl Secret {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// `text` with every BlinkVM key form, bearer token and `access_token` value replaced by `[REDACTED]`, and the
/// client's own key (`own`) too, whatever its form. The key forms are the ones the TypeScript and Python SDKs mask: an
/// API or sandbox key (`odr_` and 32 or more of `A-Z a-z 0-9 _ -`), a SCIM token (`scim_` and the same), and a
/// sandbox key's hex form (`e2b_`, either letter case, and 40 or more hex digits). An `access_token` value is masked
/// in a query (`?access_token=v`), JSON (`"access_token": "v"`) or an assignment (`ACCESS_TOKEN=v`,
/// `access_token: 'v'`).
pub(crate) fn scrub(text: &str, own: Option<&str>) -> String {
    let mut out = match own {
        // A key this short would also match ordinary words; the key forms below still catch real keys.
        Some(key) if key.len() >= 8 => text.replace(key, REDACTED),
        _ => text.to_owned(),
    };
    out = scrub_key_forms(&out);
    out = scrub_bearer(&out);
    scrub_access_tokens(&out)
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn run_len(bytes: &[u8], from: usize, ok: impl Fn(u8) -> bool) -> usize {
    bytes[from..].iter().take_while(|b| ok(**b)).count()
}

/// The length of a key form starting at `i`, or 0.
fn key_form_at(bytes: &[u8], i: usize) -> usize {
    for prefix in [&b"odr_"[..], &b"scim_"[..]] {
        if bytes[i..].starts_with(prefix) {
            let n = run_len(bytes, i + prefix.len(), is_key_char);
            if n >= 32 {
                return prefix.len() + n;
            }
        }
    }
    if bytes.len() >= i + 4
        && matches!(bytes[i], b'e' | b'E')
        && bytes[i + 1] == b'2'
        && matches!(bytes[i + 2], b'b' | b'B')
        && bytes[i + 3] == b'_'
    {
        let n = run_len(bytes, i + 4, |b| b.is_ascii_hexdigit());
        if n >= 40 {
            return 4 + n;
        }
    }
    0
}

fn scrub_key_forms(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut kept) = (0, 0);
    while i < bytes.len() {
        // Every key form starts with an ASCII byte, so `i` is a char boundary whenever one matches.
        let n = if text.is_char_boundary(i) {
            key_form_at(bytes, i)
        } else {
            0
        };
        if n > 0 {
            out.push_str(&text[kept..i]);
            out.push_str(REDACTED);
            i += n;
            kept = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[kept..]);
    out
}

/// Replaces the token after each `Bearer` (any letter case) and at least one whitespace character. The token runs to
/// the next whitespace, quote, `<` or `>`.
fn scrub_bearer(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut kept, mut from) = (0, 0);
    // Every position below follows an ASCII byte or ends a run that stops at one, so it is a char boundary.
    while let Some(found) = lower[from..].find("bearer") {
        let mut at = from + found + "bearer".len();
        from = at;
        let ws = run_len(bytes, at, |b| b.is_ascii_whitespace());
        if ws == 0 {
            continue;
        }
        at += ws;
        let n = run_len(bytes, at, |b| {
            !(b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>'))
        });
        if n > 0 {
            out.push_str(&text[kept..at]);
            out.push_str(REDACTED);
            kept = at + n;
        }
        from = at + n;
    }
    out.push_str(&text[kept..]);
    out
}

/// Replaces the value of each `access_token` (any letter case, also inside a longer name such as `MY_ACCESS_TOKEN`)
/// that `=` or `:` gives a value: the name may end a quoted string, spaces may stand around the sign, and the value
/// may be quoted. A quoted value runs to its closing quote; a bare one to the next whitespace, quote, `<`, `>`, `&`,
/// `,`, `;`, `}` or `)`.
fn scrub_access_tokens(text: &str) -> String {
    const NAME: &str = "access_token";
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let blank = |b: u8| b == b' ' || b == b'\t';
    let mut out = String::with_capacity(text.len());
    let (mut kept, mut from) = (0, 0);
    // Every position below follows an ASCII byte or ends a run that stops at one, so it is a char boundary.
    while let Some(found) = lower[from..].find(NAME) {
        let mut at = from + found + NAME.len();
        from = at;
        if bytes.get(at).is_some_and(|b| matches!(b, b'"' | b'\'')) {
            at += 1;
        }
        at += run_len(bytes, at, blank);
        if !bytes.get(at).is_some_and(|b| matches!(b, b'=' | b':')) {
            continue;
        }
        at += 1;
        at += run_len(bytes, at, blank);
        let quote = bytes.get(at).copied().filter(|b| matches!(b, b'"' | b'\''));
        if quote.is_some() {
            at += 1;
        }
        let n = match quote {
            Some(q) => run_len(bytes, at, |b| b != q && b != b'\n'),
            None => run_len(bytes, at, |b| {
                !(b.is_ascii_whitespace()
                    || matches!(
                        b,
                        b'"' | b'\'' | b'<' | b'>' | b'&' | b',' | b';' | b'}' | b')'
                    ))
            }),
        };
        if n > 0 {
            out.push_str(&text[kept..at]);
            out.push_str(REDACTED);
            kept = at + n;
        }
        from = at + n;
    }
    out.push_str(&text[kept..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "odr_abcdefghijklmnopqrstuvwxyz0123456789ABCD";

    #[test]
    fn removes_the_clients_own_key_whatever_its_form() {
        let own = "my-self-hosted-key-123";
        assert_eq!(
            scrub(&format!("bad key {own}!"), Some(own)),
            "bad key [REDACTED]!"
        );
    }

    #[test]
    fn removes_every_key_form() {
        let hex = "e2b_".to_owned() + &"a1".repeat(20);
        let upper = "E2B_".to_owned() + &"F0".repeat(21);
        let scim = "scim_".to_owned() + &"x".repeat(32);
        let text = format!("a {KEY} b {hex} c {upper} d {scim} e");
        assert_eq!(
            scrub(&text, None),
            "a [REDACTED] b [REDACTED] c [REDACTED] d [REDACTED] e"
        );
    }

    #[test]
    fn keeps_short_lookalikes() {
        let text = "odr_short e2b_abc scim_x";
        assert_eq!(scrub(text, None), text);
    }

    #[test]
    fn removes_bearer_tokens_and_access_token_values() {
        let text =
            "Authorization: Bearer abc.def-123 and bearer\tXYZ, url ?a=1&access_token=s3cr3t&b=2";
        assert_eq!(
            scrub(text, None),
            "Authorization: Bearer [REDACTED] and bearer\t[REDACTED] url ?a=1&access_token=[REDACTED]&b=2"
        );
    }

    #[test]
    fn removes_access_tokens_in_json_and_assignments() {
        let cases = [
            (
                r#"{"access_token":"sensitive-value","expires_in":3600}"#,
                r#"{"access_token":"[REDACTED]","expires_in":3600}"#,
            ),
            (
                r#"{ "Access_Token" : "a b c" }"#,
                r#"{ "Access_Token" : "[REDACTED]" }"#,
            ),
            ("access_token = 'abc'", "access_token = '[REDACTED]'"),
            (
                "MY_ACCESS_TOKEN=xyz other",
                "MY_ACCESS_TOKEN=[REDACTED] other",
            ),
            ("access_token: tok;", "access_token: [REDACTED];"),
            ("é access_token=v,é", "é access_token=[REDACTED],é"),
        ];
        for (text, want) in cases {
            assert_eq!(scrub(text, None), want, "{text}");
        }
        for kept in [
            "access_token_expires=5",
            "an access_token is short-lived",
            "access_token=",
        ] {
            assert_eq!(scrub(kept, None), kept);
        }
    }

    #[test]
    fn leaves_other_text_and_unicode_alone() {
        let text = "sandbox Ünïcödé not found: bearer";
        assert_eq!(scrub(text, None), text);
    }
}
