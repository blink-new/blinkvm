//! Tiny Rust crate for the BlinkVM GitHub Actions example.

/// Returns true when `s` reads the same forwards and backwards, ignoring case and non-alphanumerics.
pub fn is_palindrome(s: &str) -> bool {
    let chars: Vec<char> = s
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    chars.iter().eq(chars.iter().rev())
}

#[cfg(test)]
mod tests {
    use super::is_palindrome;

    #[test]
    fn detects_palindromes() {
        assert!(is_palindrome("A man, a plan, a canal: Panama"));
        assert!(is_palindrome(""));
    }

    #[test]
    fn rejects_others() {
        assert!(!is_palindrome("BlinkVM"));
    }
}
