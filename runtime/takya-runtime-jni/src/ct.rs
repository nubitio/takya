//! Constant-time comparison of SHA-256 hex digests.

/// Compare two hex strings without an early-exit `==`.
///
/// Length mismatches still walk the longer input so the failure path does not
/// trivially leak via a short-circuit on the first differing nibble. Callers
/// should pass normalized lowercase hex; this helper lowercases ASCII A–F.
pub fn constant_time_equals_hex(left: &str, right: &str) -> bool {
    let a = normalize_hex(left);
    let b = normalize_hex(right);
    let max = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max {
        let ca = *a.as_bytes().get(i).unwrap_or(&0);
        let cb = *b.as_bytes().get(i).unwrap_or(&0);
        diff |= (ca ^ cb) as usize;
    }
    diff == 0 && !a.is_empty()
}

fn normalize_hex(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c != ':' && *c != ' ')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_equal_digests_and_rejects_mismatch() {
        let a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let colon = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF";
        let b = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
        assert!(constant_time_equals_hex(a, a));
        assert!(constant_time_equals_hex(a, colon));
        assert!(!constant_time_equals_hex(a, b));
        assert!(!constant_time_equals_hex(a, "abcd"));
        assert!(!constant_time_equals_hex("", ""));
    }
}
