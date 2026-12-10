//! Secret redaction for one-time stream keys in CLI output.

/// Renders `value` as a non-reversible hint (`"****"` + last 4 chars),
/// or `""` when empty.
pub fn mask_secret(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    if value.chars().count() <= 4 {
        return "****".to_string();
    }

    let mut boundary = value.len();
    let mut seen = 0;
    for (index, _) in value.char_indices().rev() {
        boundary = index;
        seen += 1;
        if seen == 4 {
            break;
        }
    }

    let mut masked = String::with_capacity(4 + (value.len() - boundary));
    masked.push_str("****");
    masked.push_str(&value[boundary..]);
    masked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_short_and_long_secrets_safely() {
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("abc"), "****");
        assert_eq!(mask_secret("abcd"), "****");
        assert_eq!(mask_secret("wbsk_super_secret_1234"), "****1234");
        assert_eq!(mask_secret("αβγδεζ"), "****γδεζ");
    }
}
