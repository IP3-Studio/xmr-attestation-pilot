//! ID strings (addendum section 0): ASCII matching `^[a-z0-9][a-z0-9._-]*$`.

pub(crate) fn is_id_string(bytes: &[u8]) -> bool {
    match bytes.split_first() {
        None => false,
        Some((first, rest)) => {
            matches!(first, b'a'..=b'z' | b'0'..=b'9')
                && rest
                    .iter()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_id_string;

    #[test]
    fn id_strings() {
        assert!(is_id_string(b"logos.xmr_attestation.pilot"));
        assert!(is_id_string(b"0"));
        assert!(is_id_string(b"a-b_c.d"));
        for bad in [&b""[..], b".a", b"-a", b"_a", b"A", b"a b", b"a\x80", b"a/b", b"\x00"] {
            assert!(!is_id_string(bad), "{bad:?}");
        }
    }
}
