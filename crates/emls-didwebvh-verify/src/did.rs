//! The `did:webvh` DID syntax (did:webvh v1.0 §Method-Specific Identifier)
//! as the draft's profile narrows it (§did:webvh Profile, Domain).

/// The longest domain name DNS allows, in octets (RFC 1035 §2.3.4,
/// without the trailing root label).
const MAX_DOMAIN_LENGTH: usize = 253;

/// The longest DNS label, in octets (RFC 1035 §2.3.4).
const MAX_LABEL_LENGTH: usize = 63;

/// The length of a v1.0 SCID: a base58btc SHA-256 multihash.
const SCID_LENGTH: usize = 46;

/// Returns the SCID of `did` if it is a bare `did:webvh` DID: the
/// `scid`, a domain of ASCII letters, digits, hyphens and dots that is
/// not an IP address, and zero or more path segments.
pub(crate) fn scid(did: &str) -> Option<&str> {
    let rest = did.strip_prefix("did:webvh:")?;
    let mut components = rest.split(':');
    let scid = components.next()?;
    let domain = components.next()?;
    let scid_syntax = scid.len() == SCID_LENGTH
        && scid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() && !b"0OIl".contains(&b));
    if !scid_syntax || !is_domain(domain) || !components.all(is_path_segment) {
        return None;
    }
    Some(scid)
}

/// Returns whether `domain` is a domain name of at least two LDH labels
/// (RFC 1123 §2.1), within DNS's length limits, whose last label does not
/// make a URL parser read it as an IPv4 address.
fn is_domain(domain: &str) -> bool {
    if domain.len() > MAX_DOMAIN_LENGTH {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let ldh = |label: &&str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LENGTH
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    labels.len() >= 2
        && labels.iter().all(ldh)
        && !ends_in_a_number(labels.last().expect("split returns at least one label"))
}

/// Returns whether a URL parser treats a host whose last label is `label`
/// as an IPv4 address (the WHATWG URL Standard's "ends in a number"): all
/// decimal digits, or `0x` and hexadecimal digits.
fn ends_in_a_number(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Returns whether `segment` is a valid `webvh-path-segment`: one or more
/// DID Core `idchar`s whose value, percent-decoded once, is not `.` or
/// `..`, holds no `/`, `\` or NUL, and neither begins nor ends with
/// whitespace.
fn is_path_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let Some(byte) = bytes
                    .get(i + 1..i + 3)
                    .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
                    .and_then(|hex| core::str::from_utf8(hex).ok())
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                else {
                    return false;
                };
                decoded.push(byte);
                i += 3;
            }
            b if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') => {
                decoded.push(b);
                i += 1;
            }
            _ => return false,
        }
    }
    if decoded.is_empty()
        || decoded == b"."
        || decoded == b".."
        || decoded.iter().any(|&b| matches!(b, b'/' | b'\\' | 0))
    {
        return false;
    }
    match core::str::from_utf8(&decoded) {
        Ok(text) => !text.starts_with(char::is_whitespace) && !text.ends_with(char::is_whitespace),
        Err(_) => {
            !decoded[0].is_ascii_whitespace() && !decoded[decoded.len() - 1].is_ascii_whitespace()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An SCID of the right form, from the DIF test suite.
    const SCID: &str = "QmZTne7vT227kcwn27tt1rSPvPKy1iQs6SgJA8dhwJBnbS";

    /// The spec's conforming forms without a port, the only ones the
    /// profile admits, give their SCID.
    #[test]
    fn accepts_conforming_dids() {
        for rest in [
            "example.com",
            "example.com:dids:issuer",
            "sub.example-1.co.uk:a_b:%41-.x",
            "xn--bcher-kva.example",
        ] {
            let did = format!("did:webvh:{SCID}:{rest}");
            assert_eq!(scid(&did), Some(SCID), "{did}");
        }
    }

    /// Each rule of §Method-Specific Identifier and of the profile's
    /// Domain item refuses a DID that breaks only it.
    #[test]
    fn refuses_nonconforming_dids() {
        let long_label = "a".repeat(64);
        let long_domain = format!("{}.com", "a.".repeat(125));
        for rest in [
            // Method prefix and SCID.
            "",
            "example.com:x/y",
            // Domain: one label, empty labels, bad characters, hyphens at
            // label ends, too long, IPv4 forms, a port, IDN.
            "localhost",
            "example..com",
            "example.com.",
            ".example.com",
            "ex_ample.com",
            "-example.com",
            "example-.com",
            &format!("{long_label}.com"),
            &long_domain,
            "1.2.3.4",
            "example.0x1F",
            "example.123",
            "example.com%3A3000",
            "example.com%3a3000",
            "b%C3%BCcher.example",
            // Path segments.
            "example.com:",
            "example.com:a::b",
            "example.com:.",
            "example.com:%2E%2E",
            "example.com:a%2Fb",
            "example.com:a%5Cb",
            "example.com:a%00",
            "example.com:%20a",
            "example.com:a%09",
            "example.com:a%2",
            "example.com:a%zz",
            "example.com:a%+1",
            "example.com:a%-1",
            "example.com:a#frag",
            "example.com:a?q",
        ] {
            let did = format!("did:webvh:{SCID}:{rest}");
            assert_eq!(scid(&did), None, "{did}");
        }
        for did in [
            format!("did:web:{SCID}:example.com"),
            format!("DID:webvh:{SCID}:example.com"),
            "did:webvh:{SCID}:example.com".to_owned(),
            format!("did:webvh:{}:example.com", &SCID[1..]),
            format!("did:webvh:{}0:example.com", &SCID[1..]),
        ] {
            assert_eq!(scid(&did), None, "{did}");
        }
    }
}
