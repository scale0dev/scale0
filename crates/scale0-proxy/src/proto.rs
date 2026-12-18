// SPDX-License-Identifier: BUSL-1.1
//! Protocol versioning between runtime components (RT-001).

use std::fmt;
use std::str::FromStr;

/// Header carrying the sender's protocol version.
pub const HEADER: &str = "x-scale0-proto";

/// `major.minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtoVersion {
    pub major: u32,
    pub minor: u32,
}

/// The version this build speaks.
pub const SUPPORTED: ProtoVersion = ProtoVersion { major: 1, minor: 0 };

impl fmt::Display for ProtoVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for ProtoVersion {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, b) = s
            .trim()
            .split_once('.')
            .ok_or_else(|| format!("`{s}` is not a protocol version (major.minor)"))?;
        Ok(Self {
            major: a.parse().map_err(|_| format!("bad major in `{s}`"))?,
            minor: b.parse().map_err(|_| format!("bad minor in `{s}`"))?,
        })
    }
}

/// The peer speaks an incompatible major version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("protocol mismatch: we speak {ours}, the peer sent {theirs}")]
pub struct ProtoMismatch {
    pub ours: ProtoVersion,
    pub theirs: String,
}

/// Accept a peer's version header. Same major is compatible whatever the minor: older minors
/// always work, and a newer minor only adds fields we ignore.
///
/// # Errors
/// [`ProtoMismatch`] for a different major or an unparsable header.
pub fn negotiate(header: Option<&str>) -> Result<ProtoVersion, ProtoMismatch> {
    let Some(raw) = header else {
        // Peers that predate the header are treated as 1.0.
        return Ok(SUPPORTED);
    };
    match raw.parse::<ProtoVersion>() {
        Ok(v) if v.major == SUPPORTED.major => Ok(v),
        _ => Err(ProtoMismatch {
            ours: SUPPORTED,
            theirs: raw.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_major_is_accepted_for_any_minor_and_other_majors_are_rejected() {
        for (hdr, ok) in [
            (Some("1.0"), true),
            (Some("1.7"), true),
            (None, true),
            (Some("2.0"), false),
            (Some("0.9"), false),
            (Some("garbage"), false),
            (Some("1"), false),
        ] {
            assert_eq!(negotiate(hdr).is_ok(), ok, "{hdr:?}");
        }
        let e = negotiate(Some("2.1")).unwrap_err();
        assert_eq!(e.ours, SUPPORTED);
        assert_eq!(e.theirs, "2.1");
    }
}
