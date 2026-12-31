//! Port of Check/Checksum.php.

pub mod eac;
mod rijndael;
pub mod whipper;
pub mod xld;

use crate::ripper::Ripper;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumState {
    Ok,
    Invalid,
    Missing,
}

impl ChecksumState {
    pub fn as_str(self) -> &'static str {
        match self {
            ChecksumState::Ok => "checksum_ok",
            ChecksumState::Invalid => "checksum_invalid",
            ChecksumState::Missing => "checksum_missing",
        }
    }
}

/// Validates a log file's raw bytes.
pub fn validate(data: &[u8], ripper: Ripper) -> Result<ChecksumState, String> {
    match ripper {
        Ripper::Whipper => Ok(whipper::validate(data)),
        Ripper::Eac => Ok(eac::validate(data)),
        Ripper::Xld => Ok(xld::validate(data)),
        Ripper::Unknown => Err("Unknown ripper: unknown".into()),
    }
}
