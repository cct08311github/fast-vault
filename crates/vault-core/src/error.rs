use std::fmt;

/// Messages never carry anything read from the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotKdbx,
    /// Major version of a KDBX file we do not read, or a 4.x newer than 4.1.
    UnsupportedVersion {
        major: u16,
        minor: u16,
    },
    Unsupported(&'static str),
    HeaderDamaged,
    KdfLimits,
    WrongKeyOrDamaged,
    Damaged(&'static str),
    TooLarge,
    BadXml,
    Random,
    /// The operation would have written something else than intended.
    SelfCheck,
    /// Entries or groups share an identifier; repair before changing anything.
    ReadOnly,
    WrongPassword,
    NotFound,
    /// A new password holds a KeePass substitution, which other programs
    /// would show as something else (design section 8).
    Placeholder,
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotKdbx => f.write_str("not a KDBX file"),
            Error::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported KDBX version {major}.{minor}")
            }
            Error::Unsupported(what) => write!(f, "unsupported: {what}"),
            Error::HeaderDamaged => f.write_str("the file header is damaged"),
            Error::KdfLimits => f.write_str("key derivation settings are outside the limits"),
            Error::WrongKeyOrDamaged => {
                f.write_str("wrong password, damaged file, or a key file is required")
            }
            Error::Damaged(what) => write!(f, "the file is damaged: {what}"),
            Error::TooLarge => f.write_str("too large"),
            Error::BadXml => f.write_str("invalid XML content"),
            Error::Random => f.write_str("the system random generator failed"),
            Error::SelfCheck => f.write_str("internal error: the written content does not match"),
            Error::ReadOnly => f.write_str("repair the duplicated identifiers first"),
            Error::WrongPassword => f.write_str("wrong password"),
            Error::NotFound => f.write_str("no such entry or group"),
            Error::Placeholder => {
                f.write_str("the password contains a KeePass substitution such as {TITLE}")
            }
        }
    }
}

impl std::error::Error for Error {}
