use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("USB error: {0}")]
    Usb(#[from] rusb::Error),
    #[error("sensor replied with status 0x{0:04x}")]
    Status(u16),
    #[error("protocol error: {0}")]
    Proto(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("finger is already enrolled (user record {user_dbid}, finger {subtype:#x})")]
    Duplicate { user_dbid: u32, subtype: u16 },
    #[error("operation cancelled")]
    Cancelled,
    #[error("timed out waiting for the sensor")]
    Timeout,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// Errors after which the USB/TLS session can no longer be trusted and must be re-established.
    pub fn is_fatal(&self) -> bool {
        matches!(self, Error::Usb(_) | Error::Crypto(_) | Error::Timeout)
    }
}

impl Error {
    /// Errors that may mean the sensor silently lost its TLS session (e.g. across USB suspend).
    pub fn is_session_suspect(&self) -> bool {
        matches!(
            self,
            Error::Proto(_) | Error::Status(_) | Error::Crypto(_) | Error::Usb(_) | Error::Timeout
        )
    }
}

pub type Result<T> = std::result::Result<T, Error>;

macro_rules! proto {
    ($($arg:tt)*) => { $crate::error::Error::Proto(format!($($arg)*)) };
}
pub(crate) use proto;
