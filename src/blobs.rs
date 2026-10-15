//! Opaque blobs and tables for the 06cb:009a sensor.
//!
//! The Synaptics data is not part of this repository: `build.rs` extracts it from Lenovo's
//! Windows driver (`synaWudfBioUsb.dll`) and verifies it by SHA-256. The encrypted packets can
//! only be replayed; their key lives in the sensor ROM (see PROTOCOL.md).

/// Sent in plain text right after USB init (command 0x06, encrypted by the vendor).
pub const INIT_HARDCODED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init_hardcoded.bin"));
/// Sent instead when the firmware extension is not loaded yet.
pub const INIT_HARDCODED_CLEAN_SLATE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/init_hardcoded_clean_slate.bin"));
/// Must precede any write to the template database / flash.
pub const DB_WRITE_ENABLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/db_write_enable.bin"));
/// Wipes pairing; only used by an explicit factory reset.
#[allow(dead_code)]
pub const RESET_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/reset_blob.bin"));

/// Certificate block sent when partitioning the flash during pairing (python-validity `crt_hardcoded`).
pub const CRT_HARDCODED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/crt_hardcoded.bin"));
/// Vendor signature over the hardcoded partition table (06cb:009a / 138a:0097 layout).
pub const PARTITION_SIGNATURE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/partition_signature_9a.bin"));

/// Initial capture program for ROM 6.7 and sensor type 0x199.
pub const CAPTURE_PROG_199: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/capture_prog_199.bin"));
pub const CALIBRATION_BLOB_199: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/calibration_blob_199.bin"));

/// `SensorTypeInfo` for type 0x199 (57K0 FM-3367-xxx).
pub struct SensorTypeInfo {
    pub bytes_per_line: usize,
    pub repeat_multiplier: u8,
    pub lines_per_calibration_data: usize,
    pub line_width: usize,
    pub calibration_blob: &'static [u8],
}

pub const TYPE_199: SensorTypeInfo = SensorTypeInfo {
    bytes_per_line: 120,
    repeat_multiplier: 2,
    lines_per_calibration_data: 112,
    line_width: 112,
    calibration_blob: CALIBRATION_BLOB_199,
};

// LED patterns (command 0x39).
pub const LED_OFF: [u8; 125] = {
    let mut b = [0u8; 125];
    b[0] = 0x39;
    b
};

/// Public key that signs the sensor's ECDH parameters (hardcoded in synaWudfBioUsb.dll).
pub const FW_PUBKEY_X: [u8; 32] =
    hex_literal(b"f727653b4e16ce0665a6894d7f3a30d7d0a0be310d1292a743671fdf69f6a8d3");
pub const FW_PUBKEY_Y: [u8; 32] =
    hex_literal(b"a85538f8b6bec50d6eef8bd5f4d07a886243c58b2393948df761a84721a6ca94");

/// Pre-shared secrets used to derive the pairing keys from the host's DMI data. They do not
/// appear verbatim in the driver package; values as published by python-validity (MIT).
pub const PASSWORD_HARDCODED: [u8; 32] =
    hex_literal(b"717cd72d0962bc4a2846138dbb2c24192512a76407065f383846139d4bec2033");
pub const GWK_SIGN_HARDCODED: [u8; 32] =
    hex_literal(b"3a4c76b76a97981d1274247e166610e77f4d9c9d07d3c728e532916bdd28b454");

/// Compile-time hex decoder so the tables above stay greppable against the references.
pub const fn hex_literal<const N: usize>(s: &[u8]) -> [u8; N] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    }
    assert!(s.len() == N * 2, "hex literal has the wrong length");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = nib(s[2 * i]) << 4 | nib(s[2 * i + 1]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracted_blobs_have_expected_shape() {
        // Encrypted command packets: opcode 06, header 02 00 00 01.
        for b in [
            INIT_HARDCODED,
            INIT_HARDCODED_CLEAN_SLATE,
            DB_WRITE_ENABLE,
            RESET_BLOB,
        ] {
            assert_eq!(&b[..5], &[0x06, 0x02, 0x00, 0x00, 0x01]);
        }
        assert_eq!(CAPTURE_PROG_199.len(), 648);
        assert_eq!(CALIBRATION_BLOB_199.len(), TYPE_199.line_width);
        assert_eq!(PARTITION_SIGNATURE.len(), 256);
    }

    #[test]
    fn hex_literal_decodes() {
        assert_eq!(hex_literal::<2>(b"a0Ff"), [0xa0, 0xff]);
    }
}
