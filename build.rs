//! Extracts the Synaptics data blobs this driver needs from Lenovo's Windows driver, so that the
//! repository does not have to redistribute them.
//!
//! Set `VALIDITY_DRIVER_DLL` to `synaWudfBioUsb.dll` from Lenovo's package `nz3gf07w.exe`
//! (`tools/fetch-driver.sh` downloads and unpacks it; the Nix package does this automatically).
//! Every blob is verified by SHA-256, so a different DLL version fails loudly at build time.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

struct Blob {
    name: &'static str,
    /// (file offset, length) pieces that are concatenated.
    pieces: &'static [(usize, usize)],
    /// Encrypted command packets are stored with opcode 0x00; the driver sends them as 0x06.
    opcode_06: bool,
    sha256: &'static str,
}

/// synaWudfBioUsb.dll 5.3.3542.26 (Lenovo nz3gf07w.exe).
const DLL_SHA256: &str = "aed9f4246bbaca28776c05c169c734cae9763322b03dc00e4319320e1aa2294d";

#[rustfmt::skip]
const BLOBS: &[Blob] = &[
    Blob { name: "init_hardcoded", pieces: &[(0x173890, 580)], opcode_06: true, sha256: "3404634893ce32b7fca6b62846f665f41c9dedd5029f0daadc6d800f9567e65f" },
    Blob { name: "init_hardcoded_clean_slate", pieces: &[(0x16a3b0, 740)], opcode_06: true, sha256: "29d8b94221d850d1965e722d93223589dbff61c11182451a6a5b86dc5a3bc511" },
    Blob { name: "db_write_enable", pieces: &[(0x1769f0, 3620)], opcode_06: true, sha256: "9c94e0f3d2ef89d625c91d04999cefa0a8d846ef0a1842825bcde3cc8f032517" },
    Blob { name: "reset_blob", pieces: &[(0x173ae0, 12036)], opcode_06: true, sha256: "a2e7567075c126dca659bdb4c09c3ea4241508dfb32c7c9255f79090470f4013" },
    Blob { name: "calibration_blob_199", pieces: &[(0x113350, 112)], opcode_06: false, sha256: "d5019510e478789334663c9c330626f38b8828145bfeac19e1d7cf86b463431c" },
    Blob { name: "crt_hardcoded", pieces: &[(0x18a630, 420)], opcode_06: false, sha256: "ec5d900e5a79586d2cdbeec62240c6899d37475e0f46bb9efd3f5a4f32e827d2" },
    Blob { name: "partition_signature_9a", pieces: &[(0x1b7100, 256)], opcode_06: false, sha256: "aa67e62c9de7c7e9591fd449cc9594512c2494274f195a259350fc9f4d4cc108" },
    Blob { name: "capture_prog_199", pieces: &[(0x179ef0, 228), (0x179fe0, 420)], opcode_06: false, sha256: "1ca5f70d913faa0ef5a8db0289a169094348644fe633040931898359cb95c6d8" },
];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    println!("cargo:rerun-if-env-changed=VALIDITY_DRIVER_DLL");
    let dll_path = std::env::var_os("VALIDITY_DRIVER_DLL")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new("vendor").join("synaWudfBioUsb.dll"));
    println!("cargo:rerun-if-changed={}", dll_path.display());

    let dll = std::fs::read(&dll_path).unwrap_or_else(|e| {
        panic!(
            "\n\nCannot read the Synaptics Windows driver at {}: {e}\n\
             Run tools/fetch-driver.sh, or set VALIDITY_DRIVER_DLL to synaWudfBioUsb.dll from \
             Lenovo's nz3gf07w.exe.\n\n",
            dll_path.display()
        )
    });
    let got = hex(&Sha256::digest(&dll));
    if got != DLL_SHA256 {
        panic!(
            "\n\n{} is not the expected driver version (sha256 {got}, want {DLL_SHA256})\n\n",
            dll_path.display()
        );
    }

    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    for b in BLOBS {
        let mut data = Vec::new();
        if b.opcode_06 {
            data.push(0x06);
        }
        for &(off, len) in b.pieces {
            data.extend_from_slice(&dll[off..off + len]);
        }
        assert_eq!(
            hex(&Sha256::digest(&data)),
            b.sha256,
            "blob {} does not match",
            b.name
        );
        std::fs::write(out.join(format!("{}.bin", b.name)), data).unwrap();
    }
}
