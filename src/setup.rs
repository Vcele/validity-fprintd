//! One-time sensor setup: pairing, firmware upload and factory reset.
//!
//! Ported from python-validity (`init_flash.py`, `upload_fwext.py`, `sensor.factory_reset`),
//! cross-checked against the Windows driver (`CBiometricDevice::DoPairing`,
//! `UpdateFirmwareExtension`). Pairing and factory reset erase every enrolled fingerprint.

// `generic_array` is deprecated upstream, but it is what the RustCrypto 0.10 crates still use.
#![allow(deprecated)]

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes256;
use log::info;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;
use sha2::{Digest, Sha256};

use crate::blobs;
use crate::bytes::{check_status, Reader, Writer};
use crate::error::{proto, Result};
use crate::link::Link;
use crate::tls::{hmac_sha256, prf};

/// Flash layout written by the Windows driver for this sensor family (id, type, access, offset, size).
const LAYOUT: [(u8, u8, u16, u32, u32); 5] = [
    (1, 4, 7, 0x0000_1000, 0x0000_1000), // cert store
    (2, 1, 2, 0x0000_2000, 0x0003_e000), // firmware extension
    (5, 5, 3, 0x0004_0000, 0x0000_8000), // unknown
    (6, 6, 3, 0x0004_8000, 0x0000_8000), // calibration data
    (4, 3, 5, 0x0005_0000, 0x0008_0000), // template database
];

/// Known SPI flash chips: (jedec0, jedec1, size, sector size, sector erase command).
const FLASH_ICS: &[(&str, u16, u16, u32, u32, u8)] = &[
    ("W25Q80B", 0xef, 0x40, 1 << 20, 0x1000, 0x20),
    ("W25Q40B", 0xef, 0x40, 1 << 19, 0x1000, 0x20),
    ("MX25V8035F", 0xc2, 0x23, 1 << 20, 0x1000, 0x20),
    ("MX25L4006E", 0xc2, 0x20, 1 << 19, 0x1000, 0x20),
    ("GD25Q80C", 0xc8, 0x40, 1 << 20, 0x1000, 0x20),
    ("AT25SF081", 0x1f, 0x85, 1 << 20, 0x1000, 0x20),
    ("EN25Q40", 0x1c, 0x30, 1 << 19, 0x1000, 0x20),
];

/// The vendor's fixed key that signs the host certificate during pairing.
fn hs_key() -> SecretKey {
    let pw = blobs::PASSWORD_HARDCODED;
    let mut seed = b"HS_KEY_PAIR_GEN".to_vec();
    seed.extend_from_slice(&pw[0x10..]);
    seed.extend_from_slice(&[0xaa, 0xaa]);
    let mut k = prf(&pw[..0x10], &seed, 0x20);
    k.reverse(); // little-endian scalar
    SecretKey::from_slice(&k).expect("hardcoded handshake key is valid")
}

fn le32(be: &[u8]) -> Vec<u8> {
    let mut v = be.to_vec();
    v.reverse();
    v
}

/// Host certificate: our public key, signed with the vendor handshake key.
fn make_cert(public: &p256::PublicKey) -> Vec<u8> {
    let pt = public.to_encoded_point(false);
    let mut msg = Writer::new().u32(0x17).u32(0x20).build();
    msg.extend(le32(pt.x().unwrap()));
    msg.extend_from_slice(&[0; 0x24]);
    msg.extend(le32(pt.y().unwrap()));
    msg.extend_from_slice(&[0; 0x4c]);
    let sig: DerSignature = SigningKey::from(&hs_key()).sign(&msg);
    msg.extend_from_slice(&(sig.as_bytes().len() as u32).to_le_bytes());
    msg.extend_from_slice(sig.as_bytes());
    msg.resize(444, 0);
    msg
}

/// Private key blob for the cert partition, bound to this host via the DMI-derived keys.
fn encrypt_key(link: &Link, secret: &SecretKey) -> Vec<u8> {
    let pt = secret.public_key().to_encoded_point(false);
    let mut m = le32(pt.x().unwrap());
    m.extend(le32(pt.y().unwrap()));
    m.extend(le32(&secret.to_bytes()));
    let pad = 16 - m.len() % 16;
    m.extend(std::iter::repeat_n(pad as u8, pad));

    let (enc, val) = link.tls.psk_keys();
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv).expect("OS RNG unavailable");
    let cipher = Aes256::new(GenericArray::from_slice(enc));
    let mut c = iv.to_vec();
    let mut prev = iv;
    for chunk in m.chunks(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        for (b, p) in block.iter_mut().zip(prev) {
            *b ^= p;
        }
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(&block);
        c.extend_from_slice(&block);
    }
    let mac = hmac_sha256(val, &[&c]);
    let mut out = vec![2u8];
    out.extend(c);
    out.extend_from_slice(&mac);
    out
}

fn with_hdr(id: u16, body: &[u8]) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    v.extend_from_slice(&(body.len() as u16).to_le_bytes());
    v.extend_from_slice(body);
    v
}

/// Pairs an unpaired (or factory-reset) sensor with this computer. Erases all fingerprints.
pub fn pair(link: &mut Link) -> Result<()> {
    let info = link.flash_info()?;
    if !info.partitions.is_empty() {
        return Err(proto!(
            "sensor is already paired ({} partitions); factory-reset it first",
            info.partitions.len()
        ));
    }
    let (name, _, _, size, sector, erase) = *FLASH_ICS
        .iter()
        .find(|ic| (ic.1, ic.2) == info.jedec && ic.3 == info.size())
        .ok_or_else(|| {
            proto!(
                "unknown flash chip {:x?}, {} bytes",
                info.jedec,
                info.size()
            )
        })?;
    info!("flash chip {name}, {size} bytes; partitioning");

    check_status(&link.usb.cmd(blobs::RESET_BLOB)?)?;

    let client = SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);

    let mut table = Vec::new();
    for (id, typ, access, offset, psize) in LAYOUT {
        let p = Writer::new()
            .u8(id)
            .u8(typ)
            .u16(access)
            .u32(offset)
            .u32(psize)
            .build();
        table.extend_from_slice(&p);
        table.extend_from_slice(&[0; 4]);
        table.extend_from_slice(&Sha256::digest(&p));
    }
    table.extend_from_slice(blobs::PARTITION_SIGNATURE);

    let mut cmd = vec![0x4f, 0, 0, 0, 0];
    let flash_params = Writer::new()
        .u32(size)
        .u32(sector)
        .u16(0)
        .u8(erase)
        .u8(0)
        .build();
    cmd.extend(with_hdr(0, &flash_params));
    cmd.extend(with_hdr(1, &table));
    cmd.extend(with_hdr(5, &make_cert(&client.public_key())));
    cmd.extend(with_hdr(3, blobs::CRT_HARDCODED));
    let rsp = link.cmd_ok(&cmd)?;
    let mut r = Reader::new(&rsp);
    let crt_len = r.u32()? as usize;
    link.tls.set_cert(r.take(crt_len)?);

    link.cmd_ok(&[0x01])?;

    // Fetch the sensor's newly generated, firmware-signed ECDH key.
    let rsp = link.usb.cmd(&[0x50]);
    let cleanup = link.call_cleanups();
    let rsp = rsp?;
    cleanup?;
    check_status(&rsp)?;
    let body = &rsp[2..];
    let l = Reader::new(body).u32()? as usize;
    if l != body.len() || body.len() < 400 {
        return Err(proto!("unexpected ECDH reply length"));
    }
    let (zeros, ecdh) = body[4..].split_at(body.len() - 4 - 400);
    if zeros.iter().any(|&b| b != 0) {
        return Err(proto!("unexpected data in ECDH reply"));
    }
    link.tls.handle_ecdh(ecdh)?;
    let blob = encrypt_key(link, &client);
    link.tls.handle_priv(&blob)?;
    link.tls.handshake(&mut link.usb)?;

    for p in [1, 2, 5, 6, 4] {
        link.erase_flash(p)?;
    }
    let cert = link.tls.make_tls_flash()?;
    link.write_flash(1, 0, &cert)?;
    info!("paired; rebooting sensor");
    let _ = link.reboot();
    Ok(())
}

/// Uploads the firmware extension (`6_07f_lenovo_mis_qm.xpfwext` from Lenovo's driver package).
pub fn upload_firmware(link: &mut Link, file: &[u8]) -> Result<()> {
    if let Some(fw) = link.fw_info(2)? {
        info!(
            "firmware {}.{} already present, nothing to do",
            fw.major, fw.minor
        );
        return Ok(());
    }
    link.write_hw_reg32(0x8000_205c, 7)?;
    let reg = link.read_hw_reg32(0x8000_2080)?;
    if !matches!(reg, 2 | 3) {
        return Err(proto!(
            "unexpected register value {reg:#x} before firmware upload"
        ));
    }
    let (major, minor) = link.identify_sensor()?;
    info!(
        "uploading firmware to {}",
        crate::sensor::sensor_name(major, minor)?
    );

    let start = file
        .iter()
        .position(|&b| b == 0x1a)
        .ok_or_else(|| proto!("not an .xpfwext file"))?
        + 1;
    let body = &file[start..];
    if body.len() < 0x100 {
        return Err(proto!("firmware file too short"));
    }
    let (fw, signature) = body.split_at(body.len() - 0x100);
    link.write_flash_all(2, 0, fw)?;
    link.write_fw_signature(2, signature)?;
    let fwi = link
        .fw_info(2)?
        .ok_or_else(|| proto!("firmware not detected after upload"))?;
    info!(
        "firmware {}.{} ({} modules) uploaded; rebooting sensor",
        fwi.major, fwi.minor, fwi.modules
    );
    let _ = link.reboot();
    Ok(())
}

/// Wipes the pairing, the firmware extension and all fingerprints.
pub fn factory_reset(link: &mut Link) -> Result<()> {
    check_status(&link.usb.cmd(blobs::RESET_BLOB)?)?;
    let mut cmd = vec![0x10];
    cmd.extend_from_slice(&[0; 0x61]);
    check_status(&link.usb.cmd(&cmd)?)?;
    let _ = link.usb.cmd(&[0x05, 0x02, 0x00]);
    info!("factory reset done; sensor is rebooting");
    Ok(())
}
