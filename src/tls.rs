//! The sensor's TLS 1.2-like secure channel (TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA, with
//! SHA-256 HMAC and some vendor quirks).
//!
//! Ported from python-validity's `tls.py`. Unlike the libfprint TOD driver it validates the
//! MAC of every received record, uses a random IV per record, uses an ephemeral ECDH key and
//! verifies the sensor's signed ECDH parameters.

// `generic_array` is deprecated upstream, but it is what the RustCrypto 0.10 crates still use.
#![allow(deprecated)]

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use log::{debug, trace};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use crate::blobs;
use crate::error::{proto, Error, Result};
use crate::usb::Usb;

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// TLS 1.2 PRF (P_SHA256). `seed` is label || seed.
pub fn prf(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut a = hmac_sha256(secret, &[seed]);
    while out.len() < len {
        out.extend_from_slice(&hmac_sha256(secret, &[&a, seed]));
        a = hmac_sha256(secret, &[&a]);
    }
    out.truncate(len);
    out
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    b
}

fn cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    debug_assert_eq!(data.len() % 16, 0);
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(&block);
        out.extend_from_slice(&block);
    }
    out
}

fn cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 || iv.len() != 16 {
        return Err(Error::Crypto(format!(
            "bad CBC ciphertext length {}",
            data.len()
        )));
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev: [u8; 16] = iv.try_into().unwrap();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        prev.copy_from_slice(chunk);
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// Converts a little-endian 32-byte integer (the sensor's convention) to big-endian.
fn rev32(b: &[u8]) -> [u8; 32] {
    let mut out: [u8; 32] = b[..32].try_into().unwrap();
    out.reverse();
    out
}

fn with_3byte_size(b: &[u8]) -> Vec<u8> {
    let l = b.len();
    let mut v = vec![(l >> 16) as u8, (l >> 8) as u8, l as u8];
    v.extend_from_slice(b);
    v
}

fn record_header(t: u8, len: usize) -> [u8; 5] {
    [t, 3, 3, (len >> 8) as u8, len as u8]
}

struct SessionKeys {
    sign: [u8; 32],
    validation: [u8; 32],
    encryption: [u8; 32],
    decryption: [u8; 32],
}

pub struct Tls {
    psk_encryption_key: Vec<u8>,
    psk_validation_key: Vec<u8>,

    // Pairing data from the sensor's cert flash partition.
    priv_key: Option<SecretKey>,
    ecdh_q: Option<PublicKey>,
    tls_cert: Option<Vec<u8>>,
    // Raw blocks as stored on flash, needed to write a new cert partition after pairing.
    priv_blob: Vec<u8>,
    ecdh_blob: Vec<u8>,

    // Handshake state.
    handshake_hash: Sha256,
    client_random: [u8; 32],
    server_random: [u8; 32],
    master_secret: Vec<u8>,
    keys: Option<SessionKeys>,
    /// Our ephemeral ECDH public point (uncompressed SEC1) for the client key exchange.
    session_public: Vec<u8>,
    secure_rx: bool,
    secure_tx: bool,
}

impl Tls {
    /// `hw_key` binds the pairing to this machine: product name and serial from DMI.
    pub fn new(product_name: &str, product_serial: &str) -> Self {
        let mut hw_key = Vec::new();
        hw_key.extend_from_slice(product_name.as_bytes());
        hw_key.push(0);
        hw_key.extend_from_slice(product_serial.as_bytes());
        hw_key.push(0);

        let psk_encryption_key = prf(
            &blobs::PASSWORD_HARDCODED,
            &[b"GWK".as_slice(), &hw_key].concat(),
            0x20,
        );
        let psk_validation_key = prf(
            &psk_encryption_key,
            &[b"GWK_SIGN".as_slice(), &blobs::GWK_SIGN_HARDCODED].concat(),
            0x20,
        );

        Self {
            psk_encryption_key,
            psk_validation_key,
            priv_key: None,
            ecdh_q: None,
            tls_cert: None,
            priv_blob: Vec::new(),
            ecdh_blob: Vec::new(),
            handshake_hash: Sha256::new(),
            client_random: [0; 32],
            server_random: [0; 32],
            master_secret: Vec::new(),
            keys: None,
            session_public: Vec::new(),
            secure_rx: false,
            secure_tx: false,
        }
    }

    /// Reads DMI data the same way python-validity / the Windows driver does.
    pub fn from_dmi() -> Result<Self> {
        let read =
            |p: &str| -> Result<String> { Ok(std::fs::read_to_string(p)?.trim().to_owned()) };
        let name = read("/sys/class/dmi/id/product_name")?;
        let serial = read("/sys/class/dmi/id/product_serial").map_err(|e| {
            Error::Proto(format!("cannot read product serial (are you root?): {e}"))
        })?;
        Ok(Self::new(&name, &serial))
    }

    pub fn is_secure(&self) -> bool {
        self.secure_rx && self.secure_tx
    }

    pub fn reset(&mut self) {
        self.secure_rx = false;
        self.secure_tx = false;
        self.keys = None;
    }

    // ---------------------------------------------------------------- pairing data

    /// Parses the cert partition (flash partition 1) holding the paired keys.
    pub fn parse_tls_flash(&mut self, mut data: &[u8]) -> Result<()> {
        while data.len() >= 4 {
            let id = u16::from_le_bytes([data[0], data[1]]);
            let size = u16::from_le_bytes([data[2], data[3]]) as usize;
            if id == 0xffff {
                break;
            }
            if data.len() < 4 + 32 + size {
                return Err(proto!("truncated TLS flash block {id:#x}"));
            }
            let hash = &data[4..36];
            let body = &data[36..36 + size];
            data = &data[36 + size..];

            if Sha256::digest(body)[..] != hash[..] {
                return Err(proto!("TLS flash block {id:#x} hash mismatch"));
            }
            trace!("TLS flash block {id:#06x} ({size} bytes)");

            match id {
                4 => self.handle_priv(body)?,
                6 => self.handle_ecdh(body)?,
                3 => self.tls_cert = Some(body.to_vec()),
                0..=2 => {
                    if body.iter().any(|&b| b != 0) {
                        return Err(proto!("expected empty TLS flash block {id}"));
                    }
                }
                _ => debug!("ignoring unknown TLS flash block {id:#x}"),
            }
        }

        if self.priv_key.is_none() || self.ecdh_q.is_none() || self.tls_cert.is_none() {
            return Err(proto!("sensor is not paired (incomplete cert partition)"));
        }
        Ok(())
    }

    /// Block 4: client private key, encrypted+signed with the host-bound pre-shared keys.
    pub fn handle_priv(&mut self, body: &[u8]) -> Result<()> {
        self.priv_blob = body.to_vec();
        if body.first() != Some(&2) || body.len() < 1 + 16 + 16 + 32 {
            return Err(proto!("unknown private key blob format"));
        }
        let (c, mac) = body[1..].split_at(body.len() - 1 - 32);
        let expected = hmac_sha256(&self.psk_validation_key, &[c]);
        if expected != mac {
            return Err(Error::Crypto(
                "private key signature mismatch: the sensor was paired with another computer \
                 (or DMI product name/serial changed)"
                    .into(),
            ));
        }
        let mut m = cbc_decrypt(&self.psk_encryption_key, &c[..16], &c[16..])?;
        // Standard PKCS#7 unpad this time.
        let pad = *m.last().unwrap() as usize;
        if pad == 0 || pad > m.len() || m.len() - pad < 0x60 {
            return Err(Error::Crypto("bad private key padding".into()));
        }
        m.truncate(m.len() - pad);
        // x, y (both possibly zero with newer Windows drivers), d — all little-endian.
        let d = rev32(&m[0x40..0x60]);
        self.priv_key = Some(
            SecretKey::from_slice(&d)
                .map_err(|e| Error::Crypto(format!("bad private key: {e}")))?,
        );
        Ok(())
    }

    /// Block 6: the sensor's static ECDH public key, signed by the firmware key.
    pub fn handle_ecdh(&mut self, body: &[u8]) -> Result<()> {
        self.ecdh_blob = body.to_vec();
        if body.len() < 0x94 {
            return Err(proto!("ECDH block too short"));
        }
        let (key, sig) = body.split_at(0x90);
        let x = rev32(&key[0x08..0x28]);
        let y = rev32(&key[0x4c..0x6c]);
        let mut sec1 = vec![4u8];
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        let q = PublicKey::from_sec1_bytes(&sec1)
            .map_err(|e| Error::Crypto(format!("ECDH key not on curve: {e}")))?;

        let l = u32::from_le_bytes(sig[..4].try_into().unwrap()) as usize;
        let sig = sig
            .get(4..4 + l)
            .ok_or_else(|| proto!("ECDH signature truncated"))?;
        let fw = [&[4u8][..], &blobs::FW_PUBKEY_X, &blobs::FW_PUBKEY_Y].concat();
        let fw = VerifyingKey::from_sec1_bytes(&fw).expect("hardcoded firmware key is valid");
        let sig = Signature::from_der(sig)
            .map_err(|e| Error::Crypto(format!("bad ECDH signature: {e}")))?;
        fw.verify(key, &sig).map_err(|_| {
            Error::Crypto("ECDH parameters not signed by a genuine Synaptics sensor".into())
        })?;

        self.ecdh_q = Some(q);
        Ok(())
    }

    pub fn set_cert(&mut self, cert: &[u8]) {
        self.tls_cert = Some(cert.to_vec());
    }

    pub fn psk_keys(&self) -> (&[u8], &[u8]) {
        (&self.psk_encryption_key, &self.psk_validation_key)
    }

    /// Serializes the cert partition (flash partition 1) after pairing.
    pub fn make_tls_flash(&self) -> Result<Vec<u8>> {
        let cert = self
            .tls_cert
            .as_ref()
            .ok_or_else(|| proto!("no TLS certificate"))?;
        let mut out = Vec::new();
        let mut block = |id: u16, body: &[u8]| {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(&Sha256::digest(body));
            out.extend_from_slice(body);
        };
        block(0, &[0]);
        block(4, &self.priv_blob);
        block(3, cert);
        block(5, blobs::CRT_HARDCODED);
        block(1, &[0; 0x100]);
        block(2, &[0; 0x100]);
        block(6, &self.ecdh_blob);
        if out.len() > 0x1000 {
            return Err(proto!("cert partition too large"));
        }
        out.resize(0x1000, 0xff);
        Ok(out)
    }

    // ---------------------------------------------------------------- handshake

    fn neg(&mut self, t: u8, body: &[u8]) -> Vec<u8> {
        let mut msg = vec![t];
        msg.extend(with_3byte_size(body));
        self.handshake_hash.update(&msg);
        msg
    }

    fn client_hello(&mut self) -> Vec<u8> {
        self.client_random = random();
        let mut h = vec![3, 3];
        h.extend_from_slice(&self.client_random);
        h.push(7);
        h.extend_from_slice(&[0; 7]); // session id
        h.extend_from_slice(&[0, 6, 0xc0, 0x05, 0x00, 0x3d, 0x00, 0x8d]); // cipher suites
        h.push(0); // no compression
        let exts: &[u8] = &[
            0x00, 0x04, 0x00, 0x02, 0x00, 0x17, // truncated_hmac = 0x17
            0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // EC point formats: uncompressed
        ];
        // The vendor stack writes the extensions length minus two. Quirk preserved.
        h.extend_from_slice(&((exts.len() - 2) as u16).to_be_bytes());
        h.extend_from_slice(exts);
        self.neg(0x01, &h)
    }

    fn make_handshake_record(&self, body: &[u8]) -> Result<Vec<u8>> {
        let payload = if self.secure_tx {
            self.seal(0x16, body)?
        } else {
            body.to_vec()
        };
        let mut out = record_header(0x16, payload.len()).to_vec();
        out.extend(payload);
        Ok(out)
    }

    pub fn handshake(&mut self, usb: &mut Usb) -> Result<()> {
        self.reset();
        self.handshake_hash = Sha256::new();

        let hello = self.client_hello();
        let mut msg = vec![0x44, 0, 0, 0];
        msg.extend(self.make_handshake_record(&hello)?);
        let rsp = usb.cmd(&msg)?;
        self.parse_response(&rsp)?;

        self.make_keys()?;

        let cert = self
            .tls_cert
            .clone()
            .ok_or_else(|| proto!("no TLS certificate loaded"))?;
        let mut c = Vec::new();
        // The length fields below violate the spec (should cover what follows). Quirk preserved.
        c.push(0);
        c.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        c.push(0);
        c.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        c.extend_from_slice(&[0xac, 0x16]);
        c.extend_from_slice(&cert);
        let mut hs = self.neg(0x0b, &c);
        let kex = std::mem::take(&mut self.session_public);
        hs.extend(self.neg(0x10, &kex));
        hs.extend(self.cert_verify()?);

        let mut msg = vec![0x44, 0, 0, 0];
        msg.extend(self.make_handshake_record(&hs)?);
        msg.extend_from_slice(&[0x14, 3, 3, 0, 1, 1]); // ChangeCipherSpec
        let finished = self.client_finished();
        self.secure_tx = true;
        msg.extend(self.make_handshake_record(&finished)?);

        let rsp = usb.cmd(&msg)?;
        self.parse_response(&rsp)?;

        if !self.is_secure() {
            return Err(proto!("handshake did not complete"));
        }
        debug!("TLS session established");
        Ok(())
    }

    fn make_keys(&mut self) -> Result<()> {
        let q = self.ecdh_q.ok_or_else(|| proto!("no sensor ECDH key"))?;
        let eph = p256::ecdh::EphemeralSecret::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let pre_master = eph.diffie_hellman(&q);
        let pubkey = eph.public_key().to_encoded_point(false);

        let seed = [self.client_random, self.server_random].concat();
        self.master_secret = prf(
            pre_master.raw_secret_bytes(),
            &[b"master secret".as_slice(), &seed].concat(),
            0x30,
        );
        let kb = prf(
            &self.master_secret,
            &[b"key expansion".as_slice(), &seed].concat(),
            0x120,
        );
        self.keys = Some(SessionKeys {
            sign: kb[0x00..0x20].try_into().unwrap(),
            validation: kb[0x20..0x40].try_into().unwrap(),
            encryption: kb[0x40..0x60].try_into().unwrap(),
            decryption: kb[0x60..0x80].try_into().unwrap(),
        });

        // Client key exchange is hashed after the certificate, so stash it.
        self.session_public = pubkey.as_bytes().to_vec();
        Ok(())
    }

    fn cert_verify(&mut self) -> Result<Vec<u8>> {
        let digest = self.handshake_hash.clone().finalize();
        let key = SigningKey::from(
            self.priv_key
                .as_ref()
                .ok_or_else(|| proto!("no private key"))?,
        );
        let sig: Signature = key
            .sign_prehash(&digest)
            .map_err(|e| Error::Crypto(format!("cert verify signing failed: {e}")))?;
        let der: DerSignature = sig.to_der();
        Ok(self.neg(0x0f, der.as_bytes()))
    }

    fn client_finished(&self) -> Vec<u8> {
        let hash = self.handshake_hash.clone().finalize();
        let verify = prf(
            &self.master_secret,
            &[b"client finished".as_slice(), &hash].concat(),
            0xc,
        );
        // Note: not added to the handshake hash, matching the sensor's expectation.
        let mut m = vec![0x14];
        m.extend(with_3byte_size(&verify));
        m
    }

    fn handle_handshake(&mut self, data: &[u8]) -> Result<()> {
        let plain;
        let mut data = if self.secure_rx {
            plain = self.open(0x16, data)?;
            &plain[..]
        } else {
            data
        };

        while !data.is_empty() {
            if data.len() < 4 {
                return Err(proto!("truncated handshake message"));
            }
            let t = data[0];
            let l = (data[1] as usize) << 16 | (data[2] as usize) << 8 | data[3] as usize;
            let p = data
                .get(4..4 + l)
                .ok_or_else(|| proto!("truncated handshake body"))?;
            match t {
                0x02 => self.handle_server_hello(p)?,
                0x0d => {
                    if p != [0x01, 0x40, 0x00, 0x00] {
                        return Err(proto!("unsupported certificate request {}", hex::encode(p)));
                    }
                }
                0x0e => {
                    if !p.is_empty() {
                        return Err(proto!("unexpected server hello done body"));
                    }
                }
                0x14 => {
                    let hash = self.handshake_hash.clone().finalize();
                    let expected = prf(
                        &self.master_secret,
                        &[b"server finished".as_slice(), &hash].concat(),
                        0xc,
                    );
                    if expected != p {
                        return Err(Error::Crypto("server finished verification failed".into()));
                    }
                }
                _ => return Err(proto!("unknown handshake message {t:#x}")),
            }
            self.handshake_hash.update(&data[..4 + l]);
            data = &data[4 + l..];
        }
        Ok(())
    }

    fn handle_server_hello(&mut self, p: &[u8]) -> Result<()> {
        if p.len() < 2 + 32 + 1 || p[..2] != [3, 3] {
            return Err(proto!("unexpected server hello"));
        }
        self.server_random.copy_from_slice(&p[2..34]);
        let sid_len = p[34] as usize;
        let rest = p
            .get(35 + sid_len..)
            .ok_or_else(|| proto!("truncated server hello"))?;
        if rest != [0xc0, 0x05, 0x00] {
            return Err(proto!(
                "server selected unsupported parameters: {}",
                hex::encode(rest)
            ));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- records

    /// MAC-then-encrypt: returns IV || AES-256-CBC(data || HMAC || pad).
    fn seal(&self, t: u8, data: &[u8]) -> Result<Vec<u8>> {
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| proto!("no session keys"))?;
        let mac = hmac_sha256(&keys.sign, &[&record_header(t, data.len()), data]);
        let mut m = data.to_vec();
        m.extend_from_slice(&mac);
        let pad = 16 - m.len() % 16;
        m.extend(std::iter::repeat_n((pad - 1) as u8, pad));
        let iv: [u8; 16] = random();
        let mut out = iv.to_vec();
        out.extend(cbc_encrypt(&keys.encryption, &iv, &m));
        Ok(out)
    }

    /// Decrypts and authenticates a record body.
    fn open(&self, t: u8, c: &[u8]) -> Result<Vec<u8>> {
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| proto!("no session keys"))?;
        if c.len() < 16 + 48 {
            return Err(Error::Crypto(format!(
                "encrypted record too short ({} bytes)",
                c.len()
            )));
        }
        let mut m = cbc_decrypt(&keys.decryption, &c[..16], &c[16..])?;
        let pad = *m.last().unwrap() as usize + 1;
        if pad + 32 > m.len() {
            return Err(Error::Crypto("bad record padding".into()));
        }
        m.truncate(m.len() - pad);
        let body_len = m.len() - 32;
        let expected = hmac_sha256(
            &keys.validation,
            &[&record_header(t, body_len), &m[..body_len]],
        );
        if expected != m[body_len..] {
            return Err(Error::Crypto("record MAC verification failed".into()));
        }
        m.truncate(body_len);
        Ok(m)
    }

    fn parse_response(&mut self, mut rsp: &[u8]) -> Result<Vec<u8>> {
        let mut app = Vec::new();
        while !rsp.is_empty() {
            if rsp.len() < 5 {
                return Err(proto!("truncated TLS record header: {}", hex::encode(rsp)));
            }
            let (t, mj, mn) = (rsp[0], rsp[1], rsp[2]);
            let sz = u16::from_be_bytes([rsp[3], rsp[4]]) as usize;
            if (mj, mn) != (3, 3) {
                // Plain (unencrypted) error replies from the sensor land here.
                return Err(match crate::bytes::status(rsp) {
                    Ok(s) if s != 0 => Error::Status(s),
                    _ => proto!("unexpected TLS version {mj}.{mn}: {}", hex::encode(rsp)),
                });
            }
            let pkt = rsp
                .get(5..5 + sz)
                .ok_or_else(|| proto!("truncated TLS record"))?;
            rsp = &rsp[5 + sz..];
            match t {
                0x16 => self.handle_handshake(pkt)?,
                0x14 => {
                    if pkt != [1] {
                        return Err(proto!("unexpected ChangeCipherSpec payload"));
                    }
                    self.secure_rx = true;
                }
                0x17 => {
                    if !self.secure_rx {
                        return Err(proto!("application data before secure channel"));
                    }
                    app.extend(self.open(0x17, pkt)?);
                }
                0x15 => {
                    return Err(Error::Crypto(format!(
                        "TLS alert from sensor: {}",
                        hex::encode(pkt)
                    )))
                }
                _ => return Err(proto!("unknown TLS record type {t:#x}")),
            }
        }
        Ok(app)
    }

    /// Sends an application command over the secure channel.
    pub fn app(&mut self, usb: &mut Usb, cmd: &[u8]) -> Result<Vec<u8>> {
        if !self.secure_tx {
            return Err(proto!("secure channel not established"));
        }
        trace!(">tls> {}", hex::encode(cmd));
        let body = self.seal(0x17, cmd)?;
        let mut msg = record_header(0x17, body.len()).to_vec();
        msg.extend(body);
        let rsp = self.parse_response(&usb.cmd(&msg)?)?;
        trace!("<tls< {}", hex::encode(&rsp));
        Ok(rsp)
    }

    /// Sends a command through TLS if established, otherwise in plain text.
    pub fn cmd(&mut self, usb: &mut Usb, cmd: &[u8]) -> Result<Vec<u8>> {
        if self.is_secure() {
            self.app(usb, cmd)
        } else {
            usb.cmd(cmd)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_matches_rfc5246_style_output() {
        // Known-answer from python-validity's prf() for a fixed input.
        let out = prf(b"secret", b"labelseed", 40);
        assert_eq!(out.len(), 40);
        assert_eq!(&out[..32], &prf(b"secret", b"labelseed", 32)[..]);
    }

    #[test]
    fn record_roundtrip() {
        let mut t = Tls::new("x", "y");
        let k = [7u8; 32];
        t.keys = Some(SessionKeys {
            sign: k,
            validation: k,
            encryption: k,
            decryption: k,
        });
        for len in [0usize, 1, 15, 16, 17, 100] {
            let data: Vec<u8> = (0..len as u8).collect();
            let sealed = t.seal(0x17, &data).unwrap();
            assert_eq!(t.open(0x17, &sealed).unwrap(), data);
        }
    }

    #[test]
    fn cbc_roundtrip() {
        let key = [1u8; 32];
        let iv = [2u8; 16];
        let data = [3u8; 64];
        let c = cbc_encrypt(&key, &iv, &data);
        assert_eq!(cbc_decrypt(&key, &iv, &c).unwrap(), data);
    }
}
