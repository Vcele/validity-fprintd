//! Builder for command 0x02, the sensor's capture program ("scan matrix").
//!
//! The libfprint TOD driver bakes this blob in at compile time, using factory calibration
//! values copied from its author's sensor. We build it at runtime from *this* sensor's
//! factory bits and calibration data, following python-validity's `sensor.py`.

use crate::blobs::SensorTypeInfo;
use crate::error::{proto, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    Calibrate,
    Identify,
    Enroll,
}

pub type Chunk = (u16, Vec<u8>);

pub fn split_chunks(mut b: &[u8]) -> Result<Vec<Chunk>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 {
            return Err(proto!("truncated capture program chunk header"));
        }
        let typ = u16::from_le_bytes([b[0], b[1]]);
        let sz = u16::from_le_bytes([b[2], b[3]]) as usize;
        let p = b
            .get(4..4 + sz)
            .ok_or_else(|| proto!("truncated capture program chunk"))?;
        out.push((typ, p.to_vec()));
        b = &b[4 + sz..];
    }
    Ok(out)
}

pub fn merge_chunks(chunks: &[Chunk]) -> Vec<u8> {
    let mut out = Vec::new();
    for (typ, val) in chunks {
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(&(val.len() as u16).to_le_bytes());
        out.extend_from_slice(val);
    }
    out
}

/// Decoded timeslot-table instruction: (opcode, length, operands).
#[derive(Debug)]
struct Insn {
    op: u8,
    len: usize,
    a: u32,
    b: u32,
}

fn decode_insn(b: &[u8]) -> Result<Insn> {
    let at = |i: usize| {
        b.get(i)
            .copied()
            .ok_or_else(|| proto!("truncated timeslot instruction"))
    };
    let c = at(0)?;
    let insn = |op, len, a, b| Ok(Insn { op, len, a, b });
    match c {
        0..=4 => insn(c, 1, 0, 0),
        5 | 6 => insn(c, 2, at(1)? as u32, 0),
        7 => insn(7, 2, if at(1)? == 0 { 0x100 } else { at(1)? as u32 }, 0),
        _ if c & 0xfe == 0x08 => insn(8, 2, ((c & 1) as u32) << 8 | at(1)? as u32, 0),
        _ if c & 0xfe == 0x0a => insn(9, 2, ((c & 1) as u32) << 8 | at(1)? as u32, 0),
        _ if c & 0xfc == 0x0c => insn(10, 1, (c & 3) as u32, 0),
        // Call: rx_inc, addr, repeat
        _ if c & 0xf8 == 0x10 => insn(11, 3, (c & 7) as u32, (at(1)? as u32) << 2),
        _ if c & 0xe0 == 0x20 => insn(12, 1, (c & 0x1f) as u32, 0),
        // Register write
        _ if c & 0xc0 == 0x40 => insn(
            13,
            3,
            (c & 0x3f) as u32 * 4 + 0x8000_2000,
            at(1)? as u32 | (at(2)? as u32) << 8,
        ),
        _ if c & 0xc0 == 0x80 => insn(14, 1, 0, 0),
        _ if c & 0xc0 == 0xc0 => insn(15, 2, 0, 0),
        _ => Err(proto!("unhandled timeslot instruction {c:#04x}")),
    }
}

fn find_insn(b: &[u8], mut pred: impl FnMut(&Insn) -> bool, mut n: usize) -> Result<usize> {
    let mut pc = 0;
    while pc < b.len() {
        let i = decode_insn(&b[pc..])?;
        if pred(&i) {
            n -= 1;
            if n == 0 {
                return Ok(pc);
            }
        }
        pc += i.len;
    }
    Err(proto!("timeslot instruction not found"))
}

/// Port of the DLL's timeslot patching. "If it looks broken that was probably intended."
fn patch_timeslot_table(b: &[u8], inc_address: bool, mult: u8) -> Vec<u8> {
    let mut b = b.to_vec();
    let mut i = 0;
    while i + 3 < b.len() {
        if b[i] & 0xf8 == 0x10 {
            if b[i + 2] > 1 {
                b[i + 2] = b[i + 2].wrapping_mul(mult);
                if inc_address {
                    b[i + 1] = b[i + 1].wrapping_add(1);
                }
            }
            i += 3;
        } else if b[i] == 0 {
            i += 1;
        } else if b[i] == 7 {
            i += 2;
        } else {
            break;
        }
    }
    b
}

fn is_end(op: u8) -> bool {
    matches!(op, 1 | 2 | 4)
}

/// Patches the last register write to 0x8000203C inside the last called subroutine with the
/// factory calibration value from the middle of the sensor.
fn patch_timeslot_again(b: &[u8], factory_value: u8) -> Result<Vec<u8>> {
    let mut b = b.to_vec();

    let mut pc = 0;
    let mut call_target = None;
    while pc < b.len() {
        let i = decode_insn(&b[pc..])?;
        if is_end(i.op) {
            break;
        }
        if i.op == 11 {
            call_target = Some(i.b as usize);
        }
        pc += i.len;
    }
    let Some(mut pc) = call_target else {
        return Ok(b);
    };

    let mut target = None;
    while pc < b.len() {
        let i = decode_insn(&b[pc..])?;
        if is_end(i.op) {
            break;
        }
        if i.op == 13 && i.a == 0x8000_203c {
            target = Some(pc);
        }
        pc += i.len;
    }
    if let Some(t) = target {
        b[t + 1] = factory_value;
    }
    Ok(b)
}

/// Packs values as fixed-width deltas from the minimum, LSB first. Returns (bits, min, data).
fn bitpack(values: &[u8]) -> (u8, u8, Vec<u8>) {
    let min = *values.iter().min().unwrap_or(&0);
    let max = *values.iter().max().unwrap_or(&0);
    let bits = 8 - (max - min).leading_zeros() as usize;
    let mut out = vec![0u8; (bits * values.len()).div_ceil(8)];
    for (k, &v) in values.iter().enumerate() {
        let d = (v - min) as usize;
        for bit in 0..bits {
            if d >> bit & 1 == 1 {
                let pos = k * bits + bit;
                out[pos / 8] |= 1 << (pos % 8);
            }
        }
    }
    (bits as u8, min, out)
}

struct Line {
    mask: u32,
    flags: u32,
    data: Vec<u8>,
    v0: u8,
    v1: u8,
    v2: u16,
}

impl Line {
    fn counter(&self) -> u32 {
        (self.flags & 0x00f0_0000) >> 20
    }
}

/// Everything needed to build capture programs for one sensor.
pub struct ProgramBuilder {
    pub type_info: &'static SensorTypeInfo,
    pub base_prog: Vec<u8>,
    pub factory_calibration_values: Vec<u8>,
    pub calib_data: Vec<u8>,
    pub key_calibration_line: usize,
    pub calibration_frames: usize,
}

impl ProgramBuilder {
    pub fn lines_per_frame(&self) -> Result<usize> {
        let lines_2d = split_chunks(&self.base_prog)?
            .into_iter()
            .find(|(k, _)| *k == 0x2f)
            .and_then(|(_, v)| {
                v.get(..4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            })
            .ok_or_else(|| proto!("capture program has no 2D chunk"))?;
        Ok(lines_2d as usize * self.type_info.repeat_multiplier as usize)
    }

    fn key_line(&self) -> Vec<u8> {
        let w = self.type_info.line_width;
        if self.calib_data.is_empty() {
            return vec![0; w];
        }
        let bpcl = self.calib_data.len() / self.type_info.lines_per_calibration_data;
        let off = 8 + bpcl * self.key_calibration_line;
        self.calib_data[off..off + w]
            .iter()
            .map(|&i| if i == 5 { 4 } else { i })
            .collect()
    }

    /// "Line update type 1" programs, used by sensor type 0x199.
    fn line_update_type_1(&self, mode: CaptureMode, chunks: &mut Vec<Chunk>) -> Result<()> {
        let ti = self.type_info;
        let factory_mid = *self
            .factory_calibration_values
            .get(self.key_calibration_line)
            .ok_or_else(|| proto!("factory calibration values too short"))?;

        let mut tst = None;
        for (typ, val) in chunks.iter_mut() {
            if *typ == 0x34 {
                let mut t = patch_timeslot_table(val, true, ti.repeat_multiplier);
                if mode != CaptureMode::Calibrate {
                    t = patch_timeslot_again(&t, factory_mid)?;
                }
                let mut v = self.key_line();
                v.extend_from_slice(&t[ti.line_width..]);
                *val = v;
                tst = Some(t);
            }
        }
        let tst = tst.ok_or_else(|| proto!("capture program has no timeslot table"))?;

        chunks.push((0x17, vec![]));
        match mode {
            CaptureMode::Identify => {
                chunks.push((0x4e, hex::decode("fbb20f0000000f00300000008700020067000a00018000000a0200000b1900008813b80b01091000").unwrap()));
                chunks.push((
                    0x2e,
                    hex::decode("0200180002000000700070004d010000a0008c003c32321e3c0a0202")
                        .unwrap(),
                ));
            }
            CaptureMode::Enroll => {
                chunks.push((0x26, hex::decode("fbb20f0000000f00300000008700020067000a00018000000a0200000b19000050c360ea01091000").unwrap()));
                chunks.push((
                    0x2e,
                    hex::decode("0200180023000000700070004d010000a0008c003c32321e3c0a0202")
                        .unwrap(),
                ));
            }
            CaptureMode::Calibrate => {}
        }
        chunks.push((0x44, 1u32.to_le_bytes().to_vec()));

        let mut lines = Vec::new();
        let mut cnt = 2u32;

        // 2nd "Enable Rx" instruction.
        let pc = find_insn(&tst, |i| i.op == 6, 2)? as u32;
        lines.push(Line {
            mask: 0xff,
            flags: (pc + 1) | cnt << 20 | 0x700_0000,
            data: ti.calibration_blob.to_vec(),
            v0: 0xf,
            v1: 0,
            v2: 0,
        });
        cnt += 1;

        // 1st register write to 0x8000203C.
        let pc = find_insn(&tst, |i| i.op == 13 && i.a == 0x8000_203c, 1)? as u32;
        let (bits, min, data) = bitpack(&self.factory_calibration_values);
        lines.push(Line {
            mask: 0xff,
            flags: (pc + 1) | cnt << 20 | 0x700_0000,
            data,
            v0: (bits.wrapping_sub(1)) | 8,
            v1: min,
            v2: 0,
        });

        if !self.calib_data.is_empty() {
            let bpcl = self.calib_data.len() / ti.lines_per_calibration_data;
            for i in (0..112).step_by(4) {
                let mut data = Vec::with_capacity(112 * 4);
                for j in 0..112 {
                    let p = 8 + j * bpcl + i;
                    data.extend_from_slice(&self.calib_data[p..p + 4]);
                }
                lines.push(Line {
                    mask: 0xffff_ffff,
                    flags: i as u32 | 0x85 << 24,
                    data,
                    v0: 0,
                    v1: 0,
                    v2: 0,
                });
            }
        }

        for l in &mut lines {
            let pad = l.data.len() % 4;
            if pad > 0 {
                l.data.extend(std::iter::repeat_n(0, 4 - pad));
            }
        }

        let mut update = (lines.len() as u32).to_le_bytes().to_vec();
        for l in &lines {
            update.extend_from_slice(&l.mask.to_le_bytes());
            update.extend_from_slice(&l.flags.to_le_bytes());
        }
        for l in lines.iter().filter(|l| l.counter() <= 1) {
            update.extend_from_slice(&l.data);
        }
        chunks.push((0x30, update));

        let mut transform = Vec::new();
        for l in lines.iter().filter(|l| l.counter() > 1) {
            transform.push(l.v0);
            transform.push(l.v1);
            transform.extend_from_slice(&l.v2.to_le_bytes());
            transform.extend_from_slice(&l.data);
        }
        chunks.push((0x43, transform));
        Ok(())
    }

    pub fn build_cmd_02(&self, mode: CaptureMode) -> Result<Vec<u8>> {
        let mut chunks = split_chunks(&self.base_prog)?;
        self.line_update_type_1(mode, &mut chunks)?;

        let req_lines = match mode {
            CaptureMode::Calibrate => self.calibration_frames * self.lines_per_frame()? + 1,
            _ => 0,
        };

        let mut out = vec![2u8];
        out.extend_from_slice(&(self.type_info.bytes_per_line as u16).to_le_bytes());
        out.extend_from_slice(&(req_lines as u16).to_le_bytes());
        out.extend(merge_chunks(&chunks));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blobs;
    use sha2::{Digest, Sha256};

    // Synthetic inputs, identical to tools/gen_test_vectors.py.
    fn synthetic_factory() -> Vec<u8> {
        (0..112u32).map(|i| (0x70 + (i * 7) % 40) as u8).collect()
    }

    fn synthetic_calib() -> Vec<u8> {
        (0..112 * 120)
            .map(|i: u32| ((i * 31 + 7) % 251) as u8)
            .collect()
    }

    fn builder(calib: Vec<u8>) -> ProgramBuilder {
        ProgramBuilder {
            type_info: &blobs::TYPE_199,
            base_prog: blobs::CAPTURE_PROG_199.to_vec(),
            factory_calibration_values: synthetic_factory(),
            calib_data: calib,
            key_calibration_line: 0x38,
            calibration_frames: 3,
        }
    }

    fn sha(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    /// Expected values are SHA-256 hashes of python-validity's `build_cmd_02` output.
    #[test]
    fn matches_python_validity() {
        let cases = [
            (
                vec![],
                CaptureMode::Calibrate,
                "6e7a14e7018056c9987da4e255d7a2d6401da0bd94764ed4bc05bd26c13592c5",
            ),
            (
                vec![],
                CaptureMode::Identify,
                "6e2c02ba0dbb91401c9204f90c572f52e59af7d222b0f8fd04190e142f4e012e",
            ),
            (
                vec![],
                CaptureMode::Enroll,
                "844bcbf80b1ed0aae7b99de15379bee974ff3e457739a13fea89fa4df68a2fe9",
            ),
            (
                synthetic_calib(),
                CaptureMode::Calibrate,
                "bb16f0007a9fcb3ee5cc6d67e01476d9a8b53a93ac1045cb605401ce9cc60b60",
            ),
            (
                synthetic_calib(),
                CaptureMode::Identify,
                "6b13fe897fb6940760c466ea95c3075b21afc419ef701ff450bed460bc19bb53",
            ),
            (
                synthetic_calib(),
                CaptureMode::Enroll,
                "e9bbd2d4c5de404b7b76c4278cf83452226cdbe787a2b9eb54eb882553485e7d",
            ),
        ];
        for (calib, mode, want) in cases {
            let b = builder(calib);
            assert_eq!(b.lines_per_frame().unwrap(), 224);
            assert_eq!(sha(&b.build_cmd_02(mode).unwrap()), want, "{mode:?}");
        }
    }

    #[test]
    fn bitpack_is_lsb_first() {
        let (bits, min, data) = bitpack(&[1, 2, 3, 4]);
        assert_eq!((bits, min), (2, 1));
        // deltas 0,1,2,3 -> 0b11_10_01_00
        assert_eq!(data, vec![0b1110_0100]);
    }
}
