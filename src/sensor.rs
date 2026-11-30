//! High-level operations on an opened, paired 06cb:009a sensor.

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use log::{debug, info, warn};
use sha2::{Digest, Sha256};

use crate::blobs;
use crate::bytes::{status, Reader, Writer};
use crate::db::{self, Sid, User, UserStorage, STATUS_NOT_FOUND};
use crate::error::{proto, Error, Result};
use crate::led;
use crate::link::{FirmwareInfo, Link};
use crate::prog::{CaptureMode, ProgramBuilder};

const STORAGE_NAME: &str = "StgWindsor";
/// Status meaning the previous capture program is still loaded.
const STATUS_CAPTURE_BUSY: u16 = 0x0450;

#[derive(Debug, Clone)]
pub struct SensorInfo {
    pub hw_major: u16,
    pub hw_minor: u16,
    pub name: &'static str,
    pub rom: RomInfo,
    pub fw: Option<FirmwareInfo>,
}

#[derive(Debug, Clone, Copy, Default)]
#[allow(dead_code)] // decoded for diagnostics
pub struct RomInfo {
    pub timestamp: u32,
    pub build: u32,
    pub major: u8,
    pub minor: u8,
    pub product: u8,
    pub u1: u8,
}

/// Why a capture has to be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)] // mirrors fprintd's "remove-and-retry"
pub enum Retry {
    /// Finger lifted too early / not enough contact.
    TooShort,
    /// Image unusable, e.g. finger not centered.
    CenterFinger,
    /// Finger moved or was removed too fast; lift and place again.
    RemoveAndRetry,
    /// Anything else the sensor did not like.
    General,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEvent {
    WaitingForFinger,
    FingerDown,
    ScanComplete,
}

#[derive(Debug, Clone)]
pub struct Match {
    pub user_dbid: u32,
    pub subtype: u16,
    #[allow(dead_code)]
    pub hash: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollEvent {
    StagePassed(u32),
    Retry(Retry),
}

pub struct Sensor {
    pub link: Link,
    pub info: SensorInfo,
    builder: ProgramBuilder,
    cmd_identify: Vec<u8>,
    cmd_enroll: Vec<u8>,
    storage: u16,
    /// Whether the LED is currently lit.
    lit: bool,
}

pub struct OpenOptions {
    pub calib_data: Option<Vec<u8>>,
    pub trace: bool,
}

pub fn sensor_name(major: u16, minor: u16) -> Result<&'static str> {
    Ok(match (major, minor) {
        (0x190, 0x4a) => "57K0 FM-3367-001",
        (0x190, 0x5a) => "57K0 FM-3367-003",
        (0x190, _) => "57K0 FM-3367",
        _ => return Err(proto!("unsupported sensor hardware {major:#x}/{minor:#x}")),
    })
}

impl Sensor {
    pub fn open(opts: &OpenOptions) -> Result<Self> {
        let t0 = Instant::now();
        let mut link = Link::connect(opts.trace)?;

        if link.flash_info()?.partitions.is_empty() {
            return Err(proto!(
                "sensor is not paired; run `validity-fprintd pair` first"
            ));
        }
        link.open_tls()?;
        let t_tls = t0.elapsed();

        let fw = link.fw_info(2)?;
        if fw.is_none() {
            return Err(proto!(
                "no firmware extension on the sensor; run `validity-fprintd upload-firmware`"
            ));
        }
        let (hw_major, hw_minor) = link.identify_sensor()?;
        let mut s = Sensor {
            link,
            info: SensorInfo {
                hw_major,
                hw_minor,
                name: sensor_name(hw_major, hw_minor)?,
                rom: RomInfo::default(),
                fw,
            },
            builder: ProgramBuilder {
                type_info: &blobs::TYPE_199,
                base_prog: blobs::CAPTURE_PROG_199.to_vec(),
                factory_calibration_values: Vec::new(),
                calib_data: opts.calib_data.clone().unwrap_or_default(),
                key_calibration_line: 0x38,
                calibration_frames: 3,
            },
            cmd_identify: Vec::new(),
            cmd_enroll: Vec::new(),
            storage: 0,
            lit: false,
        };

        s.info.rom = s.rom_info()?;
        if (s.info.rom.major, s.info.rom.product) != (6, 0x30) {
            warn!(
                "untested ROM {:?}; capture program was made for ROM 6.x product 0x30",
                s.info.rom
            );
        }

        let factory = s.factory_bits(0x0e00)?;
        let values = factory
            .iter()
            .find(|(sub, _)| *sub == 3)
            .and_then(|(_, v)| v.get(4..))
            .ok_or_else(|| proto!("factory bits have no calibration values"))?;
        s.builder.factory_calibration_values = values.to_vec();
        if s.builder.calib_data.is_empty() {
            warn!("no calibration data loaded; run `validity-fprintd calibrate`");
        }
        s.rebuild_programs()?;

        s.storage = match s.user_storage()? {
            Some(st) => st.dbid,
            None => {
                info!("creating user storage {STORAGE_NAME}");
                s.new_record(1, 4, 3, b"StgWindsor\0")?;
                s.user_storage()?
                    .ok_or_else(|| proto!("failed to create user storage"))?
                    .dbid
            }
        };

        // Make sure no stale LED pattern or capture program survives from a previous owner.
        s.link.usb.drain_int();
        let _ = s.cmd(&[0x04]);
        let _ = s.led(&blobs::LED_OFF);

        info!(
            "sensor {} ready (TLS {:?}, total {:?}, fwext {}.{})",
            s.info.name,
            t_tls,
            t0.elapsed(),
            s.info.fw.unwrap().major,
            s.info.fw.unwrap().minor
        );
        Ok(s)
    }

    fn rebuild_programs(&mut self) -> Result<()> {
        self.cmd_identify = self.builder.build_cmd_02(CaptureMode::Identify)?;
        self.cmd_enroll = self.builder.build_cmd_02(CaptureMode::Enroll)?;
        Ok(())
    }

    // ------------------------------------------------------------ plumbing

    pub fn cmd(&mut self, c: &[u8]) -> Result<Vec<u8>> {
        self.link.cmd(c)
    }

    pub fn cmd_ok(&mut self, c: &[u8]) -> Result<Vec<u8>> {
        self.link.cmd_ok(c)
    }

    pub fn led(&mut self, pattern: &[u8]) -> Result<()> {
        self.lit = false;
        self.cmd_ok(pattern).map(|_| ())
    }

    /// Waiting for a finger: steady white (the Windows driver's LED states are used throughout).
    pub fn led_wait(&mut self) -> Result<()> {
        if !self.lit {
            self.cmd_ok(&led::waiting())?;
            self.lit = true;
        }
        Ok(())
    }

    /// Accepted: white for half a second.
    pub fn led_ok(&mut self) -> Result<()> {
        self.lit = false;
        self.cmd_ok(&led::success()).map(|_| ())
    }

    /// Rejected / bad scan: red blinking for a second.
    pub fn led_fail(&mut self) -> Result<()> {
        self.lit = false;
        self.cmd_ok(&led::failure()).map(|_| ())
    }

    /// Lets the sensor autosuspend until the next command. The sensor drops its TLS session
    /// when suspended (it then answers in plaintext, e.g. `0404`); the worker re-opens it.
    pub fn allow_suspend(&mut self) {
        if !self.lit {
            self.link.usb.allow_suspend();
        }
    }

    /// True if the sensor was left to autosuspend since the last request.
    pub fn was_idle(&self) -> bool {
        self.link.usb.suspend_allowed()
    }

    pub fn led_off(&mut self) -> Result<()> {
        if std::mem::take(&mut self.lit) {
            self.cmd_ok(&blobs::LED_OFF)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ info

    fn rom_info(&mut self) -> Result<RomInfo> {
        let rsp = self.cmd_ok(&[0x01])?;
        let mut r = Reader::new(&rsp);
        let timestamp = r.u32()?;
        let build = r.u32()?;
        let major = r.u8()?;
        let minor = r.u8()?;
        r.take(1)?;
        let product = r.u8()?;
        r.take(3)?;
        let u1 = r.u8()?;
        Ok(RomInfo {
            timestamp,
            build,
            major,
            minor,
            product,
            u1,
        })
    }

    fn factory_bits(&mut self, tag: u16) -> Result<Vec<(u16, Vec<u8>)>> {
        let cmd = Writer::new().u8(0x6f).u16(tag).u16(0).u32(0).build();
        let rsp = self.cmd_ok(&cmd)?;
        let mut r = Reader::new(&rsp);
        let _ = r.u32()?;
        let entries = r.u32()?;
        let mut out = Vec::new();
        for _ in 0..entries {
            let _ptr = r.u32()?;
            let l = r.u16()? as usize;
            let _tag = r.u16()?;
            let subtag = r.u16()?;
            let _flags = r.u16()?;
            out.push((subtag, r.take(l)?.to_vec()));
        }
        Ok(out)
    }

    /// Checks that the "clean slate" calibration image stored on the sensor is intact.
    pub fn check_clean_slate(&mut self) -> Result<bool> {
        let start = self.link.read_flash(6, 0, 0x44)?;
        let mut r = Reader::new(&start);
        if r.u16()? != 0x5002 {
            return Ok(false);
        }
        let len = r.u16()? as usize;
        let hash = r.take(0x20)?.to_vec();
        if r.take(0x20)?.iter().any(|&b| b != 0) {
            return Ok(false);
        }
        let img = self.link.read_flash_all(6, 0x44, len)?;
        Ok(Sha256::digest(&img)[..] == hash[..])
    }

    // ------------------------------------------------------------ capture

    /// Runs one capture. `Ok(None)` means a usable image is in the sensor's buffer.
    pub fn capture(
        &mut self,
        mode: CaptureMode,
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(ScanEvent),
    ) -> Result<Option<Retry>> {
        let prog = match mode {
            CaptureMode::Identify => self.cmd_identify.clone(),
            CaptureMode::Enroll => self.cmd_enroll.clone(),
            CaptureMode::Calibrate => self.builder.build_cmd_02(mode)?,
        };
        let r = self.capture_inner(&prog, cancel, on_event);
        // Stop the capture program if still running.
        let _ = self.cmd(&[0x04]);
        if matches!(r, Err(Error::Cancelled)) {
            let _ = self.led_off();
        }
        r
    }

    fn start_program(&mut self, prog: &[u8]) -> Result<()> {
        let rsp = self.cmd(prog)?;
        match status(&rsp)? {
            0 => Ok(()),
            STATUS_CAPTURE_BUSY => {
                debug!("capture program still loaded, restarting it");
                self.cmd(&[0x04])?;
                self.cmd_ok(prog).map(|_| ())
            }
            s => Err(Error::Status(s)),
        }
    }

    fn capture_inner(
        &mut self,
        prog: &[u8],
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(ScanEvent),
    ) -> Result<Option<Retry>> {
        self.start_program(prog)?;

        let b = self
            .link
            .usb
            .wait_int(cancel, Some(Duration::from_secs(5)))?;
        if b.first() != Some(&0) {
            return Err(proto!(
                "unexpected interrupt at capture start: {}",
                hex::encode(&b)
            ));
        }
        on_event(ScanEvent::WaitingForFinger);
        // Starting the capture program resets the LED, so only now switch it on.
        self.lit = false;
        if let Err(e) = self.led_wait() {
            debug!("LED command rejected: {e}");
        }

        loop {
            let b = self.link.usb.wait_int(cancel, None)?;
            if b.first() == Some(&2) {
                break;
            }
        }
        on_event(ScanEvent::FingerDown);
        let t_down = Instant::now();

        let last = loop {
            let b = self
                .link
                .usb
                .wait_int(cancel, Some(Duration::from_secs(10)))?;
            if b.first() != Some(&3) || b.len() < 3 {
                return Err(proto!(
                    "unexpected interrupt during capture: {}",
                    hex::encode(&b)
                ));
            }
            if b[2] & 4 != 0 {
                break b;
            }
        };
        on_event(ScanEvent::ScanComplete);
        // The scan itself may change the LED; don't assume it is still lit.
        log::debug!("LED state after scan unknown");
        debug!("scan took {:?} after finger down", t_down.elapsed());

        let res = self.cmd_ok(&[0x51, 0x00, 0x20, 0x00, 0x00])?;
        let mut r = Reader::new(&res);
        let l = r.u32()? as usize;
        if l != r.remaining() {
            return Err(proto!(
                "capture status size mismatch {l} != {}",
                r.remaining()
            ));
        }
        let (_x, _y, _w1, _w2) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        let error = r.u32()?;
        if error != 0 {
            let hint = match last.get(1) {
                Some(0x60 | 0x61) => Retry::TooShort,
                Some(0x20) => Retry::RemoveAndRetry,
                Some(0x43) => Retry::CenterFinger,
                _ => Retry::General,
            };
            debug!(
                "scan problem {error:#06x} ({}): {hint:?}",
                hex::encode(&last)
            );
            return Ok(Some(hint));
        }
        Ok(None)
    }

    /// Matches the captured image against the templates on the chip. With `user`, only that
    /// user's templates are compared — as the Windows driver does for verification (it passes
    /// the user record to command 0x5e), which is faster than searching the whole database.
    pub fn match_finger(
        &mut self,
        cancel: &AtomicBool,
        user: Option<u16>,
    ) -> Result<Option<Match>> {
        let t = Instant::now();
        let r = self.match_inner(cancel, user);
        let _ = self.cmd(&[0x62, 0, 0, 0, 0]);
        debug!(
            "match took {:?} (restricted to user: {user:?})",
            t.elapsed()
        );
        r
    }

    fn match_inner(&mut self, cancel: &AtomicBool, user: Option<u16>) -> Result<Option<Match>> {
        // 0x5e: mode 2, flags 0xff, storage, user (0/0 = whole database), 1, no extra data.
        let (storage, user) = match user {
            Some(u) => (self.storage, u),
            None => (0, 0),
        };
        let cmd = Writer::new()
            .u8(0x5e)
            .u8(2)
            .u8(0xff)
            .u16(storage)
            .u16(user)
            .u16(1)
            .u32(0)
            .build();
        self.cmd_ok(&cmd)?;

        let b = self
            .link
            .usb
            .wait_int(cancel, Some(Duration::from_secs(10)))?;
        if b.first() != Some(&3) {
            debug!("no match: {}", hex::encode(&b));
            return Ok(None);
        }

        let rsp = self.cmd_ok(&[0x60, 0, 0, 0, 0])?;
        let mut r = Reader::new(&rsp);
        let l = r.u16()? as usize;
        if l != r.remaining() {
            return Err(proto!("match result size mismatch"));
        }
        let (mut usr, mut subtype, mut hash) = (None, None, Vec::new());
        while !r.is_empty() {
            let t = r.u16()?;
            let l = r.u16()? as usize;
            let v = r.take(l)?;
            match t {
                1 if l >= 4 => usr = Some(u32::from_le_bytes(v[..4].try_into().unwrap())),
                3 if l >= 2 => subtype = Some(u16::from_le_bytes(v[..2].try_into().unwrap())),
                4 => hash = v.to_vec(),
                _ => {}
            }
        }
        match (usr, subtype) {
            (Some(user_dbid), Some(subtype)) => Ok(Some(Match {
                user_dbid,
                subtype,
                hash,
            })),
            _ => Err(proto!("match result incomplete")),
        }
    }

    // ------------------------------------------------------------ enrollment

    fn enrollment_update(&mut self, prev: &[u8]) -> Result<Vec<u8>> {
        let mut cmd = vec![0x6b];
        cmd.extend_from_slice(prev);
        self.link.with_write(|l| l.cmd_ok(&cmd))
    }

    /// Feeds the latest capture into the template being built.
    /// Returns (new template, template id once enrollment is complete).
    fn append_new_image(
        &mut self,
        prev: &[u8],
        cancel: &AtomicBool,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.enrollment_update(prev)?;
        self.link
            .usb
            .wait_int(cancel, Some(Duration::from_secs(10)))?;
        let res = self.enrollment_update(prev)?;

        let mut r = Reader::new(&res);
        let l = r.u16()? as usize;
        if l != r.remaining() {
            return Err(proto!("enrollment update size mismatch"));
        }
        const MAGIC_LEN: usize = 0x38;
        let mut res = r.rest();
        let (mut template, mut tid) = (prev.to_vec(), None);
        while res.len() >= 4 {
            let tag = u16::from_le_bytes([res[0], res[1]]);
            let l = u16::from_le_bytes([res[2], res[3]]) as usize;
            let item = res
                .get(..MAGIC_LEN + l)
                .ok_or_else(|| proto!("truncated enrollment item"))?;
            match tag {
                0 => template = item.to_vec(),
                1 => {} // header: per-stage diagnostics
                3 => tid = Some(item[MAGIC_LEN..].to_vec()),
                _ => debug!("ignoring enrollment tag {tag:#x}"),
            }
            res = &res[MAGIC_LEN + l..];
        }
        Ok((template, tid))
    }

    /// Spends one touch on identifying the finger against the whole database, like the Windows
    /// driver's `EnrollmentCheckForDuplicate` (it does this on the first enrollment touch).
    /// Re-enrolling the same finger of the same user is allowed.
    fn check_duplicate(
        &mut self,
        sid: &Sid,
        subtype: u16,
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(EnrollEvent),
        on_scan: &mut dyn FnMut(ScanEvent),
    ) -> Result<()> {
        let own = self.lookup_user(sid)?.map(|u| u.dbid as u32);
        loop {
            if let Some(retry) = self.capture(CaptureMode::Identify, cancel, on_scan)? {
                on_event(EnrollEvent::Retry(retry));
                continue;
            }
            return match self.match_finger(cancel, None)? {
                Some(m) if !(Some(m.user_dbid) == own && m.subtype == subtype) => {
                    let _ = self.led_fail();
                    Err(Error::Duplicate {
                        user_dbid: m.user_dbid,
                        subtype: m.subtype,
                    })
                }
                _ => Ok(()),
            };
        }
    }

    /// Enrolls a finger for `sid`. Returns the new finger record id.
    pub fn enroll(
        &mut self,
        sid: &Sid,
        subtype: u16,
        check_duplicates: bool,
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(EnrollEvent),
        on_scan: &mut dyn FnMut(ScanEvent),
    ) -> Result<u16> {
        let mut stages = 0;
        if check_duplicates {
            self.check_duplicate(sid, subtype, cancel, on_event, on_scan)?;
            stages += 1;
            on_event(EnrollEvent::StagePassed(stages));
        }

        self.cmd_ok(&Writer::new().u8(0x69).u32(1).build())?;

        let mut key = 0u32;
        let mut template = Vec::new();
        let mut failures = 0;
        let tid = loop {
            let r = (|| -> Result<Option<std::result::Result<Vec<u8>, Retry>>> {
                if let Some(retry) = self.capture(CaptureMode::Enroll, cancel, on_scan)? {
                    return Ok(Some(Err(retry)));
                }
                let rsp = self.cmd_ok(&Writer::new().u8(0x68).u32(key).u32(0).build())?;
                key = Reader::new(&rsp).u32()?;
                self.link
                    .usb
                    .wait_int(cancel, Some(Duration::from_secs(10)))?;
                let (t, tid) = self.append_new_image(&template, cancel)?;
                template = t;
                Ok(tid.map(Ok))
            })();
            let end = self.cmd_ok(&Writer::new().u8(0x69).u32(0).build());

            match r {
                Ok(Some(Ok(tid))) => {
                    end?;
                    break tid;
                }
                Ok(None) => {
                    end?;
                    stages += 1;
                    failures = 0;
                    on_event(EnrollEvent::StagePassed(stages));
                }
                Ok(Some(Err(retry))) => on_event(EnrollEvent::Retry(retry)),
                Err(Error::Cancelled) => {
                    let _ = self.led_off();
                    return Err(Error::Cancelled);
                }
                Err(e) if e.is_fatal() => return Err(e),
                Err(e) => {
                    failures += 1;
                    warn!("enrollment stage failed: {e}");
                    if failures >= 5 {
                        return Err(e);
                    }
                    on_event(EnrollEvent::Retry(Retry::General));
                }
            }
        };
        // The Windows driver ends the enrollment session twice.
        self.cmd_ok(&Writer::new().u8(0x69).u32(0).build())?;

        let tinfo = db::make_finger_data(subtype, &template, &tid);
        let user = match self.lookup_user(sid)? {
            Some(u) => u.dbid,
            None => self.new_record(self.storage, 5, self.storage, &sid.identity_bytes())?,
        };
        // Asked for type 0xb; the write-enable blob turns it into a finger record (type 6).
        let recid = self.new_record(user, 0xb, self.storage, &tinfo)?;
        self.link
            .usb
            .wait_int(cancel, Some(Duration::from_secs(10)))?;
        stages += 1;
        on_event(EnrollEvent::StagePassed(stages));
        let _ = self.led_ok();
        info!("enrolled finger {subtype:#x} as record {recid} after {stages} touches");
        Ok(recid)
    }

    // ------------------------------------------------------------ calibration

    /// Averages a raw calibration capture into one frame (python-validity `average`).
    fn average(&self, raw: &[u8]) -> Result<Vec<u8>> {
        let bpl = self.builder.type_info.bytes_per_line;
        let lines = self.builder.lines_per_frame()?;
        let frame_size = lines * bpl;
        let interleave = lines / self.builder.type_info.lines_per_calibration_data;
        if interleave < 2 {
            return Err(proto!("non-interleaved calibration is not implemented"));
        }
        // The first frame is skipped.
        let frame = raw
            .get(frame_size..2 * frame_size)
            .ok_or_else(|| proto!("calibration image too short ({} bytes)", raw.len()))?;
        let mut out = Vec::with_capacity(frame_size / interleave);
        for group in frame.chunks(interleave * bpl) {
            for col in 0..bpl {
                let sum: usize = (0..interleave).map(|l| group[l * bpl + col] as usize).sum();
                out.push((sum / interleave) as u8);
            }
        }
        Ok(out)
    }

    fn process_calibration_results(&mut self, cooked: &[u8]) {
        let bpl = self.builder.type_info.bytes_per_line;
        let scale = |x: u8| -> u8 {
            ((((x as i32 - 0x80) * 10) as f64 / 34.0) as i32).clamp(-128, 127) as i8 as u8
        };
        let frame: Vec<u8> = cooked
            .chunks(bpl)
            .flat_map(|l| {
                l[..8]
                    .iter()
                    .copied()
                    .chain(l[8..].iter().map(|&x| scale(x)))
                    .collect::<Vec<_>>()
            })
            .collect();
        if self.builder.calib_data.is_empty() {
            self.builder.calib_data = frame;
        } else {
            // Accumulate onto the previous iteration, keeping each line's 8-byte header.
            for (old, new) in self
                .builder
                .calib_data
                .chunks_mut(bpl)
                .zip(frame.chunks(bpl))
            {
                for i in 8..bpl {
                    old[i] = ((old[i] as i8 as i32) + (new[i] as i8 as i32)).clamp(-128, 127) as i8
                        as u8;
                }
            }
        }
    }

    /// Calibrates the sensor (no finger on it!) like the Windows driver's `deviceCalibrate`.
    /// Returns (calibration data for the host, clean-slate image for flash partition 6).
    pub fn calibrate(&mut self) -> Result<(Vec<u8>, Vec<u8>)> {
        let saved = std::mem::take(&mut self.builder.calib_data);
        let r = (|| {
            for i in 0..3 {
                debug!("calibration iteration {i}");
                let prog = self.builder.build_cmd_02(CaptureMode::Calibrate)?;
                self.cmd_ok(&prog)?;
                let raw = self.link.usb.read_image()?;
                let frame = self.average(&raw)?;
                self.process_calibration_results(&frame);
            }
            // A blank image for fine-grained after-capture adjustments, stored on flash.
            let prog = self.builder.build_cmd_02(CaptureMode::Calibrate)?;
            self.cmd_ok(&prog)?;
            let raw = self.link.usb.read_image()?;
            let blank = self.average(&raw)?;
            let mut body = (blank.len() as u16).to_le_bytes().to_vec();
            body.extend(&blank);
            body.extend_from_slice(&[0, 0]);
            let mut slate = 0x5002u16.to_le_bytes().to_vec();
            slate.extend_from_slice(&(body.len() as u16).to_le_bytes());
            slate.extend_from_slice(&Sha256::digest(&body));
            slate.extend_from_slice(&[0; 0x20]);
            slate.extend(body);
            Ok((self.builder.calib_data.clone(), slate))
        })();
        match &r {
            Ok((calib, _)) => {
                self.builder.calib_data = calib.clone();
                self.rebuild_programs()?;
            }
            Err(_) => self.builder.calib_data = saved,
        }
        r
    }

    /// Writes a clean-slate image to flash partition 6 unless identical data is already there.
    pub fn persist_clean_slate(&mut self, slate: &[u8]) -> Result<()> {
        let start = self.link.read_flash(6, 0, 0x44)?;
        if start.iter().any(|&b| b != 0xff) {
            if slate[..0x44] == start[..] {
                info!("clean slate on flash is already up to date");
                return Ok(());
            }
            info!("erasing calibration partition");
            self.link.erase_flash(6)?;
        }
        self.link.write_flash_all(6, 0, slate)
    }

    pub fn calib_data(&self) -> &[u8] {
        &self.builder.calib_data
    }

    // ------------------------------------------------------------ database

    pub fn user_storage(&mut self) -> Result<Option<UserStorage>> {
        let name = format!("{STORAGE_NAME}\0");
        let cmd = Writer::new()
            .u8(0x4b)
            .u16(0)
            .u16(name.len() as u16)
            .bytes(name.as_bytes())
            .build();
        let rsp = self.cmd(&cmd)?;
        db::parse_user_storage(&rsp)
    }

    pub fn get_user(&mut self, dbid: u16) -> Result<Option<User>> {
        let rsp = self.cmd(&Writer::new().u8(0x4a).u16(dbid).u16(0).u16(0).build())?;
        db::parse_user(&rsp)
    }

    pub fn lookup_user(&mut self, sid: &Sid) -> Result<Option<User>> {
        let data = sid.identity_bytes();
        let cmd = Writer::new()
            .u8(0x4a)
            .u16(0)
            .u16(self.storage)
            .u16(data.len() as u16)
            .bytes(&data)
            .build();
        let rsp = self.cmd(&cmd)?;
        db::parse_user(&rsp)
    }

    pub fn users(&mut self) -> Result<Vec<User>> {
        let Some(st) = self.user_storage()? else {
            return Ok(vec![]);
        };
        let mut out = Vec::new();
        for id in st.users {
            if let Some(u) = self.get_user(id)? {
                out.push(u);
            }
        }
        Ok(out)
    }

    fn new_record(&mut self, parent: u16, typ: u16, storage: u16, data: &[u8]) -> Result<u16> {
        self.cmd_ok(&[0x45])?; // db info; the Windows driver always checks it first
        let cmd = Writer::new()
            .u8(0x47)
            .u16(parent)
            .u16(typ)
            .u16(storage)
            .u16(data.len() as u16)
            .bytes(data)
            .build();
        let rsp = self.link.with_write(|l| l.cmd_ok(&cmd))?;
        Reader::new(&rsp).u16()
    }

    pub fn del_record(&mut self, dbid: u16) -> Result<()> {
        let cmd = Writer::new().u8(0x48).u16(dbid).build();
        match status(&self.cmd(&cmd)?)? {
            0 | STATUS_NOT_FOUND => Ok(()),
            s => {
                debug!("plain delete returned {s:#06x}, retrying with writes enabled");
                self.link.with_write(|l| l.cmd_ok(&cmd)).map(|_| ())
            }
        }
    }
}
