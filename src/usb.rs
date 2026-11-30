//! Raw USB transport. The sensor exposes:
//!   0x01 bulk out  – commands
//!   0x81 bulk in   – command replies
//!   0x82 bulk in   – raw image data (calibration)
//!   0x83 interrupt – scan/match events

use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use log::{debug, trace};
use rusb::{Context, DeviceHandle, UsbContext};

use crate::error::{Error, Result};

pub const VID: u16 = 0x06cb;
pub const PID: u16 = 0x009a;

const EP_OUT: u8 = 0x01;
const EP_IN: u8 = 0x81;
const EP_IMAGE: u8 = 0x82;
const EP_INT: u8 = 0x83;

const CMD_TIMEOUT: Duration = Duration::from_secs(15);
/// Granularity at which interrupt waits check for cancellation.
const INT_POLL: Duration = Duration::from_millis(100);

// usbfs runtime-PM ioctls (linux/usbdevice_fs.h, Linux >= 5.6). An open usbfs fd normally pins
// the device awake; ALLOW_SUSPEND lets it autosuspend while we keep the fd open,
// FORBID_SUSPEND resumes it synchronously before the next transfer.
const USBDEVFS_FORBID_SUSPEND: libc::c_ulong = 0x5521; // _IO('U', 33)
const USBDEVFS_ALLOW_SUSPEND: libc::c_ulong = 0x5522; // _IO('U', 34)

pub struct Usb {
    // Field order matters: `handle` must be dropped before the usbfs `file` it wraps.
    handle: DeviceHandle<Context>,
    file: File,
    suspend_allowed: bool,
    buf: Vec<u8>,
    pub trace: bool,
}

impl Usb {
    pub fn open(reset: bool) -> Result<Self> {
        let ctx = Context::new()?;
        // Open the usbfs node ourselves and hand the fd to libusb, so the runtime-PM ioctls
        // can be issued on the same open file libusb uses (they are per open file).
        let dev = ctx
            .devices()?
            .iter()
            .find(|d| {
                d.device_descriptor()
                    .is_ok_and(|dd| dd.vendor_id() == VID && dd.product_id() == PID)
            })
            .ok_or(Error::Usb(rusb::Error::NoDevice))?;
        let path = format!("/dev/bus/usb/{:03}/{:03}", dev.bus_number(), dev.address());
        let file = File::options().read(true).write(true).open(&path)?;
        // SAFETY: `file` outlives `handle` (field order) and stays open until both are dropped.
        let handle = unsafe { ctx.open_device_with_fd(file.as_raw_fd())? };

        if reset {
            // Drops any stale TLS session / half-finished capture on the sensor side.
            debug!("resetting USB device");
            handle.reset()?;
        }

        let _ = handle.set_auto_detach_kernel_driver(true);
        if handle.active_configuration()? != 1 {
            handle.set_active_configuration(1)?;
        }
        handle.claim_interface(0)?;

        Ok(Self {
            handle,
            file,
            suspend_allowed: false,
            buf: vec![0; 100 * 1024],
            trace: false,
        })
    }

    fn ioctl(&self, req: libc::c_ulong) -> std::io::Result<()> {
        // SAFETY: argument-less usbfs ioctls on our own open fd.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), req) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Lets the kernel autosuspend the sensor while idle (after the device's
    /// `power/autosuspend_delay_ms`). Any later transfer wakes it first.
    pub fn allow_suspend(&mut self) {
        if self.suspend_allowed {
            return;
        }
        match self.ioctl(USBDEVFS_ALLOW_SUSPEND) {
            Ok(()) => self.suspend_allowed = true,
            Err(e) => debug!("USBDEVFS_ALLOW_SUSPEND failed: {e}"),
        }
    }

    /// Whether the sensor may have been autosuspended since the last request.
    pub fn suspend_allowed(&self) -> bool {
        self.suspend_allowed
    }

    /// Resumes the sensor (if it was suspended) and keeps it awake until `allow_suspend`.
    fn wake(&mut self) -> Result<()> {
        if self.suspend_allowed {
            let t = Instant::now();
            self.ioctl(USBDEVFS_FORBID_SUSPEND).map_err(|e| {
                debug!("USBDEVFS_FORBID_SUSPEND failed: {e}");
                Error::Usb(rusb::Error::Io)
            })?;
            self.suspend_allowed = false;
            trace!("sensor awake after {:?}", t.elapsed());
        }
        Ok(())
    }

    /// Sends one command and returns the reply.
    pub fn cmd(&mut self, out: &[u8]) -> Result<Vec<u8>> {
        self.wake()?;
        if self.trace {
            trace!(">cmd> {}", hex::encode(out));
        }
        let n = self.handle.write_bulk(EP_OUT, out, CMD_TIMEOUT)?;
        if n != out.len() {
            return Err(Error::Proto(format!(
                "short write: {n} of {} bytes",
                out.len()
            )));
        }
        let n = self.handle.read_bulk(EP_IN, &mut self.buf, CMD_TIMEOUT)?;
        let rsp = self.buf[..n].to_vec();
        if self.trace {
            trace!("<cmd< {}", hex::encode(&rsp));
        }
        Ok(rsp)
    }

    /// Reads a bulk image transfer (used during calibration).
    pub fn read_image(&mut self) -> Result<Vec<u8>> {
        self.wake()?;
        let mut buf = vec![0u8; 1024 * 1024];
        let n = self
            .handle
            .read_bulk(EP_IMAGE, &mut buf, Duration::from_secs(10))?;
        buf.truncate(n);
        trace!("<img< {n} bytes");
        Ok(buf)
    }

    /// Waits for the next interrupt message. Checks `cancel` every 100ms; `timeout` of `None` waits forever.
    pub fn wait_int(&mut self, cancel: &AtomicBool, timeout: Option<Duration>) -> Result<Vec<u8>> {
        self.wake()?;
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut buf = [0u8; 1024];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            match self.handle.read_interrupt(EP_INT, &mut buf, INT_POLL) {
                Ok(n) => {
                    let msg = buf[..n].to_vec();
                    if self.trace {
                        trace!("<int< {}", hex::encode(&msg));
                    }
                    return Ok(msg);
                }
                Err(rusb::Error::Timeout) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(Error::Timeout);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Discards any interrupts left over from a previous operation.
    pub fn drain_int(&mut self) {
        if self.wake().is_err() {
            return;
        }
        let mut buf = [0u8; 1024];
        while let Ok(n) = self
            .handle
            .read_interrupt(EP_INT, &mut buf, Duration::from_millis(1))
        {
            debug!("dropping stale interrupt {}", hex::encode(&buf[..n]));
        }
    }
}

impl Drop for Usb {
    fn drop(&mut self) {
        let _ = self.handle.release_interface(0);
    }
}
