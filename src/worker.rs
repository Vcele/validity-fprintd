//! Owns the sensor on a dedicated thread. USB/TLS I/O is blocking, so all sensor access is
//! serialized through here while the D-Bus side stays async.
//!
//! The session is opened once and kept: a verify only costs the capture itself, instead of a
//! USB reset + TLS handshake + flash read per operation as with the libfprint driver.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::Arc;

use log::{error, info, warn};
use tokio::sync::oneshot;

use crate::error::{Error, Result};
use crate::sensor::{OpenOptions, Sensor};

type Task = Box<dyn FnOnce(&mut Slot) + Send>;

struct Slot {
    sensor: Option<Sensor>,
    opts: OpenOptions,
}

impl Slot {
    fn get(&mut self) -> Result<&mut Sensor> {
        if self.sensor.is_none() {
            self.sensor = Some(Sensor::open(&self.opts)?);
        }
        Ok(self.sensor.as_mut().unwrap())
    }
}

#[derive(Clone)]
pub struct Worker {
    tx: mpsc::Sender<Task>,
}

impl Worker {
    pub fn spawn(opts: OpenOptions) -> Self {
        let (tx, rx) = mpsc::channel::<Task>();
        std::thread::Builder::new()
            .name("sensor".into())
            .spawn(move || {
                let mut slot = Slot { sensor: None, opts };
                for task in rx {
                    task(&mut slot);
                }
            })
            .expect("failed to spawn sensor thread");
        Self { tx }
    }

    /// Runs `f` on the sensor thread. On a fatal (USB/TLS) error the session is re-established
    /// and `f` retried once, which transparently recovers from suspend/resume and unplugging.
    pub async fn run<T, F>(&self, cancel: Arc<AtomicBool>, mut f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnMut(&mut Sensor, &AtomicBool) -> Result<T> + Send + 'static,
    {
        let (rtx, rrx) = oneshot::channel();
        let task: Task = Box::new(move |slot: &mut Slot| {
            let was_idle = slot.sensor.as_ref().is_some_and(|s| s.was_idle());
            let mut attempt = || -> Result<T> { f(slot.get()?, &cancel) };
            let r = match attempt() {
                // A suspended sensor drops its TLS session; any protocol failure on the first
                // request after idling is treated like a lost session.
                Err(e) if e.is_fatal() || (was_idle && e.is_session_suspect()) => {
                    warn!("sensor session failed ({e}), re-opening");
                    slot.sensor = None;
                    let mut attempt = || -> Result<T> { f(slot.get()?, &cancel) };
                    attempt()
                }
                r => r,
            };
            if let Err(e) = &r {
                if e.is_fatal() {
                    error!("sensor unusable: {e}");
                    slot.sensor = None;
                }
            }
            // Idle between requests: let USB autosuspend power the sensor down.
            if let Some(s) = slot.sensor.as_mut() {
                s.allow_suspend();
            }
            let _ = rtx.send(r);
        });
        self.tx
            .send(task)
            .map_err(|_| Error::Proto("sensor thread is gone".into()))?;
        rrx.await
            .map_err(|_| Error::Proto("sensor thread dropped the request".into()))?
    }

    /// Opens the sensor ahead of time so the first authentication is fast.
    pub async fn warm_up(&self) {
        match self.run(Arc::default(), |_, _| Ok(())).await {
            Ok(()) => {}
            Err(e) => warn!("sensor not available yet: {e}"),
        }
    }

    /// Drops the session (before suspend). The next request re-opens it.
    pub async fn close(&self) {
        let (rtx, rrx) = oneshot::channel();
        let _ = self.tx.send(Box::new(move |slot: &mut Slot| {
            if let Some(s) = slot.sensor.as_mut() {
                let _ = s.led_off();
            }
            slot.sensor = None;
            info!("sensor session closed");
            let _ = rtx.send(());
        }));
        let _ = rrx.await;
    }
}
