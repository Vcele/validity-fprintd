//! fprintd-compatible D-Bus service (`net.reactivated.Fprint`).
//!
//! Implements the Manager and Device interfaces used by pam_fprintd, the fprintd-* tools,
//! GNOME and KDE, including polkit authorization and automatic release of a claim when the
//! claiming client disconnects (pam_fprintd just closes its connection on success).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use futures_util::StreamExt;
use log::{debug, error, info, warn};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use zbus::message::Header;
use zbus::names::{BusName, OwnedUniqueName, UniqueName};
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{interface, Connection, DBusError};

use crate::db::Sid;
use crate::error::Error;
use crate::fingers;
use crate::prog::CaptureMode;
use crate::sensor::{EnrollEvent, Retry, ScanEvent};
use crate::worker::Worker;

pub const BUS_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";

/// Rough number of touches the sensor needs; it decides on its own when the template is done.
const ENROLL_STAGES: i32 = 8;

#[derive(Debug, DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum FprintError {
    #[zbus(error)]
    ZBus(zbus::Error),
    ClaimDevice(String),
    AlreadyInUse(String),
    Internal(String),
    PermissionDenied(String),
    NoEnrolledPrints(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    PrintsNotDeleted(String),
}

type FResult<T> = std::result::Result<T, FprintError>;

impl From<Error> for FprintError {
    fn from(e: Error) -> Self {
        FprintError::Internal(e.to_string())
    }
}

pub struct Config {
    /// username -> SID overrides for prints enrolled under a different identity.
    pub sid_map: HashMap<String, Sid>,
}

#[derive(Clone)]
struct Claim {
    owner: OwnedUniqueName,
    username: String,
    sid: Sid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ActionKind {
    Verify,
    Enroll,
}

struct Action {
    kind: ActionKind,
    cancel: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct State {
    claim: Option<Claim>,
    action: Option<Action>,
}

#[derive(Clone)]
pub struct Device {
    worker: Worker,
    cfg: Arc<Config>,
    state: Arc<Mutex<State>>,
    finger_present: Arc<AtomicBool>,
    finger_needed: Arc<AtomicBool>,
}

// ---------------------------------------------------------------- authorization

async fn caller_uid(conn: &Connection, sender: &UniqueName<'_>) -> FResult<u32> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    dbus.get_connection_unix_user(BusName::Unique(sender.to_owned()))
        .await
        .map_err(|e| FprintError::Internal(format!("cannot identify caller: {e}")))
}

async fn polkit_check(conn: &Connection, sender: &UniqueName<'_>, action: &str) -> FResult<()> {
    // root is always allowed, as with fprintd (also avoids depending on polkitd at early boot).
    if caller_uid(conn, sender).await? == 0 {
        return Ok(());
    }
    let mut subject_details: HashMap<&str, Value> = HashMap::new();
    subject_details.insert("name", Value::from(sender.as_str()));
    let subject = ("system-bus-name", subject_details);
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = conn
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(
                subject, action, details, 1u32, /* AllowUserInteraction */
                "",
            ),
        )
        .await
        .map_err(|e| {
            FprintError::PermissionDenied(format!("polkit check for {action} failed: {e}"))
        })?;
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) =
        reply.body().deserialize()?;
    if authorized {
        Ok(())
    } else {
        Err(FprintError::PermissionDenied(format!(
            "Not Authorized: {action}"
        )))
    }
}

fn sender_of<'a>(hdr: &'a Header<'_>) -> FResult<UniqueName<'a>> {
    hdr.sender()
        .cloned()
        .ok_or_else(|| FprintError::Internal("message without sender".into()))
}

impl Device {
    pub fn new(worker: Worker, cfg: Config) -> Self {
        Self {
            worker,
            cfg: Arc::new(cfg),
            state: Arc::default(),
            finger_present: Arc::default(),
            finger_needed: Arc::default(),
        }
    }

    fn sid_for(&self, username: &str) -> FResult<Sid> {
        if let Some(sid) = self.cfg.sid_map.get(username) {
            return Ok(sid.clone());
        }
        let user = nix::unistd::User::from_name(username)
            .map_err(|e| FprintError::Internal(e.to_string()))?
            .ok_or_else(|| FprintError::Internal(format!("unknown user {username}")))?;
        Ok(Sid::for_uid(user.uid.as_raw()))
    }

    /// Resolves the username argument ("" means the caller) and checks permissions like fprintd.
    async fn resolve_user(
        &self,
        conn: &Connection,
        sender: &UniqueName<'_>,
        username: &str,
    ) -> FResult<String> {
        let uid = caller_uid(conn, sender).await?;
        let caller = nix::unistd::User::from_uid(uid.into())
            .map_err(|e| FprintError::Internal(e.to_string()))?
            .ok_or_else(|| FprintError::Internal(format!("unknown uid {uid}")))?
            .name;
        if username.is_empty() || username == caller {
            return Ok(caller);
        }
        polkit_check(conn, sender, "net.reactivated.fprint.device.setusername").await?;
        Ok(username.to_owned())
    }

    async fn check_claimed_by(&self, sender: &UniqueName<'_>) -> FResult<Claim> {
        let st = self.state.lock().await;
        match &st.claim {
            Some(c) if c.owner.as_str() == sender.as_str() => Ok(c.clone()),
            Some(_) => Err(FprintError::AlreadyInUse(
                "Device was already claimed".into(),
            )),
            None => Err(FprintError::ClaimDevice(
                "Device was not claimed before use".into(),
            )),
        }
    }

    /// Lists (subtype, record id, fprintd name) for a user's enrolled fingers.
    async fn enrolled(&self, sid: Sid) -> FResult<Vec<(u16, u16, &'static str)>> {
        let user = self
            .worker
            .run(Arc::default(), move |s, _| s.lookup_user(&sid))
            .await?;
        let Some(user) = user else { return Ok(vec![]) };
        let subtypes: Vec<u16> = user.fingers.iter().map(|f| f.subtype).collect();
        Ok(fingers::names_for(&subtypes)
            .into_iter()
            .map(|(st, name)| {
                (
                    st,
                    user.fingers.iter().find(|f| f.subtype == st).unwrap().dbid,
                    name,
                )
            })
            .collect())
    }

    async fn delete_all(&self, sid: Sid) -> FResult<()> {
        self.worker
            .run(Arc::default(), move |s, _| {
                if let Some(u) = s.lookup_user(&sid)? {
                    s.del_record(u.dbid)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| FprintError::PrintsNotDeleted(e.to_string()))
    }

    /// Cancels the running action (if any) and waits for it to wind down.
    async fn stop_action(&self, kind: Option<ActionKind>) -> FResult<()> {
        let action = {
            let mut st = self.state.lock().await;
            match &st.action {
                Some(a) if kind.is_none_or(|k| k == a.kind) => st.action.take(),
                Some(_) => {
                    return Err(FprintError::AlreadyInUse(
                        "Another action is in progress".into(),
                    ))
                }
                None if kind.is_some() => {
                    return Err(FprintError::NoActionInProgress(
                        "No action in progress".into(),
                    ))
                }
                None => None,
            }
        };
        if let Some(a) = action {
            a.cancel.store(true, Ordering::Relaxed);
            let _ = a.task.await;
        }
        self.finger_needed.store(false, Ordering::Relaxed);
        Ok(())
    }

    async fn release(&self) {
        let _ = self.stop_action(None).await;
        if let Some(c) = self.state.lock().await.claim.take() {
            info!("device released by {} ({})", c.username, c.owner);
        }
    }

    /// Releases the claim if its owner left the bus without calling Release().
    pub async fn watch_clients(self, conn: Connection) {
        let Ok(dbus) = zbus::fdo::DBusProxy::new(&conn).await else {
            return;
        };
        let Ok(mut stream) = dbus.receive_name_owner_changed().await else {
            return;
        };
        while let Some(sig) = stream.next().await {
            let Ok(args) = sig.args() else { continue };
            if args.new_owner().is_some() {
                continue;
            }
            let gone = args.name().to_string();
            let owned = self
                .state
                .lock()
                .await
                .claim
                .as_ref()
                .is_some_and(|c| c.owner.as_str() == gone);
            if owned {
                debug!("claiming client {gone} disconnected");
                self.release().await;
            }
        }
    }
}

fn verify_retry_status(r: Retry) -> &'static str {
    match r {
        Retry::TooShort => "verify-swipe-too-short",
        Retry::CenterFinger => "verify-finger-not-centered",
        Retry::RemoveAndRetry => "verify-remove-and-retry",
        Retry::General => "verify-retry-scan",
    }
}

fn enroll_retry_status(r: Retry) -> &'static str {
    match r {
        Retry::TooShort => "enroll-swipe-too-short",
        Retry::CenterFinger => "enroll-finger-not-centered",
        Retry::RemoveAndRetry => "enroll-remove-and-retry",
        Retry::General => "enroll-retry-scan",
    }
}

enum Status {
    Verify(&'static str, bool),
    Enroll(&'static str, bool),
    FingerPresent(bool),
}

#[interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    async fn list_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<Vec<String>, FprintError> {
        let sender = sender_of(&hdr)?;
        let user = self.resolve_user(conn, &sender, username).await?;
        polkit_check(conn, &sender, "net.reactivated.fprint.device.verify").await?;
        let list = self.enrolled(self.sid_for(&user)?).await?;
        if list.is_empty() {
            return Err(FprintError::NoEnrolledPrints(
                "Failed to discover prints".into(),
            ));
        }
        Ok(list.into_iter().map(|(_, _, n)| n.to_owned()).collect())
    }

    async fn delete_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<(), FprintError> {
        let sender = sender_of(&hdr)?;
        let user = self.resolve_user(conn, &sender, username).await?;
        polkit_check(conn, &sender, "net.reactivated.fprint.device.enroll").await?;
        {
            let st = self.state.lock().await;
            if st
                .claim
                .as_ref()
                .is_some_and(|c| c.owner.as_str() != sender.as_str())
            {
                return Err(FprintError::AlreadyInUse(
                    "Device was already claimed".into(),
                ));
            }
        }
        info!("deleting all fingers of {user}");
        self.delete_all(self.sid_for(&user)?).await
    }

    async fn delete_enrolled_fingers2(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<(), FprintError> {
        let sender = sender_of(&hdr)?;
        let claim = self.check_claimed_by(&sender).await?;
        polkit_check(conn, &sender, "net.reactivated.fprint.device.enroll").await?;
        info!("deleting all fingers of {}", claim.username);
        self.delete_all(claim.sid).await
    }

    async fn delete_enrolled_finger(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<(), FprintError> {
        let sender = sender_of(&hdr)?;
        let claim = self.check_claimed_by(&sender).await?;
        polkit_check(conn, &sender, "net.reactivated.fprint.device.enroll").await?;
        let list = self.enrolled(claim.sid.clone()).await?;
        let (_, dbid, _) = list
            .into_iter()
            .find(|(_, _, n)| *n == finger_name)
            .ok_or_else(|| {
                FprintError::NoEnrolledPrints(format!("{finger_name} is not enrolled"))
            })?;
        info!("deleting {finger_name} of {}", claim.username);
        self.worker
            .run(Arc::default(), move |s, _| s.del_record(dbid))
            .await
            .map_err(|e| FprintError::PrintsNotDeleted(e.to_string()))
    }

    async fn claim(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<(), FprintError> {
        let sender = sender_of(&hdr)?;
        let user = self.resolve_user(conn, &sender, username).await?;
        if polkit_check(conn, &sender, "net.reactivated.fprint.device.verify")
            .await
            .is_err()
        {
            polkit_check(conn, &sender, "net.reactivated.fprint.device.enroll").await?;
        }
        let sid = self.sid_for(&user)?;
        let mut st = self.state.lock().await;
        if st.claim.is_some() {
            return Err(FprintError::AlreadyInUse(
                "Device was already claimed".into(),
            ));
        }
        info!("device claimed by {user} ({sender})");
        st.claim = Some(Claim {
            owner: sender.to_owned().into(),
            username: user,
            sid,
        });
        Ok(())
    }

    #[zbus(name = "Release")]
    async fn release_method(&self, #[zbus(header)] hdr: Header<'_>) -> Result<(), FprintError> {
        self.check_claimed_by(&sender_of(&hdr)?).await?;
        self.release().await;
        Ok(())
    }

    async fn verify_start(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FprintError> {
        let sender = sender_of(&hdr)?;
        let claim = self.check_claimed_by(&sender).await?;
        polkit_check(conn, &sender, "net.reactivated.fprint.device.verify").await?;

        let enrolled = self.enrolled(claim.sid.clone()).await?;
        if enrolled.is_empty() {
            return Err(FprintError::NoEnrolledPrints(
                "No fingerprints enrolled".into(),
            ));
        }
        let wanted: Option<u16> = match finger_name {
            "any" | "" => None,
            name => {
                if fingers::subtype(name).is_none() {
                    return Err(FprintError::InvalidFingername(format!(
                        "Invalid finger name {name}"
                    )));
                }
                Some(
                    enrolled
                        .iter()
                        .find(|(_, _, n)| *n == name)
                        .ok_or_else(|| {
                            FprintError::NoEnrolledPrints(format!("{name} is not enrolled"))
                        })?
                        .0,
                )
            }
        };
        let accepted: Vec<u16> = match wanted {
            Some(st) => vec![st],
            None => enrolled.iter().map(|(st, _, _)| *st).collect(),
        };
        let sid = claim.sid.clone();

        let mut st = self.state.lock().await;
        if st.action.is_some() {
            return Err(FprintError::AlreadyInUse(
                "Verification already in progress".into(),
            ));
        }
        let selected = if wanted.is_some() { finger_name } else { "any" };
        Self::verify_finger_selected(&emitter, selected).await?;

        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let this = self.clone();
        let emitter = emitter.into_owned();
        let task = tokio::spawn({
            let cancel = cancel.clone();
            async move {
                this.finger_needed.store(true, Ordering::Relaxed);
                let forward = tokio::spawn(this.clone().forward_status(rx, emitter.clone()));
                let tx2 = tx.clone();
                let r = this
                    .worker
                    .run(cancel, move |s, cancel| {
                        let user = s
                            .lookup_user(&sid)?
                            .ok_or_else(|| Error::Proto("user vanished".into()))?;
                        let mut glitches = 0;
                        loop {
                            let attempt = (|| -> Result<Option<bool>, Error> {
                                let mut on_scan = |e| {
                                    let _ =
                                        tx2.send(Status::FingerPresent(e == ScanEvent::FingerDown));
                                };
                                if let Some(retry) =
                                    s.capture(CaptureMode::Identify, cancel, &mut on_scan)?
                                {
                                    let _ = s.led_fail();
                                    let _ =
                                        tx2.send(Status::Verify(verify_retry_status(retry), false));
                                    return Ok(None);
                                }
                                let m = s.match_finger(cancel, Some(user.dbid))?;
                                let ok = m.as_ref().is_some_and(|m| {
                                    m.user_dbid == user.dbid as u32 && accepted.contains(&m.subtype)
                                });
                                debug!("match result {m:?} -> {ok}");
                                let _ = if ok { s.led_ok() } else { s.led_fail() };
                                Ok(Some(ok))
                            })();
                            match attempt {
                                Ok(Some(ok)) => return Ok(ok),
                                Ok(None) => continue,
                                // An odd status from the sensor (e.g. 0x0007 while a previous LED or
                                // capture program was still active): reset and ask for another touch.
                                Err(Error::Status(st)) if glitches < 3 => {
                                    glitches += 1;
                                    warn!("sensor status {st:#06x} during verification, retrying");
                                    let _ = s.cmd(&[0x04]);
                                    let _ = s.cmd(&[0x62, 0, 0, 0, 0]);
                                    let _ = tx2.send(Status::Verify("verify-retry-scan", false));
                                }
                                Err(e) => return Err(e),
                            }
                        }
                    })
                    .await;
                let status = match r {
                    Ok(true) => Some("verify-match"),
                    Ok(false) => Some("verify-no-match"),
                    Err(Error::Cancelled) => None,
                    Err(Error::Usb(rusb::Error::NoDevice)) => Some("verify-disconnected"),
                    Err(e) => {
                        error!("verification failed: {e}");
                        Some("verify-unknown-error")
                    }
                };
                if let Some(s) = status {
                    info!("verify result: {s}");
                    let _ = tx.send(Status::Verify(s, true));
                }
                drop(tx);
                let _ = forward.await;
                this.finger_needed.store(false, Ordering::Relaxed);
            }
        });
        st.action = Some(Action {
            kind: ActionKind::Verify,
            cancel,
            task,
        });
        Ok(())
    }

    async fn verify_stop(&self, #[zbus(header)] hdr: Header<'_>) -> Result<(), FprintError> {
        self.check_claimed_by(&sender_of(&hdr)?).await?;
        self.stop_action(Some(ActionKind::Verify)).await
    }

    async fn enroll_start(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FprintError> {
        let sender = sender_of(&hdr)?;
        let claim = self.check_claimed_by(&sender).await?;
        polkit_check(conn, &sender, "net.reactivated.fprint.device.enroll").await?;
        let subtype = fingers::subtype(finger_name).ok_or_else(|| {
            FprintError::InvalidFingername(format!("Invalid finger name {finger_name}"))
        })?;

        // Re-enrolling a finger replaces it.
        let existing = self
            .enrolled(claim.sid.clone())
            .await?
            .into_iter()
            .find(|(_, _, n)| *n == finger_name)
            .map(|(_, dbid, _)| dbid);

        let mut st = self.state.lock().await;
        if st.action.is_some() {
            return Err(FprintError::AlreadyInUse(
                "Another action is in progress".into(),
            ));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let this = self.clone();
        let emitter = emitter.into_owned();
        let sid = claim.sid.clone();
        let username = claim.username.clone();
        let finger_name = finger_name.to_owned();
        let task = tokio::spawn({
            let cancel = cancel.clone();
            async move {
                this.finger_needed.store(true, Ordering::Relaxed);
                let forward = tokio::spawn(this.clone().forward_status(rx, emitter));
                let tx2 = tx.clone();
                let r = this
                    .worker
                    .run(cancel, move |s, cancel| {
                        let mut on_event = |e| {
                            let st = match e {
                                // The sensor decides how many touches it needs; never report more
                                // stages than advertised, so UIs' progress stays below 100% until
                                // "enroll-completed".
                                EnrollEvent::StagePassed(n) if n >= ENROLL_STAGES as u32 => return,
                                EnrollEvent::StagePassed(_) => "enroll-stage-passed",
                                EnrollEvent::Retry(r) => enroll_retry_status(r),
                            };
                            let _ = tx2.send(Status::Enroll(st, false));
                        };
                        let mut on_scan = |e| {
                            let _ = tx2.send(Status::FingerPresent(e == ScanEvent::FingerDown));
                        };
                        let rec =
                            s.enroll(&sid, subtype, true, cancel, &mut on_event, &mut on_scan)?;
                        // Replace a previous print of the same finger only once the new one is stored.
                        if let Some(dbid) = existing {
                            s.del_record(dbid)?;
                        }
                        Ok(rec)
                    })
                    .await;
                let status = match r {
                    Ok(_) => {
                        info!("enrolled {finger_name} for {username}");
                        Some("enroll-completed")
                    }
                    Err(Error::Cancelled) => None,
                    Err(Error::Duplicate { user_dbid, subtype }) => {
                        info!("refusing to enroll {finger_name}: already enrolled as finger {subtype:#x} of user record {user_dbid}");
                        // Standard fprintd status (GNOME, fprintd-enroll). KDE does not know it and
                        // would hang, so follow up with a generic failure it does handle.
                        let _ = tx.send(Status::Enroll("enroll-duplicate", true));
                        Some("enroll-failed")
                    }
                    Err(Error::Usb(rusb::Error::NoDevice)) => Some("enroll-disconnected"),
                    Err(Error::Status(0x04b4 | 0x0405)) => Some("enroll-data-full"),
                    Err(e) => {
                        error!("enrollment failed: {e}");
                        Some("enroll-failed")
                    }
                };
                if let Some(s) = status {
                    let _ = tx.send(Status::Enroll(s, true));
                }
                drop(tx);
                let _ = forward.await;
                this.finger_needed.store(false, Ordering::Relaxed);
            }
        });
        st.action = Some(Action {
            kind: ActionKind::Enroll,
            cancel,
            task,
        });
        Ok(())
    }

    async fn enroll_stop(&self, #[zbus(header)] hdr: Header<'_>) -> Result<(), FprintError> {
        self.check_claimed_by(&sender_of(&hdr)?).await?;
        self.stop_action(Some(ActionKind::Enroll)).await
    }

    #[zbus(signal)]
    async fn verify_finger_selected(
        emitter: &SignalEmitter<'_>,
        finger_name: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(property(emits_changed_signal = "const"), name = "name")]
    fn name(&self) -> &str {
        "Synaptics Metallica MIS (06cb:009a)"
    }

    #[zbus(property(emits_changed_signal = "const"), name = "scan-type")]
    fn scan_type(&self) -> &str {
        "press"
    }

    #[zbus(property(emits_changed_signal = "const"), name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        ENROLL_STAGES
    }

    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        self.finger_present.load(Ordering::Relaxed)
    }

    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        self.finger_needed.load(Ordering::Relaxed)
    }
}

impl Device {
    async fn forward_status(
        self,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<Status>,
        emitter: SignalEmitter<'static>,
    ) {
        let _ = self.finger_needed_changed(&emitter).await;
        while let Some(s) = rx.recv().await {
            let r = match s {
                Status::Verify(r, done) => Self::verify_status(&emitter, r, done).await,
                Status::Enroll(r, done) => Self::enroll_status(&emitter, r, done).await,
                Status::FingerPresent(p) => {
                    if self.finger_present.swap(p, Ordering::Relaxed) != p {
                        self.finger_present_changed(&emitter).await
                    } else {
                        Ok(())
                    }
                }
            };
            if let Err(e) = r {
                warn!("failed to emit signal: {e}");
            }
        }
        self.finger_present.store(false, Ordering::Relaxed);
        let _ = self.finger_present_changed(&emitter).await;
        let _ = self.finger_needed_changed(&emitter).await;
    }
}

pub struct Manager;

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        vec![OwnedObjectPath::try_from(DEVICE_PATH).unwrap()]
    }

    fn get_default_device(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(DEVICE_PATH).unwrap()
    }
}

/// Re-establishes the sensor session around suspend, so unlocking right after resume is fast.
async fn watch_sleep(conn: Connection, worker: Worker, device: Device) -> zbus::Result<()> {
    let proxy = zbus::Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let mut stream = proxy.receive_signal("PrepareForSleep").await?;
    while let Some(msg) = stream.next().await {
        let Ok(going_to_sleep) = msg.body().deserialize::<bool>() else {
            continue;
        };
        if going_to_sleep {
            info!("system is suspending");
            let _ = device.stop_action(None).await;
            worker.close().await;
        } else {
            info!("system resumed, re-opening sensor");
            // The sensor needs a moment to re-enumerate after resume.
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            worker.warm_up().await;
        }
    }
    Ok(())
}

pub async fn run(worker: Worker, cfg: Config) -> anyhow::Result<()> {
    let device = Device::new(worker.clone(), cfg);
    let conn = zbus::connection::Builder::system()?
        .serve_at(MANAGER_PATH, Manager)?
        .serve_at(DEVICE_PATH, device.clone())?
        .build()
        .await?;

    tokio::spawn(device.clone().watch_clients(conn.clone()));
    tokio::spawn({
        let (conn, worker, device) = (conn.clone(), worker.clone(), device.clone());
        async move {
            if let Err(e) = watch_sleep(conn, worker, device).await {
                warn!("not tracking suspend/resume: {e}");
            }
        }
    });

    // Open the sensor before taking the bus name so the first request is served immediately.
    worker.warm_up().await;
    conn.request_name(BUS_NAME).await?;
    info!("serving {BUS_NAME}");

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    info!("shutting down");
    device.release().await;
    worker.close().await;
    Ok(())
}
