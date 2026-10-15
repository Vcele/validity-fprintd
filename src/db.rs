//! On-chip template database records and Windows-style SID identities.

use crate::bytes::{status, Reader};
use crate::error::{proto, Error, Result};

/// Status returned when a record lookup finds nothing.
pub const STATUS_NOT_FOUND: u16 = 0x04b3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid {
    pub revision: u8,
    pub authority: u64,
    pub subauth: Vec<u32>,
}

impl Sid {
    /// The SID python-validity's D-Bus service assigns to a local user.
    pub fn for_uid(uid: u32) -> Self {
        Self {
            revision: 1,
            authority: 5,
            subauth: vec![21, 111111111, 1111111111, 1111111111, uid],
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let mut it = s.split('-');
        if it.next() != Some("S") {
            return Err(proto!("SID must start with 'S-': {s}"));
        }
        let nums: Vec<u64> = it
            .map(|p| p.parse().map_err(|_| proto!("bad SID component in {s}")))
            .collect::<Result<_>>()?;
        if nums.len() < 2 {
            return Err(proto!("SID too short: {s}"));
        }
        Ok(Self {
            revision: nums[0] as u8,
            authority: nums[1],
            subauth: nums[2..].iter().map(|&n| n as u32).collect(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![self.revision, self.subauth.len() as u8];
        b.extend_from_slice(&((self.authority >> 32) as u16).to_be_bytes());
        b.extend_from_slice(&(self.authority as u32).to_be_bytes());
        for s in &self.subauth {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < 8 {
            return Err(proto!("SID too short"));
        }
        let n = b[1] as usize;
        let authority = b[2..8].iter().fold(0u64, |a, &x| a << 8 | x as u64);
        let subauth = b[8..]
            .chunks_exact(4)
            .take(n)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect::<Vec<_>>();
        if subauth.len() != n {
            return Err(proto!("SID truncated"));
        }
        Ok(Self {
            revision: b[0],
            authority,
            subauth,
        })
    }

    /// Identity blob as stored in a user record: type 3 (SID), padded to the 0x4c bytes the
    /// Windows union occupies (lookups compare the padded size too).
    pub fn identity_bytes(&self) -> Vec<u8> {
        let sid = self.to_bytes();
        let mut b = Vec::new();
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&(sid.len() as u32).to_le_bytes());
        b.extend(sid);
        b.resize(b.len().max(0x4c), 0);
        b
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "S-{}-{}", self.revision, self.authority)?;
        for s in &self.subauth {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

#[derive(Debug)]
#[allow(dead_code)] // `name` is informational
pub struct UserStorage {
    pub dbid: u16,
    pub name: String,
    pub users: Vec<u16>,
}

pub fn parse_user_storage(rsp: &[u8]) -> Result<Option<UserStorage>> {
    match status(rsp)? {
        STATUS_NOT_FOUND => return Ok(None),
        0 => {}
        s => return Err(Error::Status(s)),
    }
    let mut r = Reader::new(&rsp[2..]);
    let dbid = r.u16()?;
    let usercnt = r.u16()? as usize;
    let namesz = r.u16()? as usize;
    let _ = r.u16()?;
    let mut users = Vec::with_capacity(usercnt);
    for _ in 0..usercnt {
        users.push(r.u16()?);
        let _value_size = r.u16()?;
    }
    let name = String::from_utf8_lossy(r.take(namesz)?)
        .trim_end_matches('\0')
        .to_owned();
    Ok(Some(UserStorage { dbid, name, users }))
}

#[derive(Clone, Debug)]
pub struct Finger {
    pub dbid: u16,
    pub subtype: u16,
}

#[derive(Clone, Debug)]
pub struct User {
    pub dbid: u16,
    pub identity: Option<Sid>,
    pub fingers: Vec<Finger>,
}

pub fn parse_user(rsp: &[u8]) -> Result<Option<User>> {
    match status(rsp)? {
        STATUS_NOT_FOUND => return Ok(None),
        0 => {}
        s => return Err(Error::Status(s)),
    }
    let mut r = Reader::new(&rsp[2..]);
    let dbid = r.u16()?;
    let fingercnt = r.u16()? as usize;
    let _ = r.u16()?;
    let identitysz = r.u16()? as usize;
    let mut fingers = Vec::with_capacity(fingercnt);
    for _ in 0..fingercnt {
        let dbid = r.u16()?;
        let subtype = r.u16()?;
        let _storage = r.u16()?;
        let _value_size = r.u16()?;
        fingers.push(Finger { dbid, subtype });
    }
    let ident = r.take(identitysz)?;
    let identity = if ident.len() >= 8 && u32::from_le_bytes(ident[..4].try_into().unwrap()) == 3 {
        let l = u32::from_le_bytes(ident[4..8].try_into().unwrap()) as usize;
        ident.get(8..8 + l).map(Sid::from_bytes).transpose()?
    } else {
        None
    };
    Ok(Some(User {
        dbid,
        identity,
        fingers,
    }))
}

/// Builds the finger record payload stored under a user (python-validity `make_finger_data`).
pub fn make_finger_data(subtype: u16, template: &[u8], tid: &[u8]) -> Vec<u8> {
    let mut tinfo = Vec::new();
    tinfo.extend_from_slice(&1u16.to_le_bytes());
    tinfo.extend_from_slice(&(template.len() as u16).to_le_bytes());
    tinfo.extend_from_slice(template);
    tinfo.extend_from_slice(&2u16.to_le_bytes());
    tinfo.extend_from_slice(&(tid.len() as u16).to_le_bytes());
    tinfo.extend_from_slice(tid);

    let mut out = Vec::new();
    for v in [subtype, 3, tinfo.len() as u16, 0x20] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend(tinfo);
    out.extend_from_slice(&[0; 0x20]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_roundtrip() {
        let s = Sid::for_uid(1000);
        assert_eq!(
            s.to_string(),
            "S-1-5-21-111111111-1111111111-1111111111-1000"
        );
        assert_eq!(Sid::parse(&s.to_string()).unwrap(), s);
        assert_eq!(Sid::from_bytes(&s.to_bytes()).unwrap(), s);
        assert_eq!(s.identity_bytes().len(), 0x4c);
    }
}
