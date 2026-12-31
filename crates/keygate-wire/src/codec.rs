//! Shared big-endian binary frame encoder/decoder helpers for [`crate::ipc`] and [`crate::ui`].

use crate::{WireError, frame};

/// Writes fields, and remembers if one was over its limit.
pub(crate) struct Writer {
    out: Vec<u8>,
    over: bool,
}

impl Writer {
    pub(crate) fn new(version: u8, kind: u8) -> Self {
        Self { out: vec![version, kind], over: false }
    }
    pub(crate) fn u8(&mut self, n: u8) {
        self.out.push(n);
    }
    pub(crate) fn u32(&mut self, n: u32) {
        self.out.extend(n.to_be_bytes());
    }
    pub(crate) fn u64(&mut self, n: u64) {
        self.out.extend(n.to_be_bytes());
    }
    pub(crate) fn fixed(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    pub(crate) fn count(&mut self, n: usize, limit: usize) {
        self.over |= n > limit;
        self.u32(n.min(limit) as u32);
    }
    pub(crate) fn bytes(&mut self, bytes: &[u8], limit: usize) {
        self.count(bytes.len(), limit);
        self.fixed(&bytes[..bytes.len().min(limit)]);
    }
    pub(crate) fn text(&mut self, s: &str, limit: usize) {
        self.bytes(s.as_bytes(), limit);
    }
    pub(crate) fn option<T>(&mut self, value: &Option<T>, write: impl FnOnce(&mut Self, &T)) {
        self.u8(value.is_some().into());
        if let Some(value) = value {
            write(self, value);
        }
    }
    pub(crate) fn finish(self, limit: usize) -> Result<Vec<u8>, WireError> {
        match self.over || self.out.len() > limit {
            true => Err(WireError::TooLarge),
            false => Ok(frame(&self.out)),
        }
    }
}

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Opens a payload, checks its version and size limit, and returns the message tag and reader.
    pub(crate) fn open(payload: &'a [u8], version: u8, limit: usize) -> Result<(u8, Self), WireError> {
        if payload.len() > limit {
            return Err(WireError::TooLarge);
        }
        let mut r = Reader(payload);
        if r.u8()? != version {
            return Err(WireError::Version);
        }
        Ok((r.u8()?, r))
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(WireError::Format)?;
        self.0 = tail;
        Ok(head)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        self.take(N)?.try_into().map_err(|_| WireError::Format)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub(crate) fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::Format),
        }
    }
    pub(crate) fn count(&mut self, limit: usize) -> Result<usize, WireError> {
        let n = self.u32()? as usize;
        if n > limit { Err(WireError::TooLarge) } else { Ok(n) }
    }
    pub(crate) fn bytes(&mut self, limit: usize) -> Result<Vec<u8>, WireError> {
        let n = self.count(limit)?;
        Ok(self.take(n)?.to_vec())
    }
    pub(crate) fn text(&mut self, limit: usize) -> Result<String, WireError> {
        let n = self.count(limit)?;
        std::str::from_utf8(self.take(n)?).map(str::to_owned).map_err(|_| WireError::Format)
    }
    pub(crate) fn option<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T, WireError>) -> Result<Option<T>, WireError> {
        if self.bool()? { read(self).map(Some) } else { Ok(None) }
    }
    pub(crate) fn list<T>(
        &mut self,
        limit: usize,
        mut read: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        (0..self.count(limit)?).map(|_| read(self)).collect()
    }
    pub(crate) fn end<T>(self, message: T) -> Result<T, WireError> {
        if self.0.is_empty() { Ok(message) } else { Err(WireError::Format) }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// The primitives every message is read with, on any bytes and any limit.
    #[kani::proof]
    #[kani::unwind(10)]
    fn reader_keeps_to_limits_and_bounds() {
        let store: [u8; 8] = kani::any();
        let len: usize = kani::any_where(|n: &usize| *n <= 8);
        let limit: usize = kani::any();
        let declared = (len >= 4).then(|| u32::from_be_bytes([store[0], store[1], store[2], store[3]]) as usize);

        let mut r = Reader(&store[..len]);
        let got = r.bytes(limit);
        match (&got, declared) {
            (Ok(bytes), Some(n)) => assert!(n <= limit && bytes.len() == n && r.0.len() == len - 4 - n),
            (Err(WireError::TooLarge), Some(n)) => assert!(n > limit && r.0.len() == len - 4),
            (Err(WireError::Format), Some(n)) => assert!(n <= limit && n > len - 4),
            (Err(WireError::Format), None) => {}
            _ => panic!("no other answer"),
        }
        kani::cover!(got.is_ok());
        let n: usize = kani::any();
        let before = r.0.len();
        assert!(r.take(n).is_ok() == (n <= before));
    }

    #[kani::proof]
    fn writer_refuses_over_a_limit() {
        let (n, limit): (usize, usize) = (kani::any(), kani::any_where(|l: &usize| *l <= u32::MAX as usize));
        let mut w = Writer::new(1, 1);
        w.count(n, limit);
        assert!(w.over == (n > limit));
        assert!(w.out[2..] == (n.min(limit) as u32).to_be_bytes());
        let over = w.over;
        assert!(w.finish(512 * 1024).is_err() == over);
    }

    /// Any header: the version is judged first, and the kind is the second byte. Both decoders begin with this.
    #[kani::proof]
    #[kani::unwind(8)]
    fn header_is_judged_first() {
        let store: [u8; 3] = kani::any();
        let len: usize = kani::any_where(|n: &usize| *n <= 3);
        let limit: usize = kani::any();
        let version: u8 = kani::any();
        match Reader::open(&store[..len], version, limit) {
            Ok((kind, r)) => assert!(len >= 2 && len <= limit && store[0] == version && kind == store[1] && r.0.len() == len - 2),
            Err(WireError::TooLarge) => assert!(len > limit),
            Err(WireError::Version) => assert!(len >= 1 && store[0] != version),
            Err(WireError::Format) => assert!(len == 0 || (len == 1 && store[0] == version)),
        }
    }
}
