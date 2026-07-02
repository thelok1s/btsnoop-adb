//! btsnoop.rs — Parse Android btsnoop_hci.log (RFC 1761 variant)
//!
//! Android btsnoop format:
//!   File Header (16 bytes, big-endian):
//!     [8]  magic: b"btsnoop\0"
//!     [4]  version: 1  (u32 BE)
//!     [4]  datalink type: 1001 = H1, 1002 = H4 UART
//!
//!   Packet Record (24-byte header + data, big-endian):
//!     [4]  original_length
//!     [4]  included_length
//!     [4]  flags  (bit0: 0=sent 1=received, bit1: 0=data 1=command/event)
//!     [4]  cumulative_drops
//!     [8]  timestamp_us  (microseconds since Jan 1, 0 AD 00:00:00 UTC)
//!     [N]  packet data   (includes leading HCI type byte for H4)

use std::io::{self, Read};

use anyhow::{bail, Context, Result};
use byteorder::{BigEndian, ReadBytesExt};

/// Magic bytes at start of every btsnoop file.
pub const BTSNOOP_MAGIC: &[u8; 8] = b"btsnoop\0";

/// Microsecond offset from year-0 epoch to Unix epoch (Jan 1 1970).
/// Value: 0x00dcddb30f2f8000 µs
pub const ANDROID_EPOCH_OFFSET_US: u64 = 0x00dcddb30f2f8000;

/// Datalink type codes for Android btsnoop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DatalinkType {
    /// HCI UART H1 (no HCI type byte prefix)
    HciUartH1 = 1001,
    /// HCI UART H4 (with HCI type byte prefix)
    HciUartH4 = 1002,
    /// Unknown / other
    Unknown(u32),
}

impl From<u32> for DatalinkType {
    fn from(v: u32) -> Self {
        match v {
            1001 => Self::HciUartH1,
            1002 => Self::HciUartH4,
            other => Self::Unknown(other),
        }
    }
}

/// Parsed btsnoop file header.
#[derive(Debug)]
pub struct BtsnoopHeader {
    pub version: u32,
    pub datalink: DatalinkType,
}

/// A single parsed HCI packet record from the btsnoop stream.
#[derive(Debug, Clone)]
pub struct PacketRecord {
    /// Original on-wire length of the packet.
    pub original_length: u32,
    /// Number of bytes actually captured (≤ original_length).
    pub included_length: u32,
    /// Btsnoop flags word.
    pub flags: u32,
    /// Cumulative drops before this packet.
    #[allow(dead_code)]
    pub cumulative_drops: u32,
    /// Timestamp in **Unix microseconds** (already converted from year-0 epoch).
    pub timestamp_us: i64,
    /// Raw packet bytes (includes the leading HCI type byte for H4).
    pub data: Vec<u8>,
}

impl PacketRecord {
    /// True if this packet was sent from the host to the controller.
    pub fn is_sent(&self) -> bool {
        self.flags & 0x01 == 0
    }

    /// Unix seconds part of the timestamp.
    pub fn ts_secs(&self) -> u32 {
        (self.timestamp_us / 1_000_000) as u32
    }

    /// Microseconds fractional part of the timestamp.
    pub fn ts_usecs(&self) -> u32 {
        (self.timestamp_us % 1_000_000) as u32
    }
}

/// Streaming reader over a btsnoop source.
///
/// Call [`BtsnoopReader::new`] to validate the header, then use
/// [`BtsnoopReader::next_record`] to iterate over packet records.
pub struct BtsnoopReader<R: Read> {
    inner: R,
    pub header: BtsnoopHeader,
}

impl<R: Read> BtsnoopReader<R> {
    /// Consume the file header and return a reader positioned at the first packet.
    pub fn new(mut inner: R) -> Result<Self> {
        let header = read_header(&mut inner)?;
        Ok(Self { inner, header })
    }

    /// Read the next packet record from the stream.
    ///
    /// Returns `Ok(None)` on clean EOF (zero bytes read for the first field).
    pub fn next_record(&mut self) -> Result<Option<PacketRecord>> {
        let original_length = match self.inner.read_u32::<BigEndian>() {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e).context("reading original_length"),
        };
        let included_length = self
            .inner
            .read_u32::<BigEndian>()
            .context("reading included_length")?;
        let flags = self
            .inner
            .read_u32::<BigEndian>()
            .context("reading flags")?;
        let cumulative_drops = self
            .inner
            .read_u32::<BigEndian>()
            .context("reading cumulative_drops")?;
        let raw_ts = self
            .inner
            .read_u64::<BigEndian>()
            .context("reading timestamp")?;

        // Convert Android year-0 epoch → Unix epoch (microseconds).
        // raw_ts is always ≥ ANDROID_EPOCH_OFFSET_US for any real packet.
        let timestamp_us = raw_ts.wrapping_sub(ANDROID_EPOCH_OFFSET_US) as i64;

        let mut data = vec![0u8; included_length as usize];
        self.inner
            .read_exact(&mut data)
            .context("reading packet data")?;

        Ok(Some(PacketRecord {
            original_length,
            included_length,
            flags,
            cumulative_drops,
            timestamp_us,
            data,
        }))
    }
}

fn read_header<R: Read>(r: &mut R) -> Result<BtsnoopHeader> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).context("reading magic")?;
    if &magic != BTSNOOP_MAGIC {
        bail!(
            "invalid btsnoop magic: expected {:?}, got {:?}",
            BTSNOOP_MAGIC,
            magic
        );
    }
    let version = r.read_u32::<BigEndian>().context("reading version")?;
    let dl_raw = r.read_u32::<BigEndian>().context("reading datalink type")?;
    let datalink = DatalinkType::from(dl_raw);

    Ok(BtsnoopHeader { version, datalink })
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use byteorder::WriteBytesExt;
    use std::io::Cursor;

    /// Build a minimal synthetic btsnoop byte stream with one packet.
    fn synthetic_btsnoop(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();

        // File header
        buf.extend_from_slice(BTSNOOP_MAGIC);
        buf.write_u32::<BigEndian>(1).unwrap(); // version
        buf.write_u32::<BigEndian>(1002).unwrap(); // H4

        // Packet record
        let len = payload.len() as u32;
        buf.write_u32::<BigEndian>(len).unwrap(); // original_length
        buf.write_u32::<BigEndian>(len).unwrap(); // included_length
        buf.write_u32::<BigEndian>(0).unwrap(); // flags (sent)
        buf.write_u32::<BigEndian>(0).unwrap(); // drops
        // Timestamp: Android epoch + 1 second in µs
        let ts = ANDROID_EPOCH_OFFSET_US + 1_000_000;
        buf.write_u64::<BigEndian>(ts).unwrap();
        buf.extend_from_slice(payload);

        buf
    }

    #[test]
    fn test_parse_header() {
        let data = synthetic_btsnoop(&[0x01, 0x03, 0x0c, 0x00]);
        let mut reader = BtsnoopReader::new(Cursor::new(data)).unwrap();
        assert_eq!(reader.header.version, 1);
        assert_eq!(reader.header.datalink, DatalinkType::HciUartH4);
    }

    #[test]
    fn test_parse_record() {
        let payload = &[0x01u8, 0x03, 0x0c, 0x00]; // HCI Reset command
        let data = synthetic_btsnoop(payload);
        let mut reader = BtsnoopReader::new(Cursor::new(data)).unwrap();
        let rec = reader.next_record().unwrap().unwrap();
        assert_eq!(rec.original_length, 4);
        assert_eq!(rec.included_length, 4);
        assert_eq!(rec.data, payload);
        // Timestamp should be exactly 1 second past Unix epoch
        assert_eq!(rec.timestamp_us, 1_000_000);
        assert_eq!(rec.ts_secs(), 1);
        assert_eq!(rec.ts_usecs(), 0);
    }

    #[test]
    fn test_eof_returns_none() {
        let data = synthetic_btsnoop(&[0x01]);
        let mut reader = BtsnoopReader::new(Cursor::new(data)).unwrap();
        reader.next_record().unwrap().unwrap();
        let next = reader.next_record().unwrap();
        assert!(next.is_none());
    }

    #[test]
    fn test_bad_magic_rejected() {
        // Build a valid-length header but with wrong magic bytes.
        let mut data = vec![0u8; 16];
        // "nosnoop\0" — wrong magic (8 bytes)
        data[0..8].copy_from_slice(b"nosnoop\0");
        let result = BtsnoopReader::new(Cursor::new(data));
        assert!(result.is_err());
    }
}
