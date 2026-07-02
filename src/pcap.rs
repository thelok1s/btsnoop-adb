//! pcap.rs — Write libpcap-format output from btsnoop packet records.
//!
//! Output format: classic libpcap (little-endian), LINKTYPE_BLUETOOTH_HCI_H4 (187).
//!
//! Global header (24 bytes, LE):
//!   [4]  magic number:  0xa1b2c3d4
//!   [2]  version major: 2
//!   [2]  version minor: 4
//!   [4]  thiszone:      0  (UTC)
//!   [4]  sigfigs:       0
//!   [4]  snaplen:       65535
//!   [4]  network:       187  (LINKTYPE_BLUETOOTH_HCI_H4)
//!
//! Per-packet record header (16 bytes, LE):
//!   [4]  ts_sec
//!   [4]  ts_usec
//!   [4]  incl_len   (captured length)
//!   [4]  orig_len   (original length)
//!   [N]  packet data

use std::io::Write;

use anyhow::Result;
use byteorder::{LittleEndian, WriteBytesExt};

use crate::btsnoop::PacketRecord;

/// libpcap magic number (little-endian µs precision).
const PCAP_MAGIC: u32 = 0xa1b2c3d4;
/// LINKTYPE_BLUETOOTH_HCI_H4 — keeps the leading HCI type byte in packet data.
const LINKTYPE_BLUETOOTH_HCI_H4: u32 = 187;

/// Write the 24-byte pcap global file header to `w`.
///
/// Must be called **once** at the start before any [`write_packet`] calls.
pub fn write_global_header(w: &mut impl Write) -> Result<()> {
    w.write_u32::<LittleEndian>(PCAP_MAGIC)?;
    w.write_u16::<LittleEndian>(2)?; // version major
    w.write_u16::<LittleEndian>(4)?; // version minor
    w.write_i32::<LittleEndian>(0)?; // thiszone (UTC)
    w.write_u32::<LittleEndian>(0)?; // sigfigs
    w.write_u32::<LittleEndian>(65535)?; // snaplen
    w.write_u32::<LittleEndian>(LINKTYPE_BLUETOOTH_HCI_H4)?;
    w.flush()?;
    Ok(())
}

/// Write one packet record (16-byte header + data) to `w`.
pub fn write_packet(w: &mut impl Write, record: &PacketRecord) -> Result<()> {
    w.write_u32::<LittleEndian>(record.ts_secs())?;
    w.write_u32::<LittleEndian>(record.ts_usecs())?;
    w.write_u32::<LittleEndian>(record.included_length)?;
    w.write_u32::<LittleEndian>(record.original_length)?;
    w.write_all(&record.data)?;
    w.flush()?;
    Ok(())
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btsnoop::ANDROID_EPOCH_OFFSET_US;
    use byteorder::ReadBytesExt;
    use std::io::Cursor;

    #[test]
    fn test_global_header_bytes() {
        let mut buf = Vec::new();
        write_global_header(&mut buf).unwrap();
        assert_eq!(buf.len(), 24);

        let mut cur = Cursor::new(&buf);
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), PCAP_MAGIC);
        assert_eq!(cur.read_u16::<LittleEndian>().unwrap(), 2);
        assert_eq!(cur.read_u16::<LittleEndian>().unwrap(), 4);
        cur.read_i32::<LittleEndian>().unwrap(); // timezone
        cur.read_u32::<LittleEndian>().unwrap(); // sigfigs
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 65535);
        assert_eq!(
            cur.read_u32::<LittleEndian>().unwrap(),
            LINKTYPE_BLUETOOTH_HCI_H4
        );
    }

    #[test]
    fn test_packet_timestamp_conversion() {
        // A record with timestamp = 2 seconds past Unix epoch
        let record = PacketRecord {
            original_length: 4,
            included_length: 4,
            flags: 0,
            cumulative_drops: 0,
            // android_ts = unix_ts + offset
            timestamp_us: 2_000_000, // 2 seconds in Unix µs
            data: vec![0x04, 0x0e, 0x04, 0x01],
        };

        let mut buf = Vec::new();
        write_packet(&mut buf, &record).unwrap();
        assert_eq!(buf.len(), 16 + 4);

        let mut cur = Cursor::new(&buf);
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 2); // ts_sec
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 0); // ts_usec
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 4); // incl_len
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 4); // orig_len
    }

    #[test]
    fn test_packet_timestamp_subsecond() {
        let record = PacketRecord {
            original_length: 1,
            included_length: 1,
            flags: 0,
            cumulative_drops: 0,
            timestamp_us: 1_500_750, // 1.500750 seconds
            data: vec![0x02],
        };
        let mut buf = Vec::new();
        write_packet(&mut buf, &record).unwrap();
        let mut cur = Cursor::new(&buf);
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 1);      // secs
        assert_eq!(cur.read_u32::<LittleEndian>().unwrap(), 500_750); // µs
    }

    // Suppress unused import warning — ANDROID_EPOCH_OFFSET_US is used indirectly
    // via the btsnoop tests but referenced here to ensure the import resolves.
    #[test]
    fn test_epoch_offset_sanity() {
        // 0x00dcddb30f2f8000 µs ≈ 62,135,596,800 seconds ≈ distance from year 0 to 1970
        let secs = ANDROID_EPOCH_OFFSET_US / 1_000_000;
        // Should be roughly 62 billion seconds (1970 years × ~365.25 days × 86400 s)
        assert!(secs > 62_000_000_000);
        assert!(secs < 63_000_000_000);
    }
}
