//! adb.rs — ADB shell reader for the Android btsnoop_hci log.
//!
//! Strategy:
//!   1. Run `adb [-s <serial>] shell su -c "tail -c +1 -f <path>"` with stdout piped.
//!      `tail -c +1 -f` reads the whole file from the start, then blocks and streams
//!      new bytes as the Bluetooth stack appends packets — exactly what we need for
//!      live Wireshark capture.  Plain `cat` would read to EOF and exit.
//!   2. If `--no-su` is set, skip `su -c` (device running adb as root).
//!   3. If the first snoop path fails (returns no magic bytes), try the fallback.

use std::io::{BufReader, Read};
use std::process::{Child, ChildStdout, Command, Stdio};

use anyhow::{bail, Context, Result};

/// Candidate btsnoop_hci.log paths on Android (tried in order).
pub const SNOOP_PATHS: &[&str] = &[
    "/data/misc/bluetooth/logs/btsnoop_hci.log",
    "/data/misc/bluetooth/btsnoop_hci.log",
];

/// A running adb process whose stdout is the raw btsnoop stream.
pub struct AdbReader {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl AdbReader {
    /// Spawn the adb child process and return the reader.
    ///
    /// * `serial`    — optional device serial (`-s <serial>`)
    /// * `snoop_path`— explicit path on device, or `None` to auto-detect
    /// * `use_su`    — wrap `cat` in `su -c`
    pub fn spawn(serial: Option<&str>, snoop_path: Option<&str>, use_su: bool) -> Result<Self> {
        let path = snoop_path.unwrap_or(SNOOP_PATHS[0]);
        let shell_cmd = build_shell_cmd(path, use_su);

        let mut cmd = Command::new("adb");
        if let Some(s) = serial {
            cmd.args(["-s", s]);
        }
        cmd.args(["shell", &shell_cmd]);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::null()); // suppress adb stderr noise

        let mut child = cmd.spawn().context("spawning adb — is adb on your PATH?")?;

        let stdout = child
            .stdout
            .take()
            .context("failed to open adb stdout pipe")?;

        Ok(Self {
            child,
            stdout: BufReader::new(stdout),
        })
    }

    /// Kill the adb subprocess (called on drop / Ctrl-C).
    pub fn kill(&mut self) {
        let _ = self.child.kill();
    }
}

impl Read for AdbReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl Drop for AdbReader {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Build the shell command string to live-stream the btsnoop log.
///
/// We use `tail -c +1 -f` rather than `cat` because:
/// - `-c +1`  — start from byte 1 (the very beginning of the file), so the
///              btsnoop file header and all historical packets are included.
/// - `-f`     — *follow* the file; keep reading and forwarding new bytes as
///              the Android Bluetooth stack appends fresh HCI packets.
///
/// `cat` would reach EOF and exit, delivering only already-captured packets
/// and giving Wireshark no live data.
fn build_shell_cmd(path: &str, use_su: bool) -> String {
    // Android btsnoop paths never contain spaces or special shell characters,
    // so no quoting around `path` is needed inside the su -c argument.
    // The su -c '...' form is single-quoted from the outer shell's perspective,
    // which is exactly the quoting layer adb shell uses.
    if use_su {
        format!("su -c 'tail -c +1 -f {path}'")
    } else {
        format!("tail -c +1 -f {path}")
    }
}


/// Probe whether a given path exists on the device by reading the first 8 bytes.
///
/// Used to auto-detect the correct snoop log path before committing to streaming.
pub fn probe_snoop_path(serial: Option<&str>, path: &str, use_su: bool) -> Result<bool> {
    let shell_cmd = if use_su {
        format!("su -c 'dd if={path} bs=8 count=1 2>/dev/null'")
    } else {
        format!("dd if={path} bs=8 count=1 2>/dev/null")
    };

    let mut cmd = Command::new("adb");
    if let Some(s) = serial {
        cmd.args(["-s", s]);
    }
    cmd.args(["shell", &shell_cmd]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());

    let output = cmd.output().context("probing snoop path")?;
    // btsnoop magic: b"btsnoop\0"
    Ok(output.stdout.starts_with(b"btsnoop"))
}

/// Find the working snoop path on the device, trying [`SNOOP_PATHS`] in order.
pub fn find_snoop_path(serial: Option<&str>, use_su: bool) -> Result<&'static str> {
    for path in SNOOP_PATHS {
        match probe_snoop_path(serial, path, use_su) {
            Ok(true) => return Ok(path),
            _ => continue,
        }
    }
    bail!(
        "btsnoop_hci.log not found at any known path on device.\n\
         Try --snoop-path to specify the location explicitly.\n\
         Known paths tried: {}",
        SNOOP_PATHS.join(", ")
    )
}
