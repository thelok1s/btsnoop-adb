//! wireshark.rs — Locate and spawn Wireshark in live-capture mode.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use anyhow::{bail, Context, Result};

/// Well-known Wireshark binary locations (tried in order).
const WIRESHARK_CANDIDATES: &[&str] = &[
    // macOS app bundle (most common for GUI installs)
    "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
    // Homebrew / PATH installs
    "wireshark",
    // Linux typical path
    "/usr/bin/wireshark",
    "/usr/local/bin/wireshark",
];

/// Find a usable Wireshark binary.
///
/// Returns the first path that exists (for absolute paths) or the first name
/// that `which`-style resolution can find on PATH.
pub fn find_wireshark() -> Result<PathBuf> {
    for candidate in WIRESHARK_CANDIDATES {
        let path = Path::new(candidate);
        if path.is_absolute() {
            if path.exists() {
                return Ok(path.to_path_buf());
            }
        } else {
            // Try PATH resolution
            if which_on_path(OsStr::new(candidate)) {
                return Ok(PathBuf::from(candidate));
            }
        }
    }
    bail!(
        "Wireshark not found. Install Wireshark or pass --wireshark <path>.\n\
         Looked in: {}",
        WIRESHARK_CANDIDATES.join(", ")
    )
}

/// Spawn `wireshark -k -i -` with stdin piped (ready to receive a pcap stream).
pub fn spawn_wireshark(wireshark_path: &Path) -> Result<Child> {
    let child = Command::new(wireshark_path)
        // -k  : start capture immediately
        // -i - : read from stdin
        .args(["-k", "-i", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("spawning Wireshark at {:?}", wireshark_path))?;
    Ok(child)
}

/// Check if `name` resolves on the system PATH using `which` (Unix) or `where` (Windows).
fn which_on_path(name: &OsStr) -> bool {
    #[cfg(target_os = "windows")]
    let check = Command::new("where").arg(name).output();
    #[cfg(not(target_os = "windows"))]
    let check = Command::new("which").arg(name).output();

    check.map(|o| o.status.success()).unwrap_or(false)
}

/// A running Wireshark child process with a writable stdin pipe.
/// Kept for future use / testing; main.rs uses spawn_wireshark directly.
#[allow(dead_code)]
pub struct WiresharkWriter {
    child: Child,
}

#[allow(dead_code)]
impl WiresharkWriter {
    /// Spawn Wireshark and return the writer.
    pub fn new(path: &Path) -> Result<Self> {
        let child = spawn_wireshark(path)?;
        Ok(Self { child })
    }

    /// Get a mutable reference to Wireshark's stdin pipe.
    pub fn stdin(&mut self) -> &mut dyn Write {
        self.child.stdin.as_mut().expect("wireshark stdin pipe missing")
    }

    /// Check whether Wireshark is still running.
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().map(|s| s.is_none()).unwrap_or(false)
    }

    /// Wait for Wireshark to exit.
    pub fn wait(mut self) {
        let _ = self.child.wait();
    }
}

impl Drop for WiresharkWriter {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}
