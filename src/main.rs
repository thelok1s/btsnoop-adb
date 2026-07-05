//! btsnoop-adb — Stream Android Bluetooth HCI packets live into Wireshark.
//!
//! Pipeline:
//!   adb shell su -c "cat btsnoop_hci.log"
//!     → BtsnoopReader (parse RFC-1761 records)
//!       → PcapWriter (convert to libpcap stream)
//!         → wireshark -k -i -   OR   file output

mod adb;
mod btsnoop;
mod pcap;
mod wireshark;

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;

use adb::{find_snoop_path, AdbReader};
use btsnoop::BtsnoopReader;

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "btsnoop-adb",
    version,
    about = "Stream Android Bluetooth HCI packets live into Wireshark via ADB",
    long_about = "\
btsnoop-adb connects to an Android device via ADB, reads the btsnoop_hci.log
Bluetooth capture log in real-time, converts it to a libpcap stream, and pipes
it into Wireshark for live analysis.

Requirements:
  • adb must be on your PATH and your device must be connected (USB or TCP)
  • Root access is needed: the device must allow `adb shell su`
    (or use --no-su if adb already runs as root, e.g. after `adb root`)
  • Wireshark must be installed (auto-detected; override with --wireshark)
  • Enable 'Bluetooth HCI snoop log' in Android Developer Options

Examples:
  btsnoop-adb
  btsnoop-adb -d emulator-5554 --verbose
  btsnoop-adb --no-su --wireshark /usr/bin/wireshark
  btsnoop-adb --pcap-out capture.pcap   # write to file instead of opening Wireshark
"
)]
struct Args {
    /// ADB device serial number (default: first USB device)
    #[arg(short, long, value_name = "SERIAL")]
    device: Option<String>,

    /// Override btsnoop log path on device
    #[arg(short, long, value_name = "PATH")]
    snoop_path: Option<String>,

    /// Override Wireshark binary path
    #[arg(short, long, value_name = "PATH")]
    wireshark: Option<PathBuf>,

    /// Write pcap stream to this file instead of launching Wireshark
    #[arg(long, value_name = "FILE")]
    pcap_out: Option<PathBuf>,

    /// Skip 'su' (use when adb runs as root already, e.g. after `adb root`)
    #[arg(long)]
    no_su: bool,

    /// Print a one-line summary for each captured packet to stderr
    #[arg(short, long)]
    verbose: bool,
}

// ─── Entry point ─────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let args = Args::parse();
    let use_su = !args.no_su;

    // ── 1. Resolve the snoop log path on device ───────────────────────────────
    let snoop_path: String = match &args.snoop_path {
        Some(p) => {
            eprintln!("[btsnoop-adb] Using explicit snoop path: {p}");
            p.clone()
        }
        None => {
            eprint!("[btsnoop-adb] Probing device for btsnoop_hci.log … ");
            let found = find_snoop_path(args.device.as_deref(), use_su)
                .context("Could not locate btsnoop_hci.log on device")?;
            eprintln!("found at {found}");
            found.to_owned()
        }
    };

    // ── 2. Spawn the ADB reader ───────────────────────────────────────────────
    eprintln!(
        "[btsnoop-adb] Starting: adb shell{} tail -c +1 -f {snoop_path}",
        if use_su { " su -c" } else { "" }
    );
    let adb_reader = AdbReader::spawn(args.device.as_deref(), Some(&snoop_path), use_su)
        .context("Failed to start ADB stream")?;

    // ── 3. Parse btsnoop header ───────────────────────────────────────────────
    let mut btsnoop = BtsnoopReader::new(adb_reader).context(
        "Failed to parse btsnoop file header.\n\
         Make sure 'Bluetooth HCI snoop log' is enabled in Developer Options.",
    )?;

    eprintln!(
        "[btsnoop-adb] btsnoop version={} datalink={:?}",
        btsnoop.header.version, btsnoop.header.datalink
    );

    // ── 4. Set up pcap output (Wireshark pipe or file) ────────────────────────
    let mut output: Box<dyn Write> = if let Some(ref out_path) = args.pcap_out {
        eprintln!("[btsnoop-adb] Writing pcap to {:?}", out_path);
        let f = File::create(out_path)
            .with_context(|| format!("creating output file {:?}", out_path))?;
        Box::new(BufWriter::new(f))
    } else {
        let ws_path = match &args.wireshark {
            Some(p) => p.clone(),
            None => {
                eprint!("[btsnoop-adb] Locating Wireshark … ");
                let p = wireshark::find_wireshark()?;
                eprintln!("{:?}", p);
                p
            }
        };

        eprintln!("[btsnoop-adb] Launching: {ws_path:?} -k -i -");
        let mut child = wireshark::spawn_wireshark(&ws_path)?;
        let stdin = child
            .stdin
            .take()
            .context("Wireshark stdin pipe not available")?;

        // Detach the child — it will be reaped when our process exits.
        std::mem::forget(child);
        Box::new(stdin)
    };

    // ── 5. Write pcap global header ───────────────────────────────────────────
    pcap::write_global_header(&mut output).context("writing pcap global header")?;

    // ── 6. Ctrl-C handler ─────────────────────────────────────────────────────
    let running = Arc::new(AtomicBool::new(true));
    setup_ctrlc(running.clone());

    // ── 7. Main streaming loop ────────────────────────────────────────────────
    eprintln!("[btsnoop-adb] Streaming … (Ctrl-C to stop)");
    let mut packet_count: u64 = 0;

    loop {
        if !running.load(Ordering::SeqCst) {
            eprintln!("\n[btsnoop-adb] Interrupted. {packet_count} packets captured.");
            break;
        }

        match btsnoop.next_record() {
            Ok(Some(record)) => {
                packet_count += 1;

                if args.verbose {
                    let dir = if record.is_sent() { "TX→" } else { "←RX" };
                    let hci_type = record.data.first().copied().unwrap_or(0);
                    eprintln!(
                        "  #{packet_count:>6}  {dir}  ts={:.6}s  len={:>4}  hci_type=0x{hci_type:02x}",
                        record.timestamp_us as f64 / 1_000_000.0,
                        record.included_length,
                    );
                }

                if let Err(e) = pcap::write_packet(&mut output, &record) {
                    // A broken pipe means Wireshark was closed — exit cleanly.
                    if is_broken_pipe(&e) {
                        eprintln!(
                            "[btsnoop-adb] Wireshark closed. {packet_count} packets captured."
                        );
                        break;
                    }
                    return Err(e).context("writing pcap packet");
                }
            }
            Ok(None) => {
                eprintln!("[btsnoop-adb] Stream ended. {packet_count} packets captured.");
                break;
            }
            Err(e) => {
                // First packet error is fatal (bad format / no data).
                // After at least one packet, log and exit cleanly.
                eprintln!("[btsnoop-adb] Read error: {e:#}");
                if packet_count == 0 {
                    return Err(e).context("reading btsnoop record");
                }
                break;
            }
        }
    }

    // Flush remaining output (important for file mode).
    let _ = output.flush();

    if let Some(path) = &args.pcap_out {
        eprintln!("[btsnoop-adb] Saved to {:?}", path);
    }

    Ok(())
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Set up a background thread that sets `running = false` on Ctrl-C (SIGINT).
fn setup_ctrlc(running: Arc<AtomicBool>) {
    // Portable approach: dedicated thread blocking on a channel.
    // The OS delivers SIGINT to the process; we convert it to an atomic flag
    // using a simple pipe-based self-pipe trick via thread::spawn.
    //
    // For production use, consider the `ctrlc` crate. Here we avoid external
    // signal-handling deps by relying on the fact that Ctrl-C will kill the
    // adb/wireshark subprocesses first, causing a BrokenPipe or EOF in the
    // main loop — which already handles clean shutdown above.
    //
    // We still install a basic SIGINT hook on Unix so the running flag is set
    // promptly for the polling check.
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;

        // Create a self-pipe: the signal handler writes to the write end,
        // and our thread reads from the read end.
        let mut pipe_fds = [0i32; 2];
        unsafe {
            if libc::pipe(pipe_fds.as_mut_ptr()) == 0 {
                let write_fd = pipe_fds[1];

                // Static write-fd for signal handler (signal-safe store).
                SIGINT_WRITE_FD.store(write_fd, Ordering::SeqCst);

                extern "C" fn sigint_handler(_: libc::c_int) {
                    let fd = SIGINT_WRITE_FD.load(Ordering::SeqCst);
                    if fd >= 0 {
                        unsafe {
                            libc::write(fd, b"\x00".as_ptr() as *const libc::c_void, 1);
                        }
                    }
                }

                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = sigint_handler as libc::sighandler_t;
                libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());

                // Thread waits for a byte on the read end.
                let read_fd = pipe_fds[0];
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1];
                    let mut f = std::fs::File::from_raw_fd(read_fd);
                    use std::io::Read;
                    let _ = f.read(&mut buf);
                    running.store(false, Ordering::SeqCst);
                });
            }
        }
    }

    // On non-Unix platforms the running flag won't be set by Ctrl-C,
    // but broken-pipe / EOF detection in the main loop still ensures a clean exit.
    #[cfg(not(unix))]
    {
        let _ = running;
    }
}

/// File descriptor for the self-pipe write end (Unix only).
#[cfg(unix)]
static SIGINT_WRITE_FD: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(-1);

/// Check if an anyhow error wraps a broken-pipe IO error.
fn is_broken_pipe(e: &anyhow::Error) -> bool {
    if let Some(io_err) = e.downcast_ref::<io::Error>() {
        return io_err.kind() == io::ErrorKind::BrokenPipe;
    }
    false
}
