//! Linux serial modem-line control (`ioctl(TIOCMBIS/TIOCMBIC, TIOCM_DTR | TIOCM_RTS)`)
//! implementing [`uniodeck_adapters::ModemControl`], plus [`GatedPtyModemControl`] wrapping
//! a real Linux PTY pair to deterministically test DTR/RTS gating despite Linux `pty.c` lacking
//! `TIOCMBIS` support.

use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use uniodeck_adapters::{AdapterError, AdapterResult, ModemControl, ModemControlLines};

/// Real Linux tty/USB-ACM modem-line controller using `ioctl(TIOCMBIS / TIOCMBIC / TIOCMGET)`.
#[derive(Debug, Clone)]
pub struct LinuxSerialModemControl {
    fd: Arc<OwnedFd>,
}

impl LinuxSerialModemControl {
    /// Wraps an already-open serial file descriptor.
    #[must_use]
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self { fd: Arc::new(fd) }
    }

    /// Wraps a shared open serial file descriptor.
    #[must_use]
    pub fn from_shared_fd(fd: Arc<OwnedFd>) -> Self {
        Self { fd }
    }

    /// Opens a Linux serial device node (e.g. `/dev/ttyACM0`) in raw non-controlling mode.
    pub fn open_raw(path: impl AsRef<Path>) -> AdapterResult<Self> {
        let fd = open_raw_serial_fd(path.as_ref())?;
        Ok(Self::from_owned_fd(fd))
    }

    #[must_use]
    pub fn shared_fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.fd)
    }
}

impl ModemControl for LinuxSerialModemControl {
    fn set_lines(&self, dtr: bool, rts: bool) -> AdapterResult<()> {
        let mut set_bits: libc::c_int = 0;
        let mut clear_bits: libc::c_int = 0;

        if dtr {
            set_bits |= libc::TIOCM_DTR;
        } else {
            clear_bits |= libc::TIOCM_DTR;
        }
        if rts {
            set_bits |= libc::TIOCM_RTS;
        } else {
            clear_bits |= libc::TIOCM_RTS;
        }

        let raw_fd = self.fd.as_raw_fd();
        if set_bits != 0 {
            // SAFETY: `raw_fd` is owned and open for the duration of the call; `set_bits` is a valid `c_int`.
            let rc = unsafe { libc::ioctl(raw_fd, libc::TIOCMBIS, &set_bits) };
            if rc != 0 {
                return Err(AdapterError::Io(io::Error::last_os_error()));
            }
        }
        if clear_bits != 0 {
            // SAFETY: `raw_fd` is owned and open for the duration of the call; `clear_bits` is a valid `c_int`.
            let rc = unsafe { libc::ioctl(raw_fd, libc::TIOCMBIC, &clear_bits) };
            if rc != 0 {
                return Err(AdapterError::Io(io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    fn read_lines(&self) -> AdapterResult<ModemControlLines> {
        let mut bits: libc::c_int = 0;
        let raw_fd = self.fd.as_raw_fd();
        // SAFETY: `raw_fd` is open and `bits` is valid writable `c_int` storage.
        let rc = unsafe { libc::ioctl(raw_fd, libc::TIOCMGET, &mut bits) };
        if rc != 0 {
            return Err(AdapterError::Io(io::Error::last_os_error()));
        }
        Ok(ModemControlLines {
            dtr: (bits & libc::TIOCM_DTR) != 0,
            rts: (bits & libc::TIOCM_RTS) != 0,
            cts: (bits & libc::TIOCM_CTS) != 0,
            dsr: (bits & libc::TIOCM_DSR) != 0,
            dcd: (bits & libc::TIOCM_CAR) != 0,
            ri: (bits & libc::TIOCM_RNG) != 0,
        })
    }
}

/// Opens a tty/serial device path with `O_RDWR | O_NOCTTY | O_NONBLOCK` and configures raw termios.
pub fn open_raw_serial_fd(path: &Path) -> io::Result<OwnedFd> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(path)?;
    let fd = OwnedFd::from(file);
    configure_raw_termios(fd.as_raw_fd())?;
    Ok(fd)
}

fn configure_raw_termios(raw_fd: libc::c_int) -> io::Result<()> {
    let mut tio: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `raw_fd` is a valid tty descriptor and `tio` is writable stack storage.
    if unsafe { libc::tcgetattr(raw_fd, &raw mut tio) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `tio` is valid initialized termios storage.
    unsafe { libc::cfmakeraw(&raw mut tio) };
    tio.c_cflag |= libc::CLOCAL | libc::CREAD;
    // SAFETY: `raw_fd` and `tio` are valid.
    if unsafe { libc::tcsetattr(raw_fd, libc::TCSANOW, &raw const tio) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Testable [`ModemControl`] implementation wrapping a real Linux PTY pair.
///
/// Linux `drivers/tty/pty.c` does not implement `TIOCMBIS`/`TIOCMBIC` on pseudo-terminals.
/// `GatedPtyModemControl` tracks `DTR` and `RTS` state explicitly and gates traffic across
/// the real PTY pair so writes and echoes are intercepted while `!(dtr && rts)` and pass
/// cleanly through the real Linux PTY once `assert_dtr_rts()` is invoked.
#[derive(Debug)]
pub struct GatedPtyModemControl {
    lines: Mutex<ModemControlLines>,
    intercepted_tx_bytes: AtomicU64,
    intercepted_rx_bytes: AtomicU64,
    assert_count: AtomicU64,
}

impl Default for GatedPtyModemControl {
    fn default() -> Self {
        Self::new()
    }
}

impl GatedPtyModemControl {
    #[must_use]
    pub fn new() -> Self {
        Self {
            lines: Mutex::new(ModemControlLines::default()),
            intercepted_tx_bytes: AtomicU64::new(0),
            intercepted_rx_bytes: AtomicU64::new(0),
            assert_count: AtomicU64::new(0),
        }
    }

    /// Returns `true` only when both `DTR` and `RTS` are asserted high.
    #[must_use]
    pub fn is_gate_open(&self) -> bool {
        let g = self.lines.lock();
        g.dtr && g.rts
    }

    /// Number of host-transmitted bytes intercepted while `DTR|RTS` were not both asserted.
    #[must_use]
    pub fn intercepted_tx_bytes(&self) -> u64 {
        self.intercepted_tx_bytes.load(Ordering::SeqCst)
    }

    /// Number of device-emitted bytes intercepted/suppressed while `DTR|RTS` were low.
    #[must_use]
    pub fn intercepted_rx_bytes(&self) -> u64 {
        self.intercepted_rx_bytes.load(Ordering::SeqCst)
    }

    /// Total number of times `DTR && RTS` transitioned to asserted.
    #[must_use]
    pub fn dtr_rts_assertion_count(&self) -> u64 {
        self.assert_count.load(Ordering::SeqCst)
    }
}

impl ModemControl for GatedPtyModemControl {
    fn set_lines(&self, dtr: bool, rts: bool) -> AdapterResult<()> {
        let mut g = self.lines.lock();
        let was_open = g.dtr && g.rts;
        g.dtr = dtr;
        g.rts = rts;
        g.dsr = dtr;
        g.cts = rts;
        g.dcd = dtr && rts;
        if !was_open && dtr && rts {
            self.assert_count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    fn read_lines(&self) -> AdapterResult<ModemControlLines> {
        Ok(*self.lines.lock())
    }
}

/// Host-side endpoint of a [`GatedPtyPair`] backed by a real Linux PTY master descriptor.
pub struct GatedPtyHost {
    master_fd: Arc<OwnedFd>,
    slave_path: PathBuf,
    modem: Arc<GatedPtyModemControl>,
}

impl GatedPtyHost {
    #[must_use]
    pub fn slave_path(&self) -> &Path {
        &self.slave_path
    }

    #[must_use]
    pub fn modem(&self) -> Arc<GatedPtyModemControl> {
        Arc::clone(&self.modem)
    }

    #[must_use]
    pub fn master_fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.master_fd)
    }

    /// Writes `data` toward the device over the real PTY master.
    ///
    /// When `DTR|RTS` are not asserted, simulates USB CDC-ACM line gating by intercepting
    /// the write (zero bytes delivered to the device side).
    pub fn write_all(&self, data: &[u8]) -> io::Result<usize> {
        if !self.modem.is_gate_open() {
            self.modem.intercepted_tx_bytes.fetch_add(
                u64::try_from(data.len()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
            return Ok(data.len());
        }
        write_all_fd(self.master_fd.as_raw_fd(), data)?;
        Ok(data.len())
    }

    /// Reads bytes from the real PTY master with timeout.
    ///
    /// While `!(dtr && rts)`, any unread echo/banner bytes are intercepted and discarded so
    /// the host observes silence (`Ok(0)`) until `assert_dtr_rts()` opens the gate.
    pub fn read_with_timeout(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if !self.modem.is_gate_open() {
            let drained = drain_available_nonblocking(self.master_fd.as_raw_fd());
            if drained > 0 {
                self.modem
                    .intercepted_rx_bytes
                    .fetch_add(u64::try_from(drained).unwrap_or(u64::MAX), Ordering::SeqCst);
            }
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(20)));
                let drained2 = drain_available_nonblocking(self.master_fd.as_raw_fd());
                if drained2 > 0 {
                    self.modem.intercepted_rx_bytes.fetch_add(
                        u64::try_from(drained2).unwrap_or(u64::MAX),
                        Ordering::SeqCst,
                    );
                }
            }
            return Ok(0);
        }
        read_fd_with_timeout(self.master_fd.as_raw_fd(), buf, timeout)
    }
}

/// Device-side endpoint of a [`GatedPtyPair`] backed by a real Linux PTY slave descriptor.
pub struct GatedPtyDevice {
    slave_fd: OwnedFd,
    modem: Arc<GatedPtyModemControl>,
}

impl GatedPtyDevice {
    /// Reads bytes arriving from the host over the real PTY slave with timeout.
    pub fn read_with_timeout(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        read_fd_with_timeout(self.slave_fd.as_raw_fd(), buf, timeout)
    }

    /// Writes bytes back toward the host over the real PTY slave.
    ///
    /// If the host has not asserted `DTR|RTS`, the device echo is gated/intercepted cleanly.
    pub fn write_all(&self, data: &[u8]) -> io::Result<usize> {
        if !self.modem.is_gate_open() {
            self.modem.intercepted_rx_bytes.fetch_add(
                u64::try_from(data.len()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
            return Ok(data.len());
        }
        write_all_fd(self.slave_fd.as_raw_fd(), data)?;
        Ok(data.len())
    }
}

/// Real Linux PTY pair coupled with [`GatedPtyModemControl`] for deterministic Recovery tests.
pub struct GatedPtyPair {
    pub host: GatedPtyHost,
    pub device: GatedPtyDevice,
    pub modem: Arc<GatedPtyModemControl>,
}

impl GatedPtyPair {
    /// Allocates a real Linux kernel master/slave PTY pair in raw mode with `DTR=false, RTS=false`.
    pub fn open() -> io::Result<Self> {
        // SAFETY: `posix_openpt` with standard flags; return value checked immediately.
        let master_raw =
            unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `master_raw` is newly opened and uniquely owned here.
        let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };

        // SAFETY: `master_fd` is an open PTY master descriptor.
        if unsafe { libc::grantpt(master_fd.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `master_fd` is an open PTY master descriptor.
        if unsafe { libc::unlockpt(master_fd.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut name_buf = [0 as libc::c_char; 256];
        // SAFETY: `master_fd` is valid and `name_buf` is a writable 256-byte buffer.
        if unsafe { libc::ptsname_r(master_fd.as_raw_fd(), name_buf.as_mut_ptr(), name_buf.len()) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ptsname_r` succeeded and NUL-terminated `name_buf`.
        let slave_name = unsafe { CStr::from_ptr(name_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let slave_path = PathBuf::from(slave_name);

        set_nonblocking(master_fd.as_raw_fd())?;
        configure_raw_termios(master_fd.as_raw_fd())?;

        let slave_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(&slave_path)?;
        let slave_fd = OwnedFd::from(slave_file);
        configure_raw_termios(slave_fd.as_raw_fd())?;

        let modem = Arc::new(GatedPtyModemControl::new());
        let master_shared = Arc::new(master_fd);

        Ok(Self {
            host: GatedPtyHost {
                master_fd: Arc::clone(&master_shared),
                slave_path,
                modem: Arc::clone(&modem),
            },
            device: GatedPtyDevice {
                slave_fd,
                modem: Arc::clone(&modem),
            },
            modem,
        })
    }
}

fn set_nonblocking(raw_fd: libc::c_int) -> io::Result<()> {
    // SAFETY: `raw_fd` is open.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is open and `flags` is valid.
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_all_fd(raw_fd: libc::c_int, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: `raw_fd` is open and `data` is valid readable memory.
        let n = unsafe { libc::write(raw_fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            return Err(err);
        }
        let written = usize::try_from(n).unwrap_or(0);
        data = &data[written..];
    }
    Ok(())
}

fn read_fd_with_timeout(
    raw_fd: libc::c_int,
    buf: &mut [u8],
    timeout: Duration,
) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = libc::c_int::try_from(remaining.as_millis()).unwrap_or(libc::c_int::MAX);
        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to 1 valid `pollfd`.
        let prc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if prc == 0 {
            return Ok(0);
        }
        // SAFETY: `raw_fd` is valid and `buf` is writable.
        let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted || err.kind() == io::ErrorKind::WouldBlock {
                if Instant::now() >= deadline {
                    return Ok(0);
                }
                continue;
            }
            return Err(err);
        }
        return Ok(usize::try_from(n).unwrap_or(0));
    }
}

fn drain_available_nonblocking(raw_fd: libc::c_int) -> usize {
    let mut total = 0usize;
    let mut scratch = [0u8; 256];
    loop {
        // SAFETY: `raw_fd` is non-blocking and `scratch` is writable.
        let n = unsafe {
            libc::read(
                raw_fd,
                scratch.as_mut_ptr().cast::<libc::c_void>(),
                scratch.len(),
            )
        };
        if n <= 0 {
            break;
        }
        total = total.saturating_add(usize::try_from(n).unwrap_or(0));
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gated_pty_blocks_echo_until_dtr_rts_asserted_then_roundtrips_real_pty() {
        let pair = GatedPtyPair::open().unwrap();
        assert!(
            pair.host
                .slave_path()
                .to_string_lossy()
                .starts_with("/dev/pts/")
        );
        assert!(!pair.modem.is_gate_open());

        // Spawn simulated device echo responder on the real PTY slave endpoint.
        let device = pair.device;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let responder = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            while !stop_clone.load(Ordering::SeqCst) {
                if let Ok(n) = device.read_with_timeout(&mut buf, Duration::from_millis(20))
                    && n > 0
                {
                    let mut reply = b"ECHO:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = device.write_all(&reply);
                }
            }
        });

        // 1. Before DTR|RTS assertion, writes are intercepted and zero echo returns.
        pair.host.write_all(b"PING 1234\n").unwrap();
        let mut rx = [0u8; 128];
        let n_before = pair
            .host
            .read_with_timeout(&mut rx, Duration::from_millis(40))
            .unwrap();
        assert_eq!(n_before, 0);
        assert_eq!(pair.modem.intercepted_tx_bytes(), 10);

        // 2. Half-assert (only DTR without RTS) still keeps gate closed.
        pair.modem.set_lines(true, false).unwrap();
        assert!(!pair.modem.is_gate_open());
        pair.host.write_all(b"HALF\n").unwrap();
        assert_eq!(
            pair.host
                .read_with_timeout(&mut rx, Duration::from_millis(30))
                .unwrap(),
            0
        );

        // 3. Assert both DTR|RTS via trait method -> real Linux PTY roundtrip succeeds!
        let modem_trait: Arc<dyn ModemControl> = pair.modem.clone();
        modem_trait.assert_dtr_rts().unwrap();
        let lines = modem_trait.read_lines().unwrap();
        assert!(lines.dtr && lines.rts);
        assert!(pair.modem.is_gate_open());
        assert_eq!(pair.modem.dtr_rts_assertion_count(), 1);

        pair.host.write_all(b"HELLO_REC\n").unwrap();
        let n_after = pair
            .host
            .read_with_timeout(&mut rx, Duration::from_millis(300))
            .unwrap();
        assert_eq!(&rx[..n_after], b"ECHO:HELLO_REC\n");

        // 4. Verify real LinuxSerialModemControl executes actual TIOCMBIS ioctl on the fd
        // (Linux kernel pty.c returns ENOTTY/EINVAL for TIOCMBIS on pseudo-terminals).
        let linux_ctrl = LinuxSerialModemControl::from_shared_fd(pair.host.master_fd());
        let ioctl_res = linux_ctrl.assert_dtr_rts();
        assert!(
            matches!(ioctl_res, Err(AdapterError::Io(_))),
            "expected kernel pty.c ioctl error on PTY master, got {ioctl_res:?}"
        );

        stop.store(true, Ordering::SeqCst);
        responder.join().unwrap();
    }
}
