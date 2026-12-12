//! NetBSD `tun(4)` device driver wrapper (`/dev/tun0`).
//!
//! Verified against NetBSD 11.1 `evbppc` system headers:
//! - `<net/if_tun.h>` (`TUNSLMODE`, `TUNSIFHEAD`, `TUNGIFHEAD`)
//! - `<sys/ioccom.h>` (`_IOR`, `_IOW`)
//! - `<sys/filio.h>` (`FIONBIO`)

use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;

use super::{
    AF_HEADER_LEN, IpVersion, NETBSD_AF_INET, NETBSD_AF_INET6, TunInterfacePlan, TunMode,
    af_header_for_packet, ip_version,
};

// NetBSD <sys/ioccom.h> encoding constants.
const IOCPARM_MASK: libc::c_ulong = 0x1fff;
const IOCPARM_SHIFT: u32 = 16;
const IOCGROUP_SHIFT: u32 = 8;
const IOC_OUT: libc::c_ulong = 0x4000_0000;
const IOC_IN: libc::c_ulong = 0x8000_0000;

const fn ioc(inout: libc::c_ulong, group: u8, num: u8, len: usize) -> libc::c_ulong {
    inout
        | (((len as libc::c_ulong) & IOCPARM_MASK) << IOCPARM_SHIFT)
        | ((group as libc::c_ulong) << IOCGROUP_SHIFT)
        | (num as libc::c_ulong)
}

const fn ior_int(group: u8, num: u8) -> libc::c_ulong {
    ioc(IOC_OUT, group, num, size_of::<libc::c_int>())
}

const fn iow_int(group: u8, num: u8) -> libc::c_ulong {
    ioc(IOC_IN, group, num, size_of::<libc::c_int>())
}

// NetBSD <net/if_tun.h> ioctls.
const TUNSLMODE: libc::c_ulong = iow_int(b't', 87);
const TUNSIFHEAD: libc::c_ulong = iow_int(b't', 66);
const TUNGIFHEAD: libc::c_ulong = ior_int(b't', 65);

// NetBSD <sys/filio.h> non-blocking I/O ioctl.
const FIONBIO: libc::c_ulong = iow_int(b'f', 126);

/// An open NetBSD `/dev/tunN` character device.
#[derive(Debug)]
pub struct TunDevice {
    fd: OwnedFd,
    mode: TunMode,
    path: String,
}

impl TunDevice {
    /// Opens a NetBSD `tun(4)` device (e.g. `"/dev/tun0"`), configures its header framing mode
    /// (`TUNSIFHEAD` or raw IPv4), and enables non-blocking I/O (`FIONBIO`).
    pub fn open(path: &str, mode: TunMode) -> io::Result<Self> {
        let c_path = CString::new(path).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN device path contains interior NUL byte: {path:?}"),
            )
        })?;

        // SAFETY: `c_path` is a valid NUL-terminated C string.
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `raw_fd` was just returned by `open(2)` and is exclusively owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // Explicitly disable link-layer sockaddr mode (`TUNSLMODE = 0`).
        set_ioctl_int(fd.as_raw_fd(), TUNSLMODE, 0)?;

        // Configure 4-byte AF header mode (`TUNSIFHEAD = 1`) or raw IPv4 mode (`TUNSIFHEAD = 0`).
        let ifhead_flag: libc::c_int = match mode {
            TunMode::IfHead => 1,
            TunMode::Raw => 0,
        };
        set_ioctl_int(fd.as_raw_fd(), TUNSIFHEAD, ifhead_flag)?;

        // Verify kernel accepted the expected mode via TUNGIFHEAD.
        let active_ifhead = get_ioctl_int(fd.as_raw_fd(), TUNGIFHEAD)?;
        if (active_ifhead != 0) != (mode == TunMode::IfHead) {
            return Err(io::Error::other(format!(
                "NetBSD tun(4) TUNGIFHEAD mismatch: expected {ifhead_flag}, got {active_ifhead}"
            )));
        }

        // Enable non-blocking I/O so the single-threaded poll(2) loop never stalls.
        set_ioctl_int(fd.as_raw_fd(), FIONBIO, 1)?;

        Ok(Self {
            fd,
            mode,
            path: path.to_owned(),
        })
    }

    /// Returns the configured framing mode.
    pub fn mode(&self) -> TunMode {
        self.mode
    }

    /// Returns the opened device path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Configures the NetBSD `tun(4)` network interface IP, point-to-point destination,
    /// netmask, MTU, `UP` flag, and subnet route via `/sbin/ifconfig` and `/sbin/route`.
    ///
    /// On NetBSD, closing `/dev/tun0` clears `IFF_UP` and marks the address `DETACHED`,
    /// so running this immediately after opening `/dev/tun0` ensures the tunnel is ready
    /// after restarts and boots without manual `ifconfig` commands.
    pub fn configure_interface(&self, plan: &TunInterfacePlan) -> Result<(), String> {
        let local_str = plan.local_ip.to_string();
        let peer_str = plan.peer_ip.to_string();
        let mask_str = plan.netmask.to_string();
        let mtu_str = plan.mtu.to_string();

        let ifconfig_out = Command::new("/sbin/ifconfig")
            .args([
                plan.ifname.as_str(),
                "inet",
                local_str.as_str(),
                peer_str.as_str(),
                "netmask",
                mask_str.as_str(),
                "mtu",
                mtu_str.as_str(),
                "up",
            ])
            .output()
            .map_err(|e| format!("failed to execute /sbin/ifconfig: {e}"))?;

        if !ifconfig_out.status.success() {
            let stderr = String::from_utf8_lossy(&ifconfig_out.stderr);
            return Err(format!(
                "/sbin/ifconfig {} failed ({}): {}",
                plan.ifname,
                ifconfig_out.status,
                stderr.trim()
            ));
        }

        if plan.prefix_len < 32 {
            let add_out = Command::new("/sbin/route")
                .args([
                    "-n",
                    "add",
                    "-net",
                    plan.subnet_cidr.as_str(),
                    peer_str.as_str(),
                ])
                .output()
                .map_err(|e| format!("failed to execute /sbin/route add: {e}"))?;

            if !add_out.status.success() {
                let change_out = Command::new("/sbin/route")
                    .args([
                        "-n",
                        "change",
                        "-net",
                        plan.subnet_cidr.as_str(),
                        peer_str.as_str(),
                    ])
                    .output()
                    .map_err(|e| format!("failed to execute /sbin/route change: {e}"))?;

                if !change_out.status.success() {
                    let add_err = String::from_utf8_lossy(&add_out.stderr);
                    let change_err = String::from_utf8_lossy(&change_out.stderr);
                    eprintln!(
                        "[tun] Warning: could not ensure subnet route {} via {} (add: {}; change: {})",
                        plan.subnet_cidr,
                        plan.peer_ip,
                        add_err.trim(),
                        change_err.trim()
                    );
                }
            }
        }

        Ok(())
    }

    /// Reads one raw IP packet (IPv4 or IPv6) from the TUN device into `buf`.
    ///
    /// In `TunMode::IfHead`, uses `readv(2)` to strip the 4-byte network-byte-order
    /// address family header without copying the IP payload.
    pub fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.mode {
            TunMode::IfHead => {
                let mut af_bytes = [0u8; AF_HEADER_LEN];
                let mut iov = [
                    libc::iovec {
                        iov_base: af_bytes.as_mut_ptr().cast(),
                        iov_len: af_bytes.len(),
                    },
                    libc::iovec {
                        iov_base: buf.as_mut_ptr().cast(),
                        iov_len: buf.len(),
                    },
                ];

                // SAFETY: `iov` points to valid mutable buffers for the duration of `readv`.
                let n = unsafe { libc::readv(self.fd.as_raw_fd(), iov.as_mut_ptr(), 2) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                let n = n as usize;
                if n <= AF_HEADER_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("short TUN read ({n} bytes)"),
                    ));
                }
                let af = u32::from_be_bytes(af_bytes);
                if af != NETBSD_AF_INET && af != NETBSD_AF_INET6 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected NetBSD TUN AF header: {af}"),
                    ));
                }
                Ok(n - AF_HEADER_LEN)
            }
            TunMode::Raw => {
                // SAFETY: `buf` is a valid mutable byte slice.
                let n =
                    unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(n as usize)
            }
        }
    }

    /// Writes one raw IP packet (IPv4 or IPv6) to the TUN device.
    ///
    /// In `TunMode::IfHead`, prepends the 4-byte big-endian NetBSD address family header
    /// using `writev(2)` without copying the IP payload.
    pub fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        match self.mode {
            TunMode::IfHead => {
                let af_bytes = af_header_for_packet(packet)?;
                let iov = [
                    libc::iovec {
                        iov_base: af_bytes.as_ptr() as *mut libc::c_void,
                        iov_len: af_bytes.len(),
                    },
                    libc::iovec {
                        iov_base: packet.as_ptr() as *mut libc::c_void,
                        iov_len: packet.len(),
                    },
                ];

                // SAFETY: `iov` points to valid immutable buffers for the duration of `writev`.
                let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok((n as usize).saturating_sub(AF_HEADER_LEN))
            }
            TunMode::Raw => {
                if ip_version(packet) != Some(IpVersion::V4) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "NetBSD tun(4) raw mode only supports IPv4 packets; use tun_mode = \"ifhead\" for IPv6",
                    ));
                }
                // SAFETY: `packet` is a valid immutable byte slice.
                let n = unsafe {
                    libc::write(self.fd.as_raw_fd(), packet.as_ptr().cast(), packet.len())
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(n as usize)
            }
        }
    }
}

impl AsRawFd for TunDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn set_ioctl_int(fd: RawFd, request: libc::c_ulong, mut value: libc::c_int) -> io::Result<()> {
    // SAFETY: `request` expects a pointer to `c_int`.
    let rc = unsafe { libc::ioctl(fd, request, &mut value as *mut libc::c_int) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn get_ioctl_int(fd: RawFd, request: libc::c_ulong) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    // SAFETY: `request` writes a `c_int` into `value`.
    let rc = unsafe { libc::ioctl(fd, request, &mut value as *mut libc::c_int) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}
