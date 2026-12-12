//! Host stub implementation of `TunDevice` for non-NetBSD development environments.
//!
//! Allows compiling, linting, and running unit tests on Windows / Linux / macOS
//! while targeting NetBSD (`powerpc-unknown-netbsd`) for the real `/dev/tun0` backend.

use std::io;

use super::{TunInterfacePlan, TunMode};

/// Placeholder TUN device on non-NetBSD hosts.
#[derive(Debug)]
pub struct TunDevice {
    mode: TunMode,
    path: String,
}

impl TunDevice {
    pub fn open(path: &str, mode: TunMode) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "NetBSD tun(4) device '{}' (mode={}) is only supported on NetBSD; \
                 build with scripts/build-wiiu.ps1 for Wii U (powerpc-unknown-netbsd)",
                path,
                mode.as_str()
            ),
        ))
    }

    pub fn mode(&self) -> TunMode {
        self.mode
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn configure_interface(&self, _plan: &TunInterfacePlan) -> Result<(), String> {
        Err("TUN interface auto-configuration is only supported on NetBSD".to_owned())
    }

    pub fn read_packet(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN read is only supported on NetBSD",
        ))
    }

    pub fn write_packet(&self, _packet: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN write is only supported on NetBSD",
        ))
    }
}
