use std::mem::size_of;

use anyhow::{Result, anyhow};

pub const TASK_COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 256;
pub const ARGV_LEN: usize = 256;
pub const ADDR_LEN: usize = 64;
pub const MODE_LEN: usize = 8;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfKind {
    Unknown = 0,
    FileRead = 1,
    FileWrite = 2,
    ProcessExec = 3,
    NetworkConnect = 4,
    PermissionChange = 5,
}

impl From<u8> for EbpfKind {
    fn from(value: u8) -> Self {
        match value {
            1 => EbpfKind::FileRead,
            2 => EbpfKind::FileWrite,
            3 => EbpfKind::ProcessExec,
            4 => EbpfKind::NetworkConnect,
            5 => EbpfKind::PermissionChange,
            _ => EbpfKind::Unknown,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct EbpfEventRaw {
    pub kind: u8,
    pub _pad1: [u8; 3],
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub ts_ns: u64,
    pub port: u16,
    pub _pad2: [u8; 6],
    pub comm: [u8; TASK_COMM_LEN],
    pub path: [u8; PATH_LEN],
    pub argv: [u8; ARGV_LEN],
    pub address: [u8; ADDR_LEN],
    pub mode: [u8; MODE_LEN],
}

pub fn parse_raw_event(data: &[u8]) -> Result<EbpfEventRaw> {
    if data.len() < size_of::<EbpfEventRaw>() {
        return Err(anyhow!(
            "short eBPF event: got {}, need at least {}",
            data.len(),
            size_of::<EbpfEventRaw>()
        ));
    }
    let mut out = EbpfEventRaw {
        kind: 0,
        _pad1: [0; 3],
        pid: 0,
        ppid: 0,
        uid: 0,
        ts_ns: 0,
        port: 0,
        _pad2: [0; 6],
        comm: [0; TASK_COMM_LEN],
        path: [0; PATH_LEN],
        argv: [0; ARGV_LEN],
        address: [0; ADDR_LEN],
        mode: [0; MODE_LEN],
    };
    let size = size_of::<EbpfEventRaw>();
    // SAFETY: source and destination are valid, non-overlapping buffers with checked size.
    unsafe {
        std::ptr::copy_nonoverlapping(
            data.as_ptr(),
            &mut out as *mut EbpfEventRaw as *mut u8,
            size,
        );
    }
    Ok(out)
}

pub fn cstr_bytes_to_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::{EbpfEventRaw, cstr_bytes_to_string, parse_raw_event};

    #[test]
    fn parse_raw_event_ok() {
        let raw = EbpfEventRaw {
            kind: 3,
            _pad1: [0; 3],
            pid: 123,
            ppid: 1,
            uid: 1000,
            ts_ns: 1,
            port: 443,
            _pad2: [0; 6],
            comm: [0; 16],
            path: [0; 256],
            argv: [0; 256],
            address: [0; 64],
            mode: [0; 8],
        };
        let mut bytes = vec![0u8; std::mem::size_of::<EbpfEventRaw>()];
        // SAFETY: fixed-size copy from a valid POD-like struct to a byte buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(
                &raw as *const EbpfEventRaw as *const u8,
                bytes.as_mut_ptr(),
                bytes.len(),
            );
        }
        let parsed = parse_raw_event(&bytes).expect("parsed");
        assert_eq!(parsed.pid, 123);
    }

    #[test]
    fn cstr_convert() {
        let b = b"hello\0ignored";
        assert_eq!(cstr_bytes_to_string(b), "hello");
    }
}
