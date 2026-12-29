use crate::Manifest;
use crate::policy::{MAX_IO_BYTES, MAX_STORAGE_OBJECT_BYTES};
use crate::runtime::HostOps;
#[cfg(feature = "secrets")]
use crate::secret::MAC_BYTES;
use anyhow::{Result, bail, ensure};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
};

pub const READ: u8 = 1;
pub const DONE: u8 = 2;
pub const FAILED: u8 = 3;
pub const SECRET_MAC: u8 = 4;
pub const NET_CALL: u8 = 5;
pub const STORAGE_GET: u8 = 6;
pub const STORAGE_PUT: u8 = 7;
pub const STORAGE_DELETE: u8 = 8;

/// IPC message decoded from the worker stdout stream.
pub enum WorkerMsg {
    Read(i64),
    Done(i64),
    Failed(i64),
    SecretMac { op: String, msg: Vec<u8> },
    NetCall { op: String, req: Vec<u8> },
    StorageGet { key: String },
    StoragePut { key: String, val: Vec<u8> },
    StorageDelete { key: String },
}

pub fn bounded(input: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    input.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "input too large");
    Ok(bytes)
}

fn read_bounded_payload(input: &mut impl Read, len: usize, max: usize) -> Result<Vec<u8>> {
    ensure!(len <= max, "ipc payload exceeds limit");
    let mut buf = vec![0u8; len];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

/// Decode one bounded message from a worker process.
pub fn read_worker_msg(input: &mut impl Read) -> Result<Option<WorkerMsg>> {
    let mut frame = [0u8; 9];
    match input.read_exact(&mut frame) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let tag = frame[0];
    match tag {
        READ => Ok(Some(WorkerMsg::Read(i64::from_le_bytes(
            frame[1..].try_into()?,
        )))),
        DONE => Ok(Some(WorkerMsg::Done(i64::from_le_bytes(
            frame[1..].try_into()?,
        )))),
        FAILED => Ok(Some(WorkerMsg::Failed(i64::from_le_bytes(
            frame[1..].try_into()?,
        )))),
        SECRET_MAC | NET_CALL | STORAGE_PUT => {
            let len1 = u32::from_le_bytes(frame[1..5].try_into()?) as usize;
            let len2 = u32::from_le_bytes(frame[5..9].try_into()?) as usize;
            let max_second = if tag == STORAGE_PUT {
                MAX_STORAGE_OBJECT_BYTES
            } else {
                MAX_IO_BYTES
            };
            let first = String::from_utf8(read_bounded_payload(input, len1, MAX_IO_BYTES)?)?;
            let second = read_bounded_payload(input, len2, max_second)?;
            Ok(Some(match tag {
                SECRET_MAC => WorkerMsg::SecretMac {
                    op: first,
                    msg: second,
                },
                NET_CALL => WorkerMsg::NetCall {
                    op: first,
                    req: second,
                },
                STORAGE_PUT => WorkerMsg::StoragePut {
                    key: first,
                    val: second,
                },
                _ => unreachable!(),
            }))
        }
        STORAGE_GET | STORAGE_DELETE => {
            let len1 = u32::from_le_bytes(frame[1..5].try_into()?) as usize;
            let len2 = u32::from_le_bytes(frame[5..9].try_into()?) as usize;
            ensure!(len2 == 0, "unexpected trailing length");
            let key = String::from_utf8(read_bounded_payload(input, len1, MAX_IO_BYTES)?)?;
            Ok(Some(if tag == STORAGE_GET {
                WorkerMsg::StorageGet { key }
            } else {
                WorkerMsg::StorageDelete { key }
            }))
        }
        _ => bail!("invalid worker message"),
    }
}

/// Write a bounded variable-length reply from parent broker to worker.
pub fn write_bytes_reply(out: &mut impl Write, data: Option<&[u8]>) -> Result<()> {
    match data {
        Some(bytes) => {
            ensure!(
                bytes.len() <= MAX_STORAGE_OBJECT_BYTES,
                "reply exceeds limit"
            );
            let len = i32::try_from(bytes.len())?;
            out.write_all(&len.to_le_bytes())?;
            out.write_all(bytes)?;
        }
        None => {
            out.write_all(&(-1_i32).to_le_bytes())?;
        }
    }
    out.flush()?;
    Ok(())
}

fn send_scalar(tag: u8, value: i64) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[tag])?;
    out.write_all(&value.to_le_bytes())?;
    out.flush()?;
    Ok(())
}

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn send_pair(tag: u8, a: &[u8], b: &[u8]) -> Result<()> {
    let max_b = if tag == STORAGE_PUT {
        MAX_STORAGE_OBJECT_BYTES
    } else {
        MAX_IO_BYTES
    };
    ensure!(
        a.len() <= MAX_IO_BYTES && b.len() <= max_b,
        "ipc send too large"
    );
    let mut out = io::stdout().lock();
    out.write_all(&[tag])?;
    out.write_all(&u32::try_from(a.len())?.to_le_bytes())?;
    out.write_all(&u32::try_from(b.len())?.to_le_bytes())?;
    out.write_all(a)?;
    out.write_all(b)?;
    out.flush()?;
    Ok(())
}

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn read_bytes_reply() -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    io::stdin().read_exact(&mut hdr)?;
    let status = i32::from_le_bytes(hdr);
    if status == -1 {
        return Ok(None);
    }
    ensure!(status >= 0, "host denied request");
    let len = status as usize;
    ensure!(len <= MAX_STORAGE_OBJECT_BYTES, "host reply exceeds limit");
    let mut buf = vec![0u8; len];
    io::stdin().read_exact(&mut buf)?;
    Ok(Some(buf))
}

struct IpcHost;

impl HostOps for IpcHost {
    #[cfg(feature = "orders")]
    fn read_order(&mut self, id: i32) -> Result<i64> {
        send_scalar(READ, id.into())?;
        let mut reply = [0; 8];
        io::stdin().read_exact(&mut reply)?;
        Ok(i64::from_le_bytes(reply))
    }

    #[cfg(feature = "secrets")]
    fn secret_mac(&mut self, op: &str, msg: &[u8]) -> Result<[u8; MAC_BYTES]> {
        send_pair(SECRET_MAC, op.as_bytes(), msg)?;
        let bytes = read_bytes_reply()?.ok_or_else(|| anyhow::anyhow!("secret denied"))?;
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid mac reply length"))
    }

    #[cfg(feature = "network")]
    fn network_call(&mut self, op: &str, req: &[u8]) -> Result<Vec<u8>> {
        send_pair(NET_CALL, op.as_bytes(), req)?;
        read_bytes_reply()?.ok_or_else(|| anyhow::anyhow!("network call denied"))
    }

    #[cfg(feature = "storage")]
    fn storage_get(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        send_pair(STORAGE_GET, key.as_bytes(), &[])?;
        read_bytes_reply()
    }

    #[cfg(feature = "storage")]
    fn storage_put(&mut self, key: &str, val: &[u8]) -> Result<u64> {
        send_pair(STORAGE_PUT, key.as_bytes(), val)?;
        let mut reply = [0; 8];
        io::stdin().read_exact(&mut reply)?;
        Ok(u64::from_le_bytes(reply))
    }

    #[cfg(feature = "storage")]
    fn storage_delete(&mut self, key: &str) -> Result<bool> {
        send_pair(STORAGE_DELETE, key.as_bytes(), &[])?;
        let mut reply = [0; 1];
        io::stdin().read_exact(&mut reply)?;
        Ok(reply[0] != 0)
    }
}

pub fn worker(path: &str, id: i32) -> Result<()> {
    let policy = Manifest::parse(&env::var("AEGIS_POLICY")?)?;
    let wasm = match File::open(path)
        .map_err(anyhow::Error::from)
        .and_then(|file| bounded(file, crate::MAX_MODULE_BYTES))
    {
        Ok(bytes) => bytes,
        Err(_) => return send_scalar(FAILED, 1),
    };
    if let Ok(expected) = env::var("AEGIS_WASM_SHA256") {
        let actual = crate::hash::sha256_hex(&wasm);
        if !crate::hash::ct_eq(actual.as_bytes(), expected.as_bytes()) {
            return send_scalar(FAILED, 4);
        }
    }
    if policy.compute.isolate && crate::isolation::apply().is_err() {
        return send_scalar(FAILED, 3);
    }
    let result = crate::execute(&policy, &wasm, id, IpcHost);
    match result {
        Ok(value) => send_scalar(DONE, value),
        Err(_) => send_scalar(FAILED, 2),
    }
}
