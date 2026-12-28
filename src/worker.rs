use crate::Manifest;
use anyhow::{Result, ensure};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
};

pub const FAILED: u8 = 3;
pub fn bounded(input: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    input.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "input too large");
    Ok(bytes)
}

// Fixed-size messages carry only a tag and a signed integer, never a tenant.
pub const READ: u8 = 1;
pub const DONE: u8 = 2;
fn send(tag: u8, value: i64) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[tag])?;
    out.write_all(&value.to_le_bytes())?;
    out.flush()?;
    Ok(())
}

pub fn worker(path: &str, id: i32) -> Result<()> {
    let policy = Manifest::parse(&env::var("AEGIS_POLICY")?)?;
    let wasm = match File::open(path)
        .map_err(anyhow::Error::from)
        .and_then(|file| bounded(file, crate::MAX_MODULE_BYTES))
    {
        Ok(bytes) => bytes,
        Err(_) => return send(FAILED, 1),
    };
    if policy.compute.isolate && crate::isolation::apply().is_err() {
        return send(FAILED, 3);
    }
    let result = crate::execute(&policy, &wasm, id, |key| {
        send(READ, key.into())?;
        let mut reply = [0; 8];
        io::stdin().read_exact(&mut reply)?;
        Ok(i64::from_le_bytes(reply))
    });
    match result {
        Ok(value) => send(DONE, value),
        Err(_) => send(FAILED, 2),
    }
}
