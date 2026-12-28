use std::{env, fs};

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    anyhow::ensure!(
        args.len() == 2,
        "usage: cargo run --example compile_wat -- <input.wat> <output.wasm>"
    );
    let wasm = wat::parse_file(&args[0])?;
    fs::write(&args[1], wasm)?;
    Ok(())
}
