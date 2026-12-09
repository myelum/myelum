//! Build script raising the Windows MSVC main-thread stack reserve for `engram`.

use std::env;
use std::error::Error;
use std::io::{self, Write as _};

fn main() -> Result<(), Box<dyn Error>> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "cargo:rerun-if-changed=build.rs")?;
    // The MSVC default main-thread reserve is 1 MiB, which `init` overflows in debug builds.
    // Raise only the CLI binary to 8 MiB; libraries, tests, and other processes keep their own
    // stack settings. GNU targets use a different linker flag and are not affected here.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        writeln!(stdout, "cargo:rustc-link-arg-bin=engram=/STACK:8388608")?;
    }
    Ok(())
}
