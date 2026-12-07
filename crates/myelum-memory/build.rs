//! Binary-only linker settings.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The MSVC default main-thread reserve is 1 MiB, which `init` overflows in debug builds.
    // Raise only the CLI binary to 8 MiB; libraries, tests, and other processes keep their own
    // stack settings. GNU targets use a different linker flag and are not affected here.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bin=engram=/STACK:8388608");
    }
}
