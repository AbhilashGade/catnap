fn main() {
    println!("cargo:rerun-if-env-changed=LIBKRUN_LIB_DIR");
    // Homebrew's lib dir isn't on the macOS linker path; on Linux libkrun is
    // normally in a system lib dir the linker already searches.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let dir = std::env::var("LIBKRUN_LIB_DIR")
        .ok()
        .or_else(|| (target_os == "macos").then(|| "/opt/homebrew/lib".to_string()));
    if let Some(dir) = dir {
        println!("cargo:rustc-link-search=native={dir}");
    }
    println!("cargo:rustc-link-lib=dylib=krun");
}
