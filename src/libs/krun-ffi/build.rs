fn main() {
    println!("cargo:rerun-if-env-changed=LIBKRUN_LIB_DIR");
    let dir = std::env::var("LIBKRUN_LIB_DIR").unwrap_or_else(|_| "/opt/homebrew/lib".to_string());
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=krun");
}
