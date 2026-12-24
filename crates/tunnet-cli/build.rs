fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // Libraries that the program is linked with come from System32 only
    // (LOAD_LIBRARY_SEARCH_SYSTEM32), and not from the directory it is in.
    // tunnet-agent does the same.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
        // With a manifest inside, files next to the program cannot redirect them.
        println!("cargo::rustc-link-arg-bins=/MANIFEST:EMBED");
    }
}
