fn main() {
    // `vpn_host`: an OS VPN host (Android VpnService, iOS NEPacketTunnelProvider)
    // owns the TUN device and the routing table; the agent runs inside it.
    println!("cargo::rustc-check-cfg=cfg(vpn_host)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "android" || os == "ios" {
        println!("cargo::rustc-cfg=vpn_host");
    }

    // Libraries that the program is linked with come from System32 only
    // (LOAD_LIBRARY_SEARCH_SYSTEM32), and not from the directory it is in: the
    // update worker runs where an earlier version let every account add files.
    // tunnet-cli does the same.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
        // With a manifest inside, files next to the program cannot redirect them.
        println!("cargo::rustc-link-arg-bins=/MANIFEST:EMBED");
    }

    let proto_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let proto = proto_dir.join("tunnet/agent.proto");
    println!("cargo:rerun-if-changed={}", proto.display());

    let fds = protox::compile([&proto], [&proto_dir]).expect("compile tunnet.agent proto");
    prost_build::Config::new()
        .compile_fds(fds)
        .expect("generate prost bindings");
}
