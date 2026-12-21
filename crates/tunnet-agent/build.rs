fn main() {
    // `vpn_host`: an OS VPN host (Android VpnService, iOS NEPacketTunnelProvider)
    // owns the TUN device and the routing table; the agent runs inside it.
    println!("cargo::rustc-check-cfg=cfg(vpn_host)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "android" || os == "ios" {
        println!("cargo::rustc-cfg=vpn_host");
    }

    let proto_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let proto = proto_dir.join("tunnet/agent.proto");
    println!("cargo:rerun-if-changed={}", proto.display());

    let fds = protox::compile([&proto], [&proto_dir]).expect("compile tunnet.agent proto");
    prost_build::Config::new()
        .compile_fds(fds)
        .expect("generate prost bindings");
}
