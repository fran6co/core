//! Uploading a directory must not hold it in memory. This is the only test of
//! its binary, because it measures the heap of the whole process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use tunnet_common::policy::PolicyBundle;
use tunnet_common::send::SEND_ALPN;
use tunnet_common::upload::{SendContent, SendFileRequest, UploadEntry, encode_upload_header};
use tunnet_common::{DnsConfig, PeerEntry};
use tunnet_core::acl::{AclEngine, SelfIdentity};
use tunnet_core::{
    ConnPool, InboxPolicy, ProcessRights, RoutingTable, SendConfig, SendManager, StatePaths,
    UploadArea,
};

const MIB: usize = 1024 * 1024;
const FILES: usize = 32;
const PEAK_LIMIT: usize = FILES * MIB / 4;

struct CountingAllocator;

static IN_USE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed on to the system allocator unchanged.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let in_use = IN_USE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(in_use, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// A directory of [`FILES`] different files of 1 MiB, produced as it is read.
fn directory_upload() -> impl stream::Stream<Item = Result<Bytes, Infallible>> + Unpin {
    let request = SendFileRequest {
        target: "receiver".into(),
        message: None,
        name: "photos".into(),
        content: SendContent::Directory {
            size: (FILES * MIB) as u64,
        },
    };
    let files = stream::iter(0..FILES).flat_map(|index| {
        let entry = UploadEntry::File {
            name: format!("{index}.raw"),
            size: MIB as u64,
        };
        let blocks = (0..16).map(move |_| Bytes::from(vec![index as u8; MIB / 16]));
        stream::iter([encode_upload_header(&entry).unwrap()]).chain(stream::iter(blocks))
    });
    stream::iter([encode_upload_header(&request).unwrap()])
        .chain(files)
        .chain(stream::iter([
            encode_upload_header(&UploadEntry::End).unwrap()
        ]))
        .map(Ok)
}

#[tokio::test]
async fn an_uploaded_directory_is_not_held_in_memory() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_dir(tmp.path().to_path_buf());
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .bind()
        .await
        .unwrap();
    let endpoint_id = endpoint.id().to_string();
    let routes = RoutingTable::new();
    routes.replace_network(
        uuid::Uuid::nil(),
        &[PeerEntry {
            ip: "10.0.0.2".parse().unwrap(),
            endpoint_id: iroh::SecretKey::generate().public().to_string(),
            hostname: "receiver".into(),
            tags: vec![],
            ssh_host_key: None,
        }],
        &DnsConfig::default(),
        "test",
        &endpoint_id,
        1,
    );
    let identity = SelfIdentity {
        endpoint_hex: endpoint_id.clone(),
        ip: "10.0.0.1".parse().unwrap(),
        tags: vec![],
        network: "test".into(),
    };
    let send = SendManager::open(
        paths.transfers_dir(),
        ConnPool::new(endpoint, SEND_ALPN),
        routes.clone(),
        AclEngine::new(identity, routes, PolicyBundle::default()),
        endpoint_id,
        SendConfig {
            inbox: Some(tmp.path().join("inbox")),
            ..Default::default()
        },
        InboxPolicy::new(ProcessRights::Ordinary, &paths),
    )
    .await
    .unwrap();
    let area = UploadArea::open(&paths, ProcessRights::Ordinary);

    for content_key in [None, Some("5a".repeat(32))] {
        send.set_content_key(content_key.clone());
        let before = IN_USE.load(Ordering::Relaxed);
        PEAK.store(before, Ordering::Relaxed);

        let sent = area.receive(&send, &mut directory_upload()).await.unwrap();

        let peak = PEAK.load(Ordering::Relaxed).saturating_sub(before);
        println!(
            "peak {} KiB, encrypted: {}",
            peak / 1024,
            content_key.is_some()
        );
        assert_eq!(sent[0].size, (FILES * MIB) as u64);
        assert!(peak < PEAK_LIMIT, "{} MiB at once", peak / MIB);
    }
}
