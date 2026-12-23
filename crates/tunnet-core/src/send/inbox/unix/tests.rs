use rstest::rstest;

use super::*;

const ALICE: u32 = 1000;

fn directory(owner: u32, mode: u32) -> Entry {
    Entry {
        owner,
        mode,
        kind: EntryKind::Directory,
    }
}

fn link(owner: u32, target: &str) -> Entry {
    Entry {
        owner,
        mode: 0o777,
        kind: EntryKind::Link {
            target: target.into(),
        },
    }
}

fn file(owner: u32, mode: u32) -> Entry {
    Entry {
        owner,
        mode,
        kind: EntryKind::Other,
    }
}

/// A machine that root shares with alice.
fn shared_machine(path: &Path) -> io::Result<Entry> {
    Ok(match path.to_str().unwrap() {
        "/" | "/etc" | "/home" | "/srv" | "/srv/files" => directory(ROOT, 0o755),
        "/srv/private" => directory(ROOT, 0o700),
        "/srv/note.txt" => file(ROOT, 0o644),
        "/srv/team" => directory(ROOT, 0o775),
        "/srv/team/files" => directory(ROOT, 0o755),
        "/srv/anyone" => directory(ROOT, 0o757),
        "/srv/alice" => directory(ALICE, 0o755),
        "/srv/to-files" => link(ROOT, "files"),
        "/srv/to-tunnet" => link(ROOT, "../srv/./files/../../var/lib/tunnet"),
        "/srv/to-alice" => link(ROOT, "/home/alice/files"),
        "/srv/to-etc-by-alice" => link(ALICE, "/etc"),
        "/srv/loop" => link(ROOT, "loop"),
        "/srv/dangling" => link(ROOT, "/srv/new"),
        "/home/alice" => directory(ALICE, 0o755),
        "/home/alice/files" => directory(ROOT, 0o755),
        "/home/alice/to-etc" => link(ALICE, "/etc"),
        "/tmp" => directory(ROOT, 0o1777),
        "/tmp/by-root" => directory(ROOT, 0o755),
        "/tmp/by-alice" => directory(ALICE, 0o755),
        "/tmp/to-files-by-root" => link(ROOT, "/srv/files"),
        "/tmp/to-etc-by-alice" => link(ALICE, "/etc"),
        // As systemd creates it for the service.
        "/var" | "/var/lib" | "/var/lib/tunnet" => directory(ROOT, 0o755),
        // As on a system that keeps its state on another volume.
        "/var/lib/moved" => link(ROOT, "/persist/tunnet"),
        "/persist" | "/persist/tunnet" => directory(ROOT, 0o755),
        _ => return Err(io::ErrorKind::NotFound.into()),
    })
}

#[rstest]
#[case::directory("/srv/files", "/srv/files")]
#[case::only_root_can_read_it("/srv/private", "/srv/private")]
#[case::systemd_state_directory("/var/lib/tunnet", "/var/lib/tunnet")]
#[case::link("/srv/to-files", "/srv/files")]
#[case::link_with_parent_steps("/srv/to-tunnet", "/var/lib/tunnet")]
#[case::parent_steps("/srv/files/../../../var/lib/./tunnet/", "/var/lib/tunnet")]
#[case::roots_directory_in_a_sticky_one("/tmp/by-root", "/tmp/by-root")]
#[case::roots_link_in_a_sticky_directory("/tmp/to-files-by-root", "/srv/files")]
fn a_path_that_only_root_can_change_is_accepted_and_resolved(
    #[case] inbox: &str,
    #[case] resolved: &str,
) {
    let result = resolve(Path::new(inbox), shared_machine);

    assert_eq!(result.unwrap(), Resolved::Directory(resolved.into()));
}

#[rstest]
#[case::systemd_default("/var/lib/tunnet/inbox", "/var/lib/tunnet/inbox")]
#[case::moved_state_directory("/var/lib/moved/inbox", "/persist/tunnet/inbox")]
#[case::first_of_several("/srv/new/inbox", "/srv/new")]
#[case::in_a_sticky_directory("/tmp/new", "/tmp/new")]
#[case::behind_a_link("/srv/dangling", "/srv/new")]
fn a_missing_directory_is_reported_where_only_root_can_change_the_path(
    #[case] inbox: &str,
    #[case] missing: &str,
) {
    let result = resolve(Path::new(inbox), shared_machine);

    assert_eq!(result.unwrap(), Resolved::Missing(missing.into()));
}

#[rstest]
#[case::relative("srv/files", "srv/files is not an absolute path")]
#[case::empty("", " is not an absolute path")]
#[case::home("/home/alice", "/home/alice is owned by uid 1000, not root")]
#[case::roots_directory_in_a_home(
    "/home/alice/files",
    "/home/alice is owned by uid 1000, not root"
)]
#[case::missing_in_a_home("/home/alice/new", "/home/alice is owned by uid 1000, not root")]
#[case::back_out_of_a_home("/home/alice/../../etc", "/home/alice is owned by uid 1000, not root")]
#[case::users_directory("/srv/alice", "/srv/alice is owned by uid 1000, not root")]
#[case::users_link_to_a_root_directory(
    "/srv/to-etc-by-alice",
    "/srv/to-etc-by-alice is owned by uid 1000, not root"
)]
#[case::users_link_in_a_home("/home/alice/to-etc", "/home/alice is owned by uid 1000, not root")]
#[case::link_planted_in_a_sticky_directory(
    "/tmp/to-etc-by-alice",
    "/tmp/to-etc-by-alice is owned by uid 1000, not root"
)]
#[case::on_through_a_planted_link(
    "/tmp/to-etc-by-alice/../srv/files",
    "/tmp/to-etc-by-alice is owned by uid 1000, not root"
)]
#[case::directory_planted_in_a_sticky_one(
    "/tmp/by-alice",
    "/tmp/by-alice is owned by uid 1000, not root"
)]
#[case::roots_link_into_a_home("/srv/to-alice", "/home/alice is owned by uid 1000, not root")]
#[case::group_writable("/srv/team", "/srv/team is writable by group or others")]
#[case::below_a_group_writable_one("/srv/team/files", "/srv/team is writable by group or others")]
#[case::world_writable("/srv/anyone", "/srv/anyone is writable by group or others")]
#[case::missing_in_a_world_writable_one(
    "/srv/anyone/new",
    "/srv/anyone is writable by group or others"
)]
#[case::sticky_itself("/tmp", "/tmp is writable by group or others")]
#[case::sticky_after_parent_steps("/tmp/by-root/..", "/tmp is writable by group or others")]
#[case::file("/srv/note.txt", "/srv/note.txt is not a directory")]
#[case::loop_of_links("/srv/loop", "/srv/loop goes through too many links")]
fn a_path_that_others_can_change_is_refused(#[case] inbox: &str, #[case] reason: &str) {
    let result = resolve(Path::new(inbox), shared_machine);

    assert_eq!(result.unwrap_err().to_string(), reason);
}
