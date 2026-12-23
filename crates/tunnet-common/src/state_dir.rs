//! Who may use the state directory of a privileged daemon on Windows, and what
//! in it is trusted.
//!
//! `%ProgramData%` lets every account add files and directories below it, and
//! gives whoever adds one full access to it. So the daemon and the installer
//! close the state directory before they use anything in it, and set aside what
//! someone else put there. The rules are here; `protect` applies them.
//!
//! For now they describe what happens without them: Windows decides, and
//! everything is trusted.

use std::fmt;
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{ProtectError, is_protected, protect, protect_new, protect_programs};

/// Holds what was set aside. Nothing is ever read from it.
pub const SET_ASIDE_DIR: &str = "set-aside";

/// The SID of the account that Windows services run as by default.
pub const SYSTEM: &str = "S-1-5-18";
/// The SID of the Administrators group.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
/// These two stand for the owner of the file, whoever that is.
#[cfg(test)]
const OWNER_RIGHTS: &str = "S-1-3-4";
#[cfg(test)]
const CREATOR_OWNER: &str = "S-1-3-0";

const EVERYTHING: u32 = 0x1f_01ff;
const READ_AND_EXECUTE: u32 = 0x12_00a9;

/// The entry of the access list applies to files and directories below.
const FOR_ALL_BELOW: u8 = 0x1 | 0x2;
/// The entry of the access list does not apply to the directory itself.
#[cfg(test)]
const ONLY_BELOW: u8 = 0x8;
/// All that decides what an entry applies to, but not where it comes from.
const APPLIES_TO: u8 = 0xf;

/// Who may read what only administrators can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readers {
    Everyone,
    Administrators,
}

/// An entry of an access list that allows something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// A SID.
    pub to: String,
    pub rights: u32,
    /// What it applies to, as in the header of an access control entry.
    pub flags: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Directory,
    /// A file with this many names, which are hard links to it.
    File {
        names: u32,
    },
    /// A symbolic link or a junction.
    Link,
}

/// What a name in a directory leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    /// A SID.
    pub owner: String,
    /// `None` if there is no access list, which allows everyone everything.
    pub grants: Option<Vec<Grant>>,
}

/// The accounts that can become SYSTEM anyway.
#[derive(Debug, Clone, Default)]
pub struct Administrators {
    /// SIDs of the direct members of the Administrators group.
    pub members: Vec<String>,
}

fn is_system_or_group(sid: &str) -> bool {
    [SYSTEM, ADMINISTRATORS].contains(&sid)
}

/// How far the state directory is closed to ordinary accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// It is closed, and everything in it was examined after that.
    Complete,
    /// It was closed, but not everything in it was examined.
    Begun,
    /// Ordinary accounts can add to it. That is what Windows allows by default.
    OthersCanAdd,
    /// Ordinary accounts can change what is in it.
    OthersCanChange,
}

/// Why something is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Distrust {
    Link,
    SeveralNames,
    /// With the SID of the owner.
    BelongsTo(String),
    ChangeableByOthers,
    UpdateBeforeProtection,
}

impl fmt::Display for Distrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link => f.write_str("it is a link"),
            Self::SeveralNames => f.write_str("the file has another name elsewhere"),
            Self::BelongsTo(owner) => {
                write!(f, "it belongs to {owner}, which is not an administrator")
            }
            Self::ChangeableByOthers => f.write_str("ordinary accounts can change it"),
            Self::UpdateBeforeProtection => {
                f.write_str("it was saved before the directory was closed to ordinary accounts")
            }
        }
    }
}

/// Something that was moved out of the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    /// Relative to the state directory.
    pub entry: PathBuf,
    pub to: PathBuf,
    pub why: Distrust,
}

impl fmt::Display for SetAside {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is not used and was moved to {}: {}",
            self.entry.display(),
            self.to.display(),
            self.why
        )
    }
}

impl Entry {
    /// Whether SYSTEM or the Administrators group owns this, and its access list
    /// is `wanted`, given to it or inherited.
    pub fn is_closed_with(&self, wanted: &[Grant]) -> bool {
        let same = |a: &Grant, b: &Grant| {
            a.to == b.to && a.rights == b.rights && (a.flags ^ b.flags) & APPLIES_TO == 0
        };
        let within = |some: &[Grant], all: &[Grant]| {
            some.iter()
                .all(|grant| all.iter().any(|other| same(grant, other)))
        };
        is_system_or_group(&self.owner)
            && self
                .grants
                .as_ref()
                .is_some_and(|grants| within(grants, wanted) && within(wanted, grants))
    }

    /// Why the state directory itself cannot be used, if it is this.
    pub fn distrust_as_state_dir(&self, administrators: &Administrators) -> Option<Distrust> {
        let _ = administrators;
        None
    }

    /// How far the state directory is protected, if it is this.
    pub fn protection(&self, administrators: &Administrators) -> Protection {
        let _ = administrators;
        Protection::OthersCanAdd
    }

    /// Why this is not used under the name `relative` in a state directory with
    /// that protection.
    ///
    /// The owner alone does not prove that an administrator put it there. An
    /// ordinary account can give a file of theirs a second name, or move one
    /// here that it can change. What it could change where it was is still
    /// written in its access list, unless it could change that too. So nothing
    /// that was saved for a rollback before the directory was closed is run.
    pub fn distrust(
        &self,
        relative: &Path,
        protection: Protection,
        administrators: &Administrators,
    ) -> Option<Distrust> {
        let _ = (relative, protection, administrators);
        None
    }

    /// Why a program in this directory, or this program, is not run.
    pub fn distrust_as_program(&self, administrators: &Administrators) -> Option<Distrust> {
        let _ = administrators;
        None
    }
}

/// The access list of the state directory itself. Its two forms tell whether
/// everything in it was examined since it was closed.
pub fn state_dir_access(protection: Protection) -> Vec<Grant> {
    let _ = protection;
    access(Readers::Everyone, Kind::Directory)
}

/// The access list for something in the state directory.
pub fn access(readers: Readers, kind: Kind) -> Vec<Grant> {
    let _ = readers;
    let mut grants = vec![
        grant(SYSTEM, EVERYTHING, 0),
        grant(ADMINISTRATORS, EVERYTHING, 0),
        grant(USERS, READ_AND_EXECUTE, 0),
    ];
    if kind == Kind::Directory {
        for grant in &mut grants {
            grant.flags = FOR_ALL_BELOW;
        }
        grants.push(grant(USERS, 0x116, 0x2));
    }
    grants
}

fn grant(to: &str, rights: u32, flags: u8) -> Grant {
    Grant {
        to: to.into(),
        rights,
        flags,
    }
}

/// Describes an owner, the Administrators group, and an access list that
/// inherits nothing, in the language of Windows for that (SDDL).
pub fn sddl(grants: &[Grant]) -> String {
    let mut sddl = format!("O:{ADMINISTRATORS}D:P");
    for Grant { to, rights, flags } in grants {
        let flags = if flags & FOR_ALL_BELOW == FOR_ALL_BELOW {
            "OICI"
        } else {
            ""
        };
        sddl.push_str(&format!("(A;{flags};{rights:#x};;;{to})"));
    }
    sddl
}

/// Who may read `relative` in the state directory. Local clients need the
/// programs, the name of the daemon's pipe, the keys of SSH hosts and the
/// received files.
pub fn readers(relative: &Path) -> Readers {
    let _ = relative;
    Readers::Everyone
}

/// Whether what is inside a directory counts too. The daemon only adds to the
/// inbox, under names that are not taken, and never reads what was set aside.
pub fn is_examined_inside(relative: &Path) -> bool {
    let _ = relative;
    false
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    /// An administrator, whose files may belong to the account itself.
    const ADA: &str = "S-1-5-21-1-2-3-1002";
    const AUTHENTICATED_USERS: &str = "S-1-5-11";

    /// Write, delete and read, as `icacls` grants with `M`.
    const MODIFY: u32 = 0x13_01bf;
    const INHERITED: u8 = 0x10;

    fn administrators() -> Administrators {
        Administrators {
            members: vec!["S-1-5-21-1-2-3-500".into(), ADA.into()],
        }
    }

    const FILE: Kind = Kind::File { names: 1 };

    /// Something with the access list that it inherits in `%ProgramData%`.
    fn made_by(owner: &str, kind: Kind) -> Entry {
        let mut grants = vec![
            grant(SYSTEM, EVERYTHING, INHERITED),
            grant(ADMINISTRATORS, EVERYTHING, INHERITED),
            grant(owner, EVERYTHING, INHERITED),
            grant(USERS, READ_AND_EXECUTE, INHERITED),
        ];
        if kind == Kind::Directory {
            for grant in &mut grants {
                grant.flags |= FOR_ALL_BELOW;
            }
            grants.push(super::grant(
                CREATOR_OWNER,
                0x1000_0000,
                INHERITED | FOR_ALL_BELOW | ONLY_BELOW,
            ));
            // Add files and directories, and write attributes.
            grants.push(grant(USERS, 0x116, INHERITED | 0x2));
        }
        Entry {
            kind,
            owner: owner.into(),
            grants: Some(grants),
        }
    }

    impl Entry {
        fn granting(mut self, to: &str, rights: u32) -> Self {
            self.grants.as_mut().unwrap().push(grant(to, rights, 0));
            self
        }
    }

    fn closed(owner: &str, grants: Vec<Grant>) -> Entry {
        Entry {
            kind: Kind::Directory,
            owner: owner.into(),
            grants: Some(grants),
        }
    }

    fn belongs_to_alice() -> Option<Distrust> {
        Some(Distrust::BelongsTo(ALICE.into()))
    }

    /// Every entry in a state directory of an earlier version.
    const ENTRIES: [(&str, Kind); 32] = [
        ("state.json", FILE),
        ("state.enc", FILE),
        ("tunnet.toml", FILE),
        ("identity.hex", FILE),
        ("routing_cache.json", FILE),
        ("connect_pending.json", FILE),
        ("direct_members_cache.json", FILE),
        ("upgrade_notice.json", FILE),
        ("known_hosts", FILE),
        ("ssh_host_ed25519_key", FILE),
        ("service.log", FILE),
        ("service.log.1.gz", FILE),
        ("bin", Kind::Directory),
        ("bin/tunnetd.exe", FILE),
        ("bin/version.dll", FILE),
        ("runtime", Kind::Directory),
        ("runtime/wintun-0123456789abcdef.dll", FILE),
        ("update", Kind::Directory),
        ("update/staged/payload/tunnetd.exe", FILE),
        ("update/tunnet-rollback-worker.exe", FILE),
        ("posture.d", Kind::Directory),
        ("posture.d/check.ps1", FILE),
        ("blobs", Kind::Directory),
        ("docs/6b8c5cfa/docs.redb", FILE),
        ("recordings", Kind::Directory),
        ("ipc", Kind::Directory),
        ("ipc/tunnetd.pipe", FILE),
        ("inbox", Kind::Directory),
        ("uploads", Kind::Directory),
        ("direct_authority/6b8c5cfa.json", FILE),
        ("direct_pending_kick/6b8c5cfa.json", FILE),
        ("firewall_pending/6b8c5cfa.json", FILE),
    ];

    const PROTECTIONS: [Protection; 4] = [
        Protection::Complete,
        Protection::Begun,
        Protection::OthersCanAdd,
        Protection::OthersCanChange,
    ];

    #[test]
    fn an_entry_of_an_ordinary_account_is_never_used() {
        for (name, kind) in ENTRIES {
            for protection in PROTECTIONS {
                let entry = made_by(ALICE, kind);
                assert_eq!(
                    entry.distrust(Path::new(name), protection, &administrators()),
                    belongs_to_alice(),
                    "{name} {protection:?}"
                );
            }
        }
    }

    /// Who owns the files of a healthy installation depends on whether the
    /// service or a person made them, and on the settings of Windows.
    #[test]
    fn a_healthy_installation_keeps_every_entry() {
        for owner in [SYSTEM, ADMINISTRATORS, ADA] {
            for (name, kind) in ENTRIES {
                for protection in PROTECTIONS {
                    let entry = made_by(owner, kind);
                    assert_eq!(
                        entry.distrust(Path::new(name), protection, &administrators()),
                        None,
                        "{name} of {owner} {protection:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_link_or_a_second_name_is_not_used_whoever_owns_it() {
        for (kind, why) in [
            (Kind::Link, Distrust::Link),
            (Kind::File { names: 2 }, Distrust::SeveralNames),
        ] {
            for (name, _) in ENTRIES {
                let entry = made_by(SYSTEM, kind);
                let distrust =
                    entry.distrust(Path::new(name), Protection::Complete, &administrators());
                assert_eq!(distrust, Some(why.clone()), "{name}");
            }
        }
    }

    #[rstest]
    #[case::the_record("update/pending.json", FILE)]
    #[case::the_programs("update/previous", Kind::Directory)]
    #[case::in_other_letters("Update/PREVIOUS", Kind::Directory)]
    fn a_rollback_needs_an_update_saved_after_the_protection(
        #[case] name: &str,
        #[case] kind: Kind,
    ) {
        for protection in PROTECTIONS {
            let entry = made_by(SYSTEM, kind);
            let expected =
                (protection != Protection::Complete).then_some(Distrust::UpdateBeforeProtection);
            assert_eq!(
                entry.distrust(Path::new(name), protection, &administrators()),
                expected,
                "{protection:?}"
            );
        }
    }

    #[rstest]
    #[case::state_where_others_could_only_add("state.json", Protection::OthersCanAdd, false)]
    // A directory at the top of a disk lets every account change what is in it,
    // so there this tells nothing.
    #[case::state_where_others_could_change("state.json", Protection::OthersCanChange, true)]
    #[case::state_of_an_interrupted_run("state.json", Protection::Begun, true)]
    // Then an administrator allowed it.
    #[case::state_after_the_protection("state.json", Protection::Complete, true)]
    #[case::a_program("bin/tunnetd.exe", Protection::OthersCanChange, false)]
    #[case::a_library("runtime/wintun.dll", Protection::Begun, false)]
    #[case::a_script("posture.d/check.ps1", Protection::Complete, false)]
    fn a_file_that_others_can_change(
        #[case] name: &str,
        #[case] protection: Protection,
        #[case] is_used: bool,
    ) {
        for (to, rights) in [
            (USERS, MODIFY),
            (AUTHENTICATED_USERS, 0x2),
            (ALICE, 0x4_0000),
        ] {
            let entry = made_by(ADMINISTRATORS, FILE).granting(to, rights);
            let distrust = entry.distrust(Path::new(name), protection, &administrators());
            let expected = (!is_used).then_some(Distrust::ChangeableByOthers);
            assert_eq!(distrust, expected, "{to} {rights:#x}");
        }
    }

    #[test]
    fn rights_of_administrators_and_owners_do_not_count() {
        for to in [SYSTEM, ADMINISTRATORS, ADA, OWNER_RIGHTS, CREATOR_OWNER] {
            let program = made_by(ADMINISTRATORS, FILE).granting(to, EVERYTHING);
            assert_eq!(
                program.distrust(
                    Path::new("bin/tunnetd.exe"),
                    Protection::OthersCanAdd,
                    &administrators()
                ),
                None,
                "{to}"
            );
        }
    }

    #[test]
    fn a_missing_access_list_lets_everyone_change_it() {
        let mut program = made_by(ADMINISTRATORS, FILE);
        program.grants = None;
        assert_eq!(
            program.distrust_as_program(&administrators()),
            Some(Distrust::ChangeableByOthers)
        );
    }

    #[test]
    fn scripts_and_their_directory_belong_to_administrators_alone() {
        let trusted = |entry: Entry| entry.distrust_as_program(&administrators()).is_none();
        let dir = || {
            closed(
                ADMINISTRATORS,
                access(Readers::Administrators, Kind::Directory),
            )
        };

        assert!(trusted(dir()));
        assert!(trusted(made_by(ADMINISTRATORS, FILE)));
        // Whoever can add a script to the directory has it run.
        assert!(!trusted(made_by(ADMINISTRATORS, Kind::Directory)));
        assert!(!trusted(dir().granting(USERS, 0x2)));
        assert!(!trusted(made_by(ALICE, FILE)));
        assert!(!trusted(made_by(ADMINISTRATORS, Kind::Link)));
        assert!(!trusted(
            made_by(ADMINISTRATORS, FILE).granting(USERS, MODIFY)
        ));
    }

    #[test]
    fn a_state_directory_is_used_only_if_an_administrator_made_it() {
        let distrust = |entry: Entry| entry.distrust_as_state_dir(&administrators());

        for owner in [SYSTEM, ADMINISTRATORS, ADA] {
            assert_eq!(distrust(made_by(owner, Kind::Directory)), None, "{owner}");
        }
        assert_eq!(
            distrust(made_by(ALICE, Kind::Directory)),
            belongs_to_alice()
        );
        // Even one that looks protected.
        let access = state_dir_access(Protection::Complete);
        assert_eq!(distrust(closed(ALICE, access)), belongs_to_alice());
        assert_eq!(distrust(made_by(SYSTEM, Kind::Link)), Some(Distrust::Link));
    }

    #[test]
    fn the_access_list_of_the_state_directory_tells_how_far_it_is_protected() {
        let protection = |entry: Entry| entry.protection(&administrators());

        assert_eq!(
            protection(made_by(SYSTEM, Kind::Directory)),
            Protection::OthersCanAdd
        );
        let at_the_top_of_a_disk =
            made_by(ADMINISTRATORS, Kind::Directory).granting(AUTHENTICATED_USERS, MODIFY);
        assert_eq!(
            protection(at_the_top_of_a_disk),
            Protection::OthersCanChange
        );
        for expected in [Protection::Begun, Protection::Complete] {
            let access = state_dir_access(expected);
            let entry = closed(ADMINISTRATORS, access.clone());
            assert_eq!(protection(entry.clone()), expected);
            assert_ne!(protection(entry.granting(ALICE, 0x2)), expected);
            // The account could give itself any right.
            assert_ne!(protection(closed(ADA, access)), expected);
        }
    }

    #[test]
    fn users_read_only_what_local_clients_need() {
        let readable: Vec<_> = ENTRIES
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| readers(Path::new(name)) == Readers::Everyone)
            .collect();
        assert_eq!(
            readable,
            [
                "known_hosts",
                "bin",
                "bin/tunnetd.exe",
                "bin/version.dll",
                "ipc",
                "ipc/tunnetd.pipe",
                "inbox",
            ]
        );
    }

    #[test]
    fn nobody_but_administrators_gets_more_than_to_read() {
        let mut lists = vec![
            state_dir_access(Protection::Begun),
            state_dir_access(Protection::Complete),
        ];
        for readers in [Readers::Everyone, Readers::Administrators] {
            for kind in [FILE, Kind::Directory] {
                lists.push(access(readers, kind));
            }
        }
        for list in lists {
            let everything = |sid: &str| {
                list.iter()
                    .any(|grant| grant.to == sid && grant.rights == EVERYTHING)
            };
            assert!(everything(SYSTEM) && everything(ADMINISTRATORS));
            for grant in &list {
                let for_users = grant.to == USERS && grant.rights & !READ_AND_EXECUTE == 0;
                assert!(for_users || is_system_or_group(&grant.to), "{grant:?}");
            }
        }
    }

    #[test]
    fn access_lists_are_written_as_windows_reads_them() {
        assert_eq!(
            sddl(&state_dir_access(Protection::Complete)),
            "O:S-1-5-32-544D:P(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1f01ff;;;S-1-5-32-544)\
             (A;;0x1200a0;;;S-1-5-32-545)"
        );
        assert_eq!(
            sddl(&access(Readers::Everyone, FILE)),
            "O:S-1-5-32-544D:P(A;;0x1f01ff;;;S-1-5-18)(A;;0x1f01ff;;;S-1-5-32-544)\
             (A;;0x1200a9;;;S-1-5-32-545)"
        );
    }

    #[test]
    fn an_inherited_access_list_counts_as_given() {
        let mut entry = closed(SYSTEM, access(Readers::Administrators, Kind::Directory));
        for grant in entry.grants.as_mut().unwrap() {
            grant.flags |= INHERITED;
        }
        let wanted = |readers| access(readers, Kind::Directory);
        assert!(entry.is_closed_with(&wanted(Readers::Administrators)));
        assert!(!entry.is_closed_with(&wanted(Readers::Everyone)));
    }

    #[test]
    fn only_the_inbox_and_what_was_set_aside_are_not_looked_into() {
        for (name, _) in ENTRIES {
            let looked_into = is_examined_inside(Path::new(name));
            assert_eq!(looked_into, name != "inbox", "{name}");
        }
        assert!(!is_examined_inside(Path::new("Set-Aside")));
    }
}
