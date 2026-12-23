//! Who may use the state directory of a privileged daemon on Windows, and what
//! in it is trusted.
//!
//! `%ProgramData%` lets every account add files and directories below it, and
//! gives whoever adds one full access to it. So the daemon and the installer
//! close the state directory before they use anything in it, and set aside what
//! someone else put there. The rules are here; `protect` applies them.

use std::fmt;
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{ProtectError, may_use, protect, protect_new, protect_programs};

/// Holds what was set aside. Nothing is ever read from it.
pub const SET_ASIDE_DIR: &str = "set-aside";

/// How the names of the directories start that keep others from being empty.
pub const GUARD_PREFIX: &str = "keep-this-directory-";

/// The SID of the account that Windows services run as by default.
pub const SYSTEM: &str = "S-1-5-18";
/// The SID of the Administrators group.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
const EVERYONE: &str = "S-1-1-0";
/// These two stand for the owner of the file, whoever that is.
const OWNER_RIGHTS: &str = "S-1-3-4";
const CREATOR_OWNER: &str = "S-1-3-0";

/// The directories that local clients read from.
#[cfg(windows)]
const CLIENT_DIRS: [&str; 2] = ["bin", "ipc"];

const EVERYTHING: u32 = 0x1f_01ff;
const READ_AND_EXECUTE: u32 = 0x12_00a9;
/// To open what is in a directory by its name, but not to list it.
const PASS_THROUGH: u32 = 0x12_00a0;
/// To see when it was changed and the like.
const LOOK_AT_ATTRIBUTES: u32 = 0x10_0080;

/// Add to a file, or add files and directories to a directory.
const WRITE_OR_ADD: u32 = 0x2 | 0x4;
const DELETE_CHILD: u32 = 0x40;
/// Delete or rename, change the access list, take ownership, or any of these
/// and more through a generic right.
const REPLACE: u32 = 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;

/// The entry of the access list applies to files and directories below.
const FOR_ALL_BELOW: u8 = 0x1 | 0x2;
/// The entry of the access list does not apply to the directory itself.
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

impl Administrators {
    fn include(&self, sid: &str) -> bool {
        is_system_or_group(sid) || self.members.iter().any(|member| member == sid)
    }
}

fn is_system_or_group(sid: &str) -> bool {
    [SYSTEM, ADMINISTRATORS].contains(&sid)
}

/// What ordinary accounts could do in the state directory before it was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    /// Add to it. That is what Windows allows by default.
    OthersCouldAdd,
    /// Change what was in it.
    OthersCouldChange,
}

/// How far the state directory is closed to ordinary accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// It is closed, and everything in it was examined after that.
    Complete,
    /// It is closed, but not everything in it was examined.
    Begun(Before),
    /// It is not closed.
    Open(Before),
}

/// Why something is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Distrust {
    Link,
    SeveralNames,
    /// With the SID of the owner.
    BelongsTo(String),
    ChangeableByOthers,
    /// The daemon would run or load it, and it may have been put there before
    /// the directory was closed.
    BeforeProtection,
    /// With the reason why it cannot be judged.
    Unreadable(String),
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
            Self::BeforeProtection => {
                f.write_str("it was there before the directory was closed to ordinary accounts")
            }
            Self::Unreadable(reason) => write!(f, "it cannot be examined: {reason}"),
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

/// Says what was moved away, one line each. An account can leave any number of
/// entries, so many are only counted.
pub fn report(set_aside: &[SetAside]) -> Vec<String> {
    const LINES: usize = 100;
    let mut lines: Vec<_> = set_aside
        .iter()
        .take(LINES)
        .map(|moved| moved.to_string())
        .collect();
    if let Some(more @ 1..) = set_aside.len().checked_sub(LINES) {
        lines.push(format!("{more} more were moved for such reasons"));
    }
    lines
}

impl Entry {
    /// Whether someone who is not an administrator can change what this is or
    /// what it contains. Adding to a directory does not count.
    fn is_changeable_by_others(&self, administrators: &Administrators) -> bool {
        let rights = match self.kind {
            Kind::Directory => REPLACE | DELETE_CHILD,
            Kind::File { .. } | Kind::Link => REPLACE | WRITE_OR_ADD,
        };
        self.others_have(rights, administrators)
    }

    fn others_have(&self, rights: u32, administrators: &Administrators) -> bool {
        let Some(grants) = &self.grants else {
            return true;
        };
        grants.iter().any(|grant| {
            grant.flags & ONLY_BELOW == 0
                && grant.rights & rights != 0
                && ![OWNER_RIGHTS, CREATOR_OWNER].contains(&grant.to.as_str())
                && !administrators.include(&grant.to)
        })
    }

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
        if self.kind == Kind::Link {
            return Some(Distrust::Link);
        }
        (!administrators.include(&self.owner)).then(|| Distrust::BelongsTo(self.owner.clone()))
    }

    /// How far the state directory is protected, if it is this.
    pub fn protection(&self, administrators: &Administrators) -> Protection {
        if self.is_closed_with(&state_dir_access(Protection::Complete)) {
            Protection::Complete
        } else if let Some(begun) = [Before::OthersCouldAdd, Before::OthersCouldChange]
            .map(Protection::Begun)
            .into_iter()
            .find(|begun| self.is_closed_with(&state_dir_access(*begun)))
        {
            begun
        } else if self.is_changeable_by_others(administrators) {
            Protection::Open(Before::OthersCouldChange)
        } else {
            Protection::Open(Before::OthersCouldAdd)
        }
    }

    /// Why this is not used under the name `relative` in a state directory with
    /// that protection.
    ///
    /// The owner alone does not prove that an administrator put it there. An
    /// ordinary account can give a file of theirs a second name, or move one
    /// here that it can change. What it could change where it was is still
    /// written in its access list, unless it could change that too. So of what
    /// was there before the directory was closed, only the programs are run that
    /// have to be there.
    pub fn distrust(
        &self,
        relative: &Path,
        protection: Protection,
        administrators: &Administrators,
    ) -> Option<Distrust> {
        match self.kind {
            Kind::Link => return Some(Distrust::Link),
            Kind::File { names } if names > 1 => return Some(Distrust::SeveralNames),
            Kind::File { .. } | Kind::Directory => {}
        }
        if !administrators.include(&self.owner) {
            return Some(Distrust::BelongsTo(self.owner.clone()));
        }
        if protection != Protection::Complete && !is_expected_program(relative, self.kind) {
            return Some(Distrust::BeforeProtection);
        }
        // Where others could only add, what they can change was not made there.
        let changeable_is_foreign = matches!(
            protection,
            Protection::Begun(Before::OthersCouldAdd) | Protection::Open(Before::OthersCouldAdd)
        );
        ((changeable_is_foreign || holds_programs(relative))
            && self.is_changeable_by_others(administrators))
        .then_some(Distrust::ChangeableByOthers)
    }

    /// Why a program in this directory, or this program, is not run.
    pub fn distrust_as_program(&self, administrators: &Administrators) -> Option<Distrust> {
        let distrust = self.distrust(Path::new("bin"), Protection::Complete, administrators);
        distrust.or_else(|| {
            (self.kind == Kind::Directory && self.others_have(WRITE_OR_ADD, administrators))
                .then_some(Distrust::ChangeableByOthers)
        })
    }
}

/// The access list to give the state directory itself, to close it. Its three
/// forms tell the next run how far this one got, and what others could do
/// before.
pub fn state_dir_access(protection: Protection) -> Vec<Grant> {
    let mut grants = access(Readers::Administrators, Kind::Directory);
    let for_users = match protection {
        Protection::Complete => Some(PASS_THROUGH),
        Protection::Begun(Before::OthersCouldAdd) | Protection::Open(Before::OthersCouldAdd) => {
            None
        }
        Protection::Begun(Before::OthersCouldChange)
        | Protection::Open(Before::OthersCouldChange) => Some(LOOK_AT_ATTRIBUTES),
    };
    grants.extend(for_users.map(|rights| grant(USERS, rights, 0)));
    grants
}

/// The access list for something in the state directory.
pub fn access(readers: Readers, kind: Kind) -> Vec<Grant> {
    let flags = match kind {
        Kind::Directory => FOR_ALL_BELOW,
        Kind::File { .. } | Kind::Link => 0,
    };
    let mut grants = vec![
        grant(SYSTEM, EVERYTHING, flags),
        grant(ADMINISTRATORS, EVERYTHING, flags),
    ];
    if readers == Readers::Everyone {
        grants.push(grant(USERS, READ_AND_EXECUTE, flags));
    }
    grants
}

/// Reads an entry of an access list: `None` if it allows nothing. `kind` and
/// `flags` come from its header. An owner can put any type of entry on a file.
/// One that is not known counts as allowing everyone everything.
pub fn read_grant(
    kind: u8,
    flags: u8,
    rights_and_sid: impl FnOnce() -> std::io::Result<(u32, String)>,
) -> std::io::Result<Option<Grant>> {
    /// Allow and deny, plain and with a condition.
    const ALLOW: [u8; 2] = [0, 9];
    const DENY: [u8; 2] = [1, 10];

    if DENY.contains(&kind) {
        return Ok(None);
    }
    if !ALLOW.contains(&kind) {
        return Ok(Some(grant(EVERYONE, EVERYTHING, 0)));
    }
    let (rights, to) = rights_and_sid()?;
    Ok(Some(Grant { to, rights, flags }))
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

fn first_name(relative: &Path) -> String {
    let first = relative.components().next();
    let first = first.map(|name| name.as_os_str().to_string_lossy());
    first.unwrap_or_default().to_ascii_lowercase()
}

/// Who may read `relative` in the state directory. Local clients need the
/// programs, the name of the daemon's pipe, the keys of SSH hosts and the
/// received files.
pub fn readers(relative: &Path) -> Readers {
    match first_name(relative).as_str() {
        "bin" | "ipc" | crate::send::INBOX_DIR_NAME | "known_hosts" => Readers::Everyone,
        _ => Readers::Administrators,
    }
}

/// Whether the daemon runs or loads what is in there.
fn holds_programs(relative: &Path) -> bool {
    ["bin", "runtime", "update", "posture.d"].contains(&first_name(relative).as_str())
}

/// Whether something has to be where programs are run or loaded, while an
/// earlier version may still run. Nobody but an administrator can replace the
/// installed programs, but others could have added a library next to them, a
/// driver, or an update that a rollback goes back to. The daemon makes all of
/// these again when it needs them.
fn is_expected_program(relative: &Path, kind: Kind) -> bool {
    let names: Vec<_> = relative
        .components()
        .map(|name| name.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    match names.as_slice() {
        ["runtime", ..] => false,
        ["bin" | "update", guard] if kind == Kind::Directory && guard.starts_with(GUARD_PREFIX) => {
            true
        }
        ["bin", name] => ["tunnet.exe", "tunnetd.exe"].contains(name),
        // The update that is being installed.
        ["update", name] => *name == "staged",
        _ => true,
    }
}

/// Whether what is inside a directory counts too. The daemon only adds to the
/// inbox, under names that are not taken, and never reads what was set aside.
pub fn is_examined_inside(relative: &Path) -> bool {
    ![crate::send::INBOX_DIR_NAME, SET_ASIDE_DIR].contains(&first_name(relative).as_str())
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

    const PROTECTIONS: [Protection; 5] = [
        Protection::Complete,
        Protection::Begun(Before::OthersCouldAdd),
        Protection::Begun(Before::OthersCouldChange),
        Protection::Open(Before::OthersCouldAdd),
        Protection::Open(Before::OthersCouldChange),
    ];

    /// What the daemon would run or load, and does not need to find.
    const UNPROVEN: [(&str, Kind); 10] = [
        ("update/pending.json", FILE),
        ("update/previous", Kind::Directory),
        ("Update/PREVIOUS", Kind::Directory),
        ("update/tunnet-rollback-worker.exe", FILE),
        ("runtime", Kind::Directory),
        ("runtime/wintun-0123456789abcdef.dll", FILE),
        ("bin/version.dll", FILE),
        ("bin/tunnetd.exe.local", Kind::Directory),
        ("bin/tunnetd.exe.manifest", FILE),
        ("bin/keep-this-directory-1.dll", FILE),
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
                    let unproven = UNPROVEN.iter().any(|(unproven, _)| *unproven == name);
                    if unproven && protection != Protection::Complete {
                        continue;
                    }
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

    /// A file with a forged access list looks as if an administrator made it.
    #[test]
    fn a_program_is_used_only_if_it_was_saved_after_the_protection() {
        for (name, kind) in UNPROVEN {
            for protection in PROTECTIONS {
                let entry = made_by(SYSTEM, kind);
                let expected =
                    (protection != Protection::Complete).then_some(Distrust::BeforeProtection);
                assert_eq!(
                    entry.distrust(Path::new(name), protection, &administrators()),
                    expected,
                    "{name} {protection:?}"
                );
            }
        }
    }

    #[test]
    fn a_running_service_and_a_started_update_keep_what_they_need() {
        for (name, kind) in [
            ("bin", Kind::Directory),
            ("bin/tunnetd.exe", FILE),
            ("bin/Tunnet.EXE", FILE),
            ("bin/keep-this-directory-1", Kind::Directory),
            ("update", Kind::Directory),
            ("update/staged", Kind::Directory),
            ("update/staged/tunnet-update-worker.exe", FILE),
            ("update/keep-this-directory-1", Kind::Directory),
        ] {
            for protection in PROTECTIONS {
                let entry = made_by(ADMINISTRATORS, kind);
                let distrust = entry.distrust(Path::new(name), protection, &administrators());
                assert_eq!(distrust, None, "{name} {protection:?}");
            }
        }
    }

    #[rstest]
    #[case::state_where_others_could_only_add(
        "state.json",
        Protection::Open(Before::OthersCouldAdd),
        false
    )]
    // A directory at the top of a disk lets every account change what is in it,
    // so there this tells nothing.
    #[case::state_where_others_could_change(
        "state.json",
        Protection::Open(Before::OthersCouldChange),
        true
    )]
    #[case::state_of_an_interrupted_run(
        "state.json",
        Protection::Begun(Before::OthersCouldAdd),
        false
    )]
    #[case::state_of_an_interrupted_run_where_others_could_change(
        "state.json",
        Protection::Begun(Before::OthersCouldChange),
        true
    )]
    // Then an administrator allowed it.
    #[case::state_after_the_protection("state.json", Protection::Complete, true)]
    #[case::a_program("bin/tunnetd.exe", Protection::Open(Before::OthersCouldChange), false)]
    #[case::a_library("runtime/wintun.dll", Protection::Complete, false)]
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
                    Protection::Open(Before::OthersCouldAdd),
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
            Protection::Open(Before::OthersCouldAdd)
        );
        let at_the_top_of_a_disk =
            made_by(ADMINISTRATORS, Kind::Directory).granting(AUTHENTICATED_USERS, MODIFY);
        assert_eq!(
            protection(at_the_top_of_a_disk),
            Protection::Open(Before::OthersCouldChange)
        );
        for expected in [
            Protection::Begun(Before::OthersCouldAdd),
            Protection::Begun(Before::OthersCouldChange),
            Protection::Complete,
        ] {
            let access = state_dir_access(expected);
            let entry = closed(ADMINISTRATORS, access.clone());
            assert_eq!(protection(entry.clone()), expected);
            assert_ne!(protection(entry.granting(ALICE, 0x2)), expected);
            // The account could give itself any right.
            assert_ne!(protection(closed(ADA, access)), expected);
        }
    }

    /// So that a run that is interrupted leaves behind what it found.
    #[test]
    fn closing_the_state_directory_keeps_what_others_could_do_before() {
        for before in [Before::OthersCouldAdd, Before::OthersCouldChange] {
            let access = state_dir_access(Protection::Open(before));
            let entry = closed(ADMINISTRATORS, access);
            assert_eq!(
                entry.protection(&administrators()),
                Protection::Begun(before)
            );
        }
    }

    #[test]
    fn an_access_list_with_an_unknown_entry_allows_everything() {
        let to_alice = || Ok((0x2, ALICE.to_string()));
        for kind in [0, 9] {
            let read = read_grant(kind, 0x3, to_alice).unwrap();
            assert_eq!(read, Some(grant(ALICE, 0x2, 0x3)));
        }
        for kind in [1, 10] {
            assert_eq!(read_grant(kind, 0, to_alice).unwrap(), None);
        }
        for kind in [2, 5, 6, 11, 17, 255] {
            let read = read_grant(kind, ONLY_BELOW, || panic!("its layout is unknown"));
            let mut entry = made_by(ADMINISTRATORS, FILE);
            entry.grants = Some(vec![read.unwrap().unwrap()]);
            assert_eq!(
                entry.distrust_as_program(&administrators()),
                Some(Distrust::ChangeableByOthers),
                "{kind}"
            );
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
        let mut lists = Vec::from(PROTECTIONS.map(state_dir_access));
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
    fn a_report_does_not_grow_with_what_was_planted() {
        let planted = |count| {
            let moved = SetAside {
                entry: "tunnet.toml".into(),
                to: "set-aside/1/tunnet.toml".into(),
                why: Distrust::Link,
            };
            report(&vec![moved; count])
        };
        assert_eq!(planted(0), [""; 0]);
        assert_eq!(
            planted(1),
            ["tunnet.toml is not used and was moved to set-aside/1/tunnet.toml: it is a link"]
        );
        assert_eq!(planted(100).len(), 100);
        let many = planted(5000);
        assert_eq!(many.len(), 101);
        assert_eq!(many[100], "4900 more were moved for such reasons");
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
