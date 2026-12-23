//! Who may use the state directory of a privileged daemon on Windows, and what
//! in it is trusted.
//!
//! `%ProgramData%` lets every account add files and directories below it, and
//! gives whoever adds one full access to it. What is there proves nothing: an
//! owner and an access list can be those of the daemon's files, while an account
//! still has the file open with every right. So before a directory is used for
//! the first time, everything in it is moved aside, and only what an earlier
//! version left is brought back, into new directories. The registry, where only
//! administrators write, says for which directory that was done.
//!
//! The rules are here; `protect` applies them.

use std::fmt;
use std::path::{Path, PathBuf};

use uuid::Uuid;

#[cfg(windows)]
mod windows;
#[cfg(all(windows, any(test, feature = "test-util")))]
pub use windows::forget;
#[cfg(windows)]
pub use windows::{ProtectError, append_line, is_protected, protect};

/// Holds what was in the state directory before it was protected. Nothing in it
/// is used.
pub const SET_ASIDE_DIR: &str = "set-aside";

/// The programs that the service and its clients run.
pub const PROGRAMS: [&str; 2] = ["tunnet.exe", "tunnetd.exe"];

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

/// Why a state directory exists that was not protected yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The service runs from it, so an earlier version made or used it.
    EarlierVersion,
    /// Nobody knows. Any account may have made it.
    Unknown,
}

/// What ordinary accounts could do in the state directory before it was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    /// Add to it. That is what Windows allows by default.
    OthersCouldAdd,
    /// Change what was in it.
    OthersCouldChange,
}

/// How far the protection of a directory got. It is kept in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// What was there is being moved aside, under this name.
    MovingAside(Uuid, Before),
    /// What is needed of it is being brought back.
    BringingBack(Uuid, Before),
    Complete,
}

impl fmt::Display for Progress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (step, id, before) = match self {
            Self::Complete => return f.write_str("complete"),
            Self::MovingAside(id, before) => ("moving", id, before),
            Self::BringingBack(id, before) => ("bringing-back", id, before),
        };
        let before = match before {
            Before::OthersCouldAdd => "add",
            Before::OthersCouldChange => "change",
        };
        write!(f, "{step} {id} {before}")
    }
}

impl std::str::FromStr for Progress {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let words: Vec<_> = text.split(' ').collect();
        let [step, id, before] = words[..] else {
            return if text == "complete" {
                Ok(Self::Complete)
            } else {
                Err(())
            };
        };
        let id = id.parse().map_err(|_| ())?;
        let before = match before {
            "add" => Before::OthersCouldAdd,
            "change" => Before::OthersCouldChange,
            _ => return Err(()),
        };
        match step {
            "moving" => Ok(Self::MovingAside(id, before)),
            "bringing-back" => Ok(Self::BringingBack(id, before)),
            _ => Err(()),
        }
    }
}

/// Why something is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Distrust {
    Link,
    SeveralNames,
    /// With the SID of the owner.
    BelongsTo(String),
    ChangeableByOthers,
    /// No file that the daemon keeps there gets so large.
    TooLarge,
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
            Self::TooLarge => f.write_str("it is too large for what it should be"),
            Self::Unreadable(reason) => write!(f, "it cannot be examined: {reason}"),
        }
    }
}

/// What became of a state directory that was not protected before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeAnew {
    pub origin: Origin,
    /// Where everything is that was in it and was not brought back. From an
    /// unknown origin, nothing was.
    pub set_aside: PathBuf,
    /// What could not be trusted, relative to the state directory.
    pub not_used: Vec<(PathBuf, Distrust)>,
}

/// Says what became of a state directory, for the log or for the person who runs
/// a command. An account can leave any number of entries, so many are only
/// counted.
pub fn report(made_anew: &Option<MadeAnew>) -> Vec<String> {
    const LINES: usize = 100;
    let Some(MadeAnew {
        origin,
        set_aside,
        not_used,
    }) = made_anew
    else {
        return Vec::new();
    };
    let rest = match origin {
        Origin::EarlierVersion => "What was in it and is not needed is in",
        Origin::Unknown => {
            "No Tunnet service ran from it, so nothing that was in it is used. If that was yours, \
             stop Tunnet and move back what you need from"
        }
    };
    let mut lines = vec![format!(
        "only administrators can change the state directory from now on. {rest} {}",
        set_aside.display()
    )];
    let not_used_lines = not_used
        .iter()
        .take(LINES)
        .map(|(entry, why)| format!("{} is not used: {why}", entry.display()));
    lines.extend(not_used_lines);
    if let Some(more @ 1..) = not_used.len().checked_sub(LINES) {
        lines.push(format!("{more} more are not used for such reasons"));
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

    /// What others can do in the state directory, if it is this.
    pub fn before(&self, administrators: &Administrators) -> Before {
        if self.is_changeable_by_others(administrators) {
            Before::OthersCouldChange
        } else {
            Before::OthersCouldAdd
        }
    }

    /// Why this is not brought back to the name `relative` in a state directory
    /// that was used by an earlier version.
    ///
    /// The owner alone does not say that the daemon made it. An ordinary account
    /// can give a file of theirs a second name, or move one there that it can
    /// change, and what it could change is usually still in the access list.
    pub fn distrust(
        &self,
        relative: &Path,
        before: Before,
        administrators: &Administrators,
    ) -> Option<Distrust> {
        // Where others could only add, what they can change was not made there.
        let is_strict = before == Before::OthersCouldAdd || holds_programs(relative);
        self.distrust_if(is_strict, administrators)
    }

    fn distrust_if(&self, is_strict: bool, administrators: &Administrators) -> Option<Distrust> {
        match self.kind {
            Kind::Link => return Some(Distrust::Link),
            Kind::File { names } if names > 1 => return Some(Distrust::SeveralNames),
            Kind::File { .. } | Kind::Directory => {}
        }
        if !administrators.include(&self.owner) {
            return Some(Distrust::BelongsTo(self.owner.clone()));
        }
        (is_strict && self.is_changeable_by_others(administrators))
            .then_some(Distrust::ChangeableByOthers)
    }

    /// Why a program in this directory, or this program, is not run.
    pub fn distrust_as_program(&self, administrators: &Administrators) -> Option<Distrust> {
        self.distrust_if(true, administrators).or_else(|| {
            (self.kind == Kind::Directory && self.others_have(WRITE_OR_ADD, administrators))
                .then_some(Distrust::ChangeableByOthers)
        })
    }
}

/// The access list of the state directory itself.
pub fn state_dir_access() -> Vec<Grant> {
    let mut grants = access(Readers::Administrators, Kind::Directory);
    grants.push(grant(USERS, PASS_THROUGH, 0));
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

/// Whether the daemon runs what is in there.
fn holds_programs(relative: &Path) -> bool {
    ["bin", "posture.d"].contains(&first_name(relative).as_str())
}

/// How an entry of an earlier version comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Return {
    /// Not at all: the daemon makes it again when it needs it. Only the installed
    /// programs are copied.
    MadeAgain,
    /// As a copy, so that nobody still has it open.
    Copied,
    /// As the same file, because there may be many large ones. Whoever still has
    /// one open can go on changing it, but it only holds data.
    Moved,
}

/// How `relative` comes back, which depends on the first name in it. The two
/// installed programs come back on their own.
pub fn how_to_return(relative: &Path) -> Return {
    match first_name(relative).as_str() {
        "bin" | "ipc" | "runtime" | "update" | "uploads" | SET_ASIDE_DIR => Return::MadeAgain,
        "blobs" | "docs" | "recordings" | crate::send::INBOX_DIR_NAME => Return::Moved,
        _ => Return::Copied,
    }
}

/// The program that the command line of a service starts.
pub fn program_of_service(command: &str) -> Option<&Path> {
    let command = command.trim_start().trim_start_matches('"');
    let end = command.to_ascii_lowercase().find(".exe")? + ".exe".len();
    Some(Path::new(&command[..end]))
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

    const BEFORE: [Before; 2] = [Before::OthersCouldAdd, Before::OthersCouldChange];

    #[test]
    fn an_entry_of_an_ordinary_account_is_never_used() {
        for (name, kind) in ENTRIES {
            for before in BEFORE {
                let entry = made_by(ALICE, kind);
                assert_eq!(
                    entry.distrust(Path::new(name), before, &administrators()),
                    belongs_to_alice(),
                    "{name} {before:?}"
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
                for before in BEFORE {
                    let entry = made_by(owner, kind);
                    assert_eq!(
                        entry.distrust(Path::new(name), before, &administrators()),
                        None,
                        "{name} of {owner} {before:?}"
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
                    entry.distrust(Path::new(name), Before::OthersCouldAdd, &administrators());
                assert_eq!(distrust, Some(why.clone()), "{name}");
            }
        }
    }

    #[rstest]
    #[case::state_where_others_could_only_add("state.json", Before::OthersCouldAdd, false)]
    // A directory at the top of a disk lets every account change what is in it,
    // so there this tells nothing.
    #[case::state_where_others_could_change("state.json", Before::OthersCouldChange, true)]
    #[case::a_program("bin/tunnetd.exe", Before::OthersCouldChange, false)]
    #[case::a_script("posture.d/check.ps1", Before::OthersCouldChange, false)]
    fn a_file_that_others_can_change(
        #[case] name: &str,
        #[case] before: Before,
        #[case] is_used: bool,
    ) {
        for (to, rights) in [
            (USERS, MODIFY),
            (AUTHENTICATED_USERS, 0x2),
            (ALICE, 0x4_0000),
        ] {
            let entry = made_by(ADMINISTRATORS, FILE).granting(to, rights);
            let distrust = entry.distrust(Path::new(name), before, &administrators());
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
                    Before::OthersCouldAdd,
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
        let access = state_dir_access();
        assert_eq!(distrust(closed(ALICE, access)), belongs_to_alice());
        assert_eq!(distrust(made_by(SYSTEM, Kind::Link)), Some(Distrust::Link));
    }

    #[test]
    fn the_access_list_of_the_state_directory_tells_what_others_could_do() {
        let before = |entry: Entry| entry.before(&administrators());

        assert_eq!(
            before(made_by(SYSTEM, Kind::Directory)),
            Before::OthersCouldAdd
        );
        let at_the_top_of_a_disk =
            made_by(ADMINISTRATORS, Kind::Directory).granting(AUTHENTICATED_USERS, MODIFY);
        assert_eq!(before(at_the_top_of_a_disk), Before::OthersCouldChange);
    }

    /// The registry has only what this wrote, but a later version may write more.
    #[test]
    fn progress_is_read_as_it_was_written() {
        let id = Uuid::from_u128(7);
        let mut all = vec![Progress::Complete];
        for before in BEFORE {
            all.push(Progress::MovingAside(id, before));
            all.push(Progress::BringingBack(id, before));
        }
        for progress in all {
            assert_eq!(progress.to_string().parse(), Ok(progress));
        }
        for text in ["", "complete 1", "moving", "moving 7 add", "other x add"] {
            assert_eq!(text.parse::<Progress>(), Err(()), "{text}");
        }
        let unknown = format!("moving {id} nothing");
        assert_eq!(unknown.parse::<Progress>(), Err(()));
    }

    #[test]
    fn only_data_comes_back_as_the_same_file() {
        let returning = |how| {
            let names = ENTRIES.iter().map(|(name, _)| *name);
            names
                .filter(|name| how_to_return(Path::new(name)) == how)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            returning(Return::Moved),
            ["blobs", "docs/6b8c5cfa/docs.redb", "recordings", "inbox"]
        );
        assert_eq!(
            returning(Return::MadeAgain),
            [
                "bin",
                "bin/tunnetd.exe",
                "bin/version.dll",
                "runtime",
                "runtime/wintun-0123456789abcdef.dll",
                "update",
                "update/staged/payload/tunnetd.exe",
                "update/tunnet-rollback-worker.exe",
                "ipc",
                "ipc/tunnetd.pipe",
                "uploads",
            ]
        );
        // What a later version or an administrator adds is not lost.
        for name in ["state.json", "posture.d/check.ps1", "something-new"] {
            assert_eq!(how_to_return(Path::new(name)), Return::Copied, "{name}");
        }
    }

    #[rstest]
    #[case(r"C:\ProgramData\tunnet\bin\tunnetd.exe --service")]
    #[case(r#""C:\ProgramData\tunnet\bin\tunnetd.exe" --service"#)]
    fn the_program_of_a_service_is_found_in_its_command(#[case] command: &str) {
        let program = program_of_service(command).unwrap();
        assert_eq!(
            program.to_str(),
            Some(r"C:\ProgramData\tunnet\bin\tunnetd.exe")
        );
        assert_eq!(program_of_service("tunnetd"), None);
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
        let mut lists = vec![state_dir_access()];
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
            sddl(&state_dir_access()),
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
            let entry = (PathBuf::from("tunnet.toml"), Distrust::Link);
            report(&Some(MadeAnew {
                origin: Origin::EarlierVersion,
                set_aside: "set-aside/1".into(),
                not_used: vec![entry; count],
            }))
        };
        assert_eq!(report(&None), [""; 0]);
        assert_eq!(planted(0).len(), 1);
        assert_eq!(planted(1)[1], "tunnet.toml is not used: it is a link");
        assert_eq!(planted(100).len(), 101);
        let many = planted(5000);
        assert_eq!(many.len(), 102);
        assert_eq!(many[101], "4900 more are not used for such reasons");
    }
}
