use super::*;

#[test]
fn under_windows_rules_a_privileged_daemon_accepts_only_the_default_inbox() {
    let dir = tempfile::tempdir().unwrap();
    let inside_the_default = dir.path().join("default/files");
    let policy = InboxPolicy {
        rights: ProcessRights::Privileged,
        rules: InboxRules::Windows,
        default: dir.path().join("default"),
        #[cfg(unix)]
        look: look_as_root,
    };

    for other in [inside_the_default, dir.path().join("other")] {
        let refused = policy.choose(other.clone()).unwrap_err();
        assert!(matches!(refused, InboxError::NotTheDefault(_)), "{refused}");
        policy.prepare(Some(&other)).unwrap_err();
        assert!(!other.exists());
    }
    #[cfg(unix)]
    assert_eq!(policy.choose(policy.default.clone()).unwrap(), None);
}

#[test]
fn an_ordinary_daemon_is_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_dir(dir.path().join("state"));
    let policy = InboxPolicy::new(ProcessRights::Ordinary, &paths);
    let inbox = dir.path().join("area/../inbox");

    let chosen = policy.choose(inbox.clone()).unwrap();

    assert_eq!(chosen, Some(inbox));
    assert!(dir.path().join("inbox").is_dir());
    assert!(!policy.default_inbox().starts_with(dir.path()));
}
