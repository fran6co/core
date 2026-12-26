//! Which file names a peer may choose.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameRules {
    Unix,
    Windows,
}

impl NameRules {
    pub(crate) const LOCAL: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnsafeName {
    #[error("it is empty")]
    Empty,
    #[error("it is absolute")]
    Absolute,
    #[error("it has an empty component")]
    EmptyComponent,
    #[error("it has a `.` or `..` component")]
    DotComponent,
    #[error("it contains a NUL")]
    Nul,
    #[error("it contains a backslash")]
    Backslash,
    #[error("it contains a colon")]
    Colon,
    #[error("it uses a reserved device name")]
    DeviceName,
    #[error("it has a component ending in a dot or a space")]
    TrailingDotOrSpace,
}

/// How much of a name a reason quotes. A peer can send one of any length.
const MAX_QUOTED_CHARS: usize = 100;

/// The start of `name`, for a reason or a log.
pub(crate) fn shortened(name: &str) -> String {
    match name.char_indices().nth(MAX_QUOTED_CHARS) {
        Some((end, _)) => format!("{}…", &name[..end]),
        None => name.into(),
    }
}

/// Checks a `/`-separated name received from a peer, relative to the directory
/// it will be created in.
pub(crate) fn check_received_name(name: &str, rules: NameRules) -> Result<(), UnsafeName> {
    if name.is_empty() {
        return Err(UnsafeName::Empty);
    }
    if name.starts_with('/') {
        return Err(UnsafeName::Absolute);
    }
    if name.contains('\0') {
        return Err(UnsafeName::Nul);
    }
    for component in name.split('/') {
        match component {
            "" => return Err(UnsafeName::EmptyComponent),
            "." | ".." => return Err(UnsafeName::DotComponent),
            _ => {}
        }
        if rules == NameRules::Windows {
            check_windows_component(component)?;
        }
    }
    Ok(())
}

fn check_windows_component(component: &str) -> Result<(), UnsafeName> {
    if component.contains('\\') {
        return Err(UnsafeName::Backslash);
    }
    if component.contains(':') {
        return Err(UnsafeName::Colon);
    }
    if component.ends_with(['.', ' ']) {
        return Err(UnsafeName::TrailingDotOrSpace);
    }
    if is_windows_device(component) {
        return Err(UnsafeName::DeviceName);
    }
    Ok(())
}

/// Windows opens the device whatever the case, and even when an extension
/// follows the name.
fn is_windows_device(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let stem = stem.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let port = stem.strip_prefix("COM").or(stem.strip_prefix("LPT"));
    let mut port = port.unwrap_or_default().chars();
    matches!(
        (port.next(), port.next()),
        (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::ordinary("été.jpg".into(), "été.jpg".into())]
    #[case::just_short_enough("é".repeat(100), "é".repeat(100))]
    #[case::one_too_many("é".repeat(101), format!("{}…", "é".repeat(100)))]
    #[case::uneven(format!("x{}", "🗻".repeat(500)), format!("x{}…", "🗻".repeat(99)))]
    fn a_long_name_is_cut_between_two_characters(#[case] name: String, #[case] quoted: String) {
        assert_eq!(shortened(&name), quoted);
    }

    #[rstest]
    #[case::plain("photo.jpg", true, true)]
    #[case::nested("2024/été/ünï 日本.jpg", true, true)]
    #[case::hidden(".config/...x", true, true)]
    #[case::three_dots("a/...", true, false)]
    #[case::inner_spaces("a b/ c", true, true)]
    #[case::empty("", false, false)]
    #[case::absolute("/etc/cron.d/x", false, false)]
    #[case::root("/", false, false)]
    #[case::parent("..", false, false)]
    #[case::leading_parent("../../x", false, false)]
    #[case::inner_parent("a/../../x", false, false)]
    #[case::trailing_parent("a/..", false, false)]
    #[case::current(".", false, false)]
    #[case::inner_current("a/./b", false, false)]
    #[case::empty_component("a//b", false, false)]
    #[case::trailing_slash("a/", false, false)]
    #[case::nul("a\0b", false, false)]
    #[case::nested_nul("a/b\0", false, false)]
    #[case::backslash(r"a\b", true, false)]
    #[case::backslash_parent(r"..\..\x", true, false)]
    #[case::unc(r"\\server\share\x", true, false)]
    #[case::drive_absolute("C:/x", true, false)]
    #[case::drive_relative("C:x", true, false)]
    #[case::alternate_stream("photo.jpg:hidden", true, false)]
    #[case::device("NUL", true, false)]
    #[case::device_any_case("a/con", true, false)]
    #[case::device_directory("aux/x", true, false)]
    #[case::device_extension("com1.txt", true, false)]
    #[case::device_two_extensions("LPT9.tar.gz", true, false)]
    #[case::device_space_extension("nul .txt", true, false)]
    #[case::device_superscript("COM\u{b9}", true, false)]
    #[case::device_console("CONIN$", true, false)]
    #[case::not_a_device("console/com10/lpt/nulls.txt", true, true)]
    #[case::trailing_dot("a.", true, false)]
    #[case::trailing_dot_directory("a./b", true, false)]
    #[case::trailing_space("a ", true, false)]
    #[case::trailing_space_directory("a /b", true, false)]
    #[case::parent_and_space(".. /x", true, false)]
    fn names_a_peer_may_choose(#[case] name: &str, #[case] unix: bool, #[case] windows: bool) {
        let accepted = |rules| check_received_name(name, rules).is_ok();
        assert_eq!(accepted(NameRules::Unix), unix, "{name:?} on Unix");
        assert_eq!(accepted(NameRules::Windows), windows, "{name:?} on Windows");
    }
}
