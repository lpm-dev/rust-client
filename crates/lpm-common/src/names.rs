//! File names as the filesystems that fold them compare them, and the names
//! Windows can't create.

use std::borrow::Cow;

/// Whether a filesystem that folds names can leave `character` out when it
/// compares them: Unicode's default-ignorable code points, which Linux's
/// casefolding drops, among them the zero-width and directional marks HFS+
/// drops, as git's `core.protectHFS` reads them. A name holding one can open
/// the file named without it.
pub fn is_ignored_in_names(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Whether the directory holding `path` leaves the characters
/// [`is_ignored_in_names`] names out of the names it compares: one on an
/// HFS+ volume, or a Linux casefold directory (`chattr +F`), which the
/// directories made in it inherit.
pub fn names_ignore_marks(path: &std::path::Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        path.ancestors()
            .find_map(volume_type)
            .is_some_and(|volume| volume == "hfs")
    }
    #[cfg(target_os = "linux")]
    {
        path.ancestors().find_map(casefolds).unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        false
    }
}

/// The type of the volume holding `path`, as `statfs` names it.
#[cfg(target_os = "macos")]
fn volume_type(path: &std::path::Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero `statfs` is a valid value for `statfs` to fill.
    let mut volume: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `volume` is writable storage of
    // the structure `statfs` expects.
    if unsafe { libc::statfs(path.as_ptr(), &mut volume) } != 0 {
        return None;
    }
    // SAFETY: `statfs` NUL-terminates `f_fstypename` within its length.
    let name = unsafe { std::ffi::CStr::from_ptr(volume.f_fstypename.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn open_dir_casefold_state(path: &std::path::Path, nofollow: bool) -> Option<Option<bool>> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;
    const EXT4_SUPER_MAGIC: u64 = 0xEF53;
    const F2FS_SUPER_MAGIC: u64 = 0xF2F5_2010;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;
    const BCACHEFS_SUPER_MAGIC: u64 = 0xCA45_1A4E;

    let mut open_flags = libc::O_DIRECTORY | libc::O_NONBLOCK;
    if nofollow {
        open_flags |= libc::O_NOFOLLOW;
    }
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(open_flags)
        .open(path)
        .ok()?;
    let mut flags: libc::c_int = 0;
    // SAFETY: `directory` is an open descriptor and `flags` is the writable
    // `int` `FS_IOC_GETFLAGS` fills.
    let read = unsafe { libc::ioctl(directory.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    if read != 0 {
        return Some(None);
    }
    if flags & FS_CASEFOLD_FL != 0 {
        return Some(Some(true));
    }
    // Only trust `FS_CASEFOLD_FL == 0` as proving case-sensitivity on
    // filesystems whose casefolding is strictly governed by that flag;
    // filesystems like XFS `-n version=ci`, ZFS, NTFS3, and CIFS/SMB3 can
    // support `FS_IOC_GETFLAGS` while folding case independently.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `directory` is a valid open descriptor and `stat` is writable.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), &mut stat) } == 0 {
        let magic = (stat.f_type as u64) & 0xFFFF_FFFF;
        if matches!(
            magic,
            EXT4_SUPER_MAGIC
                | F2FS_SUPER_MAGIC
                | TMPFS_MAGIC
                | BTRFS_SUPER_MAGIC
                | BCACHEFS_SUPER_MAGIC
        ) {
            return Some(Some(false));
        }
    }
    Some(None)
}

/// Whether the directory at `path` folds the names in it. `None` when
/// `path` isn't a non-symlink directory that opens or the filesystem cannot
/// be definitively classified via `FS_IOC_GETFLAGS`.
#[cfg(target_os = "linux")]
pub(crate) fn dir_casefolds(path: &std::path::Path) -> Option<bool> {
    open_dir_casefold_state(path, true).flatten()
}

#[cfg(target_os = "linux")]
fn casefolds(path: &std::path::Path) -> Option<bool> {
    // Ancestor walk for `names_ignore_marks`: a directory that opens on a
    // filesystem without `FS_CASEFOLD_FL` folds none.
    open_dir_casefold_state(path, false).map(|state| state.unwrap_or(false))
}

/// `name` as a filesystem that sets case aside compares it, `ſ` for `s` and
/// the Kelvin sign for `k` included, and without the characters
/// [`is_ignored_in_names`] names. An ASCII name comes back as it is, to
/// compare with `eq_ignore_ascii_case`.
pub fn fold_name(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        return Cow::Borrowed(name);
    }
    // Lowercasing first takes `ẞ` to `ß`, which uppercases to `SS`; a
    // second lowercase turns it back into the same letters `fold_name`
    // puts in for ASCII.
    let folded: String = name
        .chars()
        .filter(|character| !is_ignored_in_names(*character))
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    Cow::Owned(folded)
}

/// Whether a path component names a git directory as git reads one on every
/// platform (`core.protectNTFS`, `core.protectHFS`): each part of it a `\`
/// starts, as Windows starts a directory there, that is `.git`, or `git~1`,
/// its NTFS short name, in any case and without the characters
/// [`is_ignored_in_names`] names, followed by nothing but the dots and
/// spaces Win32 drops, up to its end or a `:`, where NTFS starts a stream
/// name.
pub fn is_git_dir_name(name: &str) -> bool {
    name.split('\\').any(|part| {
        let part = part.split(':').next().unwrap_or(part);
        let folded = fold_name(part);
        [".git", "git~1"].into_iter().any(|git| {
            folded
                .get(..git.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(git))
                && folded[git.len()..]
                    .bytes()
                    .all(|byte| byte == b'.' || byte == b' ')
        })
    })
}

/// Whether Windows reads `name`, one path component, as a device rather
/// than a file: `CON`, `PRN`, `AUX`, `NUL`, `CLOCK$`, `CONIN$`, `CONOUT$`,
/// or `COM` or `LPT` with a digit from 1 to 9 or a superscript 1 to 3, in
/// any case, with or without an extension, a `:` stream suffix, or spaces
/// and dots after it.
pub fn is_windows_device_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches([' ', '.']);
    let stem = trimmed
        .split(['.', ':'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || stem.eq_ignore_ascii_case("CLOCK$")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
    {
        return true;
    }
    if let Some(prefix) = stem.as_bytes().get(..3)
        && (prefix.eq_ignore_ascii_case(b"COM") || prefix.eq_ignore_ascii_case(b"LPT"))
    {
        return matches!(
            &stem[3..],
            "1" | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "\u{00B9}"
                | "\u{00B2}"
                | "\u{00B3}"
        );
    }
    false
}

/// Whether `name` holds a character Windows forbids in a file name: `:`,
/// `<`, `>`, `"`, `|`, `?`, `*`, or one below U+0020.
pub fn has_character_windows_forbids(name: &str) -> bool {
    name.chars()
        .any(|ch| matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*') || (ch as u32) < 0x20)
}

/// Whether a file or folder named `name`, a component other than `.` or
/// `..`, gets that name on every OS: not a Windows device name, no
/// character Windows forbids, and no trailing dot or space, which Windows
/// drops.
pub fn is_portable_file_name(name: &str) -> bool {
    !is_windows_device_name(name)
        && !has_character_windows_forbids(name)
        && !name.ends_with(['.', ' '])
}

/// `name` in Unicode's composed form (NFC), as git on macOS reads the names
/// a directory lists (`core.precomposeunicode`), and HFS+, and APFS for a
/// name made decomposed, list them decomposed.
pub fn composed(name: &str) -> Cow<'_, str> {
    use unicode_normalization::UnicodeNormalization as _;
    if name.is_ascii() || unicode_normalization::is_nfc(name) {
        return Cow::Borrowed(name);
    }
    Cow::Owned(name.nfc().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_folds_without_case_and_without_the_characters_a_filesystem_ignores() {
        for (name, as_read) in [
            ("inspector.d\u{200C}b", "inspector.db"),
            ("\u{FEFF}.LPM", ".lpm"),
            ("lpm-\u{17F}ources.json", "lpm-sources.json"),
            ("\u{212A}ey.pem", "key.pem"),
            // Linux casefolding drops every default-ignorable code point.
            (".l\u{200B}pm", ".lpm"),
            ("\u{AD}.lpm\u{FE0F}", ".lpm"),
            (".lpm\u{E0001}", ".lpm"),
        ] {
            assert!(fold_name(name).eq_ignore_ascii_case(as_read), "{name}");
        }
        assert_eq!(fold_name(".lpm"), ".lpm");
    }

    #[test]
    fn a_git_directory_is_named_as_git_reads_one() {
        for name in [
            ".git",
            ".GIT",
            ".git.",
            ".git ",
            ".git. .",
            "git~1",
            "GIT~1.",
            ".git:x",
            ".git::$INDEX_ALLOCATION",
            ".git\\hooks",
            // Git reads what follows each `\` as a name of its own.
            "x\\.git",
            ".github\\.git ",
            "a\\b\\GIT~1.",
            ".g\u{200C}it",
            "\u{FEFF}.Git.",
        ] {
            assert!(is_git_dir_name(name), "{name:?}");
        }
        for name in [
            ".github",
            ".gitignore",
            ".gitx",
            ".git.x",
            "git",
            ".git~1",
            "git~2",
            "x.git",
            "",
            "a\\b",
        ] {
            assert!(!is_git_dir_name(name), "{name:?}");
        }
    }

    #[test]
    fn windows_device_names_cover_ports_suffixes_and_case() {
        for reserved in [
            "CON",
            "con",
            "Con.txt",
            "prn ",
            "aux.",
            "NUL.js",
            "NUL .txt",
            "NUL:",
            "COM1:",
            "CON:x",
            "CLOCK$",
            "clock$.bin",
            "CONIN$",
            "conout$.js",
            "COM1",
            "com9.ts",
            "COM\u{00B9}",
            "com\u{00B2}.txt",
            "LPT1",
            "lpt5.json",
            "LPT\u{00B3}.json",
        ] {
            assert!(
                is_windows_device_name(reserved),
                "expected reserved: {reserved}"
            );
        }
        for allowed in [
            "COM0", "COM10", "LPT0", "LPT10", "CONSOL", "CLOCK", "CLOCK$1", "index.js", "nu",
        ] {
            assert!(
                !is_windows_device_name(allowed),
                "expected allowed: {allowed}"
            );
        }
    }

    #[test]
    fn characters_windows_forbids_cover_streams_wildcards_and_controls() {
        for invalid in [
            "a.js:stream",
            "sub::$INDEX_ALLOCATION",
            "a<b.js",
            "a>b.js",
            "a\"b.js",
            "a|b.js",
            "a?b.js",
            "a*b.js",
            "ctrl\x01name.js",
            "tab\tname.js",
        ] {
            assert!(
                has_character_windows_forbids(invalid),
                "expected invalid Windows filename: {invalid:?}"
            );
        }
        for allowed in [
            "index.js",
            "file-name_1.2.3.mjs",
            "caf\u{00e9}.ts",
            "CLOCK$",
        ] {
            assert!(
                !has_character_windows_forbids(allowed),
                "expected allowed Windows filename: {allowed:?}"
            );
        }
    }

    #[test]
    fn a_portable_file_name_is_one_every_os_creates_under_that_name() {
        for name in [
            "index.ts",
            "auxiliary.js",
            "con-fig.json",
            "COM10",
            ".env",
            "caf\u{00e9}.ts",
        ] {
            assert!(is_portable_file_name(name), "expected portable: {name:?}");
        }
        for name in [
            "aux.ts",
            "CON",
            "a:b.ts",
            "what?.md",
            "notes.",
            "notes ",
            "tab\tname.js",
        ] {
            assert!(
                !is_portable_file_name(name),
                "expected not portable: {name:?}"
            );
        }
    }

    #[test]
    fn a_name_is_composed_as_git_on_macos_reads_it() {
        assert_eq!(composed("cafe\u{301}"), "caf\u{E9}");
        assert!(matches!(composed("caf\u{E9}"), Cow::Borrowed(_)));
        assert!(matches!(composed("dist"), Cow::Borrowed(_)));
    }

    #[test]
    fn an_ordinary_directory_compares_names_with_every_character() {
        let directory = tempfile::tempdir().unwrap();
        if cfg!(target_os = "macos") && names_ignore_marks(directory.path()) {
            return;
        }
        assert!(!names_ignore_marks(&directory.path().join("missing/below")));
    }
}
