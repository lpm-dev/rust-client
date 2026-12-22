/// Whether `program`, the name a process was started under, asks for `lpx`,
/// which runs a package instead of an LPM command. Windows and macOS start a
/// program under the name as it was typed, so its case doesn't matter.
pub fn is_lpx_program(program: Option<&std::ffi::OsStr>) -> bool {
    program
        .and_then(|value| std::path::Path::new(value).file_stem())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("lpx"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lpx_is_recognized_by_name_whatever_its_path_extension_or_case() {
        for program in ["lpx", "/usr/local/bin/lpx", "lpx.exe", "LPX", "LPX.EXE"] {
            assert!(is_lpx_program(Some(program.as_ref())), "{program}");
        }
        for program in ["lpm", "/opt/lpx/lpm", "lpx-tool", ""] {
            assert!(!is_lpx_program(Some(program.as_ref())), "{program}");
        }
        assert!(!is_lpx_program(None));
    }
}
