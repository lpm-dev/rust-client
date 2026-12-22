/// Whether `program`, the name a process was started under, asks for `lpx`,
/// which runs a package instead of an LPM command.
pub fn is_lpx_program(program: Option<&std::ffi::OsStr>) -> bool {
    program
        .and_then(|value| std::path::Path::new(value).file_stem())
        .is_some_and(|stem| stem == std::ffi::OsStr::new("lpx"))
}
