//! The CPU architecture and C library a native executable was built for, read
//! from its header without running it.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::UNIX_EPOCH;

/// The furthest into a file that a header field is read from.
const MAX_HEADER_OFFSET: u64 = 64 * 1024;
const MAX_INTERPRETER_BYTES: u64 = 256;
const MAX_FAT_ARCH_ENTRIES: usize = 32;
const PT_INTERP: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BinaryTarget {
    pub arch: &'static str,
    /// `glibc` or `musl` for a dynamically linked ELF executable.
    pub libc: Option<&'static str>,
}

/// The target of the native executable at `path`. `None` for a file that
/// isn't a recognized executable header, or a universal Mach-O binary whose
/// slices cannot be disambiguated for this host.
pub(crate) fn binary_target(path: &Path) -> Option<BinaryTarget> {
    let mut file = File::open(path).ok()?;
    let mut header = [0_u8; 64];
    let read = read_up_to(&mut file, &mut header)?;
    let header = &header[..read];
    match header.get(..4)? {
        [0x7f, b'E', b'L', b'F'] => elf_target(&mut file, header),
        [0xcf, 0xfa, 0xed, 0xfe] | [0xce, 0xfa, 0xed, 0xfe] => Some(BinaryTarget {
            arch: mach_o_arch(u32::from_le_bytes(header.get(4..8)?.try_into().ok()?))?,
            libc: None,
        }),
        [0xfe, 0xed, 0xfa, 0xcf] | [0xfe, 0xed, 0xfa, 0xce] => Some(BinaryTarget {
            arch: mach_o_arch(u32::from_be_bytes(header.get(4..8)?.try_into().ok()?))?,
            libc: None,
        }),
        [0xca, 0xfe, 0xba, 0xbe] => mach_o_fat_target(&mut file, header, false, false),
        [0xbe, 0xba, 0xfe, 0xca] => mach_o_fat_target(&mut file, header, false, true),
        [0xca, 0xfe, 0xba, 0xbf] => mach_o_fat_target(&mut file, header, true, false),
        [0xbf, 0xba, 0xfe, 0xca] => mach_o_fat_target(&mut file, header, true, true),
        [b'M', b'Z', _, _] => pe_target(&mut file, header),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BinaryHeaderCacheKey {
    path: PathBuf,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nanos: i64,
}

impl BinaryHeaderCacheKey {
    fn for_path(canonical: &Path) -> Option<Self> {
        let meta = canonical.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .unwrap_or_default();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                path: canonical.to_path_buf(),
                len: meta.len(),
                mtime_secs: mtime.as_secs(),
                mtime_nanos: mtime.subsec_nanos(),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_secs: meta.ctime(),
                ctime_nanos: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                path: canonical.to_path_buf(),
                len: meta.len(),
                mtime_secs: mtime.as_secs(),
                mtime_nanos: mtime.subsec_nanos(),
            })
        }
    }
}

static BINARY_TARGET_CACHE: OnceLock<Mutex<HashMap<BinaryHeaderCacheKey, Option<BinaryTarget>>>> =
    OnceLock::new();
static BINARY_TARGET_CACHE_GENERATION: AtomicU64 = AtomicU64::new(0);

fn binary_target_cache() -> &'static Mutex<HashMap<BinaryHeaderCacheKey, Option<BinaryTarget>>> {
    BINARY_TARGET_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn clear_binary_target_cache() {
    let mut guard = binary_target_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    BINARY_TARGET_CACHE_GENERATION.fetch_add(1, Ordering::AcqRel);
    guard.clear();
}

/// Cached variant of [`binary_target`] keyed by canonical path and file identity
/// metadata so repeated checks avoid re-opening and re-parsing the binary header.
pub(crate) fn binary_target_cached(canonical: &Path) -> Option<BinaryTarget> {
    let Some(key) = BinaryHeaderCacheKey::for_path(canonical) else {
        return binary_target(canonical);
    };
    let cache = binary_target_cache();
    let start_gen = {
        let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hit) = guard.get(&key).copied() {
            return hit;
        }
        BINARY_TARGET_CACHE_GENERATION.load(Ordering::Acquire)
    };
    let parsed = binary_target(canonical);
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if BINARY_TARGET_CACHE_GENERATION.load(Ordering::Acquire) == start_gen {
        if guard.len() >= 128 {
            guard.clear();
        }
        guard.insert(key, parsed);
    }
    parsed
}

/// The host's C library: the one its shell is linked against. A loader that is
/// merely installed, as `musl-tools` installs one on a glibc system, doesn't
/// count.
pub(crate) fn host_libc() -> Option<&'static str> {
    static HOST_LIBC: OnceLock<Option<&'static str>> = OnceLock::new();
    *HOST_LIBC.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return None;
        }
        binary_target(Path::new("/bin/sh"))
            .and_then(|target| target.libc)
            .or_else(lpm_common::platform::detect_libc)
    })
}

fn read_up_to(file: &mut File, buffer: &mut [u8]) -> Option<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]).ok()? {
            0 => break,
            read => filled += read,
        }
    }
    Some(filled)
}

fn read_at(file: &mut File, offset: u64, buffer: &mut [u8]) -> Option<()> {
    if offset > MAX_HEADER_OFFSET {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(buffer).ok()
}

/// Reads integers in one byte order.
#[derive(Clone, Copy)]
struct Endian {
    little: bool,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> Option<u16> {
        let bytes = bytes.get(..2)?.try_into().ok()?;
        Some(if self.little {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    }

    fn u32(self, bytes: &[u8]) -> Option<u32> {
        let bytes = bytes.get(..4)?.try_into().ok()?;
        Some(if self.little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    }

    fn u64(self, bytes: &[u8]) -> Option<u64> {
        let bytes = bytes.get(..8)?.try_into().ok()?;
        Some(if self.little {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    }
}

fn elf_target(file: &mut File, header: &[u8]) -> Option<BinaryTarget> {
    let wide = match header.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let endian = Endian {
        little: *header.get(5)? == 1,
    };
    let arch = match endian.u16(header.get(18..)?)? {
        0x03 => "x86",
        0x3e => "x86_64",
        0x28 => "arm",
        0xb7 => "aarch64",
        0xf3 => "riscv64",
        0x15 => "powerpc64",
        0x16 => "s390x",
        0x102 => "loongarch64",
        _ => return None,
    };
    Some(BinaryTarget {
        arch,
        libc: elf_interpreter(file, header, wide, endian).and_then(|interpreter| {
            if interpreter.contains("musl") {
                Some("musl")
            } else if interpreter.contains("ld-linux") || interpreter.contains("ld64.so") {
                Some("glibc")
            } else {
                None
            }
        }),
    })
}

/// The dynamic loader an ELF executable names, from its `PT_INTERP` segment.
fn elf_interpreter(file: &mut File, header: &[u8], wide: bool, endian: Endian) -> Option<String> {
    let (table, entry_size, entries) = if wide {
        (
            endian.u64(header.get(0x20..)?)?,
            endian.u16(header.get(0x36..)?)?,
            endian.u16(header.get(0x38..)?)?,
        )
    } else {
        (
            u64::from(endian.u32(header.get(0x1c..)?)?),
            endian.u16(header.get(0x2a..)?)?,
            endian.u16(header.get(0x2c..)?)?,
        )
    };
    let mut entry = [0_u8; 0x38];
    let entry = entry.get_mut(..usize::from(entry_size))?;
    for index in 0..u64::from(entries) {
        read_at(file, table + index * u64::from(entry_size), entry)?;
        if endian.u32(entry)? != PT_INTERP {
            continue;
        }
        let (offset, size) = if wide {
            (
                endian.u64(entry.get(0x08..)?)?,
                endian.u64(entry.get(0x20..)?)?,
            )
        } else {
            (
                u64::from(endian.u32(entry.get(0x04..)?)?),
                u64::from(endian.u32(entry.get(0x10..)?)?),
            )
        };
        let mut interpreter = vec![0_u8; usize::try_from(size.min(MAX_INTERPRETER_BYTES)).ok()?];
        read_at(file, offset, &mut interpreter)?;
        let end = interpreter
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(interpreter.len());
        return String::from_utf8(interpreter[..end].to_vec()).ok();
    }
    None
}

fn mach_o_arch(cpu_type: u32) -> Option<&'static str> {
    match cpu_type {
        0x0100_0007 => Some("x86_64"),
        0x0100_000c => Some("aarch64"),
        0x07 => Some("x86"),
        0x0c => Some("arm"),
        _ => None,
    }
}

fn mach_o_fat_target(
    file: &mut File,
    header: &[u8],
    wide: bool,
    little: bool,
) -> Option<BinaryTarget> {
    let endian = Endian { little };
    let count = usize::try_from(endian.u32(header.get(4..8)?)?).ok()?;
    if count == 0 || count > MAX_FAT_ARCH_ENTRIES {
        return None;
    }
    let entry_size: u64 = if wide { 32 } else { 20 };
    let mut slices = Vec::with_capacity(count);
    let mut entry = [0_u8; 32];
    let entry_slice = &mut entry[..entry_size as usize];
    for index in 0..count {
        let offset = 8_u64 + (index as u64) * entry_size;
        read_at(file, offset, entry_slice)?;
        if let Some(arch) = mach_o_arch(endian.u32(entry_slice)?)
            && !slices.contains(&arch)
        {
            slices.push(arch);
        }
    }
    let arch = mach_o_fat_arch_for_host(
        &slices,
        std::env::consts::ARCH,
        lpm_common::platform::translated_by_rosetta(),
    )?;
    Some(BinaryTarget { arch, libc: None })
}

fn mach_o_fat_arch_for_host(
    slices: &[&'static str],
    host_arch: &str,
    translated_by_rosetta: bool,
) -> Option<&'static str> {
    match slices {
        [] => None,
        [only] => Some(*only),
        many => {
            if translated_by_rosetta && many.contains(&"x86_64") {
                Some("x86_64")
            } else if let Some(exact) = many.iter().copied().find(|arch| *arch == host_arch) {
                Some(exact)
            } else if host_arch == "aarch64" && many.contains(&"x86_64") {
                Some("x86_64")
            } else {
                None
            }
        }
    }
}

fn pe_target(file: &mut File, header: &[u8]) -> Option<BinaryTarget> {
    let signature_offset = u64::from(u32::from_le_bytes(header.get(0x3c..0x40)?.try_into().ok()?));
    let mut signature = [0_u8; 6];
    read_at(file, signature_offset, &mut signature)?;
    if signature[..4] != *b"PE\0\0" {
        return None;
    }
    let arch = match u16::from_le_bytes([signature[4], signature[5]]) {
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        0x014c => "x86",
        _ => return None,
    };
    Some(BinaryTarget { arch, libc: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// A 64-bit little-endian ELF header for `machine`, with one `PT_INTERP`
    /// segment naming `interpreter`.
    fn elf64(machine: u16, interpreter: &str) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x40 + 0x38];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&0x40_u64.to_le_bytes());
        bytes[0x36..0x38].copy_from_slice(&0x38_u16.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&1_u16.to_le_bytes());
        let segment = 0x40;
        let offset = bytes.len() as u64;
        bytes[segment..segment + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
        bytes[segment + 8..segment + 16].copy_from_slice(&offset.to_le_bytes());
        let size = interpreter.len() as u64 + 1;
        bytes[segment + 0x20..segment + 0x28].copy_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(interpreter.as_bytes());
        bytes.push(0);
        bytes
    }

    #[test]
    fn elf_names_its_architecture_and_c_library_from_its_loader() {
        let dir = tempfile::tempdir().unwrap();
        let glibc = write(
            dir.path(),
            "glibc",
            &elf64(0x3e, "/lib64/ld-linux-x86-64.so.2"),
        );
        let musl = write(
            dir.path(),
            "musl",
            &elf64(0xb7, "/lib/ld-musl-aarch64.so.1"),
        );
        assert_eq!(
            binary_target(&glibc),
            Some(BinaryTarget {
                arch: "x86_64",
                libc: Some("glibc")
            })
        );
        assert_eq!(
            binary_target(&musl),
            Some(BinaryTarget {
                arch: "aarch64",
                libc: Some("musl")
            })
        );
    }

    #[test]
    fn a_static_elf_has_no_c_library() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = elf64(0x3e, "");
        bytes[0x38..0x3a].copy_from_slice(&0_u16.to_le_bytes());
        let path = write(dir.path(), "static", &bytes);
        assert_eq!(
            binary_target(&path),
            Some(BinaryTarget {
                arch: "x86_64",
                libc: None
            })
        );
    }

    #[test]
    fn mach_o_names_its_architecture_and_empty_fat_header_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let mut arm = vec![0_u8; 32];
        arm[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        arm[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
        let mut intel = arm.clone();
        intel[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
        let mut universal = vec![0_u8; 32];
        universal[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        assert_eq!(
            binary_target(&write(dir.path(), "arm", &arm)).map(|target| target.arch),
            Some("aarch64")
        );
        assert_eq!(
            binary_target(&write(dir.path(), "intel", &intel)).map(|target| target.arch),
            Some("x86_64")
        );
        assert_eq!(binary_target(&write(dir.path(), "fat", &universal)), None);
    }

    #[test]
    fn fat_mach_o_resolves_single_slice_and_universal_slices() {
        let dir = tempfile::tempdir().unwrap();
        // Big-endian fat_header (0xcafebabe) + 1 fat_arch entry (20 bytes) for x86_64.
        let mut single_intel = Vec::new();
        single_intel.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        single_intel.extend_from_slice(&1_u32.to_be_bytes());
        single_intel.extend_from_slice(&0x0100_0007_u32.to_be_bytes());
        single_intel.extend_from_slice(&[0_u8; 16]);
        assert_eq!(
            binary_target(&write(dir.path(), "fat-intel", &single_intel)).map(|t| t.arch),
            Some("x86_64")
        );

        // Big-endian fat_header with both arm64 and x86_64 slices.
        let mut dual = Vec::new();
        dual.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        dual.extend_from_slice(&2_u32.to_be_bytes());
        dual.extend_from_slice(&0x0100_000c_u32.to_be_bytes());
        dual.extend_from_slice(&[0_u8; 16]);
        dual.extend_from_slice(&0x0100_0007_u32.to_be_bytes());
        dual.extend_from_slice(&[0_u8; 16]);
        let resolved = binary_target(&write(dir.path(), "fat-dual", &dual)).map(|t| t.arch);
        if cfg!(target_os = "macos") {
            let expected = if lpm_common::platform::translated_by_rosetta() {
                "x86_64"
            } else {
                std::env::consts::ARCH
            };
            assert_eq!(resolved, Some(expected));
        } else if matches!(std::env::consts::ARCH, "aarch64" | "x86_64") {
            assert_eq!(resolved, Some(std::env::consts::ARCH));
        }
    }

    #[test]
    fn pe_names_its_architecture() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![0_u8; 0x86];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0xaa64_u16.to_le_bytes());
        assert_eq!(
            binary_target(&write(dir.path(), "node.exe", &bytes)),
            Some(BinaryTarget {
                arch: "aarch64",
                libc: None
            })
        );
    }

    #[test]
    fn truncated_or_foreign_files_have_no_target() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(binary_target(&write(dir.path(), "empty", b"")), None);
        assert_eq!(
            binary_target(&write(dir.path(), "script", b"#!/bin/sh\n")),
            None
        );
        assert_eq!(
            binary_target(&write(dir.path(), "elf", b"\x7fELF\x02\x01")),
            None
        );
    }

    #[test]
    fn the_running_test_binary_matches_its_own_build_target() {
        let target = binary_target(&std::env::current_exe().unwrap());
        if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            assert_eq!(
                target.map(|target| target.arch),
                Some(std::env::consts::ARCH)
            );
        }
    }

    #[test]
    fn clear_binary_target_cache_evicts_entries_even_when_file_identity_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        bytes[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
        let path = write(dir.path(), "node", &bytes).canonicalize().unwrap();
        let key = BinaryHeaderCacheKey::for_path(&path).unwrap();

        let fake = Some(BinaryTarget {
            arch: "x86_64",
            libc: None,
        });
        binary_target_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, fake);
        assert_eq!(binary_target_cached(&path), fake);

        clear_binary_target_cache();
        assert_eq!(
            binary_target_cached(&path),
            Some(BinaryTarget {
                arch: "aarch64",
                libc: None,
            })
        );
    }
}
