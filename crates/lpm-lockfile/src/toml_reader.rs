use std::borrow::Cow;
use std::collections::BTreeMap;
use std::num::NonZeroU64;

use crate::error::LockfileError;
use crate::model::{
    CatalogSnapshotEntry, CatalogSnapshots, ImporterSnapshot, LockedPackage, LockedProvenance,
    LockedRegistrySignature, LockedRootResolution, Lockfile, LockfileMetadata, LockfilePatch,
    LockfilePatchApplied, LockfilePatches, LockfileRuntime, RootResolutions,
};

pub(crate) fn deserialize_lockfile_from_toml(input: &str) -> Result<Lockfile, LockfileError> {
    if let Some(lockfile) = try_parse_lockfile_fast(input) {
        return Ok(lockfile);
    }
    toml::from_str(input).map_err(|error| LockfileError::Deserialize(error.message().to_string()))
}

struct Cursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    #[inline]
    fn skip_ws_inline(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_comment_body(&mut self) -> Option<()> {
        debug_assert_eq!(self.peek(), Some(b'#'));
        self.pos += 1;
        while let Some(b) = self.peek() {
            match b {
                b'\n' => return Some(()),
                b'\r' => {
                    if self.peek_at(1) == Some(b'\n') {
                        return Some(());
                    }
                    return None;
                }
                0x00..=0x08 | 0x0b..=0x0c | 0x0e..=0x1f | 0x7f => return None,
                _ => self.pos += 1,
            }
        }
        Some(())
    }

    fn skip_ws_and_comments(&mut self) -> Option<()> {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\n' => self.pos += 1,
                b'\r' => {
                    if self.peek_at(1) != Some(b'\n') {
                        return None;
                    }
                    self.pos += 2;
                }
                b'#' => {
                    self.skip_comment_body()?;
                }
                _ => break,
            }
        }
        Some(())
    }

    #[inline]
    fn skip_to_eol(&mut self) -> Option<()> {
        self.skip_ws_inline();
        match self.peek() {
            None => Some(()),
            Some(b'\n') => {
                self.pos += 1;
                Some(())
            }
            Some(b'\r') => {
                if self.peek_at(1) != Some(b'\n') {
                    return None;
                }
                self.pos += 2;
                Some(())
            }
            Some(b'#') => {
                self.skip_comment_body()?;
                match self.peek() {
                    None => Some(()),
                    Some(b'\n') => {
                        self.pos += 1;
                        Some(())
                    }
                    Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                        self.pos += 2;
                        Some(())
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn parse_basic_string(&mut self) -> Option<Cow<'a, str>> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        if self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let bytes = self.bytes;
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if b == b'"' {
                let s = &self.src[start..self.pos];
                self.pos += 1;
                return Some(Cow::Borrowed(s));
            }
            if b == b'\\' {
                return self.parse_basic_string_escaped(start);
            }
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    #[cold]
    fn parse_basic_string_escaped(&mut self, start: usize) -> Option<Cow<'a, str>> {
        let mut out = String::with_capacity((self.pos - start) + 16);
        let mut chunk_start = start;
        let bytes = self.bytes;
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if b == b'"' {
                out.push_str(&self.src[chunk_start..self.pos]);
                self.pos += 1;
                return Some(Cow::Owned(out));
            }
            if b == b'\\' {
                out.push_str(&self.src[chunk_start..self.pos]);
                self.pos += 1;
                let esc = *bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'b' => out.push('\u{0008}'),
                    b't' => out.push('\t'),
                    b'n' => out.push('\n'),
                    b'f' => out.push('\u{000c}'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'u' => {
                        let ch = self.parse_unicode_escape(4)?;
                        out.push(ch);
                    }
                    b'U' => {
                        let ch = self.parse_unicode_escape(8)?;
                        out.push(ch);
                    }
                    _ => return None,
                }
                chunk_start = self.pos;
                continue;
            }
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Option<char> {
        let slice = self.bytes.get(self.pos..self.pos + digits)?;
        let mut code: u32 = 0;
        for &b in slice {
            let val = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return None,
            };
            code = (code << 4) | val;
        }
        self.pos += digits;
        char::from_u32(code)
    }

    fn parse_literal_string(&mut self) -> Option<Cow<'a, str>> {
        debug_assert_eq!(self.peek(), Some(b'\''));
        if self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let bytes = self.bytes;
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if b == b'\'' {
                let s = &self.src[start..self.pos];
                self.pos += 1;
                return Some(Cow::Borrowed(s));
            }
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    #[inline]
    fn parse_string(&mut self) -> Option<Cow<'a, str>> {
        match self.peek()? {
            b'"' => self.parse_basic_string(),
            b'\'' => self.parse_literal_string(),
            _ => None,
        }
    }

    #[inline]
    fn parse_key(&mut self) -> Option<Cow<'a, str>> {
        match self.peek()? {
            b'"' => self.parse_basic_string(),
            b'\'' => self.parse_literal_string(),
            b if is_bare_key_byte(b) => {
                let start = self.pos;
                self.pos += 1;
                while let Some(c) = self.peek() {
                    if is_bare_key_byte(c) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Some(Cow::Borrowed(&self.src[start..self.pos]))
            }
            _ => None,
        }
    }

    fn parse_header(&mut self, segments: &mut Vec<Cow<'a, str>>) -> Option<bool> {
        debug_assert_eq!(self.peek(), Some(b'['));
        segments.clear();
        self.pos += 1;
        let is_array = if self.peek() == Some(b'[') {
            self.pos += 1;
            true
        } else {
            false
        };
        self.skip_ws_inline();
        loop {
            let seg = self.parse_key()?;
            segments.push(seg);
            self.skip_ws_inline();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                self.skip_ws_inline();
                continue;
            }
            break;
        }
        if is_array {
            if self.peek() != Some(b']') || self.peek_at(1) != Some(b']') {
                return None;
            }
            self.pos += 2;
        } else {
            if self.peek() != Some(b']') {
                return None;
            }
            self.pos += 1;
        }
        self.skip_to_eol()?;
        Some(is_array)
    }

    #[inline]
    fn parse_kv_key(&mut self) -> Option<Cow<'a, str>> {
        let key = self.parse_key()?;
        self.skip_ws_inline();
        if self.peek() != Some(b'=') {
            return None;
        }
        self.pos += 1;
        self.skip_ws_inline();
        Some(key)
    }

    #[inline]
    fn parse_string_value(&mut self) -> Option<Cow<'a, str>> {
        let val = self.parse_string()?;
        self.skip_to_eol()?;
        Some(val)
    }

    #[inline]
    fn parse_bool_value(&mut self) -> Option<bool> {
        let val = if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            true
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            false
        } else {
            return None;
        };
        self.skip_to_eol()?;
        Some(val)
    }

    fn parse_u64_value(&mut self) -> Option<u64> {
        let start = self.pos;
        let first = self.peek()?;
        if !first.is_ascii_digit() {
            return None;
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let digits = &self.src[start..self.pos];
        if digits.len() > 1 && first == b'0' {
            return None;
        }
        let val = digits.parse::<u64>().ok()?;
        self.skip_to_eol()?;
        Some(val)
    }

    fn parse_i64_value(&mut self) -> Option<i64> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let first_digit_pos = self.pos;
        let first = self.peek()?;
        if !first.is_ascii_digit() {
            return None;
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos - first_digit_pos > 1 && first == b'0' {
            return None;
        }
        let _ = neg;
        let val = self.src[start..self.pos].parse::<i64>().ok()?;
        self.skip_to_eol()?;
        Some(val)
    }

    fn parse_str_array_value(&mut self) -> Option<Vec<String>> {
        if self.peek() != Some(b'[') {
            return None;
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            let item = self.parse_string()?;
            out.push(item.into_owned());
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.skip_to_eol()?;
        Some(out)
    }

    fn parse_empty_array_value(&mut self) -> Option<()> {
        if self.peek() != Some(b'[') {
            return None;
        }
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.peek() != Some(b']') {
            return None;
        }
        self.pos += 1;
        self.skip_to_eol()?;
        Some(())
    }

    fn parse_alias_dependencies_value(&mut self) -> Option<Vec<[String; 2]>> {
        if self.peek() != Some(b'[') {
            return None;
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            if self.peek() != Some(b'[') {
                return None;
            }
            self.pos += 1;
            self.skip_ws_and_comments()?;
            let first = self.parse_string()?.into_owned();
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b',') {
                return None;
            }
            self.pos += 1;
            self.skip_ws_and_comments()?;
            let second = self.parse_string()?.into_owned();
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                self.skip_ws_and_comments()?;
            }
            if self.peek() != Some(b']') {
                return None;
            }
            self.pos += 1;
            out.push([first, second]);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.skip_to_eol()?;
        Some(out)
    }
}

#[inline]
fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
fn mark_bit(mask: &mut u32, bit: u32) -> Option<()> {
    if (*mask & bit) != 0 {
        return None;
    }
    *mask |= bit;
    Some(())
}

// Bitmasks for duplicate & required-field validation.
const ROOT_PACKAGES_EMPTY: u32 = 1 << 0;
const ROOT_AMBIENT_PEER_INSTALLS: u32 = 1 << 1;
const ROOT_METADATA_TABLE: u32 = 1 << 2;
const ROOT_ALIASES_TABLE: u32 = 1 << 3;
const ROOT_REMOVED_PEERS_TABLE: u32 = 1 << 4;

const META_VERSION: u32 = 1 << 0;
const META_RESOLVED_WITH: u32 = 1 << 1;
const META_AUTO_ISOLATED: u32 = 1 << 2;
const META_SCOPED_PEERS: u32 = 1 << 3;

const PKG_INSTANCE_ID: u32 = 1 << 0;
const PKG_NAME: u32 = 1 << 1;
const PKG_VERSION: u32 = 1 << 2;
const PKG_SOURCE: u32 = 1 << 3;
const PKG_INTEGRITY: u32 = 1 << 4;
const PKG_UNPACKED_SIZE: u32 = 1 << 5;
const PKG_MANIFEST_FINGERPRINT: u32 = 1 << 6;
const PKG_PUBLISHED_AT: u32 = 1 << 7;
const PKG_OS: u32 = 1 << 8;
const PKG_CPU: u32 = 1 << 9;
const PKG_LIBC: u32 = 1 << 10;
const PKG_NODE_ENGINE: u32 = 1 << 11;
const PKG_OPTIONAL: u32 = 1 << 12;
const PKG_DEPENDENCIES: u32 = 1 << 13;
const PKG_ALIAS_DEPENDENCIES: u32 = 1 << 14;
const PKG_PEERS: u32 = 1 << 15;
const PKG_TARBALL: u32 = 1 << 16;
const PKG_SUB_DEP_TARGETS: u32 = 1 << 17;
const PKG_SUB_PEER_TARGETS: u32 = 1 << 18;
const PKG_OPTIONAL_DEPENDENCIES: u32 = 1 << 19;
const PKG_REQUIRED: u32 = PKG_NAME | PKG_VERSION;

const SIG_KEYID: u32 = 1 << 0;
const SIG_SIG: u32 = 1 << 1;

const PEER_LOCAL_NAME: u32 = 1 << 0;
const PEER_TARGET_NAME: u32 = 1 << 1;
const PEER_TARGET_VERSION: u32 = 1 << 2;
const PEER_TARGET_WRAPPER_ID: u32 = 1 << 3;
const PEER_OPTIONAL: u32 = 1 << 4;
const PEER_REQUIRED: u32 = PEER_LOCAL_NAME | PEER_TARGET_NAME | PEER_TARGET_VERSION;

const ROOT_RES_INSTANCE_ID: u32 = 1 << 0;
const ROOT_RES_PACKAGE: u32 = 1 << 1;
const ROOT_RES_VERSION: u32 = 1 << 2;
const ROOT_RES_SOURCE: u32 = 1 << 3;
const ROOT_RES_REQUIRED: u32 = ROOT_RES_PACKAGE | ROOT_RES_VERSION;

const PATCH_PATH: u32 = 1 << 0;
const PATCH_SHA256: u32 = 1 << 1;
const PATCH_ORIG_INTEGRITY: u32 = 1 << 2;
const PATCH_REQUIRED: u32 = PATCH_PATH | PATCH_SHA256;

const PATCH_APPLIED_ORIG_INTEGRITY: u32 = 1 << 0;
const PATCH_APPLIED_REQUIRED: u32 = PATCH_APPLIED_ORIG_INTEGRITY;

const CAT_SPECIFIER: u32 = 1 << 0;
const CAT_VERSION: u32 = 1 << 1;
const CAT_REFERENCE: u32 = 1 << 2;
const CAT_REQUIRED: u32 = CAT_SPECIFIER | CAT_VERSION | CAT_REFERENCE;

const PROV_SUBJECT_NAME: u32 = 1 << 0;
const PROV_SUBJECT_SHA512: u32 = 1 << 1;
const PROV_INTEGRATED_TIME: u32 = 1 << 2;
const PROV_LOG_ID: u32 = 1 << 3;
const PROV_LOG_INDEX: u32 = 1 << 4;
const PROV_BUNDLE_SHA256: u32 = 1 << 5;
const PROV_REQUIRED: u32 = PROV_SUBJECT_NAME
    | PROV_SUBJECT_SHA512
    | PROV_INTEGRATED_TIME
    | PROV_LOG_ID
    | PROV_LOG_INDEX
    | PROV_BUNDLE_SHA256;

const SNAP_PRESENT: u32 = 1 << 0;
const SNAP_PUBLISHER: u32 = 1 << 1;
const SNAP_WORKFLOW_PATH: u32 = 1 << 2;
const SNAP_WORKFLOW_REF: u32 = 1 << 3;
const SNAP_CERT_SHA256: u32 = 1 << 4;

const IMP_HEADER: u32 = 1 << 0;
const IMP_PATCHES_FP: u32 = 1 << 1;
const IMP_PEER_RULES_FP: u32 = 1 << 2;
const IMP_AUTO_INSTALL_PEERS: u32 = 1 << 3;
const IMP_WS_ROOT_PROVIDERS_FP: u32 = 1 << 4;
const IMP_LOCKED_PACKAGES: u32 = 1 << 5;
const IMP_AMBIENT_PEERS: u32 = 1 << 6;
const IMP_AUTO_ISOLATED: u32 = 1 << 7;
const IMP_SUB_DEPS: u32 = 1 << 8;
const IMP_SUB_DEV_DEPS: u32 = 1 << 9;
const IMP_SUB_OPT_DEPS: u32 = 1 << 10;
const IMP_SUB_PEER_DEPS: u32 = 1 << 11;
const IMP_SUB_LPM_OVERRIDES: u32 = 1 << 12;
const IMP_SUB_OVERRIDES: u32 = 1 << 13;
const IMP_SUB_RESOLUTIONS: u32 = 1 << 14;
const IMP_SUB_ROOT_ALIASES: u32 = 1 << 15;
const IMP_PACKAGE_EXTENSIONS_FP: u32 = 1 << 16;
const IMP_SUB_REMOVED_PEERS: u32 = 1 << 17;
const IMP_RESOLUTION_MODE: u32 = 1 << 18;
const IMP_ALLOW_UNUSED_PATCHES: u32 = 1 << 19;
const IMP_SUB_PNPM_OVERRIDES: u32 = 1 << 20;
const IMP_OPTIONAL_PEER_DEPS: u32 = 1 << 21;
const IMP_DEDUPE_PEER_DEPENDENTS: u32 = 1 << 22;
const IMP_SCOPED_PEERS: u32 = 1 << 23;

#[derive(Clone, Copy)]
enum ImporterMapField {
    Dependencies,
    DevDependencies,
    OptionalDependencies,
    PeerDependencies,
    LpmOverrides,
    Overrides,
    Resolutions,
    PnpmOverrides,
    RootAliases,
}

#[derive(Clone, Copy)]
enum PackageOwner {
    Standalone,
    Workspace,
}

#[derive(Clone, Copy)]
enum CollectionOwner {
    Root,
    Importer,
}

struct ActivePackage {
    key: Option<String>,
    pkg: LockedPackage,
    seen: u32,
}

impl ActivePackage {
    fn new(key: Option<String>) -> Self {
        Self {
            key,
            pkg: LockedPackage::default(),
            seen: 0,
        }
    }

    fn finish(self) -> Option<(Option<String>, LockedPackage)> {
        if (self.seen & PKG_REQUIRED) != PKG_REQUIRED {
            return None;
        }
        Some((self.key, self.pkg))
    }
}

struct ActiveSignature {
    owner: PackageOwner,
    sig: LockedRegistrySignature,
    seen: u32,
}

struct ActivePeerEdge {
    owner: PackageOwner,
    local_name: String,
    target_name: String,
    target_version: String,
    target_wrapper_id: Option<String>,
    optional: bool,
    seen: u32,
}

impl ActivePeerEdge {
    fn new(owner: PackageOwner) -> Self {
        Self {
            owner,
            local_name: String::new(),
            target_name: String::new(),
            target_version: String::new(),
            target_wrapper_id: None,
            optional: false,
            seen: 0,
        }
    }

    fn finish(self) -> Option<(PackageOwner, lpm_common::PeerEdge)> {
        if (self.seen & PEER_REQUIRED) != PEER_REQUIRED {
            return None;
        }
        Some((
            self.owner,
            lpm_common::PeerEdge {
                local_name: self.local_name,
                target_name: self.target_name,
                target_version: self.target_version,
                target_wrapper_id: self.target_wrapper_id,
                optional: self.optional,
            },
        ))
    }
}

struct ActiveRootResolution {
    owner: CollectionOwner,
    key: String,
    res: LockedRootResolution,
    seen: u32,
}

impl ActiveRootResolution {
    fn new(owner: CollectionOwner, key: String) -> Self {
        Self {
            owner,
            key,
            res: LockedRootResolution::default(),
            seen: 0,
        }
    }

    fn finish(self) -> Option<(CollectionOwner, String, LockedRootResolution)> {
        if (self.seen & ROOT_RES_REQUIRED) != ROOT_RES_REQUIRED {
            return None;
        }
        Some((self.owner, self.key, self.res))
    }
}

struct ActivePatch {
    owner: CollectionOwner,
    key: String,
    patch: LockfilePatch,
    seen: u32,
}

impl ActivePatch {
    fn new(owner: CollectionOwner, key: String) -> Self {
        Self {
            owner,
            key,
            patch: LockfilePatch::default(),
            seen: 0,
        }
    }

    fn finish(self) -> Option<(CollectionOwner, String, LockfilePatch)> {
        if (self.seen & PATCH_REQUIRED) != PATCH_REQUIRED {
            return None;
        }
        Some((self.owner, self.key, self.patch))
    }
}

struct ActivePatchApplied {
    owner: CollectionOwner,
    patch_key: String,
    version: String,
    entry: LockfilePatchApplied,
    seen: u32,
}

impl ActivePatchApplied {
    fn new(owner: CollectionOwner, patch_key: String, version: String) -> Self {
        Self {
            owner,
            patch_key,
            version,
            entry: LockfilePatchApplied::default(),
            seen: 0,
        }
    }

    fn finish(self) -> Option<(CollectionOwner, String, String, LockfilePatchApplied)> {
        if (self.seen & PATCH_APPLIED_REQUIRED) != PATCH_APPLIED_REQUIRED {
            return None;
        }
        Some((self.owner, self.patch_key, self.version, self.entry))
    }
}

struct ActiveCatalogEntry {
    owner: CollectionOwner,
    catalog: String,
    pkg: String,
    entry: CatalogSnapshotEntry,
    seen: u32,
}

impl ActiveCatalogEntry {
    fn new(owner: CollectionOwner, catalog: String, pkg: String) -> Self {
        Self {
            owner,
            catalog,
            pkg,
            entry: CatalogSnapshotEntry::default(),
            seen: 0,
        }
    }

    fn finish(self) -> Option<(CollectionOwner, String, String, CatalogSnapshotEntry)> {
        if (self.seen & CAT_REQUIRED) != CAT_REQUIRED {
            return None;
        }
        Some((self.owner, self.catalog, self.pkg, self.entry))
    }
}

struct ActiveProvenance {
    owner: CollectionOwner,
    key: String,
    subject_name: String,
    subject_sha512: String,
    integrated_time_secs: u64,
    log_id: String,
    log_index: i64,
    bundle_sha256: String,
    snapshot: lpm_common::ProvenanceSnapshot,
    seen: u32,
    snap_seen: u32,
    has_snapshot_table: bool,
}

impl ActiveProvenance {
    fn new(owner: CollectionOwner, key: String) -> Self {
        Self {
            owner,
            key,
            subject_name: String::new(),
            subject_sha512: String::new(),
            integrated_time_secs: 0,
            log_id: String::new(),
            log_index: 0,
            bundle_sha256: String::new(),
            snapshot: lpm_common::ProvenanceSnapshot::default(),
            seen: 0,
            snap_seen: 0,
            has_snapshot_table: false,
        }
    }

    fn finish(self) -> Option<(CollectionOwner, String, LockedProvenance)> {
        if (self.seen & PROV_REQUIRED) != PROV_REQUIRED
            || !self.has_snapshot_table
            || (self.snap_seen & SNAP_PRESENT) == 0
        {
            return None;
        }
        Some((
            self.owner,
            self.key,
            LockedProvenance {
                snapshot: self.snapshot,
                subject_name: self.subject_name,
                subject_sha512: self.subject_sha512,
                integrated_time_secs: self.integrated_time_secs,
                log_id: self.log_id,
                log_index: self.log_index,
                bundle_sha256: self.bundle_sha256,
            },
        ))
    }
}

struct ActiveImporter {
    key: String,
    snapshot: ImporterSnapshot,
    seen: u32,
}

impl ActiveImporter {
    fn new(key: String) -> Self {
        Self {
            key,
            snapshot: ImporterSnapshot::default(),
            seen: 0,
        }
    }
}

struct ActiveRuntime {
    name: String,
    runtime: LockfileRuntime,
    seen_version: bool,
    seen_checksums: bool,
}

impl ActiveRuntime {
    fn new(name: String) -> Self {
        Self {
            name,
            runtime: LockfileRuntime::default(),
            seen_version: false,
            seen_checksums: false,
        }
    }

    fn finish(self) -> Option<(String, LockfileRuntime)> {
        if !self.seen_version {
            return None;
        }
        Some((self.name, self.runtime))
    }
}

enum Section {
    Root,
    Metadata { seen: u32 },
    RootAliases,
    RootRemovedPeers,
    RootResolution(ActiveRootResolution),
    Patch(ActivePatch),
    PatchApplied(ActivePatchApplied),
    EmptyCatalog,
    CatalogEntry(ActiveCatalogEntry),
    Provenance,
    ProvenanceSnapshot,
    Package(PackageOwner),
    PackageDepTargets(PackageOwner),
    PackagePeerTargets(PackageOwner),
    PackageSignature(ActiveSignature),
    PackagePeerEdge(ActivePeerEdge),
    ImporterBody,
    ImporterMap(ImporterMapField),
    ImporterCatalogMap(String),
    ImporterRemovedPeers,
    Runtime,
    RuntimeChecksums,
}

struct ParserState {
    lockfile: Lockfile,
    root_seen: u32,
    active_pkg: Option<ActivePackage>,
    active_importer: Option<ActiveImporter>,
    active_provenance: Option<ActiveProvenance>,
    active_runtime: Option<ActiveRuntime>,
    section: Section,
}

impl ParserState {
    fn new() -> Self {
        Self {
            lockfile: Lockfile {
                metadata: LockfileMetadata {
                    lockfile_version: 0,
                    resolved_with: None,
                    auto_isolated_peer_conflicts: false,
                    scoped_peers: false,
                },
                importers: BTreeMap::new(),
                patches: LockfilePatches::new(),
                catalogs: CatalogSnapshots::new(),
                provenance: BTreeMap::new(),
                packages: Vec::new(),
                workspace_packages: BTreeMap::new(),
                root_aliases: BTreeMap::new(),
                root_resolutions: RootResolutions::new(),
                ambient_peer_installs: Vec::new(),
                removed_peers: BTreeMap::new(),
                runtimes: BTreeMap::new(),
            },
            root_seen: 0,
            active_pkg: None,
            active_importer: None,
            active_provenance: None,
            active_runtime: None,
            section: Section::Root,
        }
    }

    fn target_package_mut(&mut self, owner: PackageOwner) -> Option<&mut ActivePackage> {
        let active = self.active_pkg.as_mut()?;
        match (owner, active.key.is_some()) {
            (PackageOwner::Standalone, false) | (PackageOwner::Workspace, true) => Some(active),
            _ => None,
        }
    }

    fn flush_active_package(&mut self) -> Option<()> {
        let Some(active) = self.active_pkg.take() else {
            return Some(());
        };
        let (key, pkg) = active.finish()?;
        match key {
            Some(pkg_id) => {
                if self
                    .lockfile
                    .workspace_packages
                    .insert(pkg_id, pkg)
                    .is_some()
                {
                    return None;
                }
            }
            None => {
                self.lockfile.packages.push(pkg);
            }
        }
        Some(())
    }

    fn flush_active_runtime(&mut self) -> Option<()> {
        let Some(active) = self.active_runtime.take() else {
            return Some(());
        };
        let (name, runtime) = active.finish()?;
        if self.lockfile.runtimes.insert(name, runtime).is_some() {
            return None;
        }
        Some(())
    }

    fn flush_active_provenance(&mut self) -> Option<()> {
        let Some(active) = self.active_provenance.take() else {
            return Some(());
        };
        let (owner, key, prov) = active.finish()?;
        let map = match owner {
            CollectionOwner::Root => &mut self.lockfile.provenance,
            CollectionOwner::Importer => &mut self.active_importer.as_mut()?.snapshot.provenance,
        };
        if map.insert(key, prov).is_some() {
            return None;
        }
        Some(())
    }

    fn flush_active_importer(&mut self) -> Option<()> {
        if self
            .active_provenance
            .as_ref()
            .is_some_and(|p| matches!(p.owner, CollectionOwner::Importer))
        {
            self.flush_active_provenance()?;
        }
        let Some(active) = self.active_importer.take() else {
            return Some(());
        };
        if self
            .lockfile
            .importers
            .insert(active.key, active.snapshot)
            .is_some()
        {
            return None;
        }
        Some(())
    }

    fn ensure_active_importer(&mut self, key: &str) -> Option<&mut ActiveImporter> {
        let matches_current = self
            .active_importer
            .as_ref()
            .is_some_and(|imp| imp.key == key);
        if !matches_current {
            self.flush_active_importer()?;
            if self.lockfile.importers.contains_key(key) {
                return None;
            }
            self.active_importer = Some(ActiveImporter::new(key.to_owned()));
        }
        self.active_importer.as_mut()
    }

    fn close_section(&mut self) -> Option<()> {
        let prev = std::mem::replace(&mut self.section, Section::Root);
        match prev {
            Section::Root
            | Section::RootAliases
            | Section::RootRemovedPeers
            | Section::EmptyCatalog
            | Section::Provenance
            | Section::ProvenanceSnapshot
            | Section::Package(_)
            | Section::PackageDepTargets(_)
            | Section::PackagePeerTargets(_)
            | Section::ImporterBody
            | Section::ImporterMap(_)
            | Section::ImporterCatalogMap(_)
            | Section::ImporterRemovedPeers
            | Section::Runtime
            | Section::RuntimeChecksums => Some(()),
            Section::Metadata { seen } => {
                if (seen & META_VERSION) == 0 {
                    return None;
                }
                Some(())
            }
            Section::RootResolution(active) => {
                let (owner, key, res) = active.finish()?;
                let map = match owner {
                    CollectionOwner::Root => &mut self.lockfile.root_resolutions,
                    CollectionOwner::Importer => {
                        &mut self.active_importer.as_mut()?.snapshot.root_resolutions
                    }
                };
                if map.insert(key, res).is_some() {
                    return None;
                }
                Some(())
            }
            Section::Patch(active) => {
                let (owner, key, patch) = active.finish()?;
                let map = match owner {
                    CollectionOwner::Root => &mut self.lockfile.patches,
                    CollectionOwner::Importer => {
                        &mut self.active_importer.as_mut()?.snapshot.patches
                    }
                };
                if map.insert(key, patch).is_some() {
                    return None;
                }
                Some(())
            }
            Section::PatchApplied(active) => {
                let (owner, patch_key, version, entry) = active.finish()?;
                let map = match owner {
                    CollectionOwner::Root => &mut self.lockfile.patches,
                    CollectionOwner::Importer => {
                        &mut self.active_importer.as_mut()?.snapshot.patches
                    }
                };
                let patch = map.get_mut(&patch_key)?;
                if patch.applied.insert(version, entry).is_some() {
                    return None;
                }
                Some(())
            }
            Section::CatalogEntry(active) => {
                let (owner, cat, pkg, entry) = active.finish()?;
                let catalogs = match owner {
                    CollectionOwner::Root => &mut self.lockfile.catalogs,
                    CollectionOwner::Importer => {
                        &mut self.active_importer.as_mut()?.snapshot.catalog_resolutions
                    }
                };
                let map = catalogs.entry(cat).or_default();
                if map.insert(pkg, entry).is_some() {
                    return None;
                }
                Some(())
            }
            Section::PackageSignature(active) => {
                let pkg = self.target_package_mut(active.owner)?;
                pkg.pkg.registry_signatures.push(active.sig);
                Some(())
            }
            Section::PackagePeerEdge(active) => {
                let (owner, edge) = active.finish()?;
                let pkg = self.target_package_mut(owner)?;
                pkg.pkg.peer_edges.push(edge);
                Some(())
            }
        }
    }

    fn enter_header(&mut self, is_array: bool, segments: &[Cow<'_, str>]) -> Option<()> {
        self.close_section()?;
        let first = segments.first()?.as_ref();

        // Check whether this header continues an active provenance entry (its
        // `.snapshot` sub-table); otherwise flush any open provenance builder.
        let continues_root_prov_snap = !is_array
            && segments.len() == 3
            && first == "provenance"
            && segments[2].as_ref() == "snapshot"
            && self.active_provenance.as_ref().is_some_and(|p| {
                matches!(p.owner, CollectionOwner::Root) && p.key == segments[1].as_ref()
            });
        let continues_imp_prov_snap = !is_array
            && segments.len() == 5
            && first == "importers"
            && segments[2].as_ref() == "provenance"
            && segments[4].as_ref() == "snapshot"
            && self
                .active_importer
                .as_ref()
                .is_some_and(|imp| imp.key == segments[1].as_ref())
            && self.active_provenance.as_ref().is_some_and(|p| {
                matches!(p.owner, CollectionOwner::Importer) && p.key == segments[3].as_ref()
            });
        if !continues_root_prov_snap && !continues_imp_prov_snap {
            self.flush_active_provenance()?;
        }

        // Flush active package unless this header is a sub-table of the same package.
        let continues_standalone_pkg = segments.len() == 2
            && first == "packages"
            && self
                .active_pkg
                .as_ref()
                .is_some_and(|pkg| pkg.key.is_none());
        let continues_ws_pkg = segments.len() == 3
            && first == "workspace-packages"
            && self
                .active_pkg
                .as_ref()
                .is_some_and(|pkg| pkg.key.as_deref() == Some(segments[1].as_ref()));
        if !continues_standalone_pkg && !continues_ws_pkg {
            self.flush_active_package()?;
        }

        if first != "importers" {
            self.flush_active_importer()?;
        }

        let continues_runtime_checksums = first == "runtimes"
            && !is_array
            && segments.len() == 3
            && segments[2].as_ref() == "checksums"
            && self
                .active_runtime
                .as_ref()
                .is_some_and(|rt| rt.name == segments[1].as_ref());
        if !continues_runtime_checksums {
            self.flush_active_runtime()?;
        }

        match first {
            "metadata" if !is_array && segments.len() == 1 => {
                mark_bit(&mut self.root_seen, ROOT_METADATA_TABLE)?;
                self.section = Section::Metadata { seen: 0 };
                Some(())
            }
            "root-aliases" if !is_array && segments.len() == 1 => {
                mark_bit(&mut self.root_seen, ROOT_ALIASES_TABLE)?;
                self.section = Section::RootAliases;
                Some(())
            }
            "removed-peers" if !is_array && segments.len() == 1 => {
                mark_bit(&mut self.root_seen, ROOT_REMOVED_PEERS_TABLE)?;
                self.section = Section::RootRemovedPeers;
                Some(())
            }
            "root-resolutions" if !is_array && segments.len() == 2 => {
                let key = segments[1].as_ref();
                self.section = Section::RootResolution(ActiveRootResolution::new(
                    CollectionOwner::Root,
                    key.to_owned(),
                ));
                Some(())
            }
            "patches" if !is_array && segments.len() == 2 => {
                let key = segments[1].as_ref();
                if self.lockfile.patches.contains_key(key) {
                    return None;
                }
                self.section =
                    Section::Patch(ActivePatch::new(CollectionOwner::Root, key.to_owned()));
                Some(())
            }
            "patches" if !is_array && segments.len() == 4 && segments[2].as_ref() == "applied" => {
                let patch_key = segments[1].as_ref();
                let version = segments[3].as_ref();
                let patch = self.lockfile.patches.get(patch_key)?;
                if patch.applied.contains_key(version) {
                    return None;
                }
                self.section = Section::PatchApplied(ActivePatchApplied::new(
                    CollectionOwner::Root,
                    patch_key.to_owned(),
                    version.to_owned(),
                ));
                Some(())
            }
            "catalogs" if !is_array && segments.len() == 2 => {
                let cat = segments[1].as_ref();
                if self.lockfile.catalogs.contains_key(cat) {
                    return None;
                }
                self.lockfile
                    .catalogs
                    .insert(cat.to_owned(), BTreeMap::new());
                self.section = Section::EmptyCatalog;
                Some(())
            }
            "catalogs" if !is_array && segments.len() == 3 => {
                let cat = segments[1].as_ref();
                let pkg = segments[2].as_ref();
                if self
                    .lockfile
                    .catalogs
                    .get(cat)
                    .is_some_and(|entries| entries.contains_key(pkg))
                {
                    return None;
                }
                self.section = Section::CatalogEntry(ActiveCatalogEntry::new(
                    CollectionOwner::Root,
                    cat.to_owned(),
                    pkg.to_owned(),
                ));
                Some(())
            }
            "provenance" if !is_array && segments.len() == 2 => {
                let key = segments[1].as_ref();
                if self.lockfile.provenance.contains_key(key) {
                    return None;
                }
                self.active_provenance =
                    Some(ActiveProvenance::new(CollectionOwner::Root, key.to_owned()));
                self.section = Section::Provenance;
                Some(())
            }
            "provenance" if continues_root_prov_snap => {
                let prov = self.active_provenance.as_mut()?;
                if prov.has_snapshot_table {
                    return None;
                }
                prov.has_snapshot_table = true;
                self.section = Section::ProvenanceSnapshot;
                Some(())
            }
            "packages" if is_array && segments.len() == 1 => {
                if (self.root_seen & ROOT_PACKAGES_EMPTY) != 0 {
                    return None;
                }
                self.active_pkg = Some(ActivePackage::new(None));
                self.section = Section::Package(PackageOwner::Standalone);
                Some(())
            }
            "packages" if continues_standalone_pkg => self.enter_package_subtable(
                PackageOwner::Standalone,
                is_array,
                segments[1].as_ref(),
            ),
            "workspace-packages" if !is_array && segments.len() == 2 => {
                let pkg_id = segments[1].as_ref();
                self.active_pkg = Some(ActivePackage::new(Some(pkg_id.to_owned())));
                self.section = Section::Package(PackageOwner::Workspace);
                Some(())
            }
            "workspace-packages" if continues_ws_pkg => {
                self.enter_package_subtable(PackageOwner::Workspace, is_array, segments[2].as_ref())
            }
            "importers" if !is_array && segments.len() >= 2 => {
                self.enter_importer_header(segments, continues_imp_prov_snap)
            }
            "runtimes" if !is_array && segments.len() == 2 => {
                let name = segments[1].as_ref();
                if self.lockfile.runtimes.contains_key(name) {
                    return None;
                }
                self.active_runtime = Some(ActiveRuntime::new(name.to_owned()));
                self.section = Section::Runtime;
                Some(())
            }
            "runtimes"
                if !is_array && segments.len() == 3 && segments[2].as_ref() == "checksums" =>
            {
                let active = self.active_runtime.as_mut()?;
                if active.name != segments[1].as_ref() || active.seen_checksums {
                    return None;
                }
                active.seen_checksums = true;
                self.section = Section::RuntimeChecksums;
                Some(())
            }
            _ => None,
        }
    }

    fn enter_package_subtable(
        &mut self,
        owner: PackageOwner,
        is_array: bool,
        subtable: &str,
    ) -> Option<()> {
        let pkg = self.target_package_mut(owner)?;
        match (is_array, subtable) {
            (true, "registry-signatures") => {
                self.section = Section::PackageSignature(ActiveSignature {
                    owner,
                    sig: LockedRegistrySignature::default(),
                    seen: 0,
                });
                Some(())
            }
            (false, "dependency-targets") => {
                mark_bit(&mut pkg.seen, PKG_SUB_DEP_TARGETS)?;
                self.section = Section::PackageDepTargets(owner);
                Some(())
            }
            (true, "peer-edges") => {
                self.section = Section::PackagePeerEdge(ActivePeerEdge::new(owner));
                Some(())
            }
            (false, "peer-targets") => {
                mark_bit(&mut pkg.seen, PKG_SUB_PEER_TARGETS)?;
                self.section = Section::PackagePeerTargets(owner);
                Some(())
            }
            _ => None,
        }
    }

    fn enter_importer_header(
        &mut self,
        segments: &[Cow<'_, str>],
        continues_imp_prov_snap: bool,
    ) -> Option<()> {
        let imp_key = segments[1].as_ref();
        if segments.len() == 2 {
            let imp = self.ensure_active_importer(imp_key)?;
            mark_bit(&mut imp.seen, IMP_HEADER)?;
            self.section = Section::ImporterBody;
            return Some(());
        }
        let sub = segments[2].as_ref();
        match (segments.len(), sub) {
            (3, "dependencies") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_DEPS)?;
                self.section = Section::ImporterMap(ImporterMapField::Dependencies);
                Some(())
            }
            (3, "dev-dependencies") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_DEV_DEPS)?;
                self.section = Section::ImporterMap(ImporterMapField::DevDependencies);
                Some(())
            }
            (3, "optional-dependencies") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_OPT_DEPS)?;
                self.section = Section::ImporterMap(ImporterMapField::OptionalDependencies);
                Some(())
            }
            (3, "peer-dependencies") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_PEER_DEPS)?;
                self.section = Section::ImporterMap(ImporterMapField::PeerDependencies);
                Some(())
            }
            (3, "lpm-overrides") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_LPM_OVERRIDES)?;
                self.section = Section::ImporterMap(ImporterMapField::LpmOverrides);
                Some(())
            }
            (3, "overrides") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_OVERRIDES)?;
                self.section = Section::ImporterMap(ImporterMapField::Overrides);
                Some(())
            }
            (3, "resolutions") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_RESOLUTIONS)?;
                self.section = Section::ImporterMap(ImporterMapField::Resolutions);
                Some(())
            }
            (3, "pnpm-overrides") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_PNPM_OVERRIDES)?;
                self.section = Section::ImporterMap(ImporterMapField::PnpmOverrides);
                Some(())
            }
            (3, "root-aliases") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_ROOT_ALIASES)?;
                self.section = Section::ImporterMap(ImporterMapField::RootAliases);
                Some(())
            }
            (3, "removed-peers") => {
                let imp = self.ensure_active_importer(imp_key)?;
                mark_bit(&mut imp.seen, IMP_SUB_REMOVED_PEERS)?;
                self.section = Section::ImporterRemovedPeers;
                Some(())
            }
            (4, "catalogs") => {
                let imp = self.ensure_active_importer(imp_key)?;
                let cat = segments[3].as_ref();
                if imp.snapshot.catalogs.contains_key(cat) {
                    return None;
                }
                imp.snapshot
                    .catalogs
                    .insert(cat.to_owned(), BTreeMap::new());
                self.section = Section::ImporterCatalogMap(cat.to_owned());
                Some(())
            }
            (4, "root-resolutions") => {
                let _imp = self.ensure_active_importer(imp_key)?;
                let key = segments[3].as_ref();
                self.section = Section::RootResolution(ActiveRootResolution::new(
                    CollectionOwner::Importer,
                    key.to_owned(),
                ));
                Some(())
            }
            (4, "patches") => {
                let imp = self.ensure_active_importer(imp_key)?;
                let key = segments[3].as_ref();
                if imp.snapshot.patches.contains_key(key) {
                    return None;
                }
                self.section =
                    Section::Patch(ActivePatch::new(CollectionOwner::Importer, key.to_owned()));
                Some(())
            }
            (6, "patches") if segments[4].as_ref() == "applied" => {
                let imp = self.ensure_active_importer(imp_key)?;
                let patch_key = segments[3].as_ref();
                let version = segments[5].as_ref();
                let patch = imp.snapshot.patches.get(patch_key)?;
                if patch.applied.contains_key(version) {
                    return None;
                }
                self.section = Section::PatchApplied(ActivePatchApplied::new(
                    CollectionOwner::Importer,
                    patch_key.to_owned(),
                    version.to_owned(),
                ));
                Some(())
            }
            (4, "catalog_resolutions") => {
                let imp = self.ensure_active_importer(imp_key)?;
                let cat = segments[3].as_ref();
                if imp.snapshot.catalog_resolutions.contains_key(cat) {
                    return None;
                }
                imp.snapshot
                    .catalog_resolutions
                    .insert(cat.to_owned(), BTreeMap::new());
                self.section = Section::EmptyCatalog;
                Some(())
            }
            (5, "catalog_resolutions") => {
                let imp = self.ensure_active_importer(imp_key)?;
                let cat = segments[3].as_ref();
                let pkg = segments[4].as_ref();
                if imp
                    .snapshot
                    .catalog_resolutions
                    .get(cat)
                    .is_some_and(|entries| entries.contains_key(pkg))
                {
                    return None;
                }
                self.section = Section::CatalogEntry(ActiveCatalogEntry::new(
                    CollectionOwner::Importer,
                    cat.to_owned(),
                    pkg.to_owned(),
                ));
                Some(())
            }
            (4, "provenance") => {
                let imp = self.ensure_active_importer(imp_key)?;
                let key = segments[3].as_ref();
                if imp.snapshot.provenance.contains_key(key) {
                    return None;
                }
                self.active_provenance = Some(ActiveProvenance::new(
                    CollectionOwner::Importer,
                    key.to_owned(),
                ));
                self.section = Section::Provenance;
                Some(())
            }
            (5, "provenance") if continues_imp_prov_snap => {
                let prov = self.active_provenance.as_mut()?;
                if prov.has_snapshot_table {
                    return None;
                }
                prov.has_snapshot_table = true;
                self.section = Section::ProvenanceSnapshot;
                Some(())
            }
            _ => None,
        }
    }

    fn parse_kv_in_current_section(&mut self, cursor: &mut Cursor<'_>) -> Option<()> {
        let key = cursor.parse_kv_key()?;
        match &mut self.section {
            Section::Root => match key.as_ref() {
                "packages" => {
                    mark_bit(&mut self.root_seen, ROOT_PACKAGES_EMPTY)?;
                    cursor.parse_empty_array_value()?;
                    Some(())
                }
                "ambient-peer-installs" => {
                    mark_bit(&mut self.root_seen, ROOT_AMBIENT_PEER_INSTALLS)?;
                    self.lockfile.ambient_peer_installs = cursor.parse_str_array_value()?;
                    Some(())
                }
                _ => None,
            },
            Section::Metadata { seen } => match key.as_ref() {
                "lockfile-version" => {
                    mark_bit(seen, META_VERSION)?;
                    let v = cursor.parse_u64_value()?;
                    self.lockfile.metadata.lockfile_version = u32::try_from(v).ok()?;
                    Some(())
                }
                "resolved-with" => {
                    mark_bit(seen, META_RESOLVED_WITH)?;
                    self.lockfile.metadata.resolved_with =
                        Some(cursor.parse_string_value()?.into_owned());
                    Some(())
                }
                "auto-isolated-peer-conflicts" => {
                    mark_bit(seen, META_AUTO_ISOLATED)?;
                    self.lockfile.metadata.auto_isolated_peer_conflicts =
                        cursor.parse_bool_value()?;
                    Some(())
                }
                "scoped-peers" => {
                    mark_bit(seen, META_SCOPED_PEERS)?;
                    self.lockfile.metadata.scoped_peers = cursor.parse_bool_value()?;
                    Some(())
                }
                _ => None,
            },
            Section::RootAliases => {
                let val = cursor.parse_string_value()?.into_owned();
                if self
                    .lockfile
                    .root_aliases
                    .insert(key.into_owned(), val)
                    .is_some()
                {
                    return None;
                }
                Some(())
            }
            Section::RootRemovedPeers => {
                let id = lpm_common::PackageInstanceId::parse(&key).ok()?;
                let peers = cursor.parse_str_array_value()?;
                if self.lockfile.removed_peers.insert(id, peers).is_some() {
                    return None;
                }
                Some(())
            }
            Section::ImporterRemovedPeers => {
                let id = lpm_common::PackageInstanceId::parse(&key).ok()?;
                let peers = cursor.parse_str_array_value()?;
                let imp = self.active_importer.as_mut()?;
                if imp.snapshot.removed_peers.insert(id, peers).is_some() {
                    return None;
                }
                Some(())
            }
            Section::Runtime => match key.as_ref() {
                "version" => {
                    let active = self.active_runtime.as_mut()?;
                    if active.seen_version {
                        return None;
                    }
                    active.seen_version = true;
                    active.runtime.version = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                _ => None,
            },
            Section::RuntimeChecksums => {
                let val = cursor.parse_string_value()?.into_owned();
                let active = self.active_runtime.as_mut()?;
                if active
                    .runtime
                    .checksums
                    .insert(key.into_owned(), val)
                    .is_some()
                {
                    return None;
                }
                Some(())
            }
            Section::RootResolution(active) => match key.as_ref() {
                "instance-id" => {
                    mark_bit(&mut active.seen, ROOT_RES_INSTANCE_ID)?;
                    let raw = cursor.parse_string_value()?;
                    active.res.instance_id = Some(lpm_common::PackageInstanceId::parse(&raw).ok()?);
                    Some(())
                }
                "package" => {
                    mark_bit(&mut active.seen, ROOT_RES_PACKAGE)?;
                    active.res.package = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "version" => {
                    mark_bit(&mut active.seen, ROOT_RES_VERSION)?;
                    active.res.version = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "source" => {
                    mark_bit(&mut active.seen, ROOT_RES_SOURCE)?;
                    active.res.source = Some(cursor.parse_string_value()?.into_owned());
                    Some(())
                }
                _ => None,
            },
            Section::Patch(active) => match key.as_ref() {
                "path" => {
                    mark_bit(&mut active.seen, PATCH_PATH)?;
                    active.patch.path = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "sha256" => {
                    mark_bit(&mut active.seen, PATCH_SHA256)?;
                    active.patch.sha256 = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "original-integrity" => {
                    mark_bit(&mut active.seen, PATCH_ORIG_INTEGRITY)?;
                    active.patch.original_integrity =
                        Some(cursor.parse_string_value()?.into_owned());
                    Some(())
                }
                _ => None,
            },
            Section::PatchApplied(active) => match key.as_ref() {
                "original-integrity" => {
                    mark_bit(&mut active.seen, PATCH_APPLIED_ORIG_INTEGRITY)?;
                    active.entry.original_integrity = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                _ => None,
            },
            Section::EmptyCatalog => None,
            Section::CatalogEntry(active) => match key.as_ref() {
                "specifier" => {
                    mark_bit(&mut active.seen, CAT_SPECIFIER)?;
                    active.entry.specifier = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "version" => {
                    mark_bit(&mut active.seen, CAT_VERSION)?;
                    active.entry.version = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "reference" => {
                    mark_bit(&mut active.seen, CAT_REFERENCE)?;
                    active.entry.reference = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                _ => None,
            },
            Section::Provenance => {
                let prov = self.active_provenance.as_mut()?;
                match key.as_ref() {
                    "subject-name" => {
                        mark_bit(&mut prov.seen, PROV_SUBJECT_NAME)?;
                        prov.subject_name = cursor.parse_string_value()?.into_owned();
                        Some(())
                    }
                    "subject-sha512" => {
                        mark_bit(&mut prov.seen, PROV_SUBJECT_SHA512)?;
                        prov.subject_sha512 = cursor.parse_string_value()?.into_owned();
                        Some(())
                    }
                    "integrated-time-secs" => {
                        mark_bit(&mut prov.seen, PROV_INTEGRATED_TIME)?;
                        prov.integrated_time_secs = cursor.parse_u64_value()?;
                        Some(())
                    }
                    "log-id" => {
                        mark_bit(&mut prov.seen, PROV_LOG_ID)?;
                        prov.log_id = cursor.parse_string_value()?.into_owned();
                        Some(())
                    }
                    "log-index" => {
                        mark_bit(&mut prov.seen, PROV_LOG_INDEX)?;
                        prov.log_index = cursor.parse_i64_value()?;
                        Some(())
                    }
                    "bundle-sha256" => {
                        mark_bit(&mut prov.seen, PROV_BUNDLE_SHA256)?;
                        prov.bundle_sha256 = cursor.parse_string_value()?.into_owned();
                        Some(())
                    }
                    _ => None,
                }
            }
            Section::ProvenanceSnapshot => {
                let prov = self.active_provenance.as_mut()?;
                match key.as_ref() {
                    "present" => {
                        mark_bit(&mut prov.snap_seen, SNAP_PRESENT)?;
                        prov.snapshot.present = cursor.parse_bool_value()?;
                        Some(())
                    }
                    "publisher" => {
                        mark_bit(&mut prov.snap_seen, SNAP_PUBLISHER)?;
                        prov.snapshot.publisher = Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "workflowPath" => {
                        mark_bit(&mut prov.snap_seen, SNAP_WORKFLOW_PATH)?;
                        prov.snapshot.workflow_path =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "workflowRef" => {
                        mark_bit(&mut prov.snap_seen, SNAP_WORKFLOW_REF)?;
                        prov.snapshot.workflow_ref =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "attestation_cert_sha256" => {
                        mark_bit(&mut prov.snap_seen, SNAP_CERT_SHA256)?;
                        prov.snapshot.attestation_cert_sha256 =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    _ => None,
                }
            }
            Section::Package(owner) => {
                let owner = *owner;
                let active = self.target_package_mut(owner)?;
                parse_locked_package_kv(active, key.as_ref(), cursor)
            }
            Section::PackageDepTargets(owner) => {
                let owner = *owner;
                let raw = cursor.parse_string_value()?;
                let id = lpm_common::PackageInstanceId::parse(&raw).ok()?;
                let active = self.target_package_mut(owner)?;
                if active
                    .pkg
                    .dependency_targets
                    .insert(key.into_owned(), id)
                    .is_some()
                {
                    return None;
                }
                Some(())
            }
            Section::PackagePeerTargets(owner) => {
                let owner = *owner;
                let raw = cursor.parse_string_value()?;
                let id = lpm_common::PackageInstanceId::parse(&raw).ok()?;
                let active = self.target_package_mut(owner)?;
                if active
                    .pkg
                    .peer_targets
                    .insert(key.into_owned(), id)
                    .is_some()
                {
                    return None;
                }
                Some(())
            }
            Section::PackageSignature(active) => match key.as_ref() {
                "keyid" => {
                    mark_bit(&mut active.seen, SIG_KEYID)?;
                    active.sig.keyid = Some(cursor.parse_string_value()?.into_owned());
                    Some(())
                }
                "sig" => {
                    mark_bit(&mut active.seen, SIG_SIG)?;
                    active.sig.sig = Some(cursor.parse_string_value()?.into_owned());
                    Some(())
                }
                _ => None,
            },
            Section::PackagePeerEdge(active) => match key.as_ref() {
                "local-name" => {
                    mark_bit(&mut active.seen, PEER_LOCAL_NAME)?;
                    active.local_name = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "target-name" => {
                    mark_bit(&mut active.seen, PEER_TARGET_NAME)?;
                    active.target_name = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "target-version" => {
                    mark_bit(&mut active.seen, PEER_TARGET_VERSION)?;
                    active.target_version = cursor.parse_string_value()?.into_owned();
                    Some(())
                }
                "target-wrapper-id" => {
                    mark_bit(&mut active.seen, PEER_TARGET_WRAPPER_ID)?;
                    active.target_wrapper_id = Some(cursor.parse_string_value()?.into_owned());
                    Some(())
                }
                "optional" => {
                    mark_bit(&mut active.seen, PEER_OPTIONAL)?;
                    active.optional = cursor.parse_bool_value()?;
                    Some(())
                }
                _ => None,
            },
            Section::ImporterBody => {
                let imp = self.active_importer.as_mut()?;
                match key.as_ref() {
                    "patches-fingerprint" => {
                        mark_bit(&mut imp.seen, IMP_PATCHES_FP)?;
                        imp.snapshot.patches_fingerprint =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "allow-unused-patches" => {
                        mark_bit(&mut imp.seen, IMP_ALLOW_UNUSED_PATCHES)?;
                        imp.snapshot.allow_unused_patches = Some(cursor.parse_bool_value()?);
                        Some(())
                    }
                    "peer-dependency-rules-fingerprint" => {
                        mark_bit(&mut imp.seen, IMP_PEER_RULES_FP)?;
                        imp.snapshot.peer_dependency_rules_fingerprint =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "package-extensions-fingerprint" => {
                        mark_bit(&mut imp.seen, IMP_PACKAGE_EXTENSIONS_FP)?;
                        imp.snapshot.package_extensions_fingerprint =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "resolution-mode" => {
                        mark_bit(&mut imp.seen, IMP_RESOLUTION_MODE)?;
                        imp.snapshot.resolution_mode =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "auto-install-peers" => {
                        mark_bit(&mut imp.seen, IMP_AUTO_INSTALL_PEERS)?;
                        imp.snapshot.auto_install_peers = Some(cursor.parse_bool_value()?);
                        Some(())
                    }
                    "optional-peer-dependencies" => {
                        mark_bit(&mut imp.seen, IMP_OPTIONAL_PEER_DEPS)?;
                        imp.snapshot.optional_peer_dependencies = cursor.parse_str_array_value()?;
                        Some(())
                    }
                    "dedupe-peer-dependents" => {
                        mark_bit(&mut imp.seen, IMP_DEDUPE_PEER_DEPENDENTS)?;
                        imp.snapshot.dedupe_peer_dependents = Some(cursor.parse_bool_value()?);
                        Some(())
                    }
                    "workspace-root-peer-providers-fingerprint" => {
                        mark_bit(&mut imp.seen, IMP_WS_ROOT_PROVIDERS_FP)?;
                        imp.snapshot.workspace_root_peer_providers_fingerprint =
                            Some(cursor.parse_string_value()?.into_owned());
                        Some(())
                    }
                    "locked-packages" => {
                        mark_bit(&mut imp.seen, IMP_LOCKED_PACKAGES)?;
                        imp.snapshot.locked_packages = cursor.parse_str_array_value()?;
                        Some(())
                    }
                    "ambient-peer-installs" => {
                        mark_bit(&mut imp.seen, IMP_AMBIENT_PEERS)?;
                        imp.snapshot.ambient_peer_installs = cursor.parse_str_array_value()?;
                        Some(())
                    }
                    "auto-isolated-peer-conflicts" => {
                        mark_bit(&mut imp.seen, IMP_AUTO_ISOLATED)?;
                        imp.snapshot.auto_isolated_peer_conflicts = cursor.parse_bool_value()?;
                        Some(())
                    }
                    "scoped-peers" => {
                        mark_bit(&mut imp.seen, IMP_SCOPED_PEERS)?;
                        imp.snapshot.scoped_peers = cursor.parse_bool_value()?;
                        Some(())
                    }
                    _ => None,
                }
            }
            Section::ImporterMap(field) => {
                let field = *field;
                let val = cursor.parse_string_value()?.into_owned();
                let imp = self.active_importer.as_mut()?;
                let map = match field {
                    ImporterMapField::Dependencies => &mut imp.snapshot.dependencies,
                    ImporterMapField::DevDependencies => &mut imp.snapshot.dev_dependencies,
                    ImporterMapField::OptionalDependencies => {
                        &mut imp.snapshot.optional_dependencies
                    }
                    ImporterMapField::PeerDependencies => &mut imp.snapshot.peer_dependencies,
                    ImporterMapField::LpmOverrides => &mut imp.snapshot.lpm_overrides,
                    ImporterMapField::Overrides => &mut imp.snapshot.overrides,
                    ImporterMapField::Resolutions => &mut imp.snapshot.resolutions,
                    ImporterMapField::PnpmOverrides => &mut imp.snapshot.pnpm_overrides,
                    ImporterMapField::RootAliases => &mut imp.snapshot.root_aliases,
                };
                if map.insert(key.into_owned(), val).is_some() {
                    return None;
                }
                Some(())
            }
            Section::ImporterCatalogMap(cat_name) => {
                let val = cursor.parse_string_value()?.into_owned();
                let imp = self.active_importer.as_mut()?;
                let map = imp.snapshot.catalogs.get_mut(cat_name.as_str())?;
                if map.insert(key.into_owned(), val).is_some() {
                    return None;
                }
                Some(())
            }
        }
    }

    fn finish(mut self) -> Option<Lockfile> {
        self.close_section()?;
        self.flush_active_runtime()?;
        self.flush_active_provenance()?;
        self.flush_active_package()?;
        self.flush_active_importer()?;
        if (self.root_seen & ROOT_METADATA_TABLE) == 0 {
            return None;
        }
        Some(self.lockfile)
    }
}

fn parse_locked_package_kv(
    active: &mut ActivePackage,
    key: &str,
    cursor: &mut Cursor<'_>,
) -> Option<()> {
    match key {
        "instance-id" => {
            mark_bit(&mut active.seen, PKG_INSTANCE_ID)?;
            let raw = cursor.parse_string_value()?;
            active.pkg.instance_id = Some(lpm_common::PackageInstanceId::parse(&raw).ok()?);
        }
        "name" => {
            mark_bit(&mut active.seen, PKG_NAME)?;
            active.pkg.name = cursor.parse_string_value()?.into_owned();
        }
        "version" => {
            mark_bit(&mut active.seen, PKG_VERSION)?;
            active.pkg.version = cursor.parse_string_value()?.into_owned();
        }
        "source" => {
            mark_bit(&mut active.seen, PKG_SOURCE)?;
            active.pkg.source = Some(cursor.parse_string_value()?.into_owned());
        }
        "integrity" => {
            mark_bit(&mut active.seen, PKG_INTEGRITY)?;
            active.pkg.integrity = Some(cursor.parse_string_value()?.into_owned());
        }
        "unpacked-size" => {
            mark_bit(&mut active.seen, PKG_UNPACKED_SIZE)?;
            let v = cursor.parse_u64_value()?;
            active.pkg.unpacked_size = Some(NonZeroU64::new(v)?);
        }
        "manifest-fingerprint" => {
            mark_bit(&mut active.seen, PKG_MANIFEST_FINGERPRINT)?;
            active.pkg.manifest_fingerprint = Some(cursor.parse_string_value()?.into_owned());
        }
        "registry-published-at" => {
            mark_bit(&mut active.seen, PKG_PUBLISHED_AT)?;
            active.pkg.registry_published_at = Some(cursor.parse_string_value()?.into_owned());
        }
        "os" => {
            mark_bit(&mut active.seen, PKG_OS)?;
            active.pkg.os = cursor.parse_str_array_value()?;
        }
        "cpu" => {
            mark_bit(&mut active.seen, PKG_CPU)?;
            active.pkg.cpu = cursor.parse_str_array_value()?;
        }
        "libc" => {
            mark_bit(&mut active.seen, PKG_LIBC)?;
            active.pkg.libc = cursor.parse_str_array_value()?;
        }
        "node-engine" => {
            mark_bit(&mut active.seen, PKG_NODE_ENGINE)?;
            active.pkg.node_engine = Some(cursor.parse_string_value()?.into_owned());
        }
        "optional" => {
            mark_bit(&mut active.seen, PKG_OPTIONAL)?;
            active.pkg.optional = cursor.parse_bool_value()?;
        }
        "dependencies" => {
            mark_bit(&mut active.seen, PKG_DEPENDENCIES)?;
            active.pkg.dependencies = cursor.parse_str_array_value()?;
        }
        "alias-dependencies" => {
            mark_bit(&mut active.seen, PKG_ALIAS_DEPENDENCIES)?;
            active.pkg.alias_dependencies = cursor.parse_alias_dependencies_value()?;
        }
        "optional-dependencies" => {
            mark_bit(&mut active.seen, PKG_OPTIONAL_DEPENDENCIES)?;
            active.pkg.optional_dependencies = cursor.parse_str_array_value()?;
        }
        "peers" => {
            mark_bit(&mut active.seen, PKG_PEERS)?;
            active.pkg.peers = cursor.parse_str_array_value()?;
        }
        "tarball" => {
            mark_bit(&mut active.seen, PKG_TARBALL)?;
            active.pkg.tarball = Some(cursor.parse_string_value()?.into_owned());
        }
        _ => return None,
    }
    Some(())
}

pub(crate) fn try_parse_lockfile_fast(input: &str) -> Option<Lockfile> {
    let mut cursor = Cursor::new(input);
    let mut state = ParserState::new();
    let mut segments: Vec<Cow<'_, str>> = Vec::with_capacity(6);

    loop {
        cursor.skip_ws_and_comments()?;
        if cursor.is_eof() {
            break;
        }
        if cursor.peek() == Some(b'[') {
            let is_array = cursor.parse_header(&mut segments)?;
            state.enter_header(is_array, &segments)?;
        } else {
            state.parse_kv_in_current_section(&mut cursor)?;
        }
    }

    state.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LOCKFILE_VERSION;

    fn sample_instance_id(seed: &str) -> lpm_common::PackageInstanceId {
        lpm_common::PackageInstanceId::derive(
            seed,
            "1.0.0",
            "registry+https://registry.npmjs.org",
            &format!("node_modules/{seed}"),
        )
    }

    fn rich_package(name: &str, optional: bool) -> LockedPackage {
        let dep_id = sample_instance_id(&format!("{name}-dep"));
        let peer_id = sample_instance_id(&format!("{name}-peer"));
        LockedPackage {
            instance_id: Some(sample_instance_id(name)),
            name: name.to_string(),
            version: "1.2.3-beta.1".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some("sha512-abcDEF123==".to_string()),
            unpacked_size: NonZeroU64::new(4096),
            manifest_fingerprint: Some(format!("sha256-{}", "a".repeat(64))),
            registry_signatures: vec![
                LockedRegistrySignature {
                    keyid: Some("SHA256:key1".to_string()),
                    sig: Some("MEUCIQ...".to_string()),
                },
                LockedRegistrySignature {
                    keyid: Some("SHA256:key2".to_string()),
                    sig: None,
                },
            ],
            registry_published_at: Some("2026-01-02T03:04:05.678Z".to_string()),
            os: vec!["darwin".to_string(), "linux".to_string()],
            cpu: vec!["arm64".to_string()],
            libc: vec!["glibc".to_string()],
            node_engine: Some(">=20.0.0".to_string()),
            optional,
            dependencies: vec!["dep-a@1.0.0".to_string(), "@scope/dep-b@2.0.0".to_string()],
            dependency_targets: BTreeMap::from([
                ("dep-a".to_string(), dep_id),
                ("@scope/dep-b".to_string(), dep_id),
            ]),
            alias_dependencies: vec![
                ["alias-one".to_string(), "real-one".to_string()],
                ["@scope/alias".to_string(), "@scope/real".to_string()],
            ],
            optional_dependencies: vec!["@scope/dep-b".to_string()],
            peers: vec!["react@19.0.0".to_string()],
            peer_edges: vec![
                lpm_common::PeerEdge::registry("react", "react", "19.0.0"),
                lpm_common::PeerEdge {
                    local_name: "local-peer".to_string(),
                    target_name: "local-peer".to_string(),
                    target_version: "0.0.0".to_string(),
                    target_wrapper_id: Some("directory+./local-peer".to_string()),
                    optional: true,
                },
            ],
            peer_targets: BTreeMap::from([("react".to_string(), peer_id)]),
            tarball: Some("https://registry.npmjs.org/example/-/example-1.2.3.tgz".to_string()),
        }
    }

    #[test]
    fn streaming_reader_matches_toml_from_str_for_full_lockfile_schema() {
        let mut lockfile = Lockfile::new();
        lockfile.metadata.lockfile_version = LOCKFILE_VERSION;
        lockfile.metadata.resolved_with = Some("greedy".to_string());
        lockfile.metadata.auto_isolated_peer_conflicts = true;
        lockfile.ambient_peer_installs = vec!["react".to_string(), "react-dom".to_string()];
        lockfile.removed_peers.insert(
            sample_instance_id("plugin-host"),
            vec!["legacy-peer".to_string(), "old-peer".to_string()],
        );

        lockfile.importers.insert(
            "apps/web".to_string(),
            ImporterSnapshot {
                dependencies: BTreeMap::from([
                    ("@scope/pkg".to_string(), "^1.0.0".to_string()),
                    ("react".to_string(), "19.0.0".to_string()),
                ]),
                dev_dependencies: BTreeMap::from([(
                    "typescript".to_string(),
                    "^5.8.0".to_string(),
                )]),
                optional_dependencies: BTreeMap::from([(
                    "fsevents".to_string(),
                    "^2.3.0".to_string(),
                )]),
                peer_dependencies: BTreeMap::from([("react".to_string(), ">=18".to_string())]),
                optional_peer_dependencies: vec!["react-dom".to_string()],
                lpm_overrides: BTreeMap::from([("lodash".to_string(), "4.17.21".to_string())]),
                overrides: BTreeMap::from([("foo".to_string(), "1.0.0".to_string())]),
                resolutions: BTreeMap::from([("bar".to_string(), "2.0.0".to_string())]),
                pnpm_overrides: BTreeMap::from([("baz".to_string(), "3.0.0".to_string())]),
                catalogs: BTreeMap::from([(
                    "default".to_string(),
                    BTreeMap::from([("zod".to_string(), "^3.24.0".to_string())]),
                )]),
                patches_fingerprint: Some("sha256-pfp".to_string()),
                allow_unused_patches: Some(true),
                peer_dependency_rules_fingerprint: Some("sha256-pdr".to_string()),
                package_extensions_fingerprint: Some("sha256-ext".to_string()),
                resolution_mode: Some("lowest-direct".to_string()),
                auto_install_peers: Some(false),
                dedupe_peer_dependents: Some(false),
                workspace_root_peer_providers_fingerprint: Some("sha256-wrpp".to_string()),
                locked_packages: vec!["sha256:0001".to_string(), "sha256:0002".to_string()],
                root_aliases: BTreeMap::from([("my-react".to_string(), "react".to_string())]),
                root_resolutions: BTreeMap::from([(
                    "react".to_string(),
                    LockedRootResolution {
                        instance_id: Some(sample_instance_id("react")),
                        package: "react".to_string(),
                        version: "19.0.0".to_string(),
                        source: Some("registry+https://registry.npmjs.org".to_string()),
                    },
                )]),
                ambient_peer_installs: vec!["scheduler".to_string()],
                patches: BTreeMap::from([
                    (
                        "lodash@4.17.21".to_string(),
                        LockfilePatch {
                            path: "patches/lodash@4.17.21.patch".to_string(),
                            sha256: format!("sha256-{}", "b".repeat(64)),
                            original_integrity: Some("sha512-orig==".to_string()),
                            applied: BTreeMap::new(),
                        },
                    ),
                    (
                        "zod@^3.0.0".to_string(),
                        LockfilePatch {
                            path: "patches/zod-range.patch".to_string(),
                            sha256: format!("sha256-{}", "c".repeat(64)),
                            original_integrity: None,
                            applied: BTreeMap::from([(
                                "3.24.2".to_string(),
                                LockfilePatchApplied {
                                    original_integrity: "sha512-zod3242==".to_string(),
                                },
                            )]),
                        },
                    ),
                ]),
                catalog_resolutions: BTreeMap::from([
                    ("empty-cat".to_string(), BTreeMap::new()),
                    (
                        "default".to_string(),
                        BTreeMap::from([(
                            "zod".to_string(),
                            CatalogSnapshotEntry {
                                specifier: "^3.24.0".to_string(),
                                version: "3.24.2".to_string(),
                                reference: "catalog:".to_string(),
                            },
                        )]),
                    ),
                ]),
                provenance: BTreeMap::from([(
                    "react@19.0.0#registry".to_string(),
                    LockedProvenance {
                        snapshot: lpm_common::ProvenanceSnapshot {
                            present: true,
                            publisher: Some("github:facebook/react".to_string()),
                            workflow_path: Some(".github/workflows/release.yml".to_string()),
                            workflow_ref: Some("refs/tags/v19.0.0".to_string()),
                            attestation_cert_sha256: Some("deadbeef".to_string()),
                        },
                        subject_name: "react".to_string(),
                        subject_sha512: "sha512-react==".to_string(),
                        integrated_time_secs: 1_700_000_000,
                        log_id: "log-1".to_string(),
                        log_index: -42,
                        bundle_sha256: "sha256-bundle".to_string(),
                    },
                )]),
                removed_peers: BTreeMap::from([(
                    sample_instance_id("plugin-host"),
                    vec!["legacy-peer".to_string()],
                )]),
                auto_isolated_peer_conflicts: true,
                scoped_peers: true,
            },
        );
        // Also cover an importer with only child tables (no `[importers."..."]` scalar header).
        lockfile.importers.insert(
            "packages/deps-only".to_string(),
            ImporterSnapshot {
                dependencies: BTreeMap::from([("zod".to_string(), "^3.24.0".to_string())]),
                ..ImporterSnapshot::default()
            },
        );

        lockfile.patches.insert(
            "foo@1.0.0".to_string(),
            LockfilePatch {
                path: "patches/foo.patch".to_string(),
                sha256: "sha256-123".to_string(),
                original_integrity: Some("sha512-foo==".to_string()),
                applied: BTreeMap::new(),
            },
        );
        lockfile.patches.insert(
            "bar@^2.0.0".to_string(),
            LockfilePatch {
                path: "patches/bar-range.patch".to_string(),
                sha256: "sha256-456".to_string(),
                original_integrity: None,
                applied: BTreeMap::from([(
                    "2.1.0".to_string(),
                    LockfilePatchApplied {
                        original_integrity: "sha512-bar210==".to_string(),
                    },
                )]),
            },
        );
        lockfile.catalogs.insert(
            "testing".to_string(),
            BTreeMap::from([(
                "vitest".to_string(),
                CatalogSnapshotEntry {
                    specifier: "^3.0.0".to_string(),
                    version: "3.1.0".to_string(),
                    reference: "catalog:testing".to_string(),
                },
            )]),
        );
        lockfile.provenance.insert(
            "alpha@1.0.0".to_string(),
            LockedProvenance {
                snapshot: lpm_common::ProvenanceSnapshot {
                    present: false,
                    publisher: None,
                    workflow_path: None,
                    workflow_ref: None,
                    attestation_cert_sha256: None,
                },
                subject_name: "alpha".to_string(),
                subject_sha512: "sha512-alpha".to_string(),
                integrated_time_secs: 0,
                log_id: "id".to_string(),
                log_index: 99,
                bundle_sha256: "sha256-b".to_string(),
            },
        );
        lockfile.packages = vec![
            rich_package("alpha", false),
            rich_package("@scope/beta", true),
        ];
        lockfile
            .workspace_packages
            .insert("sha256:0001".to_string(), rich_package("ws-pkg", true));
        lockfile.root_aliases.insert(
            "quote\"key".to_string(),
            "has \"quotes\" and \\backslash\tand\u{0007}ctrl".to_string(),
        );
        lockfile
            .root_aliases
            .insert("single'key".to_string(), "plain'value".to_string());
        lockfile.root_resolutions.insert(
            "alpha".to_string(),
            LockedRootResolution {
                instance_id: None,
                package: "alpha".to_string(),
                version: "1.2.3-beta.1".to_string(),
                source: None,
            },
        );

        let encoded = crate::toml_writer::serialize_lockfile_to_toml(&lockfile);
        let fast =
            try_parse_lockfile_fast(&encoded).expect("fast reader must handle canonical lockfile");
        let reference: Lockfile = toml::from_str(&encoded).unwrap();
        assert_eq!(fast, reference);
        assert_eq!(fast, lockfile);

        let pretty = toml::to_string_pretty(&lockfile).unwrap();
        let fast_pretty = try_parse_lockfile_fast(&pretty)
            .expect("fast reader must handle toml::to_string_pretty output");
        assert_eq!(fast_pretty, reference);
    }

    #[test]
    fn streaming_reader_handles_empty_packages_and_comments_and_crlf() {
        let input = "# header comment\r\npackages = [] # inline\r\n\r\n[metadata]\r\nlockfile-version = 13\r\nresolved-with = 'greedy'\r\n";
        let fast =
            try_parse_lockfile_fast(input).expect("fast reader must parse CRLF and comments");
        let reference: Lockfile = toml::from_str(input).unwrap();
        assert_eq!(fast, reference);
    }

    #[test]
    fn streaming_reader_falls_back_on_duplicate_keys_missing_required_and_invalid_toml() {
        let cases = [
            // Duplicate key inside metadata
            "[metadata]\nlockfile-version = 13\nlockfile-version = 13\n",
            // Duplicate [metadata] section
            "[metadata]\nlockfile-version = 13\n[metadata]\nresolved-with = \"greedy\"\n",
            // Missing required `version` on package
            "[metadata]\nlockfile-version = 13\n[[packages]]\nname = \"a\"\n",
            // Duplicate package key in workspace-packages
            "[metadata]\nlockfile-version = 13\n[workspace-packages.\"sha256:1\"]\nname = \"a\"\nversion = \"1.0.0\"\n[workspace-packages.\"sha256:1\"]\nname = \"b\"\nversion = \"2.0.0\"\n",
            // Duplicate dependency-targets key
            "[metadata]\nlockfile-version = 13\n[[packages]]\nname = \"a\"\nversion = \"1.0.0\"\n[packages.dependency-targets]\nb = \"0000000000000000000000000000000000000000000000000000000000000000\"\nb = \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
            // Root packages = [] followed by [[packages]]
            "packages = []\n[metadata]\nlockfile-version = 13\n[[packages]]\nname = \"a\"\nversion = \"1.0.0\"\n",
            // Zero unpacked-size (NonZeroU64 violation)
            "[metadata]\nlockfile-version = 13\n[[packages]]\nname = \"a\"\nversion = \"1.0.0\"\nunpacked-size = 0\n",
            // Missing [metadata]
            "packages = []\n",
            // Leading zero integer (invalid TOML)
            "[metadata]\nlockfile-version = 013\n",
            // Missing provenance snapshot table
            "[metadata]\nlockfile-version = 13\n[provenance.\"a@1\"]\nsubject-name = \"a\"\nsubject-sha512 = \"s\"\nintegrated-time-secs = 1\nlog-id = \"l\"\nlog-index = 1\nbundle-sha256 = \"b\"\n",
        ];

        for case in cases {
            assert!(
                try_parse_lockfile_fast(case).is_none(),
                "expected fallback for invalid/edge input:\n{case}"
            );
            assert!(
                deserialize_lockfile_from_toml(case).is_err(),
                "expected fallback toml::from_str to reject:\n{case}"
            );
        }
    }

    #[test]
    fn streaming_reader_falls_back_cleanly_on_exotic_but_valid_toml() {
        let exotic = "[metadata]\nlockfile-version = 1_3\nresolved-with = \"\"\"greedy\"\"\"\n";
        assert!(try_parse_lockfile_fast(exotic).is_none());
        let parsed = deserialize_lockfile_from_toml(exotic).unwrap();
        let reference: Lockfile = toml::from_str(exotic).unwrap();
        assert_eq!(parsed, reference);
    }

    #[test]
    fn streaming_reader_round_trips_multi_importer_workspace_union_without_fallback() {
        let mut pkg_a = LockedPackage {
            instance_id: Some(sample_instance_id("alpha")),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some(
                lpm_common::integrity::Integrity::from_bytes(
                    lpm_common::integrity::HashAlgorithm::Sha512,
                    b"alpha",
                )
                .to_string(),
            ),
            ..LockedPackage::default()
        };
        let pkg_b = LockedPackage {
            instance_id: Some(sample_instance_id("beta")),
            name: "beta".to_string(),
            version: "2.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some(
                lpm_common::integrity::Integrity::from_bytes(
                    lpm_common::integrity::HashAlgorithm::Sha512,
                    b"beta",
                )
                .to_string(),
            ),
            ..LockedPackage::default()
        };
        pkg_a.dependencies.push("beta@2.0.0".to_string());
        pkg_a
            .dependency_targets
            .insert("beta".to_string(), pkg_b.instance_id.unwrap());

        let mut member_one = Lockfile::new();
        member_one.packages = vec![pkg_a.clone(), pkg_b.clone()];
        member_one.root_resolutions.insert(
            "alpha".to_string(),
            LockedRootResolution {
                instance_id: pkg_a.instance_id,
                package: pkg_a.name.clone(),
                version: pkg_a.version.clone(),
                source: pkg_a.source.clone(),
            },
        );
        member_one.importers.insert(
            ".".to_string(),
            ImporterSnapshot {
                dependencies: BTreeMap::from([("alpha".to_string(), "^1.0.0".to_string())]),
                ..ImporterSnapshot::default()
            },
        );

        let mut member_two = Lockfile::new();
        member_two.packages = vec![pkg_b.clone()];
        member_two.root_resolutions.insert(
            "beta".to_string(),
            LockedRootResolution {
                instance_id: pkg_b.instance_id,
                package: pkg_b.name,
                version: pkg_b.version,
                source: pkg_b.source,
            },
        );
        member_two.importers.insert(
            ".".to_string(),
            ImporterSnapshot {
                dependencies: BTreeMap::from([("beta".to_string(), "^2.0.0".to_string())]),
                ..ImporterSnapshot::default()
            },
        );

        let mut union = Lockfile::new();
        union.absorb_importer("apps/web", member_one).unwrap();
        union.absorb_importer("packages/ui", member_two).unwrap();
        let encoded = union.to_toml().unwrap();

        let fast = try_parse_lockfile_fast(&encoded)
            .expect("fast reader must parse canonical multi-importer union without fallback");
        let reference: Lockfile = toml::from_str(&encoded).unwrap();
        assert_eq!(fast, reference);

        let validated = crate::ValidatedLockfile::from_toml(&encoded).unwrap();
        let projected = validated.project_importer_to_toml("apps/web").unwrap();
        let projected_fast = try_parse_lockfile_fast(&projected)
            .expect("fast reader must parse projected importer lockfile without fallback");
        let projected_ref: Lockfile = toml::from_str(&projected).unwrap();
        assert_eq!(projected_fast, projected_ref);
    }

    #[test]
    fn fast_reader_roundtrips_runtimes_section_with_checksums() {
        let mut lockfile = Lockfile::new();
        lockfile.runtimes.insert(
            "node".to_string(),
            crate::LockfileRuntime {
                version: "22.14.0".to_string(),
                checksums: BTreeMap::from([
                    (
                        "node-v22.14.0-darwin-arm64.tar.gz".to_string(),
                        "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            .to_string(),
                    ),
                    (
                        "node-v22.14.0-linux-x64.tar.gz".to_string(),
                        "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .to_string(),
                    ),
                ]),
            },
        );
        lockfile.runtimes.insert(
            "bun".to_string(),
            crate::LockfileRuntime {
                version: "1.2.4".to_string(),
                checksums: BTreeMap::from([(
                    "bun-darwin-aarch64.zip".to_string(),
                    "sha256-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                        .to_string(),
                )]),
            },
        );

        let encoded = lockfile.to_toml().unwrap();
        assert!(encoded.contains("[runtimes.node]"), "{encoded}");
        assert!(encoded.contains("[runtimes.node.checksums]"), "{encoded}");
        assert!(encoded.contains("[runtimes.bun]"), "{encoded}");

        let fast = try_parse_lockfile_fast(&encoded).expect(
            "fast reader must parse [runtimes] section with dotted filenames without fallback",
        );
        let reference: Lockfile = toml::from_str(&encoded).unwrap();
        assert_eq!(fast, reference);
        assert_eq!(fast.runtimes, lockfile.runtimes);

        // Duplicate empty [runtimes.node.checksums] header must fall back (and be rejected by TOML).
        let duplicate_empty = format!("{encoded}\n[runtimes.node.checksums]\n");
        assert!(try_parse_lockfile_fast(&duplicate_empty).is_none());

        // Workspace union must preserve [runtimes] when absorbing root importer and projecting TOML.
        let mut union = Lockfile::new();
        union.absorb_importer(".", lockfile.clone()).unwrap();
        assert_eq!(union.runtimes, lockfile.runtimes);
        let union_toml = union.to_toml().unwrap();
        let validated = crate::ValidatedLockfile::from_toml(&union_toml).unwrap();
        let projected_toml = validated.project_importer_to_toml(".").unwrap();
        let projected_fast = try_parse_lockfile_fast(&projected_toml)
            .expect("projected importer TOML with [runtimes] must fast-parse");
        assert_eq!(projected_fast.runtimes, lockfile.runtimes);
    }
}
