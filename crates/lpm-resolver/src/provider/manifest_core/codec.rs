//! Indexed lossless binary snapshot of [`CachedPackageInfo`] (Format v8).
//!
//! Layout (`MP8\0`):
//! - 4-byte magic (`MP8\0`) + 12-entry fixed section directory (96 bytes).
//! - Fixed-stride `version_index` (16 B/entry, descending semver order) lets
//!   warm range and exact-version queries locate matching version IDs in
//!   O(log V) / linear integer scan via `pread` without reading `core_strings`
//!   (~90% of file size) or running `NpmVersion::parse()` on release versions.
//! - Every offset, length, span, string ID, UTF-8 slice, and ordering invariant
//!   is validated before access so corrupted snapshots are rejected or remain
//!   safe to read without panicking.

use super::*;

const V8_MAGIC: &[u8; 4] = b"MP8\0";
const SECTION_COUNT: usize = 12;
const HEADER_BYTES: usize = 4 + SECTION_COUNT * 8;

const SEC_META: usize = 0;
const SEC_VERSION_INDEX: usize = 1;
const SEC_VERSION_RECORDS: usize = 2;
const SEC_DEPENDENCIES: usize = 3;
const SEC_PEERS: usize = 4;
const SEC_SIGNATURES: usize = 5;
const SEC_DEPRECATED: usize = 6;
const SEC_RELEASE: usize = 7;
const SEC_PLATFORM: usize = 8;
const SEC_TRUST: usize = 9;
const SEC_VERSION_LOOKUP: usize = 10;
const SEC_CORE_STRINGS: usize = 11;

const VERSION_INDEX_STRIDE: usize = 16;
const VERSION_RECORD_STRIDE: usize = 48;
const DEPENDENCY_STRIDE: usize = 13;
const PEER_STRIDE: usize = 13;
const SIGNATURE_STRIDE: usize = 8;
const TRUST_STRIDE: usize = 5;

/// Small projections are read in a single syscall; larger ones use `pread`
/// on the header, index, and selected records to skip `core_strings`.
const SINGLE_READ_THRESHOLD_BYTES: u64 = 64 * 1024;

const TRUST_METADATA_COMPLETE: u8 = 1;
const VERSIONS_COMPLETE: u8 = 1 << 1;
const PLATFORM_METADATA_COMPLETE: u8 = 1 << 2;
const RELEASE_METADATA_COMPLETE: u8 = 1 << 3;
const RELEASE_TIMES_PREDATE_PACKUMENT: u8 = 1 << 4;
const HAS_STABLE_VERSION: u8 = 1 << 5;
const HAS_ANY_VERSION_RELEASE_TIME: u8 = 1 << 6;
const KNOWN_FLAGS: u8 = TRUST_METADATA_COMPLETE
    | VERSIONS_COMPLETE
    | PLATFORM_METADATA_COMPLETE
    | RELEASE_METADATA_COMPLETE
    | RELEASE_TIMES_PREDATE_PACKUMENT
    | HAS_STABLE_VERSION
    | HAS_ANY_VERSION_RELEASE_TIME;

const VFLAG_NEEDS_PARSE: u32 = 1 << 0;
const VFLAG_IS_PRE: u32 = 1 << 1;
const VFLAG_HAS_BUILD: u32 = 1 << 2;
const VFLAG_DEPRECATED: u32 = 1 << 3;
const VFLAG_HAS_PLATFORM: u32 = 1 << 4;
const VFLAG_HAS_RELEASE: u32 = 1 << 5;
const VFLAG_HAS_TRUST: u32 = 1 << 6;
const VFLAG_KNOWN: u32 = VFLAG_NEEDS_PARSE
    | VFLAG_IS_PRE
    | VFLAG_HAS_BUILD
    | VFLAG_DEPRECATED
    | VFLAG_HAS_PLATFORM
    | VFLAG_HAS_RELEASE
    | VFLAG_HAS_TRUST;

const TRUSTED_PUBLISHER: u8 = 0;
const STAGED_PUBLISH: u8 = 1;

/// Query hint passed into [`ManifestProjection`] decoding to enable selective
/// `pread` materialization of only the version(s) needed by the caller.
#[derive(Debug, Default, Clone)]
pub(crate) enum ProjectionQuery {
    #[default]
    Full,
    Exact {
        version: NpmVersion,
    },
    Range {
        range: NpmRange,
        prefer_lowest: bool,
    },
}

/// The resolver's stored projection of one cached package history: the
/// parsed manifest tables plus the document fields the resolver reads beside
/// them.
#[derive(Debug)]
pub(crate) struct ManifestProjection {
    pub(crate) info: CachedPackageInfo,
    pub(crate) dist_tags: HashMap<String, String>,
    pub(crate) version_count: u64,
}

impl ManifestProjection {
    pub(crate) fn encode(
        info: &CachedPackageInfo,
        dist_tags: &HashMap<String, String>,
        version_count: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        info.encode_snapshot_v8(&mut out, dist_tags, version_count);
        out
    }
}

impl lpm_registry::MetadataProjection for ManifestProjection {
    /// Includes the crate version, so a release that changes how metadata is
    /// parsed never reads projections an older parser derived.
    const FORMAT: &'static str = concat!("lpm-resolver-manifest/", env!("CARGO_PKG_VERSION"), "/8");
    type Query = ProjectionQuery;

    fn decode(bytes: &[u8]) -> Option<Self> {
        decode_v8_full(bytes)
    }

    fn decode_from_reader(
        reader: &lpm_registry::ProjectionBodyReader<'_>,
        query: &Self::Query,
    ) -> Option<(Self, bool)> {
        if matches!(query, ProjectionQuery::Full) {
            let body = reader.read_all()?;
            return Some((decode_v8_full(&body)?, false));
        }
        if reader.body_len() <= SINGLE_READ_THRESHOLD_BYTES {
            let body = reader.read_all()?;
            let source = BodySource::Buffered(&body);
            return decode_v8_with_query(&source, query);
        }
        let source = BodySource::Reader(reader);
        decode_v8_with_query(&source, query)
    }
}

#[derive(Clone, Copy)]
struct SectionSpan {
    offset: u32,
    len: u32,
}

#[derive(Clone, Copy)]
struct SectionDir {
    sections: [SectionSpan; SECTION_COUNT],
}

impl SectionDir {
    fn parse(header: &[u8; HEADER_BYTES], body_len: u64) -> Option<Self> {
        if &header[0..4] != V8_MAGIC {
            return None;
        }
        let mut sections = [SectionSpan { offset: 0, len: 0 }; SECTION_COUNT];
        let mut expected_cursor: u64 = HEADER_BYTES as u64;
        for (idx, slot) in sections.iter_mut().enumerate() {
            let base = 4 + idx * 8;
            let offset = u32::from_le_bytes(header[base..base + 4].try_into().ok()?);
            let len = u32::from_le_bytes(header[base + 4..base + 8].try_into().ok()?);
            if u64::from(offset) != expected_cursor {
                return None;
            }
            let end = u64::from(offset).checked_add(u64::from(len))?;
            if end > body_len {
                return None;
            }
            expected_cursor = end;
            *slot = SectionSpan { offset, len };
        }
        if expected_cursor != body_len {
            return None;
        }
        // Validate fixed-stride section alignments & matching version counts.
        let v_idx_len = sections[SEC_VERSION_INDEX].len as usize;
        let v_rec_len = sections[SEC_VERSION_RECORDS].len as usize;
        let v_lkp_len = sections[SEC_VERSION_LOOKUP].len as usize;
        if !v_idx_len.is_multiple_of(VERSION_INDEX_STRIDE)
            || !v_rec_len.is_multiple_of(VERSION_RECORD_STRIDE)
            || !v_lkp_len.is_multiple_of(4)
        {
            return None;
        }
        let version_count = v_idx_len / VERSION_INDEX_STRIDE;
        if v_rec_len / VERSION_RECORD_STRIDE != version_count || v_lkp_len / 4 != version_count {
            return None;
        }
        if !(sections[SEC_DEPENDENCIES].len as usize).is_multiple_of(DEPENDENCY_STRIDE)
            || !(sections[SEC_PEERS].len as usize).is_multiple_of(PEER_STRIDE)
            || !(sections[SEC_SIGNATURES].len as usize).is_multiple_of(SIGNATURE_STRIDE)
            || !(sections[SEC_DEPRECATED].len as usize).is_multiple_of(4)
            || !(sections[SEC_TRUST].len as usize).is_multiple_of(TRUST_STRIDE)
        {
            return None;
        }
        Some(Self { sections })
    }

    #[inline]
    fn version_count(&self) -> usize {
        self.sections[SEC_VERSION_INDEX].len as usize / VERSION_INDEX_STRIDE
    }

    #[inline]
    fn dep_count(&self) -> usize {
        self.sections[SEC_DEPENDENCIES].len as usize / DEPENDENCY_STRIDE
    }

    #[inline]
    fn peer_count(&self) -> usize {
        self.sections[SEC_PEERS].len as usize / PEER_STRIDE
    }

    #[inline]
    fn sig_count(&self) -> usize {
        self.sections[SEC_SIGNATURES].len as usize / SIGNATURE_STRIDE
    }
}

enum BodySource<'a> {
    Buffered(&'a [u8]),
    Reader(&'a lpm_registry::ProjectionBodyReader<'a>),
}

impl<'a> BodySource<'a> {
    fn len(&self) -> u64 {
        match self {
            Self::Buffered(bytes) => bytes.len() as u64,
            Self::Reader(reader) => reader.body_len(),
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Option<()> {
        match self {
            Self::Buffered(bytes) => {
                let start = usize::try_from(offset).ok()?;
                let end = start.checked_add(buf.len())?;
                buf.copy_from_slice(bytes.get(start..end)?);
                Some(())
            }
            Self::Reader(reader) => reader.read_exact_at(offset, buf),
        }
    }

    fn read_section(&self, span: SectionSpan) -> Option<std::borrow::Cow<'a, [u8]>> {
        match self {
            Self::Buffered(bytes) => {
                let start = span.offset as usize;
                let end = start.checked_add(span.len as usize)?;
                Some(std::borrow::Cow::Borrowed(bytes.get(start..end)?))
            }
            Self::Reader(reader) => reader
                .read_vec_at(u64::from(span.offset), span.len as usize)
                .map(std::borrow::Cow::Owned),
        }
    }

    fn read_all(&self) -> Option<std::borrow::Cow<'a, [u8]>> {
        match self {
            Self::Buffered(bytes) => Some(std::borrow::Cow::Borrowed(bytes)),
            Self::Reader(reader) => reader.read_all().map(std::borrow::Cow::Owned),
        }
    }
}

struct MetaHeader {
    flags: u8,
    packument_version_count: u64,
    trust_timeline: TrustTimeline,
    modified: Option<String>,
    covered_ranges: HashSet<String>,
    workspace_versions: HashSet<NpmVersion>,
    latest_version: Option<NpmVersion>,
    latest_version_hint: Option<NpmVersion>,
    preferred_latest: Option<NpmVersion>,
    raw_dist_tags: HashMap<String, String>,
    parsed_dist_tags: HashMap<String, NpmVersion>,
    platform_hydrated_versions: HashSet<String>,
}

impl MetaHeader {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader(bytes);
        let flags = reader.u8()?;
        if flags & !KNOWN_FLAGS != 0 {
            return None;
        }
        let packument_version_count = reader.u64()?;
        let trust_timeline = TrustTimeline {
            earliest_trusted_stable: reader.optional_i64()?,
            earliest_trusted_any: reader.optional_i64()?,
            earliest_staged_stable: reader.optional_i64()?,
            earliest_staged_any: reader.optional_i64()?,
        };
        let modified = reader.optional_str()?.map(str::to_owned);
        let covered_range_count = reader.count(4)?;
        let mut covered_ranges = HashSet::with_capacity(covered_range_count);
        for _ in 0..covered_range_count {
            covered_ranges.insert(reader.str()?.to_owned());
        }
        let workspace_count = reader.count(4)?;
        let mut workspace_versions = HashSet::with_capacity(workspace_count);
        for _ in 0..workspace_count {
            workspace_versions.insert(NpmVersion::parse(reader.str()?).ok()?);
        }
        let mut optional_version = || -> Option<Option<NpmVersion>> {
            reader
                .optional_str()?
                .map(|text| NpmVersion::parse(text).ok())
                .map_or(Some(None), |version| version.map(Some))
        };
        let latest_version = optional_version()?;
        let latest_version_hint = optional_version()?;
        let preferred_latest = optional_version()?;
        let raw_dist_tag_count = reader.count(8)?;
        let mut raw_dist_tags = HashMap::with_capacity(raw_dist_tag_count);
        for _ in 0..raw_dist_tag_count {
            let tag = reader.str()?.to_owned();
            raw_dist_tags.insert(tag, reader.str()?.to_owned());
        }
        let parsed_dist_tag_count = reader.count(8)?;
        let mut parsed_dist_tags = HashMap::with_capacity(parsed_dist_tag_count);
        for _ in 0..parsed_dist_tag_count {
            let tag = reader.str()?.to_owned();
            parsed_dist_tags.insert(tag, NpmVersion::parse(reader.str()?).ok()?);
        }
        let hydrated_count = reader.count(4)?;
        let mut platform_hydrated_versions = HashSet::with_capacity(hydrated_count);
        for _ in 0..hydrated_count {
            platform_hydrated_versions.insert(reader.str()?.to_owned());
        }
        if !reader.0.is_empty() {
            return None;
        }
        Some(Self {
            flags,
            packument_version_count,
            trust_timeline,
            modified,
            covered_ranges,
            workspace_versions,
            latest_version,
            latest_version_hint,
            preferred_latest,
            raw_dist_tags,
            parsed_dist_tags,
            platform_hydrated_versions,
        })
    }
}

#[derive(Clone, Copy)]
struct VersionIndexEntry {
    major: u32,
    minor: u32,
    patch: u32,
    flags: u32,
}

#[inline]
fn read_version_index_entry(buf: &[u8], idx: usize) -> Option<VersionIndexEntry> {
    let base = idx.checked_mul(VERSION_INDEX_STRIDE)?;
    let slice = buf.get(base..base + VERSION_INDEX_STRIDE)?;
    let major = u32::from_le_bytes(slice[0..4].try_into().ok()?);
    let minor = u32::from_le_bytes(slice[4..8].try_into().ok()?);
    let patch = u32::from_le_bytes(slice[8..12].try_into().ok()?);
    let flags = u32::from_le_bytes(slice[12..16].try_into().ok()?);
    if flags & !VFLAG_KNOWN != 0 {
        return None;
    }
    Some(VersionIndexEntry {
        major,
        minor,
        patch,
        flags,
    })
}

fn parse_version_record(
    slice: &[u8],
    string_count: usize,
    dep_count: usize,
    peer_count: usize,
    sig_count: usize,
) -> Option<VersionRecord> {
    let mut reader = Reader(slice);
    let record = VersionRecord {
        text: reader.id(string_count)?,
        dependencies: reader.span(dep_count)?,
        peers: reader.span(peer_count)?,
        node_engine: reader.optional_id(string_count)?,
        tarball_url: reader.optional_id(string_count)?,
        integrity: reader.optional_id(string_count)?,
        unpacked_size: NonZeroU64::new(reader.u64()?),
        signatures: reader.span(sig_count)?,
    };
    if !reader.0.is_empty() {
        return None;
    }
    Some(record)
}

fn parse_dependency_record(slice: &[u8], string_count: usize) -> Option<DependencyRecord> {
    let mut reader = Reader(slice);
    let name = reader.id(string_count)?;
    let range = reader.id(string_count)?;
    let alias = reader.optional_id(string_count)?;
    let flags = reader.u8()?;
    (flags & !0b11 == 0 && reader.0.is_empty()).then_some(DependencyRecord {
        name,
        range,
        alias,
        optional: flags & 1 != 0,
        bundled: flags & 0b10 != 0,
    })
}

fn parse_peer_record(slice: &[u8], string_count: usize) -> Option<PeerRecord> {
    let mut reader = Reader(slice);
    let name = reader.id(string_count)?;
    let range = reader.id(string_count)?;
    let alias = reader.optional_id(string_count)?;
    let optional = reader.bool()?;
    reader.0.is_empty().then_some(PeerRecord {
        name,
        range,
        alias,
        optional,
    })
}

fn parse_signature_record(slice: &[u8], string_count: usize) -> Option<SignatureRecord> {
    let mut reader = Reader(slice);
    let keyid = reader.optional_id(string_count)?;
    let sig = reader.optional_id(string_count)?;
    reader
        .0
        .is_empty()
        .then_some(SignatureRecord { keyid, sig })
}

struct CoreStringReader<'a> {
    source: &'a BodySource<'a>,
    string_count: usize,
    spans_offset: u64,
    data_offset: u64,
    data_len: u64,
}

impl<'a> CoreStringReader<'a> {
    fn open(source: &'a BodySource<'a>, sec: SectionSpan) -> Option<Self> {
        if sec.len < 4 {
            return None;
        }
        let mut count_buf = [0u8; 4];
        source.read_exact_at(u64::from(sec.offset), &mut count_buf)?;
        let string_count = u32::from_le_bytes(count_buf) as usize;
        let spans_bytes = u64::try_from(string_count).ok()?.checked_mul(8)?;
        let header_and_spans = 4u64.checked_add(spans_bytes)?;
        if header_and_spans > u64::from(sec.len) {
            return None;
        }
        let spans_offset = u64::from(sec.offset).checked_add(4)?;
        let data_offset = u64::from(sec.offset).checked_add(header_and_spans)?;
        let data_len = u64::from(sec.len).checked_sub(header_and_spans)?;
        Some(Self {
            source,
            string_count,
            spans_offset,
            data_offset,
            data_len,
        })
    }

    fn read_string(&self, id: StringId) -> Option<String> {
        let zero_based = (id.0.get() as usize).checked_sub(1)?;
        if zero_based >= self.string_count {
            return None;
        }
        let span_off = self
            .spans_offset
            .checked_add(u64::try_from(zero_based).ok()?.checked_mul(8)?)?;
        let mut span_buf = [0u8; 8];
        self.source.read_exact_at(span_off, &mut span_buf)?;
        let start = u32::from_le_bytes(span_buf[0..4].try_into().ok()?);
        let len = u32::from_le_bytes(span_buf[4..8].try_into().ok()?);
        let end = u64::from(start).checked_add(u64::from(len))?;
        if end > self.data_len {
            return None;
        }
        let mut text_bytes = vec![0u8; len as usize];
        self.source.read_exact_at(
            self.data_offset.checked_add(u64::from(start))?,
            &mut text_bytes,
        )?;
        String::from_utf8(text_bytes).ok()
    }

    /// Read a batch of string IDs using coalesced span-table and string-data
    /// reads so sparse queries on `>64 KiB` projections issue only a handful of
    /// `pread` calls instead of two syscalls per string.
    fn read_strings_batch(
        &self,
        ids: &[StringId],
        max_total_bytes: u64,
    ) -> Option<HashMap<StringId, String>> {
        if ids.is_empty() {
            return Some(HashMap::new());
        }
        let mut unique: Vec<StringId> = ids.to_vec();
        unique.sort_unstable_by_key(|id| id.0.get());
        unique.dedup();

        // Coalesce adjacent/nearby 8-byte span entries into bounded chunks.
        const SPAN_COALESCE_GAP_ENTRIES: usize = 512;
        const SPAN_MAX_CHUNK_ENTRIES: usize = 8192;
        let mut resolved: Vec<(StringId, u32, u32)> = Vec::with_capacity(unique.len());
        let mut total_string_bytes: u64 = 0;

        let mut i = 0;
        while i < unique.len() {
            let start_idx = (unique[i].0.get() as usize).checked_sub(1)?;
            if start_idx >= self.string_count {
                return None;
            }
            let mut end_idx = start_idx;
            let mut j = i + 1;
            while j < unique.len() {
                let next_idx = (unique[j].0.get() as usize).checked_sub(1)?;
                if next_idx >= self.string_count {
                    return None;
                }
                if next_idx.saturating_sub(end_idx) <= SPAN_COALESCE_GAP_ENTRIES
                    && next_idx.saturating_sub(start_idx) < SPAN_MAX_CHUNK_ENTRIES
                {
                    end_idx = next_idx;
                    j += 1;
                } else {
                    break;
                }
            }
            let entry_count = end_idx - start_idx + 1;
            let span_off = self
                .spans_offset
                .checked_add(u64::try_from(start_idx).ok()?.checked_mul(8)?)?;
            let mut span_buf = vec![0u8; entry_count.checked_mul(8)?];
            self.source.read_exact_at(span_off, &mut span_buf)?;
            for &id in &unique[i..j] {
                let rel = (id.0.get() as usize - 1) - start_idx;
                let off = rel * 8;
                let start = u32::from_le_bytes(span_buf[off..off + 4].try_into().ok()?);
                let len = u32::from_le_bytes(span_buf[off + 4..off + 8].try_into().ok()?);
                let end = u64::from(start).checked_add(u64::from(len))?;
                if end > self.data_len {
                    return None;
                }
                total_string_bytes = total_string_bytes.checked_add(u64::from(len))?;
                if total_string_bytes > max_total_bytes {
                    return None;
                }
                resolved.push((id, start, len));
            }
            i = j;
        }

        // Coalesce nearby string payloads in data-offset order.
        resolved.sort_unstable_by_key(|&(_, start, len)| (start, len));
        const DATA_COALESCE_GAP_BYTES: u64 = 4 * 1024;
        const DATA_MAX_CHUNK_BYTES: u64 = 64 * 1024;
        let mut out = HashMap::with_capacity(resolved.len());

        let mut k = 0;
        while k < resolved.len() {
            let group_start = u64::from(resolved[k].1);
            let mut group_end = group_start.checked_add(u64::from(resolved[k].2))?;
            let mut m = k + 1;
            while m < resolved.len() {
                let next_start = u64::from(resolved[m].1);
                let next_end = next_start.checked_add(u64::from(resolved[m].2))?;
                let candidate_end = group_end.max(next_end);
                if next_start <= group_end.saturating_add(DATA_COALESCE_GAP_BYTES)
                    && candidate_end.saturating_sub(group_start) <= DATA_MAX_CHUNK_BYTES
                {
                    group_end = candidate_end;
                    m += 1;
                } else {
                    break;
                }
            }
            let chunk_len = usize::try_from(group_end.checked_sub(group_start)?).ok()?;
            let mut data_buf = vec![0u8; chunk_len];
            self.source
                .read_exact_at(self.data_offset.checked_add(group_start)?, &mut data_buf)?;
            for &(id, start, len) in &resolved[k..m] {
                let rel_start = usize::try_from(u64::from(start).checked_sub(group_start)?).ok()?;
                let rel_end = rel_start.checked_add(len as usize)?;
                let slice = data_buf.get(rel_start..rel_end)?;
                let text = std::str::from_utf8(slice).ok()?.to_owned();
                out.insert(id, text);
            }
            k = m;
        }
        Some(out)
    }
}

fn read_version_text_at(
    source: &BodySource<'_>,
    dir: &SectionDir,
    strings: &CoreStringReader<'_>,
    version_id: usize,
) -> Option<String> {
    let rec_off = u64::from(dir.sections[SEC_VERSION_RECORDS].offset).checked_add(
        u64::try_from(version_id)
            .ok()?
            .checked_mul(VERSION_RECORD_STRIDE as u64)?,
    )?;
    let mut id_buf = [0u8; 4];
    source.read_exact_at(rec_off, &mut id_buf)?;
    let raw_id = u32::from_le_bytes(id_buf);
    let text_id = NonZeroU32::new(raw_id).map(StringId)?;
    strings.read_string(text_id)
}

/// Order-preserving tuple clamping into `(u32, u32, u32)` so `version_index`
/// stays monotonically descending even when a version has a `> u32::MAX`
/// component (for example `1.4294967296.0` vs `1.4294967295.9`).
fn clamped_version_key(version: &NpmVersion) -> ((u32, u32, u32), bool) {
    let maj = u32::try_from(version.major());
    let min = u32::try_from(version.minor());
    let pat = u32::try_from(version.patch());
    let wide = maj.is_err() || min.is_err() || pat.is_err();
    let key = match (maj, min, pat) {
        (Ok(ma), Ok(mi), Ok(pa)) => (ma, mi, pa),
        (Ok(ma), Ok(mi), Err(_)) => (ma, mi, u32::MAX),
        (Ok(ma), Err(_), _) => (ma, u32::MAX, u32::MAX),
        (Err(_), _, _) => (u32::MAX, u32::MAX, u32::MAX),
    };
    (key, wide)
}

fn find_exact_version_id(
    version_index: &[u8],
    version_count: usize,
    target: &NpmVersion,
    source: &BodySource<'_>,
    dir: &SectionDir,
    strings: &CoreStringReader<'_>,
) -> Option<usize> {
    let (target_key, target_wide) = clamped_version_key(target);
    // Binary search for the first entry with (major, minor, patch) <= target_key
    // (version_index is monotonically descending).
    let mut lo = 0usize;
    let mut hi = version_count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry = read_version_index_entry(version_index, mid)?;
        if (entry.major, entry.minor, entry.patch) > target_key {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let mut idx = lo;
    while idx < version_count {
        let entry = read_version_index_entry(version_index, idx)?;
        if (entry.major, entry.minor, entry.patch) != target_key {
            break;
        }
        if !target_wide
            && entry.flags & VFLAG_NEEDS_PARSE == 0
            && !target.is_prerelease()
            && !target.has_build()
        {
            let text = read_version_text_at(source, dir, strings, idx)?;
            if version_text_matches_release(&text, entry.major, entry.minor, entry.patch) {
                return Some(idx);
            }
            return None;
        }
        let text = read_version_text_at(source, dir, strings, idx)?;
        let parsed = NpmVersion::parse(&text).ok()?;
        if parsed == *target {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Minimum projection body size (16 KiB) before indexed `pread` sparse slicing
/// is used instead of a single `read_all` full decode. Tiny projections read
/// faster in one syscall and keep `versions_complete = true` in memory.
const SPARSE_PROJECTION_MIN_BODY_BYTES: u64 = 16 * 1024;

fn decode_v8_with_query(
    source: &BodySource<'_>,
    query: &ProjectionQuery,
) -> Option<(ManifestProjection, bool)> {
    decode_v8_with_query_min_bytes(source, query, SPARSE_PROJECTION_MIN_BODY_BYTES)
}

fn decode_v8_with_query_min_bytes(
    source: &BodySource<'_>,
    query: &ProjectionQuery,
    min_sparse_body_bytes: u64,
) -> Option<(ManifestProjection, bool)> {
    let body_len = source.len();
    if body_len < HEADER_BYTES as u64 {
        return None;
    }
    if body_len < min_sparse_body_bytes {
        let all = source.read_all()?;
        return Some((decode_v8_full(&all)?, false));
    }
    let mut header = [0u8; HEADER_BYTES];
    source.read_exact_at(0, &mut header)?;
    let dir = SectionDir::parse(&header, body_len)?;
    let meta_bytes = source.read_section(dir.sections[SEC_META])?;
    let meta = MetaHeader::parse(&meta_bytes)?;

    let fallback_full = || -> Option<(ManifestProjection, bool)> {
        let all = source.read_all()?;
        Some((decode_v8_full(&all)?, false))
    };

    // Already-partial, workspace-versioned, or trust-bearing snapshots decode
    // fully so `is_partial` stays false and trust/workspace invariants are
    // preserved verbatim.
    if (meta.flags & VERSIONS_COMPLETE) == 0
        || !meta.workspace_versions.is_empty()
        || meta.trust_timeline != TrustTimeline::default()
        || dir.sections[SEC_TRUST].len > 0
    {
        return fallback_full();
    }
    let version_count = dir.version_count();
    if version_count == 0 {
        return fallback_full();
    }

    let version_index = source.read_section(dir.sections[SEC_VERSION_INDEX])?;
    let core_strings = CoreStringReader::open(source, dir.sections[SEC_CORE_STRINGS])?;

    let (chosen_ids, covered_range, include_latest_hint): (Vec<usize>, Option<String>, bool) =
        match query {
            ProjectionQuery::Full => return fallback_full(),
            ProjectionQuery::Exact { version } => {
                let id = find_exact_version_id(
                    &version_index,
                    version_count,
                    version,
                    source,
                    &dir,
                    &core_strings,
                )?;
                (vec![id], None, false)
            }
            ProjectionQuery::Range {
                range,
                prefer_lowest,
            } => {
                if range.dist_tag().is_some() || range.is_fallback() {
                    return fallback_full();
                }
                let range_allows_prerelease = range.raw().contains('-')
                    || range.is_fallback()
                    || range
                        .exact_version_ref()
                        .is_some_and(NpmVersion::is_prerelease);
                let mut winner: Option<usize> = None;
                let mut latest_non_deprecated_id: Option<usize> = None;

                if let Some(latest) = &meta.latest_version
                    && let Some(latest_id) = find_exact_version_id(
                        &version_index,
                        version_count,
                        latest,
                        source,
                        &dir,
                        &core_strings,
                    )
                {
                    let latest_entry = read_version_index_entry(&version_index, latest_id)?;
                    if latest_entry.flags & VFLAG_DEPRECATED == 0 {
                        latest_non_deprecated_id = Some(latest_id);
                        if !*prefer_lowest && range.satisfies(latest) {
                            winner = Some(latest_id);
                        }
                    } else if range.satisfies(latest) {
                        // A deprecated `latest` inside `range` must never be
                        // omitted from a sparse slice while `latest_version`
                        // remains set — fall back to full decode for parity.
                        return fallback_full();
                    }
                }

                if winner.is_none() {
                    let try_index = |idx: usize| -> Option<Option<usize>> {
                        let entry = read_version_index_entry(&version_index, idx)?;
                        if entry.flags & VFLAG_DEPRECATED != 0 {
                            return Some(None);
                        }
                        if !range_allows_prerelease && (entry.flags & VFLAG_IS_PRE != 0) {
                            return Some(None);
                        }
                        let candidate = if entry.flags & VFLAG_NEEDS_PARSE == 0 {
                            NpmVersion::new(
                                u64::from(entry.major),
                                u64::from(entry.minor),
                                u64::from(entry.patch),
                            )
                        } else {
                            let text = read_version_text_at(source, &dir, &core_strings, idx)?;
                            NpmVersion::parse(&text).ok()?
                        };
                        if range.satisfies(&candidate) {
                            Some(Some(idx))
                        } else {
                            Some(None)
                        }
                    };
                    if *prefer_lowest {
                        for idx in (0..version_count).rev() {
                            if let Some(id) = try_index(idx)? {
                                winner = Some(id);
                                break;
                            }
                        }
                    } else {
                        for idx in 0..version_count {
                            if let Some(id) = try_index(idx)? {
                                winner = Some(id);
                                break;
                            }
                        }
                    }
                }

                // If no non-deprecated match exists (all matching deprecated or no
                // match at all), fall back to full decode for exact parity.
                let Some(winner_id) = winner else {
                    return fallback_full();
                };
                let mut ids = Vec::with_capacity(2);
                ids.push(winner_id);
                if let Some(latest_id) = latest_non_deprecated_id
                    && latest_id != winner_id
                {
                    ids.push(latest_id);
                    ids.sort_unstable();
                }
                (
                    ids,
                    (!*prefer_lowest).then(|| range.raw().to_owned()),
                    latest_non_deprecated_id.is_some(),
                )
            }
        };

    let projection = materialize_sparse_v8(
        source,
        &dir,
        meta,
        &version_index,
        &core_strings,
        &chosen_ids,
        covered_range,
        include_latest_hint,
    )?;
    Some((projection, true))
}

#[allow(clippy::too_many_arguments)]
fn materialize_sparse_v8(
    source: &BodySource<'_>,
    dir: &SectionDir,
    meta: MetaHeader,
    version_index: &[u8],
    core_strings: &CoreStringReader<'_>,
    chosen_ids: &[usize],
    covered_range: Option<String>,
    include_latest_hint: bool,
) -> Option<ManifestProjection> {
    let dep_total = dir.dep_count();
    let peer_total = dir.peer_count();
    let sig_total = dir.sig_count();
    let version_count = dir.version_count();

    struct SelectedVersionRaw {
        entry: VersionIndexEntry,
        old_rec: VersionRecord,
        deps: Vec<DependencyRecord>,
        peers: Vec<PeerRecord>,
        sigs: Vec<SignatureRecord>,
    }

    let mut selected_raw = Vec::with_capacity(chosen_ids.len());
    let mut referenced_strings: Vec<StringId> = Vec::new();
    let mut deprecated_versions = Vec::new();
    let mut any_platform = false;
    let mut any_release = false;
    let mut any_trust = false;

    for (new_idx, &old_id) in chosen_ids.iter().enumerate() {
        let entry = read_version_index_entry(version_index, old_id)?;
        if entry.flags & VFLAG_DEPRECATED != 0 {
            deprecated_versions.push(u32::try_from(new_idx).ok()?);
        }
        any_platform |= (entry.flags & VFLAG_HAS_PLATFORM) != 0;
        any_release |= (entry.flags & VFLAG_HAS_RELEASE) != 0;
        any_trust |= (entry.flags & VFLAG_HAS_TRUST) != 0;

        let rec_off = u64::from(dir.sections[SEC_VERSION_RECORDS].offset).checked_add(
            u64::try_from(old_id)
                .ok()?
                .checked_mul(VERSION_RECORD_STRIDE as u64)?,
        )?;
        let mut rec_buf = [0u8; VERSION_RECORD_STRIDE];
        source.read_exact_at(rec_off, &mut rec_buf)?;
        let old_rec = parse_version_record(
            &rec_buf,
            core_strings.string_count,
            dep_total,
            peer_total,
            sig_total,
        )?;

        referenced_strings.push(old_rec.text);
        if let Some(id) = old_rec.node_engine {
            referenced_strings.push(id);
        }
        if let Some(id) = old_rec.tarball_url {
            referenced_strings.push(id);
        }
        if let Some(id) = old_rec.integrity {
            referenced_strings.push(id);
        }

        let dep_len = old_rec.dependencies.len as usize;
        let mut raw_deps = Vec::with_capacity(dep_len);
        if dep_len > 0 {
            let off = u64::from(dir.sections[SEC_DEPENDENCIES].offset).checked_add(
                u64::from(old_rec.dependencies.start).checked_mul(DEPENDENCY_STRIDE as u64)?,
            )?;
            let mut dep_buf = vec![0u8; dep_len.checked_mul(DEPENDENCY_STRIDE)?];
            source.read_exact_at(off, &mut dep_buf)?;
            for chunk in dep_buf.as_chunks::<DEPENDENCY_STRIDE>().0 {
                let dep = parse_dependency_record(chunk, core_strings.string_count)?;
                referenced_strings.push(dep.name);
                referenced_strings.push(dep.range);
                if let Some(id) = dep.alias {
                    referenced_strings.push(id);
                }
                raw_deps.push(dep);
            }
        }

        let peer_len = old_rec.peers.len as usize;
        let mut raw_peers = Vec::with_capacity(peer_len);
        if peer_len > 0 {
            let off = u64::from(dir.sections[SEC_PEERS].offset)
                .checked_add(u64::from(old_rec.peers.start).checked_mul(PEER_STRIDE as u64)?)?;
            let mut peer_buf = vec![0u8; peer_len.checked_mul(PEER_STRIDE)?];
            source.read_exact_at(off, &mut peer_buf)?;
            for chunk in peer_buf.as_chunks::<PEER_STRIDE>().0 {
                let peer = parse_peer_record(chunk, core_strings.string_count)?;
                referenced_strings.push(peer.name);
                referenced_strings.push(peer.range);
                if let Some(id) = peer.alias {
                    referenced_strings.push(id);
                }
                raw_peers.push(peer);
            }
        }

        let sig_len = old_rec.signatures.len as usize;
        let mut raw_sigs = Vec::with_capacity(sig_len);
        if sig_len > 0 {
            let off = u64::from(dir.sections[SEC_SIGNATURES].offset).checked_add(
                u64::from(old_rec.signatures.start).checked_mul(SIGNATURE_STRIDE as u64)?,
            )?;
            let mut sig_buf = vec![0u8; sig_len.checked_mul(SIGNATURE_STRIDE)?];
            source.read_exact_at(off, &mut sig_buf)?;
            for chunk in sig_buf.as_chunks::<SIGNATURE_STRIDE>().0 {
                let sig = parse_signature_record(chunk, core_strings.string_count)?;
                if let Some(id) = sig.keyid {
                    referenced_strings.push(id);
                }
                if let Some(id) = sig.sig {
                    referenced_strings.push(id);
                }
                raw_sigs.push(sig);
            }
        }

        selected_raw.push(SelectedVersionRaw {
            entry,
            old_rec,
            deps: raw_deps,
            peers: raw_peers,
            sigs: raw_sigs,
        });
    }

    let prefetched_strings =
        core_strings.read_strings_batch(&referenced_strings, core_strings.data_len)?;

    let mut pool_builder = StringPoolBuilder::default();
    let mut id_remap: HashMap<StringId, StringId> =
        HashMap::with_capacity(prefetched_strings.len());
    let mut intern_old = |old_id: StringId| -> Option<StringId> {
        if let Some(&mapped) = id_remap.get(&old_id) {
            return Some(mapped);
        }
        let text = prefetched_strings.get(&old_id)?;
        let new_id = pool_builder.intern(text);
        id_remap.insert(old_id, new_id);
        Some(new_id)
    };
    let intern_opt = |opt: Option<StringId>,
                      intern: &mut dyn FnMut(StringId) -> Option<StringId>|
     -> Option<Option<StringId>> {
        match opt {
            Some(id) => Some(Some(intern(id)?)),
            None => Some(None),
        }
    };

    let mut versions = Vec::with_capacity(selected_raw.len());
    let mut version_records = Vec::with_capacity(selected_raw.len());
    let mut dependencies = Vec::new();
    let mut peers = Vec::new();
    let mut signatures = Vec::new();

    for selected in selected_raw {
        let entry = selected.entry;
        let old_rec = selected.old_rec;

        let text_str = prefetched_strings.get(&old_rec.text)?;
        let parsed_version = if entry.flags & VFLAG_NEEDS_PARSE == 0 {
            if !version_text_matches_release(text_str, entry.major, entry.minor, entry.patch) {
                return None;
            }
            NpmVersion::new(
                u64::from(entry.major),
                u64::from(entry.minor),
                u64::from(entry.patch),
            )
        } else {
            NpmVersion::parse(text_str).ok()?
        };
        if versions
            .last()
            .is_some_and(|newer| *newer <= parsed_version)
        {
            return None;
        }
        let new_text = intern_old(old_rec.text)?;

        let dep_start_new = u32::try_from(dependencies.len()).ok()?;
        for dep in selected.deps {
            dependencies.push(DependencyRecord {
                name: intern_old(dep.name)?,
                range: intern_old(dep.range)?,
                alias: intern_opt(dep.alias, &mut intern_old)?,
                optional: dep.optional,
                bundled: dep.bundled,
            });
        }
        let new_deps_span = RecordSpan {
            start: dep_start_new,
            len: old_rec.dependencies.len,
        };

        let peer_start_new = u32::try_from(peers.len()).ok()?;
        for peer in selected.peers {
            peers.push(PeerRecord {
                name: intern_old(peer.name)?,
                range: intern_old(peer.range)?,
                alias: intern_opt(peer.alias, &mut intern_old)?,
                optional: peer.optional,
            });
        }
        let new_peers_span = RecordSpan {
            start: peer_start_new,
            len: old_rec.peers.len,
        };

        let sig_start_new = u32::try_from(signatures.len()).ok()?;
        for sig in selected.sigs {
            signatures.push(SignatureRecord {
                keyid: intern_opt(sig.keyid, &mut intern_old)?,
                sig: intern_opt(sig.sig, &mut intern_old)?,
            });
        }
        let new_sigs_span = RecordSpan {
            start: sig_start_new,
            len: old_rec.signatures.len,
        };

        let new_node_engine = intern_opt(old_rec.node_engine, &mut intern_old)?;
        let new_tarball = intern_opt(old_rec.tarball_url, &mut intern_old)?;
        let new_integrity = intern_opt(old_rec.integrity, &mut intern_old)?;

        versions.push(parsed_version);
        version_records.push(VersionRecord {
            text: new_text,
            dependencies: new_deps_span,
            peers: new_peers_span,
            node_engine: new_node_engine,
            tarball_url: new_tarball,
            integrity: new_integrity,
            unpacked_size: old_rec.unpacked_size,
            signatures: new_sigs_span,
        });
    }

    let strings = pool_builder.finish();
    for record in &version_records {
        if !names_strictly_ascending(
            &strings,
            dependencies[record.dependencies.range()]
                .iter()
                .map(|dependency| dependency.name),
        ) || !names_strictly_ascending(
            &strings,
            peers[record.peers.range()].iter().map(|peer| peer.name),
        ) {
            return None;
        }
    }

    let mut version_lookup: Vec<u32> = (0..version_records.len() as u32).collect();
    version_lookup.sort_unstable_by(|&a, &b| {
        strings
            .get(version_records[a as usize].text)
            .cmp(strings.get(version_records[b as usize].text))
    });
    if !version_lookup.windows(2).all(|pair| {
        strings.get(version_records[pair[0] as usize].text)
            < strings.get(version_records[pair[1] as usize].text)
    }) {
        return None;
    }

    // Extract sparse overlays only when a selected version has the corresponding flag bit.
    let release = if any_release {
        let rel_bytes = source.read_section(dir.sections[SEC_RELEASE])?;
        let full_rel = decode_release_overlay(&rel_bytes, version_count)?;
        filter_release_overlay(&full_rel, chosen_ids)?
    } else {
        ReleaseOverlay::default()
    };

    let platform = if any_platform {
        let plat_bytes = source.read_section(dir.sections[SEC_PLATFORM])?;
        let full_plat = decode_platform_overlay(&plat_bytes, version_count)?;
        filter_platform_overlay(&full_plat, chosen_ids)?
    } else {
        PlatformOverlay::default()
    };

    let trust: Arc<[TrustRecord]> = if any_trust {
        let trust_bytes = source.read_section(dir.sections[SEC_TRUST])?;
        let full_trust = decode_trust_records(&trust_bytes, version_count)?;
        let mut filtered = Vec::new();
        for (new_idx, &old_id) in chosen_ids.iter().enumerate() {
            if let Ok(pos) = full_trust.binary_search_by_key(&(old_id as u32), |r| r.version) {
                filtered.push(TrustRecord {
                    version: new_idx as u32,
                    evidence: full_trust[pos].evidence,
                });
            }
        }
        Arc::from(filtered)
    } else {
        Arc::from([])
    };

    let mut covered_ranges = HashSet::new();
    if let Some(range_raw) = covered_range {
        covered_ranges.insert(range_raw);
    }
    let latest_version = meta
        .latest_version
        .filter(|latest| versions.contains(latest));
    let preferred_latest = if include_latest_hint {
        latest_version.clone()
    } else {
        None
    };
    let modified_unix = meta.modified.as_deref().and_then(parse_npm_time_unix);
    let info = CachedPackageInfo {
        modified: meta.modified,
        modified_unix,
        trust_metadata_complete: meta.flags & TRUST_METADATA_COMPLETE != 0,
        release_metadata_complete: meta.flags & RELEASE_METADATA_COMPLETE != 0,
        has_any_version_release_time: meta.flags & HAS_ANY_VERSION_RELEASE_TIME != 0
            || !release.records.is_empty(),
        release_times_predate_packument: meta.flags & RELEASE_TIMES_PREDATE_PACKUMENT != 0,
        versions_complete: false,
        covered_ranges,
        workspace_versions: meta.workspace_versions,
        preserve_workspace_versions: false,
        local_override_manifests: None,
        recovered_exact_manifests: None,
        has_stable_version: meta.flags & HAS_STABLE_VERSION != 0,
        platform_metadata_complete: meta.flags & PLATFORM_METADATA_COMPLETE != 0,
        platform_hydrated_versions: meta.platform_hydrated_versions,
        latest_version,
        latest_version_hint: meta.latest_version_hint,
        preferred_latest,
        versions: Arc::from(versions),
        dist_tags: Arc::new(meta.parsed_dist_tags),
        core: Arc::new(ManifestCore {
            strings,
            versions: version_records.into_boxed_slice(),
            version_lookup: version_lookup.into_boxed_slice(),
            dependencies: dependencies.into_boxed_slice(),
            peers: peers.into_boxed_slice(),
            signatures: signatures.into_boxed_slice(),
            extension_conflicts: Box::default(),
            extension_warnings: Box::default(),
            deprecated_versions: deprecated_versions.into_boxed_slice(),
        }),
        release: Arc::new(release),
        platform: Arc::new(platform),
        trust,
        trust_timeline: meta.trust_timeline,
        expired_within_release_age_window: false,
        refused_exact_versions: None,
    };
    Some(ManifestProjection {
        info,
        dist_tags: meta.raw_dist_tags,
        version_count: meta.packument_version_count,
    })
}

fn filter_release_overlay(full: &ReleaseOverlay, chosen_ids: &[usize]) -> Option<ReleaseOverlay> {
    let mut strings = StringPoolBuilder::default();
    let mut id_remap: HashMap<StringId, StringId> = HashMap::new();
    let mut copied_bytes: u64 = 0;
    let max_bytes = full.strings.data.len() as u64;
    let mut records = Vec::new();
    for (new_idx, &old_id) in chosen_ids.iter().enumerate() {
        if let Ok(pos) = full
            .records
            .binary_search_by_key(&(old_id as u32), |r| r.version)
        {
            let old = full.records[pos];
            let published_at = if let Some(&mapped) = id_remap.get(&old.published_at) {
                mapped
            } else {
                let text = full.strings.get(old.published_at);
                copied_bytes = copied_bytes.checked_add(text.len() as u64)?;
                if copied_bytes > max_bytes {
                    return None;
                }
                let mapped = strings.intern(text);
                id_remap.insert(old.published_at, mapped);
                mapped
            };
            records.push(ReleaseRecord {
                version: new_idx as u32,
                published_at,
                published_at_unix: old.published_at_unix,
            });
        }
    }
    Some(ReleaseOverlay {
        strings: strings.finish(),
        records: records.into_boxed_slice(),
    })
}

fn filter_platform_overlay(
    full: &PlatformOverlay,
    chosen_ids: &[usize],
) -> Option<PlatformOverlay> {
    let mut strings = StringPoolBuilder::default();
    let mut id_remap: HashMap<StringId, StringId> = HashMap::new();
    let mut copied_bytes: u64 = 0;
    let max_bytes = full.strings.data.len() as u64;
    let max_values = full.values.len();
    let mut values = Vec::new();
    let mut records = Vec::new();
    for (new_idx, &old_id) in chosen_ids.iter().enumerate() {
        if let Ok(pos) = full
            .records
            .binary_search_by_key(&(old_id as u32), |r| r.version)
        {
            let old = full.records[pos];
            let mut copy_span = |span: RecordSpan| -> Option<RecordSpan> {
                let start = u32::try_from(values.len()).ok()?;
                if values.len().checked_add(span.len as usize)? > max_values {
                    return None;
                }
                for &sid in &full.values[span.range()] {
                    let mapped = if let Some(&existing) = id_remap.get(&sid) {
                        existing
                    } else {
                        let text = full.strings.get(sid);
                        copied_bytes = copied_bytes.checked_add(text.len() as u64)?;
                        if copied_bytes > max_bytes {
                            return None;
                        }
                        let new_id = strings.intern(text);
                        id_remap.insert(sid, new_id);
                        new_id
                    };
                    values.push(mapped);
                }
                Some(RecordSpan {
                    start,
                    len: span.len,
                })
            };
            let os = copy_span(old.os)?;
            let cpu = copy_span(old.cpu)?;
            let libc = copy_span(old.libc)?;
            records.push(PlatformRecord {
                version: new_idx as u32,
                os,
                cpu,
                libc,
            });
        }
    }
    Some(PlatformOverlay {
        strings: strings.finish(),
        values: values.into_boxed_slice(),
        records: records.into_boxed_slice(),
    })
}

fn decode_release_overlay(bytes: &[u8], version_count: usize) -> Option<ReleaseOverlay> {
    let mut reader = Reader(bytes);
    let strings = reader.pool()?;
    let records = (0..reader.count(9)?)
        .map(|_| {
            let version = reader.u32()?;
            let published_at = reader.id(strings.spans.len())?;
            let published_at_unix = match reader.u8()? {
                0 => None,
                1 => Some(reader.u64()? as i64),
                _ => return None,
            };
            Some(ReleaseRecord {
                version,
                published_at,
                published_at_unix,
            })
        })
        .collect::<Option<Box<[_]>>>()?;
    if !reader.0.is_empty()
        || !version_indexes_strictly_ascending(
            records.iter().map(|record| record.version),
            version_count,
        )
    {
        return None;
    }
    Some(ReleaseOverlay { strings, records })
}

fn decode_platform_overlay(bytes: &[u8], version_count: usize) -> Option<PlatformOverlay> {
    let mut reader = Reader(bytes);
    let strings = reader.pool()?;
    let values = (0..reader.count(4)?)
        .map(|_| reader.id(strings.spans.len()))
        .collect::<Option<Box<[_]>>>()?;
    let records = (0..reader.count(28)?)
        .map(|_| {
            Some(PlatformRecord {
                version: reader.u32()?,
                os: reader.span(values.len())?,
                cpu: reader.span(values.len())?,
                libc: reader.span(values.len())?,
            })
        })
        .collect::<Option<Box<[_]>>>()?;
    if !reader.0.is_empty()
        || !version_indexes_strictly_ascending(
            records.iter().map(|record| record.version),
            version_count,
        )
    {
        return None;
    }
    Some(PlatformOverlay {
        strings,
        values,
        records,
    })
}

fn decode_trust_records(bytes: &[u8], version_count: usize) -> Option<Arc<[TrustRecord]>> {
    if !bytes.len().is_multiple_of(TRUST_STRIDE) {
        return None;
    }
    let count = bytes.len() / TRUST_STRIDE;
    let mut reader = Reader(bytes);
    let trust = (0..count)
        .map(|_| {
            let version = reader.u32()?;
            let evidence = match reader.u8()? {
                TRUSTED_PUBLISHER => TrustEvidence::TrustedPublisher,
                STAGED_PUBLISH => TrustEvidence::StagedPublish,
                _ => return None,
            };
            Some(TrustRecord { version, evidence })
        })
        .collect::<Option<Arc<[_]>>>()?;
    if !version_indexes_strictly_ascending(trust.iter().map(|record| record.version), version_count)
    {
        return None;
    }
    Some(trust)
}

fn decode_core_strings(bytes: &[u8]) -> Option<StringPool> {
    let mut reader = Reader(bytes);
    let span_count = reader.count(8)?;
    let raw_spans = reader.take(span_count.checked_mul(8)?)?;
    let data = std::str::from_utf8(reader.0).ok()?;
    let mut spans = Vec::with_capacity(span_count);
    for chunk in raw_spans.as_chunks::<8>().0 {
        let start = u32::from_le_bytes(chunk[0..4].try_into().ok()?);
        let len = u32::from_le_bytes(chunk[4..8].try_into().ok()?);
        let end = (start as usize).checked_add(len as usize)?;
        if end > data.len() || !data.is_char_boundary(start as usize) || !data.is_char_boundary(end)
        {
            return None;
        }
        spans.push(TextSpan { start, len });
    }
    Some(StringPool {
        data: data.into(),
        spans: spans.into_boxed_slice(),
    })
}

fn decode_v8_full(bytes: &[u8]) -> Option<ManifestProjection> {
    if bytes.len() < HEADER_BYTES {
        return None;
    }
    let header: &[u8; HEADER_BYTES] = bytes[0..HEADER_BYTES].try_into().ok()?;
    let dir = SectionDir::parse(header, bytes.len() as u64)?;
    let slice_of = |idx: usize| -> Option<&[u8]> {
        let span = dir.sections[idx];
        let start = span.offset as usize;
        let end = start.checked_add(span.len as usize)?;
        bytes.get(start..end)
    };

    let meta = MetaHeader::parse(slice_of(SEC_META)?)?;
    let version_count = dir.version_count();
    let strings = decode_core_strings(slice_of(SEC_CORE_STRINGS)?)?;
    let string_count = strings.spans.len();

    let dep_bytes = slice_of(SEC_DEPENDENCIES)?;
    let dependencies = dep_bytes
        .as_chunks::<DEPENDENCY_STRIDE>()
        .0
        .iter()
        .map(|chunk| parse_dependency_record(chunk, string_count))
        .collect::<Option<Box<[_]>>>()?;

    let peer_bytes = slice_of(SEC_PEERS)?;
    let peers = peer_bytes
        .as_chunks::<PEER_STRIDE>()
        .0
        .iter()
        .map(|chunk| parse_peer_record(chunk, string_count))
        .collect::<Option<Box<[_]>>>()?;

    let sig_bytes = slice_of(SEC_SIGNATURES)?;
    let signatures = sig_bytes
        .as_chunks::<SIGNATURE_STRIDE>()
        .0
        .iter()
        .map(|chunk| parse_signature_record(chunk, string_count))
        .collect::<Option<Box<[_]>>>()?;

    let idx_bytes = slice_of(SEC_VERSION_INDEX)?;
    let rec_bytes = slice_of(SEC_VERSION_RECORDS)?;
    let mut versions = Vec::with_capacity(version_count);
    let mut version_records = Vec::with_capacity(version_count);
    for i in 0..version_count {
        let index_entry = read_version_index_entry(idx_bytes, i)?;
        let rec_slice = &rec_bytes[i * VERSION_RECORD_STRIDE..(i + 1) * VERSION_RECORD_STRIDE];
        let record = parse_version_record(
            rec_slice,
            string_count,
            dependencies.len(),
            peers.len(),
            signatures.len(),
        )?;
        if !names_strictly_ascending(
            &strings,
            dependencies[record.dependencies.range()]
                .iter()
                .map(|dependency| dependency.name),
        ) || !names_strictly_ascending(
            &strings,
            peers[record.peers.range()].iter().map(|peer| peer.name),
        ) {
            return None;
        }
        let text = strings.get(record.text);
        let version = if index_entry.flags & VFLAG_NEEDS_PARSE == 0 {
            if !version_text_matches_release(
                text,
                index_entry.major,
                index_entry.minor,
                index_entry.patch,
            ) {
                return None;
            }
            NpmVersion::new(
                u64::from(index_entry.major),
                u64::from(index_entry.minor),
                u64::from(index_entry.patch),
            )
        } else {
            NpmVersion::parse(text).ok()?
        };
        if versions.last().is_some_and(|newer| *newer <= version) {
            return None;
        }
        versions.push(version);
        version_records.push(record);
    }

    let lookup_bytes = slice_of(SEC_VERSION_LOOKUP)?;
    let version_lookup = lookup_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| {
            let idx = u32::from_le_bytes(*chunk);
            ((idx as usize) < version_count).then_some(idx)
        })
        .collect::<Option<Box<[_]>>>()?;
    if !version_lookup.windows(2).all(|pair| {
        strings.get(version_records[pair[0] as usize].text)
            < strings.get(version_records[pair[1] as usize].text)
    }) {
        return None;
    }

    let dep_ids_bytes = slice_of(SEC_DEPRECATED)?;
    let deprecated_versions = dep_ids_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| Some(u32::from_le_bytes(*chunk)))
        .collect::<Option<Box<[_]>>>()?;
    if !version_indexes_strictly_ascending(deprecated_versions.iter().copied(), version_count) {
        return None;
    }

    let release = decode_release_overlay(slice_of(SEC_RELEASE)?, version_count)?;
    let platform = decode_platform_overlay(slice_of(SEC_PLATFORM)?, version_count)?;
    let trust = decode_trust_records(slice_of(SEC_TRUST)?, version_count)?;

    let modified_unix = meta.modified.as_deref().and_then(parse_npm_time_unix);
    let versions_arc: Arc<[NpmVersion]> = Arc::from(versions);
    let has_stable_version = versions_arc.iter().any(|v| !v.is_prerelease());
    let trust_timeline = if trust.is_empty() {
        TrustTimeline::default()
    } else {
        build_trust_timeline(&versions_arc, &release.records, &trust)
    };
    let info = CachedPackageInfo {
        modified: meta.modified,
        modified_unix,
        trust_metadata_complete: meta.flags & TRUST_METADATA_COMPLETE != 0,
        release_metadata_complete: meta.flags & RELEASE_METADATA_COMPLETE != 0,
        has_any_version_release_time: meta.flags & HAS_ANY_VERSION_RELEASE_TIME != 0
            || !release.records.is_empty(),
        release_times_predate_packument: meta.flags & RELEASE_TIMES_PREDATE_PACKUMENT != 0,
        versions_complete: meta.flags & VERSIONS_COMPLETE != 0,
        covered_ranges: meta.covered_ranges,
        workspace_versions: meta.workspace_versions,
        preserve_workspace_versions: false,
        local_override_manifests: None,
        recovered_exact_manifests: None,
        has_stable_version,
        platform_metadata_complete: meta.flags & PLATFORM_METADATA_COMPLETE != 0,
        platform_hydrated_versions: meta.platform_hydrated_versions,
        latest_version: meta.latest_version,
        latest_version_hint: meta.latest_version_hint,
        preferred_latest: meta.preferred_latest,
        versions: versions_arc,
        dist_tags: Arc::new(meta.parsed_dist_tags),
        core: Arc::new(ManifestCore {
            strings,
            versions: version_records.into_boxed_slice(),
            version_lookup,
            dependencies,
            peers,
            signatures,
            extension_conflicts: Box::default(),
            extension_warnings: Box::default(),
            deprecated_versions,
        }),
        release: Arc::new(release),
        platform: Arc::new(platform),
        trust,
        trust_timeline,
        expired_within_release_age_window: false,
        refused_exact_versions: None,
    };
    Some(ManifestProjection {
        info,
        dist_tags: meta.raw_dist_tags,
        version_count: meta.packument_version_count,
    })
}

impl CachedPackageInfo {
    #[cfg(test)]
    pub(crate) fn encode_snapshot(&self, out: &mut Vec<u8>) {
        self.encode_snapshot_v8(out, &HashMap::new(), self.versions.len() as u64);
    }

    #[cfg(test)]
    pub(crate) fn decode_snapshot(bytes: &[u8]) -> Option<Self> {
        decode_v8_full(bytes).map(|projection| projection.info)
    }

    pub(crate) fn encode_snapshot_v8(
        &self,
        out: &mut Vec<u8>,
        raw_dist_tags: &HashMap<String, String>,
        packument_version_count: u64,
    ) {
        let base_len = out.len();
        out.extend_from_slice(V8_MAGIC);
        // Reserve 12 section descriptors (offset: u32, len: u32).
        out.resize(base_len + HEADER_BYTES, 0);

        let mut dir = [SectionSpan { offset: 0, len: 0 }; SECTION_COUNT];
        let record_section = |out: &mut Vec<u8>,
                              dir: &mut [SectionSpan; SECTION_COUNT],
                              sec: usize,
                              start: usize| {
            let offset =
                u32::try_from(start - base_len).expect("snapshot section offset bounded by u32");
            let len =
                u32::try_from(out.len() - start).expect("snapshot section length bounded by u32");
            dir[sec] = SectionSpan { offset, len };
        };

        // Section 0: Metadata Header
        let s0 = out.len();
        {
            let mut writer = Writer(out);
            let mut flags = 0;
            for (set, flag) in [
                (self.trust_metadata_complete, TRUST_METADATA_COMPLETE),
                (self.versions_complete, VERSIONS_COMPLETE),
                (self.platform_metadata_complete, PLATFORM_METADATA_COMPLETE),
                (self.release_metadata_complete, RELEASE_METADATA_COMPLETE),
                (
                    self.release_times_predate_packument,
                    RELEASE_TIMES_PREDATE_PACKUMENT,
                ),
                (self.has_stable_version, HAS_STABLE_VERSION),
                (
                    self.has_any_version_release_time(),
                    HAS_ANY_VERSION_RELEASE_TIME,
                ),
            ] {
                if set {
                    flags |= flag;
                }
            }
            writer.u8(flags);
            writer.u64(packument_version_count);
            writer.optional_i64(self.trust_timeline.earliest_trusted_stable);
            writer.optional_i64(self.trust_timeline.earliest_trusted_any);
            writer.optional_i64(self.trust_timeline.earliest_staged_stable);
            writer.optional_i64(self.trust_timeline.earliest_staged_any);
            writer.optional_str(self.modified.as_deref());

            let mut covered_ranges = self.covered_ranges.iter().collect::<Vec<_>>();
            covered_ranges.sort_unstable();
            writer.len(covered_ranges.len());
            for range in covered_ranges {
                writer.str(range);
            }
            let mut workspace_versions = self.workspace_versions.iter().collect::<Vec<_>>();
            workspace_versions.sort_unstable();
            writer.len(workspace_versions.len());
            for version in workspace_versions {
                writer.str(&version.to_string());
            }
            for version in [
                &self.latest_version,
                &self.latest_version_hint,
                &self.preferred_latest,
            ] {
                writer.optional_str(version.as_ref().map(ToString::to_string).as_deref());
            }
            let mut raw_tags = raw_dist_tags.iter().collect::<Vec<_>>();
            raw_tags.sort_unstable();
            writer.len(raw_tags.len());
            for (tag, version) in raw_tags {
                writer.str(tag);
                writer.str(version);
            }
            let mut parsed_tags = self.dist_tags.iter().collect::<Vec<_>>();
            parsed_tags.sort_unstable_by(|left, right| left.0.cmp(right.0));
            writer.len(parsed_tags.len());
            for (tag, version) in parsed_tags {
                writer.str(tag);
                writer.str(&version.to_string());
            }
            let mut platform_hydrated_versions =
                self.platform_hydrated_versions.iter().collect::<Vec<_>>();
            platform_hydrated_versions.sort_unstable();
            writer.len(platform_hydrated_versions.len());
            for version in platform_hydrated_versions {
                writer.str(version);
            }
        }
        record_section(out, &mut dir, SEC_META, s0);

        let core = &*self.core;

        // Section 1: Fixed-stride version_index (V * 16 B)
        let s1 = out.len();
        {
            let mut writer = Writer(out);
            for (idx, version) in self.versions.iter().enumerate() {
                let idx_u32 = idx as u32;
                let ((maj, min, pat), wide) = clamped_version_key(version);
                let is_pre = version.is_prerelease();
                let has_build = version.has_build();
                let mut vflags: u32 = 0;
                if is_pre || has_build || wide {
                    vflags |= VFLAG_NEEDS_PARSE;
                }
                if is_pre {
                    vflags |= VFLAG_IS_PRE;
                }
                if has_build {
                    vflags |= VFLAG_HAS_BUILD;
                }
                if core.deprecated_versions.binary_search(&idx_u32).is_ok() {
                    vflags |= VFLAG_DEPRECATED;
                }
                if self
                    .platform
                    .records
                    .binary_search_by_key(&idx_u32, |r| r.version)
                    .is_ok()
                {
                    vflags |= VFLAG_HAS_PLATFORM;
                }
                if self
                    .release
                    .records
                    .binary_search_by_key(&idx_u32, |r| r.version)
                    .is_ok()
                {
                    vflags |= VFLAG_HAS_RELEASE;
                }
                if self
                    .trust
                    .binary_search_by_key(&idx_u32, |r| r.version)
                    .is_ok()
                {
                    vflags |= VFLAG_HAS_TRUST;
                }
                writer.u32(maj);
                writer.u32(min);
                writer.u32(pat);
                writer.u32(vflags);
            }
        }
        record_section(out, &mut dir, SEC_VERSION_INDEX, s1);

        // Section 2: Fixed-stride version_records (V * 48 B)
        let s2 = out.len();
        {
            let mut writer = Writer(out);
            for version in &core.versions {
                writer.id(version.text);
                writer.span(version.dependencies);
                writer.span(version.peers);
                writer.optional_id(version.node_engine);
                writer.optional_id(version.tarball_url);
                writer.optional_id(version.integrity);
                writer.u64(version.unpacked_size.map_or(0, NonZeroU64::get));
                writer.span(version.signatures);
            }
        }
        record_section(out, &mut dir, SEC_VERSION_RECORDS, s2);

        // Section 3: Fixed-stride dependencies (D * 13 B)
        let s3 = out.len();
        {
            let mut writer = Writer(out);
            for dependency in &core.dependencies {
                writer.id(dependency.name);
                writer.id(dependency.range);
                writer.optional_id(dependency.alias);
                writer.u8(u8::from(dependency.optional) | (u8::from(dependency.bundled) << 1));
            }
        }
        record_section(out, &mut dir, SEC_DEPENDENCIES, s3);

        // Section 4: Fixed-stride peers (P * 13 B)
        let s4 = out.len();
        {
            let mut writer = Writer(out);
            for peer in &core.peers {
                writer.id(peer.name);
                writer.id(peer.range);
                writer.optional_id(peer.alias);
                writer.u8(u8::from(peer.optional));
            }
        }
        record_section(out, &mut dir, SEC_PEERS, s4);

        // Section 5: Fixed-stride signatures (S * 8 B)
        let s5 = out.len();
        {
            let mut writer = Writer(out);
            for signature in &core.signatures {
                writer.optional_id(signature.keyid);
                writer.optional_id(signature.sig);
            }
        }
        record_section(out, &mut dir, SEC_SIGNATURES, s5);

        // Section 6: Deprecated version IDs (Dep * 4 B)
        let s6 = out.len();
        {
            let mut writer = Writer(out);
            for index in &core.deprecated_versions {
                writer.u32(*index);
            }
        }
        record_section(out, &mut dir, SEC_DEPRECATED, s6);

        // Section 7: Release overlay
        let s7 = out.len();
        {
            let mut writer = Writer(out);
            writer.pool(&self.release.strings);
            writer.len(self.release.records.len());
            for record in &self.release.records {
                writer.u32(record.version);
                writer.id(record.published_at);
                match record.published_at_unix {
                    Some(seconds) => {
                        writer.u8(1);
                        writer.u64(seconds as u64);
                    }
                    None => writer.u8(0),
                }
            }
        }
        record_section(out, &mut dir, SEC_RELEASE, s7);

        // Section 8: Platform overlay
        let s8 = out.len();
        {
            let mut writer = Writer(out);
            writer.pool(&self.platform.strings);
            writer.len(self.platform.values.len());
            for value in &self.platform.values {
                writer.id(*value);
            }
            writer.len(self.platform.records.len());
            for record in &self.platform.records {
                writer.u32(record.version);
                writer.span(record.os);
                writer.span(record.cpu);
                writer.span(record.libc);
            }
        }
        record_section(out, &mut dir, SEC_PLATFORM, s8);

        // Section 9: Trust records (T * 5 B)
        let s9 = out.len();
        {
            let mut writer = Writer(out);
            for record in self.trust.iter() {
                writer.u32(record.version);
                writer.u8(match record.evidence {
                    TrustEvidence::TrustedPublisher => TRUSTED_PUBLISHER,
                    TrustEvidence::StagedPublish => STAGED_PUBLISH,
                });
            }
        }
        record_section(out, &mut dir, SEC_TRUST, s9);

        // Section 10: Version lookup (V * 4 B)
        let s10 = out.len();
        {
            let mut writer = Writer(out);
            for index in &core.version_lookup {
                writer.u32(*index);
            }
        }
        record_section(out, &mut dir, SEC_VERSION_LOOKUP, s10);

        // Section 11: Core strings (count: u32, spans: N * 8 B, data: UTF-8 bytes)
        let s11 = out.len();
        {
            let mut writer = Writer(out);
            writer.len(core.strings.spans.len());
            for span in &core.strings.spans {
                writer.u32(span.start);
                writer.u32(span.len);
            }
            out.extend_from_slice(core.strings.data.as_bytes());
        }
        record_section(out, &mut dir, SEC_CORE_STRINGS, s11);

        // Patch section directory in-place.
        for (idx, span) in dir.iter().enumerate() {
            let pos = base_len + 4 + idx * 8;
            out[pos..pos + 4].copy_from_slice(&span.offset.to_le_bytes());
            out[pos + 4..pos + 8].copy_from_slice(&span.len.to_le_bytes());
        }
    }
}

#[inline]
fn parse_strict_ascii_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let &first = bytes.first()?;
    if !first.is_ascii_digit() {
        return None;
    }
    if first == b'0' {
        if bytes.get(1).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        return Some((0, &bytes[1..]));
    }
    let mut value = u32::from(first - b'0');
    let mut idx = 1;
    while let Some(&b) = bytes.get(idx) {
        if !b.is_ascii_digit() {
            break;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        idx += 1;
    }
    Some((value, &bytes[idx..]))
}

#[inline]
fn version_text_matches_release(text: &str, major: u32, minor: u32, patch: u32) -> bool {
    let bytes = text.as_bytes();
    let Some((m, rest)) = parse_strict_ascii_u32(bytes) else {
        return false;
    };
    if m != major || rest.first() != Some(&b'.') {
        return false;
    }
    let Some((mi, rest)) = parse_strict_ascii_u32(&rest[1..]) else {
        return false;
    };
    if mi != minor || rest.first() != Some(&b'.') {
        return false;
    }
    let Some((p, rest)) = parse_strict_ascii_u32(&rest[1..]) else {
        return false;
    };
    p == patch && rest.is_empty()
}

fn names_strictly_ascending(pool: &StringPool, mut names: impl Iterator<Item = StringId>) -> bool {
    let Some(mut previous) = names.next() else {
        return true;
    };
    names.all(|name| {
        let ascending = pool.get(previous) < pool.get(name);
        previous = name;
        ascending
    })
}

fn version_indexes_strictly_ascending(
    mut indexes: impl Iterator<Item = u32>,
    version_count: usize,
) -> bool {
    let mut previous = None;
    indexes.all(|index| {
        let valid = (index as usize) < version_count && previous.is_none_or(|last| last < index);
        previous = Some(index);
        valid
    })
}

struct Writer<'a>(&'a mut Vec<u8>);

impl Writer<'_> {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn optional_i64(&mut self, value: Option<i64>) {
        match value {
            Some(v) => {
                self.u8(1);
                self.u64(v as u64);
            }
            None => self.u8(0),
        }
    }

    fn len(&mut self, len: usize) {
        self.u32(u32::try_from(len).expect("snapshot tables are bounded by u32 record indexes"));
    }

    fn str(&mut self, value: &str) {
        self.len(value.len());
        self.0.extend_from_slice(value.as_bytes());
    }

    fn optional_str(&mut self, value: Option<&str>) {
        match value {
            Some(value) => {
                self.u8(1);
                self.str(value);
            }
            None => self.u8(0),
        }
    }

    fn id(&mut self, id: StringId) {
        self.u32(id.0.get());
    }

    fn optional_id(&mut self, id: Option<StringId>) {
        self.u32(id.map_or(0, |id| id.0.get()));
    }

    fn span(&mut self, span: RecordSpan) {
        self.u32(span.start);
        self.u32(span.len);
    }

    fn pool(&mut self, pool: &StringPool) {
        self.str(&pool.data);
        self.len(pool.spans.len());
        for span in &pool.spans {
            self.u32(span.start);
            self.u32(span.len);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        let (&value, tail) = self.0.split_first()?;
        self.0 = tail;
        Some(value)
    }

    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn optional_i64(&mut self) -> Option<Option<i64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.u64()? as i64)),
            _ => None,
        }
    }

    /// Reads a table length whose items occupy at least `item_bytes` each, so
    /// a damaged length cannot request more memory than the snapshot holds.
    fn count(&mut self, item_bytes: usize) -> Option<usize> {
        let count = self.u32()? as usize;
        (count.checked_mul(item_bytes)? <= self.0.len()).then_some(count)
    }

    fn str(&mut self) -> Option<&'a str> {
        let len = self.u32()? as usize;
        std::str::from_utf8(self.take(len)?).ok()
    }

    fn optional_str(&mut self) -> Option<Option<&'a str>> {
        match self.u8()? {
            0 => Some(None),
            1 => self.str().map(Some),
            _ => None,
        }
    }

    fn id(&mut self, string_count: usize) -> Option<StringId> {
        self.optional_id(string_count)?
    }

    fn optional_id(&mut self, string_count: usize) -> Option<Option<StringId>> {
        let raw = self.u32()?;
        if raw as usize > string_count {
            return None;
        }
        Some(NonZeroU32::new(raw).map(StringId))
    }

    fn span(&mut self, table_len: usize) -> Option<RecordSpan> {
        let start = self.u32()?;
        let len = self.u32()?;
        (start as usize)
            .checked_add(len as usize)
            .filter(|end| *end <= table_len)
            .map(|_| RecordSpan { start, len })
    }

    fn pool(&mut self) -> Option<StringPool> {
        let data = self.str()?;
        let spans = (0..self.count(8)?)
            .map(|_| {
                let start = self.u32()?;
                let len = self.u32()?;
                let end = (start as usize).checked_add(len as usize)?;
                (end <= data.len()
                    && data.is_char_boundary(start as usize)
                    && data.is_char_boundary(end))
                .then_some(TextSpan { start, len })
            })
            .collect::<Option<Box<[_]>>>()?;
        Some(StringPool {
            data: data.into(),
            spans,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_registry::MetadataProjection as _;

    fn rich_info() -> CachedPackageInfo {
        let metadata: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "pkg",
            "modified": "2026-01-02T03:04:05.000Z",
            "dist-tags": {"latest": "2.0.0", "next": "3.0.0-rc.1", "broken": "not-a-version"},
            "time": {"2.0.0": "2025-12-01T00:00:00.000Z"},
            "versions": {
                "1.0.0+build.7": {
                    "name": "pkg", "version": "1.0.0+build.7",
                    "dependencies": {"shared": "^1.0.0", "alias": "npm:target@^2.0.0"},
                    "dist": {"tarball": "https://registry.invalid/pkg-1.0.0.tgz", "integrity": "sha512-one"}
                },
                "2.0.0": {
                    "name": "pkg", "version": "2.0.0",
                    "dependencies": {"shared": "^1.0.0", "résumé": "~1.2.3"},
                    "optionalDependencies": {"native": "^3.0.0"},
                    "peerDependencies": {"react": "^19.0.0", "peer-alias": "npm:react@^18"},
                    "peerDependenciesMeta": {"react": {"optional": true}},
                    "bundleDependencies": ["shared"],
                    "engines": {"node": ">=20"},
                    "os": ["darwin", "!win32"], "cpu": ["arm64"], "libc": ["glibc"],
                    "_npmUser": {"trustedPublisher": {"id": "github"}},
                    "dist": {
                        "tarball": "https://registry.invalid/pkg-2.0.0.tgz",
                        "integrity": "sha512-two",
                        "unpackedSize": 4096,
                        "signatures": [{"keyid": "SHA256:key", "sig": "signed"}, {"sig": "no-key"}]
                    }
                },
                "3.0.0-rc.1": {
                    "name": "pkg", "version": "3.0.0-rc.1",
                    "_npmUser": {"approver": "reviewer"},
                    "dist": {"tarball": "https://registry.invalid/pkg-3.0.0-rc.1.tgz", "shasum": "0123456789abcdef0123456789abcdef01234567"}
                }
            }
        }))
        .unwrap();
        let mut info = crate::provider::parse_owned_full_metadata_to_cache_info(metadata);
        info.covered_ranges
            .extend(["^2".to_owned(), "=1.0.0".to_owned()]);
        info.workspace_versions
            .insert(NpmVersion::parse("9.9.9").unwrap());
        info.preferred_latest = info.latest_version.clone();
        info
    }

    fn round_trip(info: &CachedPackageInfo) -> Option<CachedPackageInfo> {
        let mut bytes = Vec::new();
        info.encode_snapshot(&mut bytes);
        CachedPackageInfo::decode_snapshot(&bytes)
    }

    #[test]
    fn snapshots_round_trip_every_manifest_table() {
        let info = rich_info();
        assert_eq!(info.versions.len(), 3);
        assert!(info.has_platform_metadata());
        assert!(info.published_at("2.0.0").is_some());
        assert_eq!(
            info.trust_evidence("3.0.0-rc.1"),
            Some(TrustEvidence::StagedPublish)
        );
        assert_eq!(info.signatures("2.0.0").len(), 2);
        assert_eq!(
            info.dependency("1.0.0+build.7", "alias").unwrap().alias,
            Some("target")
        );
        assert_eq!(round_trip(&info).as_ref(), Some(&info));
        assert_eq!(
            round_trip(&CachedPackageInfo::empty()).as_ref(),
            Some(&CachedPackageInfo::empty())
        );
    }

    #[test]
    fn snapshots_keep_a_release_time_map_older_than_the_packument() {
        let mut info = rich_info();
        info.release_times_predate_packument = true;
        let decoded = round_trip(&info).expect("the snapshot decodes");
        assert!(decoded.release_times_predate_packument);
        assert_eq!(decoded, info);
    }

    #[test]
    fn projections_carry_the_document_fields_beside_the_tables() {
        let info = rich_info();
        let dist_tags = HashMap::from([
            ("latest".to_owned(), "2.0.0".to_owned()),
            ("broken".to_owned(), "not-a-version".to_owned()),
        ]);
        let bytes = ManifestProjection::encode(&info, &dist_tags, 4);
        let projection = ManifestProjection::decode(&bytes).unwrap();
        assert_eq!(projection.info, info);
        assert_eq!(projection.dist_tags, dist_tags);
        assert_eq!(projection.version_count, 4);
    }

    #[test]
    fn selective_range_and_exact_queries_skip_unrelated_versions_and_respect_deprecation() {
        let metadata: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "pkg",
            "dist-tags": {"latest": "7.0.0"},
            "versions": {
                "5.22.0": {
                    "name": "pkg", "version": "5.22.0",
                    "dependencies": {"a": "^1.0.0"},
                    "os": ["linux"],
                    "dist": {"tarball": "https://registry.invalid/pkg-5.22.0.tgz", "integrity": "sha512-five"}
                },
                "5.22.1": {
                    "name": "pkg", "version": "5.22.1",
                    "deprecated": "broken patch",
                    "dist": {"tarball": "https://registry.invalid/pkg-5.22.1.tgz", "integrity": "sha512-five-bad"}
                },
                "6.0.0-dev.1": {
                    "name": "pkg", "version": "6.0.0-dev.1",
                    "dist": {"tarball": "https://registry.invalid/pkg-6.0.0-dev.1.tgz", "integrity": "sha512-dev"}
                },
                "7.0.0": {
                    "name": "pkg", "version": "7.0.0",
                    "dependencies": {"b": "^2.0.0"},
                    "dist": {"tarball": "https://registry.invalid/pkg-7.0.0.tgz", "integrity": "sha512-seven"}
                }
            }
        }))
        .unwrap();
        let info = crate::provider::parse_owned_full_metadata_to_cache_info(metadata);
        let dist_tags = HashMap::from([("latest".to_owned(), "7.0.0".to_owned())]);
        let bytes = ManifestProjection::encode(&info, &dist_tags, 4);
        let source = BodySource::Buffered(&bytes);

        let range_query = ProjectionQuery::Range {
            range: NpmRange::parse("^5.22.0").unwrap(),
            prefer_lowest: false,
        };
        let (sliced, is_partial) =
            decode_v8_with_query_min_bytes(&source, &range_query, 0).unwrap();
        assert!(is_partial);
        assert!(!sliced.info.versions_complete);
        assert!(sliced.info.covered_ranges.contains("^5.22.0"));
        // Selected 5.22.0 (skipping deprecated 5.22.1) + non-deprecated latest 7.0.0.
        assert_eq!(sliced.info.versions.len(), 2);
        assert!(
            sliced
                .info
                .contains_version(&NpmVersion::parse("5.22.0").unwrap())
        );
        assert!(
            sliced
                .info
                .contains_version(&NpmVersion::parse("7.0.0").unwrap())
        );
        assert!(
            !sliced
                .info
                .contains_version(&NpmVersion::parse("5.22.1").unwrap())
        );
        assert!(sliced.info.has_platform_metadata());

        // Exact query for deprecated 5.22.1 preserves deprecation flag.
        let exact_query = ProjectionQuery::Exact {
            version: NpmVersion::parse("5.22.1").unwrap(),
        };
        let (exact_sliced, exact_partial) =
            decode_v8_with_query_min_bytes(&source, &exact_query, 0).unwrap();
        assert!(exact_partial);
        assert_eq!(exact_sliced.info.versions.len(), 1);
        assert!(
            exact_sliced
                .info
                .is_version_deprecated(&NpmVersion::parse("5.22.1").unwrap())
        );

        // Wide (> u32::MAX) version components keep monotonic version_index order
        // and resolve exact queries without false-positive clamping matches.
        let wide_meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "wide-pkg",
            "dist-tags": {"latest": "1.4294967296.0"},
            "versions": {
                "1.4294967295.9": {
                    "name": "wide-pkg", "version": "1.4294967295.9",
                    "dist": {"tarball": "https://registry.invalid/a.tgz", "integrity": "sha512-a"}
                },
                "1.4294967296.0": {
                    "name": "wide-pkg", "version": "1.4294967296.0",
                    "dist": {"tarball": "https://registry.invalid/b.tgz", "integrity": "sha512-b"}
                }
            }
        }))
        .unwrap();
        let wide_info = crate::provider::parse_owned_full_metadata_to_cache_info(wide_meta);
        let wide_bytes = ManifestProjection::encode(
            &wide_info,
            &HashMap::from([("latest".to_owned(), "1.4294967296.0".to_owned())]),
            2,
        );
        let wide_src = BodySource::Buffered(&wide_bytes);
        let exact_wide = ProjectionQuery::Exact {
            version: NpmVersion::parse("1.4294967296.0").unwrap(),
        };
        let (wide_proj, _) = decode_v8_with_query_min_bytes(&wide_src, &exact_wide, 0).unwrap();
        assert!(wide_proj.info.version_view("1.4294967296.0").is_some());
        assert!(wide_proj.info.version_view("1.4294967295.9").is_none());

        // Snapshots with trust_timeline fall back to full decode so trust invariants stay exact.
        let rich = rich_info();
        let rich_bytes = ManifestProjection::encode(
            &rich,
            &HashMap::from([("latest".to_owned(), "2.0.0".to_owned())]),
            3,
        );
        let rich_src = BodySource::Buffered(&rich_bytes);
        let (rich_proj, rich_partial) = decode_v8_with_query_min_bytes(
            &rich_src,
            &ProjectionQuery::Exact {
                version: NpmVersion::parse("2.0.0").unwrap(),
            },
            0,
        )
        .unwrap();
        assert!(!rich_partial);
        assert_eq!(rich_proj.info, rich);

        // Deprecated in-range `latest` must fall back to full decode so sparse
        // slices never expose a ghost deprecated `latest_version`.
        let dep_latest_meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "dep-latest",
            "dist-tags": {"latest": "3.2.0"},
            "versions": {
                "3.1.0": {
                    "name": "dep-latest", "version": "3.1.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": {"tarball": "https://registry.invalid/3.1.0.tgz", "integrity": "sha512-310"}
                },
                "3.2.0": {
                    "name": "dep-latest", "version": "3.2.0",
                    "deprecated": "broken latest",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": {"tarball": "https://registry.invalid/3.2.0.tgz", "integrity": "sha512-320"}
                }
            }
        }))
        .unwrap();
        let dep_latest_info =
            crate::provider::parse_owned_full_metadata_to_cache_info(dep_latest_meta);
        let dep_latest_bytes = ManifestProjection::encode(
            &dep_latest_info,
            &HashMap::from([("latest".to_owned(), "3.2.0".to_owned())]),
            2,
        );
        let dep_src = BodySource::Buffered(&dep_latest_bytes);
        let (dep_proj, dep_partial) = decode_v8_with_query_min_bytes(
            &dep_src,
            &ProjectionQuery::Range {
                range: NpmRange::parse("^3.0.0").unwrap(),
                prefer_lowest: false,
            },
            0,
        )
        .unwrap();
        assert!(
            !dep_partial,
            "deprecated in-range latest must fall back to full decode"
        );
        assert!(dep_proj.info.versions_complete);

        // Multiple versions sharing identical interned platform tokens (`os: ["linux"]`,
        // `cpu: ["x64"]`) must succeed under sparse decoding without double-counting bytes.
        let shared_plat_meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "plat-pkg",
            "dist-tags": {"latest": "2.0.0"},
            "versions": {
                "1.0.0": {
                    "name": "plat-pkg", "version": "1.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": {"tarball": "https://registry.invalid/1.0.0.tgz", "integrity": "sha512-100"}
                },
                "2.0.0": {
                    "name": "plat-pkg", "version": "2.0.0",
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": {"tarball": "https://registry.invalid/2.0.0.tgz", "integrity": "sha512-200"}
                }
            }
        }))
        .unwrap();
        let shared_plat_info =
            crate::provider::parse_owned_full_metadata_to_cache_info(shared_plat_meta);
        let shared_plat_bytes = ManifestProjection::encode(
            &shared_plat_info,
            &HashMap::from([("latest".to_owned(), "2.0.0".to_owned())]),
            2,
        );
        let shared_plat_src = BodySource::Buffered(&shared_plat_bytes);
        let (plat_proj, plat_partial) = decode_v8_with_query_min_bytes(
            &shared_plat_src,
            &ProjectionQuery::Range {
                range: NpmRange::parse("^1.0.0").unwrap(),
                prefer_lowest: false,
            },
            0,
        )
        .unwrap();
        assert!(plat_partial);
        assert_eq!(plat_proj.info.versions.len(), 2);
        assert!(plat_proj.info.has_platform_metadata());
    }

    #[test]
    fn damaged_snapshots_are_rejected_or_stay_safe_to_read() {
        let info = rich_info();
        let mut bytes = Vec::new();
        info.encode_snapshot(&mut bytes);
        for len in 0..bytes.len() {
            assert!(
                CachedPackageInfo::decode_snapshot(&bytes[..len]).is_none(),
                "truncated to {len}"
            );
        }
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(CachedPackageInfo::decode_snapshot(&extended).is_none());
        let range_query = ProjectionQuery::Range {
            range: NpmRange::parse("^2.0.0").unwrap(),
            prefer_lowest: false,
        };
        for index in 0..bytes.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut damaged = bytes.clone();
                damaged[index] ^= mask;
                if let Some(decoded) = CachedPackageInfo::decode_snapshot(&damaged) {
                    for version in decoded.versions.iter() {
                        let text = version.to_string();
                        let _ = decoded.manifest_version_owned_for(version);
                        let _ = decoded.dependencies(&text).map(Iterator::count);
                        let _ = decoded.peer_dependencies(&text).map(Iterator::count);
                        let _ = decoded.platform_is_compatible(&text);
                        let _ = decoded.trust_evidence(&text);
                        let _ = decoded.published_at_unix(&text);
                    }
                }
                let source = BodySource::Buffered(&damaged);
                if let Some((proj, _)) = decode_v8_with_query_min_bytes(&source, &range_query, 0) {
                    for version in proj.info.versions.iter() {
                        let text = version.to_string();
                        let _ = proj.info.manifest_version_owned_for(version);
                        let _ = proj.info.dependencies(&text).map(Iterator::count);
                        let _ = proj.info.peer_dependencies(&text).map(Iterator::count);
                    }
                }
            }
        }

        // Also fuzz a sparse-eligible snapshot (no workspace_versions, no trust)
        // with shared interned platform + release entries under both Range and Exact queries.
        let sparse_meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "sparse-fuzz",
            "dist-tags": {"latest": "2.0.0"},
            "versions": {
                "1.0.0": {
                    "name": "sparse-fuzz", "version": "1.0.0",
                    "dependencies": {"a": "^1.0.0"},
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": {"tarball": "https://registry.invalid/1.tgz", "integrity": "sha512-1"}
                },
                "2.0.0": {
                    "name": "sparse-fuzz", "version": "2.0.0",
                    "dependencies": {"a": "^1.0.0"},
                    "os": ["linux"], "cpu": ["x64"],
                    "dist": {"tarball": "https://registry.invalid/2.tgz", "integrity": "sha512-2"}
                }
            },
            "time": {
                "1.0.0": "2026-01-01T00:00:00.000Z",
                "2.0.0": "2026-01-01T00:00:00.000Z"
            }
        }))
        .unwrap();
        let sparse_info = crate::provider::parse_owned_full_metadata_to_cache_info(sparse_meta);
        let sparse_bytes = ManifestProjection::encode(
            &sparse_info,
            &HashMap::from([("latest".to_owned(), "2.0.0".to_owned())]),
            2,
        );
        let sparse_range = ProjectionQuery::Range {
            range: NpmRange::parse("^1.0.0").unwrap(),
            prefer_lowest: false,
        };
        let sparse_exact = ProjectionQuery::Exact {
            version: NpmVersion::parse("1.0.0").unwrap(),
        };
        for index in 0..sparse_bytes.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut damaged = sparse_bytes.clone();
                damaged[index] ^= mask;
                let source = BodySource::Buffered(&damaged);
                for query in [&sparse_range, &sparse_exact] {
                    if let Some((proj, _)) = decode_v8_with_query_min_bytes(&source, query, 0) {
                        for version in proj.info.versions.iter() {
                            let text = version.to_string();
                            let _ = proj.info.manifest_version_owned_for(version);
                            let _ = proj.info.dependencies(&text).map(Iterator::count);
                            let _ = proj.info.platform_is_compatible(&text);
                            let _ = proj.info.published_at_unix(&text);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn batched_sparse_string_reader_matches_full_decode_across_large_projection() {
        let mut versions_map = serde_json::Map::new();
        for minor in 0..140u64 {
            let ver = format!("1.{minor}.0");
            let mut deps = serde_json::Map::new();
            for dep_idx in 0..12 {
                deps.insert(
                    format!("dep-{dep_idx}-pkg-{minor}"),
                    serde_json::Value::String(format!("^{}.0.0", (dep_idx % 5) + 1)),
                );
            }
            let mut peers = serde_json::Map::new();
            peers.insert(
                "react".to_string(),
                serde_json::Value::String(">=18".to_string()),
            );
            versions_map.insert(
                ver.clone(),
                serde_json::json!({
                    "name": "large-sparse-pkg",
                    "version": ver,
                    "dependencies": deps,
                    "peerDependencies": peers,
                    "engines": { "node": ">=18.0.0" },
                    "dist": {
                        "tarball": format!("https://registry.invalid/large-sparse-pkg/-/large-sparse-pkg-1.{minor}.0.tgz"),
                        "integrity": format!("sha512-integrity-{minor}-padding-to-exceed-64kib-threshold"),
                        "unpackedSize": 1024 * (minor + 1)
                    }
                }),
            );
        }
        versions_map.insert(
            "2.0.0".to_string(),
            serde_json::json!({
                "name": "large-sparse-pkg",
                "version": "2.0.0",
                "dependencies": { "dep-0-pkg-0": "^1.0.0" },
                "peerDependencies": { "react": ">=18" },
                "engines": { "node": ">=18.0.0" },
                "dist": {
                    "tarball": "https://registry.invalid/large-sparse-pkg/-/large-sparse-pkg-2.0.0.tgz",
                    "integrity": "sha512-integrity-200-padding-to-exceed-64kib-threshold",
                    "unpackedSize": 2048
                }
            }),
        );
        let meta: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "large-sparse-pkg",
            "dist-tags": { "latest": "2.0.0" },
            "versions": versions_map
        }))
        .unwrap();
        let full_info = crate::provider::parse_owned_full_metadata_to_cache_info(meta);
        let bytes = ManifestProjection::encode(
            &full_info,
            &HashMap::from([("latest".to_owned(), "2.0.0".to_owned())]),
            141,
        );
        assert!(
            bytes.len() as u64 > SINGLE_READ_THRESHOLD_BYTES,
            "fixture projection should exceed 64 KiB sparse threshold, got {} bytes",
            bytes.len()
        );

        let source = BodySource::Buffered(&bytes);
        let (range_proj, is_partial) = decode_v8_with_query(
            &source,
            &ProjectionQuery::Range {
                range: NpmRange::parse("^1.50.0").unwrap(),
                prefer_lowest: false,
            },
        )
        .expect("sparse range decode should succeed");
        assert!(is_partial);
        assert!(!range_proj.info.versions_complete);
        assert!(range_proj.info.versions.len() <= 2);

        let expected = full_info.manifest_version_owned_for(&NpmVersion::parse("1.139.0").unwrap());
        let actual = range_proj
            .info
            .manifest_version_owned_for(&NpmVersion::parse("1.139.0").unwrap());
        assert_eq!(actual, expected);

        let (exact_proj, exact_partial) = decode_v8_with_query(
            &source,
            &ProjectionQuery::Exact {
                version: NpmVersion::parse("1.42.0").unwrap(),
            },
        )
        .expect("sparse exact decode should succeed");
        assert!(exact_partial);
        assert_eq!(exact_proj.info.versions.len(), 1);
        assert_eq!(
            exact_proj
                .info
                .manifest_version_owned_for(&NpmVersion::parse("1.42.0").unwrap()),
            full_info.manifest_version_owned_for(&NpmVersion::parse("1.42.0").unwrap())
        );
    }
}
