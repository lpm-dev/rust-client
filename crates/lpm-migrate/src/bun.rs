//! Parser for Bun lockfiles (`bun.lock` JSONC and `bun.lockb` binary).

use crate::{
    BoundedMap, MAX_PACKAGES, MigratedPackage, OrderedMap, enforce_package_limit,
    ensure_lockfile_size, read_lockfile_snapshot,
};
use lpm_common::LpmError;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

const BUN_CONVERSION_STDERR_LIMIT_BYTES: u64 = 64 * 1024;
const BUN_CONVERSION_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a bun lockfile (either `bun.lock` JSONC or `bun.lockb` binary).
pub fn parse(path: &Path) -> Result<Vec<MigratedPackage>, LpmError> {
    parse_with_options(path, true)
}

/// Parse the exact Bun lockfile selected by the caller.
pub fn parse_selected(path: &Path) -> Result<Vec<MigratedPackage>, LpmError> {
    parse_with_options(path, false)
}

fn parse_with_options(
    path: &Path,
    allow_sibling_text_fallback: bool,
) -> Result<Vec<MigratedPackage>, LpmError> {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");

    match extension {
        "lock" => parse_json_lockfile(path),
        "lockb" => parse_binary_lockfile(path, allow_sibling_text_fallback),
        _ => Err(LpmError::Migrate(format!(
            "unknown bun lockfile format: {}",
            path.display()
        ))),
    }
}

/// Parse a `bun.lock` (JSONC format, Bun v1.2+).
fn parse_json_lockfile(path: &Path) -> Result<Vec<MigratedPackage>, LpmError> {
    let content = read_lockfile_snapshot(path)?;
    parse_json_str(&content)
}

/// Zero-allocation JSONC skipper that works with `serde_json_lenient`
/// (unlike `serde::de::IgnoredAny`, which rejects trailing commas under
/// `serde_json_lenient`).
struct LenientSkip;

impl<'de> serde::Deserialize<'de> for LenientSkip {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SkipVisitor;

        impl<'de> serde::de::Visitor<'de> for SkipVisitor {
            type Value = LenientSkip;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSONC value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientSkip)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<LenientSkip>()?.is_some() {}
                Ok(LenientSkip)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map.next_entry::<LenientSkip, LenientSkip>()?.is_some() {}
                Ok(LenientSkip)
            }
        }

        deserializer.deserialize_any(SkipVisitor)
    }
}

struct LenientBool(bool);

impl<'de> serde::Deserialize<'de> for LenientBool {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LenientBool;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSONC value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(LenientBool(v))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientBool(false))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientBool(false))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientBool(false))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientBool(false))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientBool(false))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientBool(false))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<LenientSkip>()?.is_some() {}
                Ok(LenientBool(false))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map.next_entry::<LenientSkip, LenientSkip>()?.is_some() {}
                Ok(LenientBool(false))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LenientDepEntries(Vec<(String, Option<String>)>);

impl<'de> serde::Deserialize<'de> for LenientDepEntries {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LenientDepEntries;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a dependency map or non-object value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some(key) = map.next_key::<String>()? {
                    let spec = map.next_value::<LenientOptString>()?.0;
                    entries.push((key, spec));
                }
                Ok(LenientDepEntries(entries))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientDepEntries(Vec::new()))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<LenientSkip>()?.is_some() {}
                Ok(LenientDepEntries(Vec::new()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LenientOptString(Option<String>);

impl<'de> serde::Deserialize<'de> for LenientOptString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LenientOptString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string or any JSONC value")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(LenientOptString(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(LenientOptString(Some(v)))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientOptString(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientOptString(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientOptString(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientOptString(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientOptString(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientOptString(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<LenientSkip>()?.is_some() {}
                Ok(LenientOptString(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map.next_entry::<LenientSkip, LenientSkip>()?.is_some() {}
                Ok(LenientOptString(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LenientStringOrList(Vec<String>);

impl<'de> serde::Deserialize<'de> for LenientStringOrList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LenientStringOrList;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string, string array, or any JSONC value")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(vec![v.to_owned()]))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(vec![v]))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<LenientOptString>()? {
                    if let Some(s) = item.0 {
                        out.push(s);
                    }
                }
                Ok(LenientStringOrList(out))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(Vec::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(Vec::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(Vec::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(Vec::new()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(Vec::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientStringOrList(Vec::new()))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map.next_entry::<LenientSkip, LenientSkip>()?.is_some() {}
                Ok(LenientStringOrList(Vec::new()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Platform selectors (`os` / `cpu`) recorded on a `bun.lock` package entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BunPackagePlatform {
    pub os: Vec<String>,
    pub cpu: Vec<String>,
}

impl BunPackagePlatform {
    pub fn is_platform_specific(&self) -> bool {
        !self.os.is_empty() || !self.cpu.is_empty()
    }
}

#[derive(Default)]
struct BunMetadata {
    dependencies: Vec<(String, Option<String>)>,
    optional_dependencies: Vec<(String, Option<String>)>,
    os: Vec<String>,
    cpu: Vec<String>,
    is_optional: bool,
    is_dev: bool,
}

enum BunTupleElement {
    String(String),
    Object(BunMetadata),
    Other,
}

impl<'de> serde::Deserialize<'de> for BunTupleElement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = BunTupleElement;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Bun package tuple element")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BunTupleElement::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(BunTupleElement::String(v))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut meta = BunMetadata::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "dependencies" => {
                            meta.dependencies = map.next_value::<LenientDepEntries>()?.0;
                        }
                        "optionalDependencies" => {
                            meta.optional_dependencies = map.next_value::<LenientDepEntries>()?.0;
                        }
                        "os" => {
                            meta.os = map.next_value::<LenientStringOrList>()?.0;
                        }
                        "cpu" => {
                            meta.cpu = map.next_value::<LenientStringOrList>()?.0;
                        }
                        "optional" => meta.is_optional = map.next_value::<LenientBool>()?.0,
                        "dev" => meta.is_dev = map.next_value::<LenientBool>()?.0,
                        _ => {
                            map.next_value::<LenientSkip>()?;
                        }
                    }
                }
                Ok(BunTupleElement::Object(meta))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BunTupleElement::Other)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BunTupleElement::Other)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BunTupleElement::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BunTupleElement::Other)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BunTupleElement::Other)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BunTupleElement::Other)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<LenientSkip>()?.is_some() {}
                Ok(BunTupleElement::Other)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum BunPackageValue {
    Array(Vec<BunTupleElement>),
    NonArray,
}

impl<'de> serde::Deserialize<'de> for BunPackageValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = BunPackageValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Bun package tuple array")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut elements = Vec::with_capacity(4);
                while let Some(element) = seq.next_element::<BunTupleElement>()? {
                    if elements.len() < 4 {
                        elements.push(element);
                    }
                }
                Ok(BunPackageValue::Array(elements))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BunPackageValue::NonArray)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map.next_entry::<LenientSkip, LenientSkip>()?.is_some() {}
                Ok(BunPackageValue::NonArray)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// One decoded Bun lockfile snapshot including direct per-importer pins and
/// `(name, version)`-keyed platform constraints.
#[derive(Debug)]
pub struct ParsedBunLockfile {
    pub packages: Vec<MigratedPackage>,
    pub direct_pins: crate::DirectImporterPins,
    pub platform_constraints: std::collections::BTreeMap<(String, String), BunPackagePlatform>,
}

#[derive(Default)]
struct BunWorkspaceEntry {
    name: Option<String>,
    dependencies: Vec<(String, Option<String>)>,
    dev_dependencies: Vec<(String, Option<String>)>,
    optional_dependencies: Vec<(String, Option<String>)>,
}

impl<'de> serde::Deserialize<'de> for BunWorkspaceEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = BunWorkspaceEntry;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a Bun workspace entry")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = BunWorkspaceEntry::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            out.name = map
                                .next_value::<LenientStringOrList>()?
                                .0
                                .into_iter()
                                .next();
                        }
                        "dependencies" => {
                            out.dependencies = map.next_value::<LenientDepEntries>()?.0;
                        }
                        "devDependencies" => {
                            out.dev_dependencies = map.next_value::<LenientDepEntries>()?.0;
                        }
                        "optionalDependencies" => {
                            out.optional_dependencies = map.next_value::<LenientDepEntries>()?.0;
                        }
                        _ => {
                            map.next_value::<LenientSkip>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BunWorkspaceEntry::default())
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<LenientSkip>()?.is_some() {}
                Ok(BunWorkspaceEntry::default())
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Parse a Bun text lockfile with comments and trailing commas.
pub fn parse_json_str(content: &str) -> Result<Vec<MigratedPackage>, LpmError> {
    parse_json_str_with_metadata(content).map(|parsed| parsed.packages)
}

/// Single-pass bounded parser for `bun.lock` returning packages, direct
/// per-importer pins keyed by local dependency name, and `(name, version)`
/// platform constraints.
pub fn parse_json_str_with_metadata(content: &str) -> Result<ParsedBunLockfile, LpmError> {
    type Packages = BoundedMap<OrderedMap<String, BunPackageValue>, MAX_PACKAGES>;
    type Workspaces = BoundedMap<OrderedMap<String, BunWorkspaceEntry>, MAX_PACKAGES>;
    struct LockfileVisitor;
    impl<'de> serde::de::Visitor<'de> for LockfileVisitor {
        type Value = (Option<Workspaces>, Option<Packages>);

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a Bun lockfile object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut workspaces = None;
            let mut packages = None;
            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "workspaces" => {
                        workspaces = map.next_value::<Option<Workspaces>>()?;
                    }
                    "packages" => {
                        if packages.is_some() {
                            return Err(serde::de::Error::duplicate_field("packages"));
                        }
                        packages = Some(map.next_value()?);
                    }
                    _ => {
                        map.next_value::<LenientSkip>()?;
                    }
                }
            }
            Ok((workspaces, packages))
        }
    }

    let mut deserializer = serde_json_lenient::Deserializer::from_str(content);
    let (workspaces, lockfile) =
        serde::Deserializer::deserialize_map(&mut deserializer, LockfileVisitor)
            .and_then(|decoded| deserializer.end().map(|()| decoded))
            .map_err(|e| LpmError::Migrate(format!("failed to parse bun.lock: {e}")))?;

    let packages = lockfile
        .as_ref()
        .ok_or_else(|| LpmError::Migrate("bun.lock has no 'packages' block".to_string()))?;
    enforce_package_limit(packages.len())?;

    // Preserve package locations so nested dependencies resolve to their nearest version.
    // Each package entry's arr[0] is "name@version" with the exact resolved version.
    let mut version_lookup: HashMap<String, String> = HashMap::with_capacity(packages.len());
    for (key, value) in packages.iter() {
        if let BunPackageValue::Array(arr) = value
            && let Some(BunTupleElement::String(nv)) = arr.first()
        {
            let (n, v) = split_name_version(nv);
            if !n.is_empty() && !v.is_empty() {
                version_lookup.insert(key.clone(), v);
            }
        }
    }

    let mut result = Vec::with_capacity(packages.len());
    let mut platform_constraints = std::collections::BTreeMap::new();

    for (key, value) in packages.iter() {
        let arr = match value {
            BunPackageValue::Array(a) => a,
            BunPackageValue::NonArray => {
                return Err(LpmError::Migrate(format!(
                    "bun.lock: package entry must be an array: {key}"
                )));
            }
        };

        if arr.is_empty() {
            return Err(LpmError::Migrate(format!(
                "bun.lock: empty package entry: {key}"
            )));
        }

        let name_version = match &arr[0] {
            BunTupleElement::String(s) => s.as_str(),
            _ => {
                return Err(LpmError::Migrate(format!(
                    "bun.lock: package resolution must be text: {key}"
                )));
            }
        };
        let (name, version) = split_name_version(name_version);
        if name.is_empty() || version.is_empty() {
            return Err(LpmError::Migrate(format!(
                "bun.lock: invalid package resolution: {key}"
            )));
        }
        let (resolved, integrity, metadata) = if lpm_semver::Version::parse(&version).is_ok() {
            let source = match arr.get(1) {
                Some(BunTupleElement::String(s)) => s.as_str(),
                _ => {
                    return Err(LpmError::Migrate(format!(
                        "bun.lock: missing package source: {key}"
                    )));
                }
            };
            let (metadata, integrity) = match (arr.get(2), arr.get(3)) {
                (
                    Some(BunTupleElement::Object(metadata)),
                    Some(BunTupleElement::String(integrity)),
                ) => (metadata, integrity.as_str()),
                // Retain compatibility with files accepted by older CLI releases.
                (
                    Some(BunTupleElement::String(integrity)),
                    Some(BunTupleElement::Object(metadata)),
                ) => (metadata, integrity.as_str()),
                _ => {
                    return Err(LpmError::Migrate(format!(
                        "bun.lock: invalid package metadata or integrity: {key}"
                    )));
                }
            };
            (
                if source.is_empty() {
                    None
                } else {
                    Some(source.to_owned())
                },
                (!integrity.is_empty()).then(|| integrity.to_owned()),
                Some(metadata),
            )
        } else {
            let supported_reference = [
                "workspace:",
                "root:",
                "file:",
                "link:",
                "git:",
                "git+",
                "github:",
                "http://",
                "https://",
                "./",
                "../",
                "/",
                "~/",
            ]
            .iter()
            .any(|prefix| version.starts_with(prefix))
                || version.ends_with(".tgz");
            let meta = match arr.get(1) {
                None => None,
                Some(BunTupleElement::Object(meta)) => Some(meta),
                Some(_) => {
                    return Err(LpmError::Migrate(format!(
                        "bun.lock: invalid non-registry package entry: {key}"
                    )));
                }
            };
            if !supported_reference {
                return Err(LpmError::Migrate(format!(
                    "bun.lock: invalid non-registry package entry: {key}"
                )));
            }
            let source = if version.starts_with("root:") {
                "workspace:root".to_owned()
            } else if ["workspace:", "file:", "link:", "git:", "git+", "github:"]
                .iter()
                .any(|prefix| version.starts_with(prefix))
            {
                version.clone()
            } else {
                format!("file:{version}")
            };
            (Some(source), None, meta)
        };

        let mut dependencies = metadata.map_or_else(Vec::new, |m| {
            resolve_bun_dep_list(&m.dependencies, key, &version_lookup)
        });
        if let Some(m) = metadata
            && !m.optional_dependencies.is_empty()
        {
            dependencies.extend(resolve_bun_dep_list(
                &m.optional_dependencies,
                key,
                &version_lookup,
            ));
        }

        if let Some(m) = metadata
            && (!m.os.is_empty() || !m.cpu.is_empty())
            && lpm_semver::Version::parse(&version).is_ok()
        {
            platform_constraints.insert(
                (name.clone(), version.clone()),
                BunPackagePlatform {
                    os: m.os.clone(),
                    cpu: m.cpu.clone(),
                },
            );
        }

        let is_optional = metadata.is_some_and(|m| m.is_optional);
        let is_dev = metadata.is_some_and(|m| m.is_dev);

        result.push(MigratedPackage {
            lockfile_key: None,
            name,
            version,
            resolved,
            integrity,
            dependencies,
            is_optional,
            is_dev,
            published_as: None,
            fetched_from: crate::FetchedFrom::Registry,
        });
    }

    let mut direct_pins = crate::DirectImporterPins::new();
    if let Some(workspaces) = workspaces.as_ref() {
        for (ws_key, ws_entry) in workspaces.iter() {
            let mut imp_pins = std::collections::BTreeMap::new();
            for (dep_name, raw_spec) in ws_entry
                .dependencies
                .iter()
                .chain(ws_entry.dev_dependencies.iter())
                .chain(ws_entry.optional_dependencies.iter())
            {
                if raw_spec
                    .as_deref()
                    .is_some_and(|spec| spec.starts_with("workspace:"))
                {
                    continue;
                }
                // Root workspace dependencies resolve against top-level packages directly;
                // nested workspace overrides are keyed by the workspace package's declared
                // `name` (e.g. `"@acme/app/ms"`), falling back to relative path then hoisted root.
                let found = if ws_key.is_empty() {
                    version_lookup.get(dep_name)
                } else {
                    ws_entry
                        .name
                        .as_deref()
                        .filter(|n| !n.is_empty())
                        .and_then(|ws_name| version_lookup.get(&format!("{ws_name}/{dep_name}")))
                        .or_else(|| version_lookup.get(&format!("{ws_key}/{dep_name}")))
                        .or_else(|| version_lookup.get(dep_name))
                };
                if let Some(version) = found
                    && lpm_semver::Version::parse(version).is_ok()
                {
                    imp_pins.insert(dep_name.clone(), version.clone());
                }
            }
            if !imp_pins.is_empty() {
                let normalized = if ws_key.is_empty() {
                    ".".to_owned()
                } else {
                    ws_key.trim_start_matches("./").replace('\\', "/")
                };
                direct_pins.insert(normalized, imp_pins);
            }
        }
    }

    // Sort for deterministic output
    result.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    enforce_package_limit(result.len())?;
    Ok(ParsedBunLockfile {
        packages: result,
        direct_pins,
        platform_constraints,
    })
}

/// Extract per-`(name, version)` `os` / `cpu` platform constraints from a `bun.lock` snapshot.
pub fn extract_platform_constraints(
    content: &str,
) -> std::collections::BTreeMap<(String, String), BunPackagePlatform> {
    parse_json_str_with_metadata(content)
        .map(|parsed| parsed.platform_constraints)
        .unwrap_or_default()
}

/// Extract direct per-importer locked semver versions from a `bun.lock` snapshot.
pub fn extract_direct_pins(content: &str) -> crate::DirectImporterPins {
    parse_json_str_with_metadata(content)
        .map(|parsed| parsed.direct_pins)
        .unwrap_or_default()
}

/// Handle `bun.lockb` (binary format).
///
/// Strategy:
/// 1. Look for `bun.lock` (JSON) alongside it — if found, parse that instead.
/// 2. Try running `bun bun.lockb` to get a text representation.
/// 3. Fail with a clear error message.
fn parse_binary_lockfile(
    path: &Path,
    allow_sibling_text_fallback: bool,
) -> Result<Vec<MigratedPackage>, LpmError> {
    ensure_lockfile_size(path)?;
    // Try bun.lock (JSON) alongside bun.lockb
    let json_path = path.with_extension("lock");
    if allow_sibling_text_fallback && json_path.exists() {
        tracing::info!(
            "found bun.lock alongside bun.lockb, using JSON format: {}",
            json_path.display()
        );
        return parse_json_lockfile(&json_path);
    }

    let input = lpm_common::read_file_capped(path, crate::FOREIGN_LOCKFILE_SIZE_CAP_BYTES)
        .map_err(|error| {
            crate::bounded_read_error(
                format_args!("failed to snapshot Bun lockfile {}", path.display()),
                error,
            )
        })?;
    parse_binary_bytes(&input)
}

/// Parse raw `bun.lockb` binary bytes inside an isolated `0o700` temporary
/// directory without reading or mutating any files in the project directory.
pub fn parse_binary_bytes(input: &[u8]) -> Result<Vec<MigratedPackage>, LpmError> {
    if input.len() as u64 > crate::FOREIGN_LOCKFILE_SIZE_CAP_BYTES {
        return Err(LpmError::Migrate(format!(
            "Bun lockfile exceeds size limit ({} bytes)",
            crate::FOREIGN_LOCKFILE_SIZE_CAP_BYTES
        )));
    }
    // Bun reads `bun.lockb` from the directory of the path it's given,
    // whatever that path's file name, so the snapshot goes into a directory
    // of its own that only this user can enter. A shared temp directory
    // would let anyone who planted a `bun.lockb` there choose what gets
    // converted.
    let mut dir_builder = tempfile::Builder::new();
    dir_builder.prefix("lpm-bun-lock-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        dir_builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let snapshot_dir = dir_builder.tempdir().map_err(LpmError::Io)?;
    let snapshot_path = snapshot_dir.path().join("bun.lockb");
    let mut snapshot = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&snapshot_path)
        .map_err(LpmError::Io)?;
    snapshot.write_all(input).map_err(LpmError::Io)?;
    snapshot.flush().map_err(LpmError::Io)?;
    drop(snapshot);

    let output = run_bun_converter(&snapshot_path, BUN_CONVERSION_TIMEOUT)?;
    if output.trim_start().starts_with('{') {
        parse_json_str(&output)
    } else {
        crate::yarn::parse_str(&output)
    }
}

fn run_bun_converter(path: &Path, timeout: Duration) -> Result<String, LpmError> {
    run_bun_converter_with(path, timeout, signal_bun_converter)
}

fn run_bun_converter_with(
    path: &Path,
    timeout: Duration,
    mut stop: impl FnMut(&mut std::process::Child) -> std::io::Result<()>,
) -> Result<String, LpmError> {
    let mut command = std::process::Command::new("bun");
    command
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Run beside the snapshot so the project's bunfig.toml and .env stay
    // out of the conversion, without the credentials LPM was given.
    if let Some(dir) = path.parent() {
        command.current_dir(dir);
    }
    lpm_common::child_env::strip_inherited_env_hooks(&mut command);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                LpmError::NotFound(
                    "cannot parse bun.lockb: 'bun' binary not found.\n\
                     Install bun (https://bun.sh) or generate bun.lock with: bun install --save-text-lockfile"
                        .to_string(),
                )
            } else {
                LpmError::Migrate(format!("failed to start Bun lockfile converter: {error}"))
            }
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| LpmError::Internal("Bun converter stdout was not captured".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| LpmError::Internal("Bun converter stderr was not captured".into()))?;
    let (sender, receiver) = std::sync::mpsc::channel();
    let stdout_sender = sender.clone();
    let stdout_reader = std::thread::spawn(move || {
        let result = lpm_common::read_stream_capped(stdout, crate::FOREIGN_LOCKFILE_SIZE_CAP_BYTES);
        let _ = stdout_sender.send((true, result));
    });
    let stderr_reader = std::thread::spawn(move || {
        let result = lpm_common::read_stream_capped(stderr, BUN_CONVERSION_STDERR_LIMIT_BYTES);
        let _ = sender.send((false, result));
    });

    let started = Instant::now();
    let mut stdout_result = None;
    let mut stderr_result = None;
    let mut stream_error = None;
    let status = loop {
        while let Ok((is_stdout, result)) = receiver.try_recv() {
            if let Err(error) = &result {
                stream_error = Some((
                    is_stdout,
                    std::io::Error::new(error.kind(), error.to_string()),
                ));
            }
            if is_stdout {
                stdout_result = Some(result);
            } else {
                stderr_result = Some(result);
            }
        }
        if let Some((is_stdout, error)) = &stream_error {
            match terminate_bun_converter_with(&mut child, &mut stop) {
                Ok(status) => break status,
                Err(stop_error) => {
                    return Err(with_cleanup_failure(
                        stream_limit_message(*is_stdout, error),
                        Err(stop_error),
                    ));
                }
            }
        }
        // Keep the child unreaped while descendants may hold its pipes, so its
        // process-group identifier cannot be reused before timeout cleanup.
        if stdout_result.is_some()
            && stderr_result.is_some()
            && let Some(status) = child.try_wait().map_err(LpmError::Io)?
        {
            break status;
        }
        if started.elapsed() >= timeout {
            let timed_out = format!(
                "Bun lockfile conversion timed out after {} seconds",
                timeout.as_secs_f64()
            );
            let cleanup = terminate_bun_converter_with(&mut child, &mut stop)
                .and_then(|_| join_bun_converter_readers(stdout_reader, stderr_reader));
            return Err(with_cleanup_failure(timed_out, cleanup));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let joined = join_bun_converter_readers(stdout_reader, stderr_reader);
    while let Ok((is_stdout, result)) = receiver.try_recv() {
        if let Err(error) = &result {
            stream_error = Some((
                is_stdout,
                std::io::Error::new(error.kind(), error.to_string()),
            ));
        }
        if is_stdout {
            stdout_result = Some(result);
        } else {
            stderr_result = Some(result);
        }
    }
    if let Some((is_stdout, error)) = stream_error {
        return Err(with_cleanup_failure(
            stream_limit_message(is_stdout, &error),
            joined,
        ));
    }
    joined?;
    let stdout = stdout_result
        .ok_or_else(|| LpmError::Internal("Bun converter produced no stdout result".into()))?
        .map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to read Bun converter stdout: {error}"),
            ))
        })?;
    let stderr = stderr_result
        .ok_or_else(|| LpmError::Internal("Bun converter produced no stderr result".into()))?
        .map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to read Bun converter stderr: {error}"),
            ))
        })?;
    if !status.success() {
        return Err(LpmError::Migrate(format!(
            "bun failed to convert lockfile (exit {status}): {}",
            String::from_utf8_lossy(&stderr)
        )));
    }
    String::from_utf8(stdout)
        .map_err(|error| LpmError::Migrate(format!("Bun converter output is not UTF-8: {error}")))
}

fn stream_limit_message(is_stdout: bool, error: &std::io::Error) -> String {
    let stream = if is_stdout { "stdout" } else { "stderr" };
    let limit = if is_stdout {
        crate::FOREIGN_LOCKFILE_SIZE_CAP_BYTES
    } else {
        BUN_CONVERSION_STDERR_LIMIT_BYTES
    };
    format!("Bun converter {stream} exceeds the {limit}-byte limit: {error}")
}

/// The converter's own failure, with any failure to stop or join it after
/// that appended.
fn with_cleanup_failure(failure: String, cleanup: Result<(), LpmError>) -> LpmError {
    match cleanup {
        Ok(()) => LpmError::Migrate(failure),
        Err(cleanup) => LpmError::Migrate(format!("{failure}; {cleanup}")),
    }
}

fn join_bun_converter_readers(
    stdout_reader: std::thread::JoinHandle<()>,
    stderr_reader: std::thread::JoinHandle<()>,
) -> Result<(), LpmError> {
    let stdout = stdout_reader.join();
    let stderr = stderr_reader.join();
    stdout.map_err(|_| LpmError::Internal("Bun converter stdout reader panicked".into()))?;
    stderr.map_err(|_| LpmError::Internal("Bun converter stderr reader panicked".into()))
}

#[cfg(all(test, unix))]
fn terminate_bun_converter(
    child: &mut std::process::Child,
) -> Result<std::process::ExitStatus, LpmError> {
    terminate_bun_converter_with(child, signal_bun_converter)
}

fn signal_bun_converter(child: &mut std::process::Child) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let process_group = i32::try_from(child.id()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Bun converter process identifier exceeds i32",
            )
        })?;
        if unsafe { libc::kill(-process_group, libc::SIGKILL) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    child.kill()
}

fn terminate_bun_converter_with(
    child: &mut std::process::Child,
    mut terminate: impl FnMut(&mut std::process::Child) -> std::io::Result<()>,
) -> Result<std::process::ExitStatus, LpmError> {
    let started = Instant::now();
    while let Err(error) = terminate(child) {
        let may_have_exited = error.kind() == std::io::ErrorKind::PermissionDenied;
        #[cfg(unix)]
        let may_have_exited = may_have_exited || error.raw_os_error() == Some(libc::ESRCH);

        // macOS can reject signaling a group before its last process becomes
        // waitable. Keep the child unreaped until its exit is confirmed.
        if may_have_exited {
            if let Some(status) = child.try_wait().map_err(LpmError::Io)? {
                return Ok(status);
            }
            if started.elapsed() < Duration::from_millis(250) {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
        }
        return Err(LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to stop Bun lockfile converter: {error}"),
        )));
    }
    child.wait().map_err(LpmError::Io)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Split `"name@version"` into `(name, version)`.
///
/// Handles scoped packages: `"@scope/name@1.0.0"` -> `("@scope/name", "1.0.0")`.
/// Finds the last `@` that is not at position 0.
fn split_name_version(s: &str) -> (String, String) {
    let start = usize::from(s.starts_with('@'));
    let at_pos = s[start..].find('@').map(|position| position + start);

    match at_pos {
        Some(pos) => (s[..pos].to_string(), s[pos + 1..].to_string()),
        None => (s.to_string(), String::new()),
    }
}

fn resolve_bun_dep_list(
    dep_entries: &[(String, Option<String>)],
    package_key: &str,
    version_lookup: &HashMap<String, String>,
) -> Vec<(String, String)> {
    if dep_entries.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<(String, String)> = dep_entries
        .iter()
        .filter_map(|(dep_name, raw_spec)| {
            if raw_spec
                .as_deref()
                .is_some_and(|spec| spec.starts_with("workspace:"))
            {
                return None;
            }
            let exact_ver = resolve_bun_dependency(package_key, dep_name, version_lookup)?;
            if exact_ver.starts_with("workspace:") || exact_ver.starts_with("root:") {
                return None;
            }
            Some((dep_name.clone(), exact_ver.to_owned()))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn resolve_bun_dependency<'a>(
    package_key: &str,
    dependency: &str,
    versions: &'a HashMap<String, String>,
) -> Option<&'a str> {
    let mut current = Some(package_key);
    let mut candidate = String::with_capacity(package_key.len() + dependency.len() + 1);
    while let Some(location) = current {
        candidate.clear();
        candidate.push_str(location);
        candidate.push('/');
        candidate.push_str(dependency);
        if let Some(version) = versions.get(&candidate) {
            return Some(version);
        }
        current = location.rfind('/').and_then(|end| {
            let parent = &location[..end];
            if parent
                .rsplit('/')
                .next()
                .is_some_and(|part| part.starts_with('@'))
            {
                parent.rfind('/').map(|end| &parent[..end])
            } else {
                Some(parent)
            }
        });
    }
    versions.get(dependency).map(String::as_str)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    static PATH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvRestore {
        key: &'static str,
        value: Option<std::ffi::OsString>,
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match self.value.take() {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    /// Runs `test` with `directory` searched first for executables, or with
    /// it alone when `keep_path` is false. Tests that run Bun hold the lock,
    /// so none sees another's `PATH`.
    fn with_path<T>(directory: &Path, keep_path: bool, test: impl FnOnce() -> T) -> T {
        let _lock = PATH_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old_path = std::env::var_os("PATH");
        let mut paths = vec![directory.to_path_buf()];
        if keep_path && let Some(path) = old_path.as_deref() {
            paths.extend(std::env::split_paths(path));
        }
        let path = std::env::join_paths(paths).unwrap();
        unsafe { std::env::set_var("PATH", path) };
        let _restore = EnvRestore {
            key: "PATH",
            value: old_path,
        };
        test()
    }

    #[cfg(unix)]
    fn with_fake_bun<T>(script: &str, test: impl FnOnce() -> T) -> T {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("bun");
        std::fs::write(&executable, script).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        with_path(directory.path(), true, test)
    }

    fn sample_json() -> &'static str {
        r#"{
  "lockfileVersion": 0,
  "workspaces": {
    "": {
      "name": "my-project",
      "dependencies": {
        "express": "^4.22.0"
      }
    }
  },
  "packages": {
    "express": ["express@4.22.1", "https://registry.npmjs.org/express/-/express-4.22.1.tgz", "sha512-abc123", { "dependencies": { "accepts": "~1.3.8" } }],
    "accepts": ["accepts@1.3.8", "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz", "sha512-xyz789", { "dependencies": { "mime-types": "~2.1.34" } }],
    "mime-types": ["mime-types@2.1.35", "https://registry.npmjs.org/mime-types/-/mime-types-2.1.35.tgz", "sha512-mime", {}]
  }
}"#
    }

    #[test]
    fn parse_json_simple() {
        let packages = parse_json_str(sample_json()).unwrap();
        assert_eq!(packages.len(), 3);

        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.version, "4.22.1");
    }

    #[test]
    fn parse_json_with_deps() {
        let packages = parse_json_str(sample_json()).unwrap();
        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 1);
        assert_eq!(
            express.dependencies[0],
            ("accepts".to_string(), "1.3.8".to_string())
        );

        let accepts = packages.iter().find(|p| p.name == "accepts").unwrap();
        assert_eq!(accepts.dependencies.len(), 1);
        assert_eq!(
            accepts.dependencies[0],
            ("mime-types".to_string(), "2.1.35".to_string())
        );
    }

    #[test]
    fn parse_json_scoped() {
        let json = r#"{
  "lockfileVersion": 0,
  "packages": {
    "@babel/core": ["@babel/core@7.24.0", "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz", "sha512-babel", {}],
    "@types/node": ["@types/node@20.11.0", "", "sha512-types", {}]
  }
}"#;
        let packages = parse_json_str(json).unwrap();
        assert_eq!(packages.len(), 2);

        let babel = packages.iter().find(|p| p.name == "@babel/core").unwrap();
        assert_eq!(babel.version, "7.24.0");
        assert_eq!(
            babel.resolved.as_deref(),
            Some("https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz")
        );

        let types = packages.iter().find(|p| p.name == "@types/node").unwrap();
        assert_eq!(types.version, "20.11.0");
        // Empty string resolved should become None
        assert!(types.resolved.is_none());
    }

    #[test]
    fn parse_preserves_integrity() {
        let packages = parse_json_str(sample_json()).unwrap();
        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.integrity.as_deref(), Some("sha512-abc123"));

        let accepts = packages.iter().find(|p| p.name == "accepts").unwrap();
        assert_eq!(accepts.integrity.as_deref(), Some("sha512-xyz789"));
    }

    #[test]
    fn parse_empty_packages() {
        let json = r#"{"lockfileVersion": 0, "packages": {}}"#;
        let packages = parse_json_str(json).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn parse_optional_and_dev() {
        let json = r#"{
  "lockfileVersion": 0,
  "packages": {
    "fsevents": ["fsevents@2.3.3", "", "sha512-fs", { "optional": true }],
    "eslint": ["eslint@8.57.0", "", "sha512-lint", { "dev": true }]
  }
}"#;
        let packages = parse_json_str(json).unwrap();

        let fse = packages.iter().find(|p| p.name == "fsevents").unwrap();
        assert!(fse.is_optional);
        assert!(!fse.is_dev);

        let eslint = packages.iter().find(|p| p.name == "eslint").unwrap();
        assert!(eslint.is_dev);
        assert!(!eslint.is_optional);
    }

    #[test]
    fn split_name_version_regular() {
        let (name, ver) = split_name_version("express@4.22.1");
        assert_eq!(name, "express");
        assert_eq!(ver, "4.22.1");
    }

    #[test]
    fn split_name_version_scoped() {
        let (name, ver) = split_name_version("@babel/core@7.24.0");
        assert_eq!(name, "@babel/core");
        assert_eq!(ver, "7.24.0");
    }

    #[test]
    fn split_name_version_no_version() {
        let (name, ver) = split_name_version("express");
        assert_eq!(name, "express");
        assert_eq!(ver, "");
    }

    #[test]
    fn binary_fallback_to_json() {
        // Create a temp directory with both bun.lockb and bun.lock
        let dir = tempfile::tempdir().unwrap();
        let lockb_path = dir.path().join("bun.lockb");
        let lock_path = dir.path().join("bun.lock");

        // Write dummy binary file
        std::fs::write(&lockb_path, b"\x00\x01\x02").unwrap();

        // Write valid JSON lockfile
        std::fs::write(
            &lock_path,
            r#"{
  "lockfileVersion": 0,
  "packages": {
    "lodash": ["lodash@4.17.21", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "sha512-lodash", {}]
  }
}"#,
        )
        .unwrap();

        let packages = parse(&lockb_path).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "lodash");
        assert_eq!(packages[0].version, "4.17.21");
    }

    #[test]
    fn binary_missing_bun_errors() {
        let dir = tempfile::tempdir().unwrap();
        let lockb_path = dir.path().join("bun.lockb");
        std::fs::write(&lockb_path, b"\x00\x01\x02").unwrap();
        let no_executables = tempfile::tempdir().unwrap();

        let error = with_path(no_executables.path(), false, || parse(&lockb_path)).unwrap_err();
        let message = error.to_string();
        assert!(matches!(error, LpmError::NotFound(_)), "{error:?}");
        assert!(
            message.contains("bun"),
            "error should mention bun: {message}"
        );
    }

    /// Real Bun ignores the file name it's given and reads `bun.lockb` from
    /// that file's directory.
    #[cfg(unix)]
    const BUN_READING_BESIDE_ITS_ARGUMENT: &str =
        "#!/bin/sh\ncat \"$(dirname \"$1\")/bun.lockb\"\n";

    #[cfg(unix)]
    #[test]
    fn binary_converter_converts_with_a_bun_that_reads_bun_lockb_beside_its_argument() {
        with_fake_bun(BUN_READING_BESIDE_ITS_ARGUMENT, || {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("bun.lockb");
            std::fs::write(&path, sample_json()).unwrap();

            let packages = parse_selected(&path).unwrap();

            assert!(packages.iter().any(|package| package.name == "express"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn binary_converter_hands_bun_a_private_directory_holding_only_the_snapshot() {
        with_fake_bun(
            "#!/bin/sh\ndir=$(dirname \"$1\")\n[ \"$(basename \"$1\")\" = bun.lockb ] || exit 7\n[ \"$(ls -A \"$dir\")\" = bun.lockb ] || exit 8\n[ \"$(stat -c %a \"$dir\" 2>/dev/null || stat -f %Lp \"$dir\")\" = 700 ] || exit 9\ncat \"$dir/bun.lockb\"\n",
            || {
                let project = tempfile::tempdir().unwrap();
                let path = project.path().join("bun.lockb");
                std::fs::write(&path, sample_json()).unwrap();

                let packages = parse_selected(&path).unwrap();

                assert!(packages.iter().any(|package| package.name == "express"));
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn binary_converter_output_is_capped() {
        with_fake_bun(
            "#!/bin/sh\ndd if=/dev/zero bs=1024 count=65537 2>/dev/null\n",
            || {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("bun.lockb");
                std::fs::write(&path, b"bounded input").unwrap();

                let error = parse_selected(&path).unwrap_err();

                assert!(error.to_string().contains("67108864-byte limit"), "{error}");
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn terminating_an_exited_converter_preserves_its_exit_status() {
        use std::os::unix::process::CommandExt as _;

        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 17"])
            .process_group(0)
            .spawn()
            .expect("spawn converter process group");
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
        let wait_result = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        assert_eq!(wait_result, 0, "observe exit without reaping the child");

        let result = terminate_bun_converter(&mut child);
        let cleanup_status = child.wait().expect("reap converter after assertion setup");

        assert_eq!(
            result.expect("collect exited converter status"),
            cleanup_status
        );
        assert_eq!(cleanup_status.code(), Some(17));
    }

    #[cfg(unix)]
    #[test]
    fn stop_permission_error_waits_for_a_converter_finishing_its_exit() {
        use std::os::unix::process::CommandExt as _;

        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 0.05; exit 17"])
            .process_group(0)
            .spawn()
            .expect("spawn converter process group");
        let result = terminate_bun_converter_with(&mut child, |_| {
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        });
        let status = child.wait().expect("reap converter");

        assert_eq!(result.expect("preserve the exit status"), status);
        assert_eq!(status.code(), Some(17));
    }

    #[cfg(unix)]
    #[test]
    fn a_stop_permission_error_for_a_live_converter_is_reported() {
        use std::os::unix::process::CommandExt as _;

        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec sleep 30"])
            .process_group(0)
            .spawn()
            .expect("spawn converter process group");

        let result = terminate_bun_converter_with(&mut child, |_| {
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        });
        terminate_bun_converter(&mut child).expect("clean up live converter");

        let error = result.expect_err("a live child's permission error must propagate");
        assert!(matches!(error, LpmError::Io(_)), "{error:?}");
        assert!(
            error
                .to_string()
                .contains("failed to stop Bun lockfile converter")
        );
        assert!(error.to_string().contains("Operation not permitted"));
    }

    #[cfg(unix)]
    #[test]
    fn binary_converter_deadline_applies_after_parent_exit() {
        with_fake_bun(
            "#!/bin/sh\nprintf '{\"packages\":{}}'\nsleep 5 &\nexec /usr/bin/true\n",
            || {
                let input = tempfile::NamedTempFile::new().expect("converter input");
                let started = Instant::now();

                let result = run_bun_converter(input.path(), Duration::from_secs(2));

                assert!(
                    result
                        .expect_err("an inherited open pipe must not disable the deadline")
                        .to_string()
                        .contains("timed out after 2 seconds")
                );
                assert!(started.elapsed() < Duration::from_secs(4));
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn binary_converter_stderr_is_capped() {
        with_fake_bun(
            "#!/bin/sh\ndd if=/dev/zero bs=1024 count=65 1>&2\nprintf '{\"packages\":{}}'\n",
            || {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("bun.lockb");
                std::fs::write(&path, b"bounded input").unwrap();

                let error = parse_selected(&path).unwrap_err();

                assert!(
                    error
                        .to_string()
                        .contains("stderr exceeds the 65536-byte limit"),
                    "unexpected converter error: {error}"
                );
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn binary_converter_execution_is_bounded() {
        with_fake_bun("#!/bin/sh\nsleep 2\nprintf '{\"packages\":{}}'\n", || {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("bun.lockb");
            std::fs::write(&path, b"bounded input").unwrap();

            let error = run_bun_converter(&path, Duration::from_millis(500)).unwrap_err();

            assert!(error.to_string().contains("timed out after 0.5 seconds"));
        });
    }

    #[cfg(unix)]
    fn stop_then_report_failure(child: &mut std::process::Child) -> std::io::Result<()> {
        signal_bun_converter(child)?;
        Err(std::io::Error::other("injected stop failure"))
    }

    #[cfg(unix)]
    #[test]
    fn a_timed_out_converter_that_cannot_be_stopped_reports_the_timeout_and_the_stop_failure() {
        with_fake_bun("#!/bin/sh\nsleep 5\n", || {
            let input = tempfile::NamedTempFile::new().expect("converter input");

            let error = run_bun_converter_with(
                input.path(),
                Duration::from_millis(200),
                stop_then_report_failure,
            )
            .unwrap_err();

            assert!(
                matches!(&error, LpmError::Migrate(message)
                    if message == "Bun lockfile conversion timed out after 0.2 seconds; IO error: failed to stop Bun lockfile converter: injected stop failure"),
                "{error:?}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_converter_over_its_output_cap_that_cannot_be_stopped_reports_the_cap_and_the_stop_failure()
    {
        with_fake_bun(
            "#!/bin/sh\ndd if=/dev/zero bs=1024 count=65 1>&2\nsleep 5\n",
            || {
                let input = tempfile::NamedTempFile::new().expect("converter input");

                let error = run_bun_converter_with(
                    input.path(),
                    Duration::from_secs(4),
                    stop_then_report_failure,
                )
                .unwrap_err();

                assert!(
                    matches!(&error, LpmError::Migrate(message)
                        if message.starts_with("Bun converter stderr exceeds the 65536-byte limit: ")
                            && message.ends_with("; IO error: failed to stop Bun lockfile converter: injected stop failure")),
                    "{error:?}"
                );
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn binary_converter_reads_the_bounded_immutable_snapshot() {
        with_fake_bun(
            "#!/bin/sh\nprintf ready > \"$BUN_TEST_MARKER\"\nwhile [ ! -e \"$BUN_TEST_RESUME\" ]; do sleep 0.01; done\ncat \"$1\"\n",
            || {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("bun.lockb");
                let marker = dir.path().join("converter-ready");
                let resume = dir.path().join("converter-resume");
                std::fs::write(
                    &path,
                    br#"{"packages":{"before":["before@1.0.0","","",{}]}}"#,
                )
                .unwrap();
                let marker_restore = EnvRestore {
                    key: "BUN_TEST_MARKER",
                    value: std::env::var_os("BUN_TEST_MARKER"),
                };
                let resume_restore = EnvRestore {
                    key: "BUN_TEST_RESUME",
                    value: std::env::var_os("BUN_TEST_RESUME"),
                };
                unsafe {
                    std::env::set_var("BUN_TEST_MARKER", &marker);
                    std::env::set_var("BUN_TEST_RESUME", &resume);
                }
                let parsed_path = path.clone();
                let parser = std::thread::spawn(move || parse_selected(&parsed_path));
                let deadline = Instant::now() + Duration::from_secs(15);
                while !marker.exists() && !parser.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(marker.exists(), "fake Bun converter did not start");
                std::fs::write(&path, br#"{"packages":{"after":["after@2.0.0","","",{}]}}"#)
                    .unwrap();
                std::fs::write(&resume, b"resume").unwrap();

                let packages = parser.join().unwrap().unwrap();

                drop(resume_restore);
                drop(marker_restore);
                assert_eq!(packages.len(), 1);
                assert_eq!(packages[0].name, "before");
                assert_eq!(packages[0].version, "1.0.0");
            },
        );
    }

    #[test]
    fn parse_missing_packages_errors() {
        let json = r#"{"lockfileVersion": 0}"#;
        let result = parse_json_str(json);
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("packages"));
    }

    #[test]
    fn deps_resolve_to_exact_versions_not_ranges() {
        // Deps should have exact versions, not semver ranges
        let json = r#"{
  "lockfileVersion": 0,
  "packages": {
    "express": ["express@4.22.1", "https://registry.npmjs.org/express/-/express-4.22.1.tgz", "sha512-abc", { "dependencies": { "accepts": "~1.3.8" } }],
    "accepts": ["accepts@1.3.8", "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz", "sha512-xyz", {}]
  }
}"#;
        let packages = parse_json_str(json).unwrap();
        let express = packages.iter().find(|p| p.name == "express").unwrap();
        assert_eq!(express.dependencies.len(), 1);
        assert_eq!(
            express.dependencies[0],
            ("accepts".to_string(), "1.3.8".to_string()),
            "dependency version should be exact (1.3.8), not a range (~1.3.8)"
        );
    }

    #[test]
    fn parse_with_optional_deps_in_metadata() {
        let json = r#"{
  "lockfileVersion": 0,
  "packages": {
    "sharp": ["sharp@0.33.0", "", "sha512-sharp", {
      "dependencies": { "color": "^4.0.0" },
      "optionalDependencies": { "@img/sharp-darwin-arm64": "0.33.0" }
    }],
    "color": ["color@4.2.3", "", "sha512-color", {}],
    "@img/sharp-darwin-arm64": ["@img/sharp-darwin-arm64@0.33.0", "", "sha512-img", {}]
  }
}"#;
        let packages = parse_json_str(json).unwrap();
        let sharp = packages.iter().find(|p| p.name == "sharp").unwrap();
        assert_eq!(sharp.dependencies.len(), 2);
        assert!(
            sharp
                .dependencies
                .iter()
                .any(|(n, v)| n == "@img/sharp-darwin-arm64" && v == "0.33.0")
        );
        assert!(
            sharp
                .dependencies
                .iter()
                .any(|(n, v)| n == "color" && v == "4.2.3")
        );
    }

    #[test]
    fn package_map_limit_is_enforced_before_the_overflow_value_is_decoded() {
        use std::fmt::Write as _;

        let mut lockfile = String::with_capacity(crate::MAX_PACKAGES * 16);
        lockfile.push_str(r#"{"lockfileVersion":0,"packages":{"#);
        for index in 0..crate::MAX_PACKAGES {
            write!(lockfile, r#""p{index}":null,"#).unwrap();
        }
        lockfile.push_str(r#""overflow":["#);

        let error = parse_json_str(&lockfile).unwrap_err();

        assert!(error.to_string().contains("package map exceeds"));
    }

    #[test]
    fn duplicate_package_locations_preserve_source_order_tie_breaking() {
        let json = r#"{
  "lockfileVersion": 0,
  "packages": {
    "a": ["a@1.0.0", "", {}, "sha512-a"],
    "a/shared": ["shared@1.0.0", "", { "dependencies": { "leaf": "^1.0.0" } }, "sha512-shared"],
    "a/shared/leaf": ["leaf@1.1.0", "", {}, "sha512-leaf1"],
    "b": ["b@1.0.0", "", {}, "sha512-b"],
    "b/shared": ["shared@1.0.0", "", { "dependencies": { "leaf": "^1.0.0" } }, "sha512-shared"],
    "b/shared/leaf": ["leaf@1.2.0", "", {}, "sha512-leaf2"]
  }
}"#;
        for _ in 0..8 {
            let packages = parse_json_str(json).unwrap();
            let shared_entries: Vec<&MigratedPackage> =
                packages.iter().filter(|pkg| pkg.name == "shared").collect();
            assert_eq!(shared_entries.len(), 2);
            assert_eq!(
                shared_entries[0].dependencies,
                vec![("leaf".to_string(), "1.1.0".to_string())]
            );
            assert_eq!(
                shared_entries[1].dependencies,
                vec![("leaf".to_string(), "1.2.0".to_string())]
            );

            let (lockfile, skipped) = crate::normalize::to_lockfile(packages).unwrap();
            assert!(skipped.is_empty());
            let shared = lockfile
                .packages
                .iter()
                .find(|pkg| pkg.name == "shared")
                .unwrap();
            assert_eq!(shared.dependencies, vec!["leaf@1.1.0".to_string()]);
        }
    }

    #[test]
    fn bun_workspace_subdeps_normalize_to_serializable_lockfile() {
        let valid_sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let json = format!(
            r#"{{
  "lockfileVersion": 1,
  "packages": {{
    "ws-shared": ["ws-shared@workspace:packages/shared"],
    "consumer": ["consumer@1.0.0", "", {{ "dependencies": {{ "ws-shared": "workspace:*", "ms": "^2.1.3" }} }}, "{valid_sri}"],
    "ms": ["ms@2.1.3", "", {{}}, "{valid_sri}"]
  }}
}}"#
        );
        let packages = parse_json_str(&json).unwrap();
        let (lockfile, skipped) = crate::normalize::to_lockfile(packages).unwrap();
        lockfile
            .to_toml()
            .expect("normalized bun workspace lockfile must serialize cleanly");
        assert!(skipped.iter().any(|s| s.name == "ws-shared"));
        let consumer = lockfile
            .packages
            .iter()
            .find(|p| p.name == "consumer")
            .unwrap();
        assert_eq!(consumer.dependencies, vec!["ms@2.1.3".to_string()]);
    }

    #[test]
    fn bun_extracts_os_and_cpu_platform_constraints_by_name_and_version() {
        let valid_sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let json = format!(
            r#"{{
  "lockfileVersion": 1,
  "packages": {{
    "@esbuild/darwin-arm64": ["@esbuild/darwin-arm64@0.25.0", "", {{ "os": "darwin", "cpu": ["arm64"] }}, "{valid_sri}"],
    "dual-pkg": ["dual-pkg@1.0.0", "", {{ "os": "linux" }}, "{valid_sri}"],
    "app/dual-pkg": ["dual-pkg@2.0.0", "", {{}}, "{valid_sri}"],
    "ms": ["ms@2.1.3", "", {{}}, "{valid_sri}"]
  }}
}}"#
        );
        let platforms = extract_platform_constraints(&json);
        assert_eq!(platforms.len(), 2);
        let esbuild = &platforms[&("@esbuild/darwin-arm64".to_string(), "0.25.0".to_string())];
        assert_eq!(esbuild.os, vec!["darwin".to_string()]);
        assert_eq!(esbuild.cpu, vec!["arm64".to_string()]);
        assert!(platforms.contains_key(&("dual-pkg".to_string(), "1.0.0".to_string())));
        assert!(
            !platforms.contains_key(&("dual-pkg".to_string(), "2.0.0".to_string())),
            "multi-version packages must not share platform constraints across versions"
        );
    }

    #[test]
    fn bun_extracts_workspace_direct_pins_by_declared_package_name_and_local_alias() {
        let valid_sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let json = format!(
            r#"{{
  "lockfileVersion": 1,
  "workspaces": {{
    "": {{
      "name": "root",
      "dependencies": {{
        "lodash": "^4.17.20",
        "lodash-v3": "npm:lodash@^3.10.1"
      }}
    }},
    "packages/app": {{
      "name": "@acme/app",
      "dependencies": {{
        "ms": "^2.1.0"
      }}
    }}
  }},
  "packages": {{
    "lodash": ["lodash@4.17.20", "", {{}}, "{valid_sri}"],
    "lodash-v3": ["lodash@3.10.1", "", {{}}, "{valid_sri}"],
    "ms": ["ms@2.1.3", "", {{}}, "{valid_sri}"],
    "@acme/app/ms": ["ms@2.1.1", "", {{}}, "{valid_sri}"]
  }}
}}"#
        );
        let parsed = parse_json_str_with_metadata(&json).unwrap();
        assert_eq!(
            parsed.direct_pins["."].get("lodash").map(String::as_str),
            Some("4.17.20")
        );
        assert_eq!(
            parsed.direct_pins["."].get("lodash-v3").map(String::as_str),
            Some("3.10.1")
        );
        assert_eq!(
            parsed.direct_pins["packages/app"]
                .get("ms")
                .map(String::as_str),
            Some("2.1.1"),
            "must resolve Bun nested key using workspace package name (`@acme/app/ms`)"
        );
    }

    #[test]
    fn bun_root_workspace_pin_is_not_hijacked_by_same_named_npm_package_and_tolerates_null_workspaces()
     {
        let valid_sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let hijack_json = format!(
            r#"{{
  "lockfileVersion": 1,
  "workspaces": {{
    "": {{
      "name": "app",
      "dependencies": {{
        "ms": "^2.1.0"
      }}
    }}
  }},
  "packages": {{
    "app": ["app@1.0.0", "", {{"dependencies": {{"ms": "1.0.0"}}}}, "{valid_sri}"],
    "app/ms": ["ms@1.0.0", "", {{}}, "{valid_sri}"],
    "ms": ["ms@2.1.3", "", {{}}, "{valid_sri}"]
  }}
}}"#
        );
        let parsed = parse_json_str_with_metadata(&hijack_json).unwrap();
        assert_eq!(
            parsed.direct_pins["."].get("ms").map(String::as_str),
            Some("2.1.3"),
            "root workspace pin must read top-level `ms`, never colliding npm package `app/ms`"
        );

        let null_ws_json = format!(
            r#"{{
  "lockfileVersion": 1,
  "workspaces": null,
  "packages": {{
    "ms": ["ms@2.1.3", "", {{}}, "{valid_sri}"]
  }}
}}"#
        );
        let null_parsed = parse_json_str_with_metadata(&null_ws_json)
            .expect("null workspaces field in bun.lock must be tolerated");
        assert!(null_parsed.packages.iter().any(|p| p.name == "ms"));
    }
}
