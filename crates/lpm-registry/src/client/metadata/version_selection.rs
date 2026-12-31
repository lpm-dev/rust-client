use super::VersionMetadata;
use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, Visitor};
use std::borrow::Cow;

pub(super) struct SelectedVersion {
    pub(super) manifest: VersionMetadata,
    pub(super) published_at: Option<String>,
}

pub(super) fn parse_selected_version(
    bytes: &[u8],
    name: &str,
    version: &str,
) -> Result<SelectedVersion, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let selected = PackageSeed { name, version }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(selected)
}

struct PackageSeed<'a> {
    name: &'a str,
    version: &'a str,
}

impl<'de> DeserializeSeed<'de> for PackageSeed<'_> {
    type Value = SelectedVersion;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for PackageSeed<'_> {
    type Value = SelectedVersion;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a full npm package history")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut name_seen = false;
        let mut versions_seen = false;
        let mut selected = None;
        let mut published_at = None;
        while let Some(field) = map.next_key_seed(StringSeed)? {
            match field.as_ref() {
                "name" => {
                    if name_seen {
                        return Err(M::Error::duplicate_field("name"));
                    }
                    name_seen = true;
                    let actual = map.next_value_seed(StringSeed)?;
                    if actual != self.name {
                        return Err(M::Error::custom(
                            "package history name does not match the requested package",
                        ));
                    }
                }
                "versions" => {
                    if versions_seen {
                        return Err(M::Error::duplicate_field("versions"));
                    }
                    versions_seen = true;
                    selected = map.next_value_seed(VersionsSeed {
                        version: self.version,
                    })?;
                }
                "time" => {
                    published_at = map.next_value_seed(PublicationTimeSeed {
                        version: self.version,
                    })?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if !name_seen {
            return Err(M::Error::missing_field("name"));
        }
        if !versions_seen {
            return Err(M::Error::missing_field("versions"));
        }
        let selected = selected.ok_or_else(|| {
            M::Error::custom("requested version is absent from the package history")
        })?;
        if selected.name != self.name || selected.version != self.version {
            return Err(M::Error::custom(
                "selected manifest identity does not match the requested version",
            ));
        }
        Ok(SelectedVersion {
            manifest: selected,
            published_at,
        })
    }
}

struct PublicationTimeSeed<'a> {
    version: &'a str,
}

impl<'de> DeserializeSeed<'de> for PublicationTimeSeed<'_> {
    type Value = Option<String>;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PublicationTimeSeed<'_> {
    type Value = Option<String>;
    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("optional npm publication timestamps")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut selected = None;
        while let Some(version) = map.next_key_seed(StringSeed)? {
            if version == self.version {
                selected = map.next_value_seed(OptionalTimestamp)?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(selected)
    }
    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E: Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

struct OptionalTimestamp;

impl<'de> DeserializeSeed<'de> for OptionalTimestamp {
    type Value = Option<String>;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for OptionalTimestamp {
    type Value = Option<String>;
    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an optional publication timestamp")
    }
    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(value.to_owned()))
    }
    fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Some(value))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }
    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
}

struct VersionsSeed<'a> {
    version: &'a str,
}

impl<'de> DeserializeSeed<'de> for VersionsSeed<'_> {
    type Value = Option<VersionMetadata>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for VersionsSeed<'_> {
    type Value = Option<VersionMetadata>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("npm versions keyed by version")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut selected = None;
        while let Some(version) = map.next_key_seed(StringSeed)? {
            if version == self.version {
                selected = Some(map.next_value()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(selected)
    }
}

pub(in crate::client) struct SingleVersionPackumentSeed {
    pub(in crate::client) expected_name: String,
    pub(in crate::client) target_version: String,
}

impl<'de> DeserializeSeed<'de> for SingleVersionPackumentSeed {
    type Value = super::PackageMetadata;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SingleVersionPackumentSeed {
    type Value = super::PackageMetadata;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a cached package metadata document")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut name_seen = false;
        let mut description = None;
        let mut modified = None;
        let mut dist_tags = std::collections::HashMap::new();
        let mut selected_version = None;
        let mut published_at = None;
        let mut downloads = None;
        let mut distribution_mode = None;
        let mut package_type = None;
        let mut latest_version = None;
        let mut ecosystem = None;

        while let Some(field) = map.next_key_seed(StringSeed)? {
            match field.as_ref() {
                "name" => {
                    if name_seen {
                        return Err(M::Error::duplicate_field("name"));
                    }
                    name_seen = true;
                    let actual = map.next_value_seed(StringSeed)?;
                    if actual != self.expected_name {
                        return Err(M::Error::custom(
                            "cached packument name does not match requested package",
                        ));
                    }
                }
                "description" => description = map.next_value()?,
                "modified" => modified = map.next_value()?,
                "dist-tags" => dist_tags = map.next_value()?,
                "versions" => {
                    selected_version = map.next_value_seed(VersionsSeed {
                        version: &self.target_version,
                    })?;
                }
                "time" => {
                    published_at = map.next_value_seed(PublicationTimeSeed {
                        version: &self.target_version,
                    })?;
                }
                "downloads" => downloads = map.next_value()?,
                "distributionMode" => distribution_mode = map.next_value()?,
                "packageType" => package_type = map.next_value()?,
                "latestVersion" => latest_version = map.next_value()?,
                "ecosystem" => ecosystem = map.next_value()?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }

        if !name_seen {
            return Err(M::Error::missing_field("name"));
        }
        let manifest = selected_version
            .ok_or_else(|| M::Error::custom("requested version is absent from cached packument"))?;
        if manifest.name != self.expected_name || manifest.version != self.target_version {
            return Err(M::Error::custom(
                "cached version manifest identity does not match requested version",
            ));
        }

        let mut versions = std::collections::HashMap::with_capacity(1);
        versions.insert(self.target_version.clone(), manifest);
        let mut time = std::collections::HashMap::new();
        if let Some(timestamp) = published_at {
            time.insert(self.target_version, timestamp);
        }

        Ok(super::PackageMetadata {
            name: self.expected_name,
            description,
            license: None,
            homepage: None,
            modified,
            dist_tags,
            versions,
            time,
            downloads,
            distribution_mode,
            package_type,
            latest_version,
            latest_hint: Default::default(),
            ecosystem,
        })
    }
}

/// Envelope seed for `npm-direct-preferred` cache entries, which store
/// `{"metadata": <PackageMetadata>, "versions_complete": bool}`.
/// Delegates `"metadata"` directly to [`SingleVersionPackumentSeed`] so
/// exact-version lookups can reuse preferred-cache entries without decoding
/// the entire packument.
pub(super) struct PreferredSingleVersionPackumentSeed {
    pub(super) expected_name: String,
    pub(super) target_version: String,
}

impl<'de> DeserializeSeed<'de> for PreferredSingleVersionPackumentSeed {
    type Value = super::PackageMetadata;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for PreferredSingleVersionPackumentSeed {
    type Value = super::PackageMetadata;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a cached preferred metadata envelope")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut metadata: Option<super::PackageMetadata> = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            if key == "metadata" {
                if metadata.is_some() {
                    return Err(M::Error::duplicate_field("metadata"));
                }
                metadata = Some(map.next_value_seed(SingleVersionPackumentSeed {
                    expected_name: self.expected_name.clone(),
                    target_version: self.target_version.clone(),
                })?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        metadata.ok_or_else(|| M::Error::missing_field("metadata"))
    }
}

pub(super) struct StringSeed;

impl<'de> DeserializeSeed<'de> for StringSeed {
    type Value = Cow<'de, str>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for StringSeed {
    type Value = Cow<'de, str>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON string")
    }

    fn visit_borrowed_str<E: Error>(self, value: &'de str) -> Result<Self::Value, E> {
        Ok(Cow::Borrowed(value))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Cow::Owned(value.to_owned()))
    }

    fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Cow::Owned(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_preserves_platform_and_dependencies_without_parsing_other_manifests() {
        let bytes = br#"{"name":"pkg","versions":{"0.0.1":42,"1.0.0":{"name":"pkg","version":"1.0.0","libc":["glibc"],"dependencies":{"alias":"npm:child@^1"},"peerDependencies":{"peer":"^2"}},"9.0.0":[null]},"dist-tags":{"latest":"9.0.0"}}"#;
        let selected = parse_selected_version(bytes, "pkg", "1.0.0").unwrap();
        assert_eq!(selected.manifest.libc, vec!["glibc"]);
        assert_eq!(
            selected
                .manifest
                .dependencies
                .get("alias")
                .map(String::as_str),
            Some("npm:child@^1")
        );
        assert_eq!(
            selected
                .manifest
                .peer_dependencies
                .get("peer")
                .map(String::as_str),
            Some("^2")
        );
    }

    #[test]
    fn selection_accepts_escaped_keys_and_uses_the_last_selected_version_record() {
        let bytes = br#"{"na\u006de":"pkg","versions":{"1.0.0":{"name":"wrong","version":"1.0.0"},"1.0.\u0030":{"name":"pkg","version":"1.0.0"}}}"#;
        assert_eq!(
            parse_selected_version(bytes, "pkg", "1.0.0")
                .unwrap()
                .manifest
                .name,
            "pkg"
        );
    }

    #[test]
    fn selection_retains_only_the_requested_publication_time_in_any_field_order() {
        for bytes in [
            r#"{"time":{"1.0.0":"2025-01-01","2.0.0":[]},"name":"pkg","versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}}}"#,
            r#"{"name":"pkg","versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}},"time":{"2.0.0":{},"1.0.0":"2025-01-01"}}"#,
        ] {
            let selected = parse_selected_version(bytes.as_bytes(), "pkg", "1.0.0").unwrap();
            assert_eq!(selected.published_at.as_deref(), Some("2025-01-01"));
        }
    }

    #[test]
    fn unusable_optional_publication_time_does_not_reject_valid_manifests() {
        for time in [
            "null",
            "false",
            "42",
            "1.5",
            r#""unknown""#,
            "[]",
            "{}",
            r#"{"1.0.0":{}}"#,
            r#"{"1.0.0":null}"#,
        ] {
            let bytes = format!(
                r#"{{"name":"pkg","versions":{{"1.0.0":{{"name":"pkg","version":"1.0.0"}}}},"time":{time}}}"#
            );
            let selected = parse_selected_version(bytes.as_bytes(), "pkg", "1.0.0").unwrap();
            assert!(selected.published_at.is_none(), "{time}");
        }
    }

    #[test]
    fn selected_timestamp_preserves_escaped_strings_and_last_occurrence() {
        for (time, expected) in [
            (r#"{"1.0.0":"\u0032first"}"#, Some("2first")),
            (r#"{"1.0.0":{},"1.0.0":"second"}"#, Some("second")),
            (
                r#"{"1.0.0":"first","1.0.0":[{"ignored":[null,true,1.5]}]}"#,
                None,
            ),
        ] {
            let body = format!(
                r#"{{"name":"pkg","versions":{{"1.0.0":{{"name":"pkg","version":"1.0.0"}}}},"time":{time}}}"#
            );
            let selected = parse_selected_version(body.as_bytes(), "pkg", "1.0.0").unwrap();
            assert_eq!(selected.published_at.as_deref(), expected);
        }
    }

    #[test]
    fn selection_rejects_invalid_identities_duplicate_fields_and_trailing_data() {
        for bytes in [
            r#"{"name":"other","versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}}}"#,
            r#"{"name":"pkg","versions":{"1.0.0":{"name":"other","version":"1.0.0"}}}"#,
            r#"{"name":"pkg","versions":{"1.0.0":{"name":"pkg","version":"2.0.0"}}}"#,
            r#"{"name":"pkg","versions":{}}"#,
            r#"{"name":"pkg","name":"pkg","versions":{}}"#,
            r#"{"name":"pkg","versions":{},"versions":{}}"#,
            r#"{"name":"pkg","versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}}} {}"#,
            r#"{"name":"pkg","versions":{"0.0.1":[},"1.0.0":{"name":"pkg","version":"1.0.0"}}}"#,
        ] {
            assert!(
                parse_selected_version(bytes.as_bytes(), "pkg", "1.0.0").is_err(),
                "{bytes}"
            );
        }
    }
}
