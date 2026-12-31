//! Hardcoded plugin registry — defines available tools, download URLs, and platforms.

use std::borrow::Cow;

/// A GitHub release tag naming scheme that applies to versions at or above `since`.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseTagScheme {
    /// Lowest version released under this scheme.
    pub since: &'static str,
    /// Tag text before the version, e.g. `oxlint_v` in `oxlint_v1.89.0`.
    pub prefix: &'static str,
}

/// A plugin definition.
#[derive(Debug, Clone)]
pub struct PluginDef {
    /// Plugin name (e.g., "oxlint", "oxfmt").
    pub name: &'static str,
    /// Name of the binary file inside the download.
    pub binary_name: &'static str,
    /// Latest known version.
    pub latest_version: &'static str,
    /// Download URL template. Placeholders: `{tag}` (the release tag, with `@`
    /// percent-encoded) and `{platform}` (the asset name).
    pub url_template: &'static str,
    /// Release tag schemes ordered by descending `since`. A version's release
    /// tag uses the first scheme whose `since` is at or below it.
    pub release_tags: &'static [ReleaseTagScheme],
    /// Map from LPM platform string to asset suffix in the release.
    pub platform_map: &'static [(&'static str, &'static str)],
    /// Whether the download is a tar.gz archive (true) or a direct binary (false).
    pub is_archive: bool,
    /// Expected SHA-256 checksums for the hardcoded `latest_version`, keyed by platform string.
    ///
    /// Other versions require upstream verification data or an explicit unverified override.
    pub checksums: &'static [(&'static str, &'static str)],
}

impl PluginDef {
    fn release_tag_prefix(&self, version: &str) -> &'static str {
        self.release_tags
            .iter()
            .find(|scheme| crate::versions::compare_versions(version, scheme.since).is_ge())
            .map_or("", |scheme| scheme.prefix)
    }

    /// The GitHub release tag that publishes `version`.
    pub fn release_tag(&self, version: &str) -> String {
        let prefix = self.release_tag_prefix(version);
        let mut tag = String::with_capacity(prefix.len() + version.len());
        tag.push_str(prefix);
        tag.push_str(version);
        tag
    }

    /// The version a release tag publishes, if the tag follows the scheme that
    /// version belongs to. Tags from other release families in the same
    /// repository, or under a scheme that does not cover their version, are
    /// rejected so the download URL built from the version names that tag.
    pub fn version_from_release_tag<'a>(&self, tag: &'a str) -> Option<&'a str> {
        self.release_tags.iter().find_map(|scheme| {
            tag.strip_prefix(scheme.prefix)
                .filter(|version| self.release_tag_prefix(version) == scheme.prefix)
        })
    }

    /// The download URL of `asset` in the release that publishes `version`.
    pub fn asset_url(&self, version: &str, asset: &str) -> String {
        let tag = self.release_tag(version);
        let tag = if tag.contains('@') {
            Cow::Owned(tag.replace('@', "%40"))
        } else {
            Cow::Borrowed(tag.as_str())
        };
        self.url_template
            .replace("{tag}", &tag)
            .replace("{platform}", asset)
    }
}

/// Get a plugin definition by name.
pub fn get_plugin(name: &str) -> Option<&'static PluginDef> {
    PLUGINS.iter().find(|p| p.name == name)
}

/// List all available plugins.
pub fn list_plugins() -> &'static [PluginDef] {
    PLUGINS
}

/// Resolve the platform-specific asset name for a plugin.
pub fn resolve_platform_asset(def: &PluginDef, platform: &str) -> Option<&'static str> {
    def.platform_map
        .iter()
        .find(|(p, _)| *p == platform)
        .map(|(_, asset)| *asset)
}

/// Look up the expected checksum for a plugin on a given platform.
pub fn resolve_checksum(def: &PluginDef, platform: &str) -> Option<&'static str> {
    def.checksums
        .iter()
        .find(|(p, _)| *p == platform)
        .map(|(_, hash)| *hash)
}

// --- Plugin definitions ---

static PLUGINS: &[PluginDef] = &[
    // Oxlint: distributed as .tar.gz archives from oxc-project/oxc
    // Tag format: oxlint_v{version} from 1.85.0, apps_v{version} before it
    // Asset: oxlint-{rust-target-triple}.tar.gz (contains oxlint binary inside)
    PluginDef {
        name: "oxlint",
        binary_name: "oxlint",
        latest_version: "1.98.0",
        url_template: "https://github.com/oxc-project/oxc/releases/download/{tag}/{platform}",
        release_tags: &[
            ReleaseTagScheme {
                since: "1.85.0",
                prefix: "oxlint_v",
            },
            ReleaseTagScheme {
                since: "0.0.0",
                prefix: "apps_v",
            },
        ],
        platform_map: &[
            ("darwin-arm64", "oxlint-aarch64-apple-darwin.tar.gz"),
            ("darwin-x64", "oxlint-x86_64-apple-darwin.tar.gz"),
            ("linux-x64", "oxlint-x86_64-unknown-linux-gnu.tar.gz"),
            ("linux-x64-musl", "oxlint-x86_64-unknown-linux-musl.tar.gz"),
            ("linux-arm64", "oxlint-aarch64-unknown-linux-gnu.tar.gz"),
            (
                "linux-arm64-musl",
                "oxlint-aarch64-unknown-linux-musl.tar.gz",
            ),
            ("win-x64", "oxlint-x86_64-pc-windows-msvc.zip"),
        ],
        is_archive: true,
        // SHA-256 checksums for the hardcoded latest_version archives.
        // These MUST be updated whenever latest_version is bumped.
        // Computed from GitHub Release assets.
        checksums: &[
            (
                "darwin-arm64",
                "4502b0981bdcb2baf3742da4a360dd27698e203b71efc40356967bbb5e9297e4",
            ),
            (
                "darwin-x64",
                "43033b146465082790cefc6cd865242f4409e1b3bcd73fb72223fea3e91a7d4e",
            ),
            (
                "linux-x64",
                "d2164b6549c2caf308ea755ca5aeab486fe7a0132e1bdc7f29d5f9423d1c559f",
            ),
            (
                "linux-x64-musl",
                "72eb71df0560331f1277b1158beabe2dc3b807001acd4d33d7f4c1c5bdea4c05",
            ),
            (
                "linux-arm64",
                "4698e95af76f890d10b1f0df689eec041071329cfc71520e9d4fb358ff9f88fc",
            ),
            (
                "linux-arm64-musl",
                "a7244cd7780cf00454a1c5e6760f3b11cf9f0b007e06398ff24402f1ba456dba",
            ),
            (
                "win-x64",
                "2b12e721566d7d92d8a89482f85fec7efb246b147a12274f46bed8079b67becf",
            ),
        ],
    },
    PluginDef {
        name: "oxfmt",
        binary_name: "oxfmt",
        latest_version: "0.83.0",
        url_template: "https://github.com/oxc-project/oxc/releases/download/{tag}/{platform}",
        release_tags: &[ReleaseTagScheme {
            since: "0.0.0",
            prefix: "oxfmt_v",
        }],
        platform_map: &[
            ("darwin-arm64", "oxfmt-aarch64-apple-darwin.tar.gz"),
            ("darwin-x64", "oxfmt-x86_64-apple-darwin.tar.gz"),
            ("linux-x64", "oxfmt-x86_64-unknown-linux-gnu.tar.gz"),
            ("linux-x64-musl", "oxfmt-x86_64-unknown-linux-musl.tar.gz"),
            ("linux-arm64", "oxfmt-aarch64-unknown-linux-gnu.tar.gz"),
            (
                "linux-arm64-musl",
                "oxfmt-aarch64-unknown-linux-musl.tar.gz",
            ),
            ("win-x64", "oxfmt-x86_64-pc-windows-msvc.zip"),
            ("win-arm64", "oxfmt-aarch64-pc-windows-msvc.zip"),
        ],
        is_archive: true,
        checksums: &[
            (
                "darwin-arm64",
                "7586663017faa8b9183e867aeaf9641294131ecca81441b9fce422df06d9d03d",
            ),
            (
                "darwin-x64",
                "182849768980b02e9e544eb5dd263f465ea3cd87579345906eb3db2c7b83bb55",
            ),
            (
                "linux-x64",
                "a5c76f580e4f57e4a853af57b6d4d8a217b1be25ad1736f5887fd64b62cd7df9",
            ),
            (
                "linux-x64-musl",
                "fe59ef8624aa2337d07c05469e1d19143d42a4b014a19d8088ff846c086a875c",
            ),
            (
                "linux-arm64",
                "d5b0030d10f176c8cef7ebdab6a8c872f56e2290814cf19b05fa73a2b353ffb3",
            ),
            (
                "linux-arm64-musl",
                "2923e62a77b3d07ce23c4c5e7f41a8c2f5dcc6334eea2847040cebf7901dbcde",
            ),
            (
                "win-x64",
                "715a0593a448c68d691120bf3f644d0aa12ba27985e4816730e53bf48714a3fd",
            ),
            (
                "win-arm64",
                "1c9d17908ecd85095fcfb20a2b7228238c1ac9531cf87394909a99d3cdfb3616",
            ),
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_oxlint_plugin() {
        let p = get_plugin("oxlint").unwrap();
        assert_eq!(p.name, "oxlint");
        assert!(p.is_archive);
    }

    #[test]
    fn oxfmt_plugin_is_registered_as_archive() {
        let p = get_plugin("oxfmt").unwrap();
        assert_eq!(p.name, "oxfmt");
        assert!(p.is_archive);
    }

    #[test]
    fn unknown_plugin_returns_none() {
        assert!(get_plugin("nonexistent").is_none());
    }

    #[test]
    fn resolve_darwin_arm64_oxlint() {
        let p = get_plugin("oxlint").unwrap();
        let asset = resolve_platform_asset(p, "darwin-arm64").unwrap();
        assert_eq!(asset, "oxlint-aarch64-apple-darwin.tar.gz");
    }

    #[test]
    fn oxfmt_resolves_darwin_arm64_tarball_asset() {
        let p = get_plugin("oxfmt").unwrap();
        let asset = resolve_platform_asset(p, "darwin-arm64").unwrap();
        assert_eq!(asset, "oxfmt-aarch64-apple-darwin.tar.gz");
    }

    #[test]
    fn oxfmt_resolves_win_arm64_zip_asset() {
        let p = get_plugin("oxfmt").unwrap();
        let asset = resolve_platform_asset(p, "win-arm64").unwrap();
        assert_eq!(asset, "oxfmt-aarch64-pc-windows-msvc.zip");
    }

    #[test]
    fn oxlint_release_urls_follow_the_tag_scheme_of_each_version() {
        let p = get_plugin("oxlint").unwrap();
        let asset = "oxlint-aarch64-apple-darwin.tar.gz";
        for (version, tag) in [
            ("1.89.0", "oxlint_v1.89.0"),
            ("1.85.0", "oxlint_v1.85.0"),
            ("1.84.0", "apps_v1.84.0"),
            ("1.57.0", "apps_v1.57.0"),
        ] {
            assert_eq!(p.release_tag(version), tag);
            assert_eq!(
                p.asset_url(version, asset),
                format!("https://github.com/oxc-project/oxc/releases/download/{tag}/{asset}")
            );
        }
    }

    #[test]
    fn oxfmt_release_urls_use_oxfmt_v_tag_scheme() {
        let p = get_plugin("oxfmt").unwrap();

        assert_eq!(p.release_tag("0.83.0"), "oxfmt_v0.83.0");
        assert_eq!(
            p.asset_url("0.83.0", "oxfmt-aarch64-apple-darwin.tar.gz"),
            "https://github.com/oxc-project/oxc/releases/download/oxfmt_v0.83.0/oxfmt-aarch64-apple-darwin.tar.gz"
        );
    }

    #[test]
    fn scoped_release_urls_percent_encode_at_signs() {
        let def = PluginDef {
            name: "scoped",
            binary_name: "scoped",
            latest_version: "1.0.0",
            url_template: "https://github.com/org/repo/releases/download/{tag}/{platform}",
            release_tags: &[ReleaseTagScheme {
                since: "0.0.0",
                prefix: "@org/tool@",
            }],
            platform_map: &[],
            is_archive: false,
            checksums: &[],
        };
        assert_eq!(
            def.asset_url("1.0.0", "tool-darwin-arm64"),
            "https://github.com/org/repo/releases/download/%40org/tool%401.0.0/tool-darwin-arm64"
        );
    }

    #[test]
    fn release_tags_map_to_versions_only_under_the_scheme_that_covers_them() {
        let oxlint = get_plugin("oxlint").unwrap();
        assert_eq!(
            oxlint.version_from_release_tag("oxlint_v1.89.0"),
            Some("1.89.0")
        );
        assert_eq!(
            oxlint.version_from_release_tag("apps_v1.84.0"),
            Some("1.84.0")
        );
        assert_eq!(oxlint.version_from_release_tag("apps_v1.89.0"), None);
        assert_eq!(oxlint.version_from_release_tag("oxlint_v1.27.0"), None);
        assert_eq!(oxlint.version_from_release_tag("oxfmt_v0.74.0"), None);
        assert_eq!(oxlint.version_from_release_tag("crates_v0.155.0"), None);

        let oxfmt = get_plugin("oxfmt").unwrap();
        assert_eq!(
            oxfmt.version_from_release_tag("oxfmt_v0.83.0"),
            Some("0.83.0")
        );
        assert_eq!(oxfmt.version_from_release_tag("oxlint_v1.98.0"), None);
    }

    #[test]
    fn every_plugin_round_trips_its_latest_version_through_its_release_tag() {
        for plugin in list_plugins() {
            let tag = plugin.release_tag(plugin.latest_version);
            assert_eq!(
                plugin.version_from_release_tag(&tag),
                Some(plugin.latest_version),
                "{}",
                plugin.name
            );
        }
    }

    #[test]
    fn resolve_checksum_returns_hash_for_known_platform() {
        let p = get_plugin("oxlint").unwrap();
        let hash = resolve_checksum(p, "darwin-arm64");
        assert!(
            hash.is_some(),
            "oxlint should have checksum for darwin-arm64"
        );
        assert_eq!(hash.unwrap().len(), 64, "SHA-256 hex should be 64 chars");
    }

    #[test]
    fn oxfmt_resolves_bundled_sha256_for_known_platform() {
        let p = get_plugin("oxfmt").unwrap();
        let hash = resolve_checksum(p, "linux-x64");
        assert!(hash.is_some(), "oxfmt should have checksum for linux-x64");
        assert_eq!(hash.unwrap().len(), 64);
    }

    #[test]
    fn resolve_checksum_unknown_platform_returns_none() {
        let p = get_plugin("oxlint").unwrap();
        assert!(resolve_checksum(p, "freebsd-arm64").is_none());
    }

    #[test]
    fn all_platforms_have_checksums() {
        for plugin in list_plugins() {
            for (platform, _) in plugin.platform_map {
                assert!(
                    resolve_checksum(plugin, platform).is_some(),
                    "plugin '{}' missing checksum for platform '{}'",
                    plugin.name,
                    platform,
                );
            }
        }
    }
}
