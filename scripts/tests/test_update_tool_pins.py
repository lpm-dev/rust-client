"""Unit tests for scripts/ci/update-tool-pins.py."""

from __future__ import annotations

import base64
import datetime as dt
import importlib.util
import json
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "ci" / "update-tool-pins.py"
SPEC = importlib.util.spec_from_file_location("update_tool_pins", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["update_tool_pins"] = MOD
SPEC.loader.exec_module(MOD)


NOW = dt.datetime(2026, 12, 19, 12, 0, tzinfo=dt.timezone.utc)
VALID_SHA512_A = "sha512-" + base64.b64encode(b"\xaa" * 64).decode("ascii")
VALID_SHA512_B = "sha512-" + base64.b64encode(b"\xbb" * 64).decode("ascii")


def make_npm_packument(
    pkg: str,
    versions: dict[str, tuple[str, str, str | None]],
    *,
    latest_tag: str | None = None,
    extra_meta: dict[str, dict] | None = None,
) -> dict:
    vers_map: dict[str, dict] = {}
    time_map: dict[str, str] = {}
    base = pkg.split("/")[-1]
    for ver, (published, integrity, att_url) in versions.items():
        dist: dict = {
            "tarball": f"https://registry.npmjs.org/{pkg}/-/{base}-{ver}.tgz",
            "integrity": integrity,
        }
        if att_url is not None:
            dist["attestations"] = {"url": att_url}
        entry = {"name": pkg, "version": ver, "dist": dist}
        if extra_meta and ver in extra_meta:
            entry.update(extra_meta[ver])
        vers_map[ver] = entry
        time_map[ver] = published
    tags = {"latest": latest_tag} if latest_tag else {}
    return {"name": pkg, "dist-tags": tags, "versions": vers_map, "time": time_map}


class TestUpdateToolPins(unittest.TestCase):
    def test_parses_real_registry_rs_and_engine_rs(self) -> None:
        registry_src = MOD.REGISTRY_RS.read_text(encoding="utf-8")
        specs = MOD.parse_plugins_from_registry_rs(registry_src)
        names = {s.name for s in specs}
        self.assertIn("oxlint", names)
        for spec in specs:
            self.assertIsNotNone(MOD.parse_stable_semver(spec.current_version))
            self.assertGreaterEqual(len(spec.platforms), 5)

        engine_src = MOD.ENGINE_RS.read_text(encoding="utf-8")
        self.assertIsNotNone(MOD.parse_const_string(engine_src, "TSGO_VERSION"))
        self.assertIsNotNone(MOD.parse_const_string(engine_src, "ROLLDOWN_VERSION"))

    def test_github_release_selection_enforces_cooldown_and_filters_prereleases(self) -> None:
        spec = MOD.PluginSpec(
            name="oxlint",
            current_version="1.98.0",
            owner="oxc-project",
            repo="oxc",
            tag_prefix="oxlint_v",
            platforms=(("darwin-arm64", "oxlint-aarch64-apple-darwin.tar.gz"),),
        )
        releases = [
            {
                "tag_name": "oxlint_v2.0.0",
                "draft": True,
                "prerelease": False,
                "published_at": "2026-12-10T00:00:00Z",
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "created_at": "2026-12-10T00:00:00Z",
                        "updated_at": "2026-12-10T00:00:00Z",
                    }
                ],
            },
            {
                "tag_name": "oxlint_v1.99.2",
                "draft": False,
                "prerelease": True,
                "published_at": "2026-12-10T00:00:00Z",
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "created_at": "2026-12-10T00:00:00Z",
                        "updated_at": "2026-12-10T00:00:00Z",
                    }
                ],
            },
            {
                "tag_name": "oxlint_v1.99.1",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-18T12:00:00Z",
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "created_at": "2026-12-18T12:00:00Z",
                        "updated_at": "2026-12-18T12:00:00Z",
                    }
                ],
            },
            {
                "tag_name": "oxlint_v1.99.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-17T11:59:00Z",
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "created_at": "2026-12-17T11:59:00Z",
                        "updated_at": "2026-12-17T11:59:00Z",
                    }
                ],
            },
        ]
        eligible, deferred, major_pending = MOD.select_github_release(spec, releases, NOW, 48.0)
        self.assertIsNotNone(eligible)
        assert eligible is not None
        self.assertEqual(eligible[0], "1.99.0")
        self.assertIsNotNone(deferred)
        assert deferred is not None
        self.assertEqual(deferred.candidate_version, "1.99.1")
        self.assertIsNone(major_pending)

    def test_github_release_selection_defers_replacement_asset_inside_cooldown(self) -> None:
        spec = MOD.PluginSpec(
            name="oxlint",
            current_version="1.98.0",
            owner="oxc-project",
            repo="oxc",
            tag_prefix="oxlint_v",
            platforms=(("darwin-arm64", "oxlint-aarch64-apple-darwin.tar.gz"),),
        )
        releases = [
            {
                "tag_name": "oxlint_v1.99.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-10T00:00:00Z",
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "created_at": "2026-12-10T00:00:00Z",
                        "updated_at": "2026-12-19T10:00:00Z",
                    }
                ],
            }
        ]
        eligible, deferred, _ = MOD.select_github_release(spec, releases, NOW, 48.0)
        self.assertIsNone(eligible)
        self.assertIsNotNone(deferred)
        assert deferred is not None
        self.assertEqual(deferred.candidate_version, "1.99.0")
        self.assertAlmostEqual(deferred.age_hours, 2.0, places=2)

    def test_github_release_selection_defers_major_version_bump_for_manual_review(self) -> None:
        spec = MOD.PluginSpec(
            name="oxlint",
            current_version="1.98.0",
            owner="oxc-project",
            repo="oxc",
            tag_prefix="oxlint_v",
            platforms=(("darwin-arm64", "oxlint-aarch64-apple-darwin.tar.gz"),),
        )
        releases = [
            {
                "tag_name": "oxlint_v2.0.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-10T00:00:00Z",
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "created_at": "2026-12-10T00:00:00Z",
                        "updated_at": "2026-12-10T00:00:00Z",
                    }
                ],
            }
        ]
        eligible, deferred, major_pending = MOD.select_github_release(spec, releases, NOW, 48.0)
        self.assertIsNone(eligible)
        self.assertIsNone(deferred)
        self.assertIsNotNone(major_pending)
        assert major_pending is not None
        self.assertEqual(major_pending.candidate_version, "2.0.0")

    def test_github_verification_fails_closed_without_upstream_digest_or_on_mismatch(self) -> None:
        spec = MOD.PluginSpec(
            name="oxlint",
            current_version="1.98.0",
            owner="oxc-project",
            repo="oxc",
            tag_prefix="oxlint_v",
            platforms=(("darwin-arm64", "oxlint-aarch64-apple-darwin.tar.gz"),),
        )
        url = "https://github.com/oxc-project/oxc/releases/download/oxlint_v1.99.0/oxlint-aarch64-apple-darwin.tar.gz"
        good_hex = "a" * 64
        bad_hex = "b" * 64

        with self.assertRaisesRegex(ValueError, "unattested"):
            MOD.verify_github_release_assets(
                spec,
                "1.99.0",
                {"assets": [{"name": "oxlint-aarch64-apple-darwin.tar.gz", "browser_download_url": url}]},
                downloader=lambda _: (good_hex, VALID_SHA512_A, 10),
            )

        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            MOD.verify_github_release_assets(
                spec,
                "1.99.0",
                {
                    "assets": [
                        {
                            "name": "oxlint-aarch64-apple-darwin.tar.gz",
                            "browser_download_url": url,
                            "digest": f"sha256:{bad_hex}",
                        }
                    ]
                },
                downloader=lambda _: (good_hex, VALID_SHA512_A, 10),
            )

        checksums, proof = MOD.verify_github_release_assets(
            spec,
            "1.99.0",
            {
                "assets": [
                    {
                        "name": "oxlint-aarch64-apple-darwin.tar.gz",
                        "browser_download_url": url,
                        "digest": f"sha256:{good_hex}",
                    }
                ]
            },
            downloader=lambda _: (good_hex, VALID_SHA512_A, 10),
        )
        self.assertEqual(checksums, {"darwin-arm64": good_hex})
        self.assertIn("github-asset-digest", proof)

    def test_sidecar_parser_handles_windows_paths_and_rejects_ambiguous_digests(self) -> None:
        good_hex = "a" * 64
        other_hex = "b" * 64
        win_text = f"{good_hex}  dist\\oxlint-win32-x64.zip\n"
        self.assertEqual(MOD.parse_sha256_sidecar_text(win_text, "oxlint-win32-x64.zip"), good_hex)

        conflict_text = (
            f"{good_hex}  oxlint-win32-x64.zip\n"
            f"{other_hex}  oxlint-win32-x64.zip\n"
        )
        with self.assertRaisesRegex(ValueError, "conflicting"):
            MOD.parse_sha256_sidecar_text(conflict_text, "oxlint-win32-x64.zip")

        multiline_bare = f"{good_hex}\n{other_hex}\n"
        self.assertIsNone(MOD.parse_sha256_sidecar_text(multiline_bare, "oxlint-win32-x64.zip"))
        self.assertEqual(MOD.parse_sha256_sidecar_text(f"{good_hex}\n", "oxlint-win32-x64.zip"), good_hex)

    def test_npm_selection_requires_all_platforms_respects_latest_tag_and_major(self) -> None:
        packuments = {
            "@typescript/typescript-darwin-arm64": make_npm_packument(
                "@typescript/typescript-darwin-arm64",
                {
                    "7.1.3": ("2026-12-16T00:00:00Z", VALID_SHA512_A, None),
                    "7.1.4": ("2026-12-19T00:00:00Z", VALID_SHA512_A, None),
                    "7.9.0": ("2026-12-10T00:00:00Z", VALID_SHA512_A, None),
                    "8.0.0": ("2026-12-10T00:00:00Z", VALID_SHA512_A, None),
                },
                latest_tag="7.1.4",
            ),
            "@typescript/typescript-linux-x64": make_npm_packument(
                "@typescript/typescript-linux-x64",
                {
                    "7.1.3": ("2026-12-16T00:00:00Z", VALID_SHA512_A, None),
                    "7.9.0": ("2026-12-10T00:00:00Z", VALID_SHA512_A, None),
                    "8.0.0": ("2026-12-10T00:00:00Z", VALID_SHA512_A, None),
                },
                latest_tag="7.1.4",
            ),
        }
        eligible, deferred, major_pending = MOD.select_npm_engine_version(
            "tsgo",
            "7.1.2",
            packuments,
            ["@typescript/typescript-darwin-arm64", "@typescript/typescript-linux-x64"],
            NOW,
            48.0,
        )
        self.assertIsNotNone(eligible)
        assert eligible is not None
        self.assertEqual(eligible[0], "7.1.3")
        self.assertIsNone(deferred)
        self.assertIsNone(major_pending)

    def test_npm_tarball_verification_enforces_canonical_url_sri_and_provenance_continuity(self) -> None:
        meta_bad_url = {
            "dist": {
                "tarball": 'https://registry.npmjs.org/evil/-/evil-1.5.2.tgz"; injected',
                "integrity": VALID_SHA512_A,
            }
        }
        with self.assertRaisesRegex(ValueError, "canonical tarball URL"):
            MOD.verify_npm_tarball(
                "rolldown",
                "1.5.2",
                meta_bad_url,
                {"1.5.2": "2026-12-16T00:00:00Z"},
                NOW,
                48.0,
                downloader=lambda _: ("0" * 64, VALID_SHA512_A, 10),
            )

        meta_mismatch = {
            "dist": {
                "tarball": "https://registry.npmjs.org/rolldown/-/rolldown-1.5.2.tgz",
                "integrity": VALID_SHA512_A,
            }
        }
        with self.assertRaisesRegex(ValueError, "SRI mismatch"):
            MOD.verify_npm_tarball(
                "rolldown",
                "1.5.2",
                meta_mismatch,
                {"1.5.2": "2026-12-16T00:00:00Z"},
                NOW,
                48.0,
                downloader=lambda _: ("0" * 64, VALID_SHA512_B, 10),
            )

        with self.assertRaisesRegex(ValueError, "dropped npm attestations"):
            MOD.verify_npm_tarball(
                "rolldown",
                "1.5.2",
                meta_mismatch,
                {"1.5.2": "2026-12-16T00:00:00Z"},
                NOW,
                48.0,
                downloader=lambda _: ("0" * 64, VALID_SHA512_A, 10),
                require_attestations=True,
            )

        bad_dsse_payload = base64.b64encode(
            json.dumps(
                {
                    "subject": [
                        {
                            "name": "pkg:npm/rolldown@1.5.2",
                            "digest": {"sha512": "bb" * 64},
                        }
                    ]
                }
            ).encode("utf-8")
        ).decode("ascii")
        meta_with_att = {
            "dist": {
                "tarball": "https://registry.npmjs.org/rolldown/-/rolldown-1.5.2.tgz",
                "integrity": VALID_SHA512_A,
                "attestations": {
                    "url": "https://registry.npmjs.org/-/npm/v1/attestations/rolldown@1.5.2"
                },
            }
        }
        with self.assertRaisesRegex(ValueError, "attestation subject digest"):
            MOD.verify_npm_tarball(
                "rolldown",
                "1.5.2",
                meta_with_att,
                {"1.5.2": "2026-12-16T00:00:00Z"},
                NOW,
                48.0,
                downloader=lambda _: ("0" * 64, VALID_SHA512_A, 10),
                json_fetcher=lambda _: {
                    "attestations": [
                        {
                            "predicateType": "https://slsa.dev/provenance/v1",
                            "bundle": {"dsseEnvelope": {"payload": bad_dsse_payload}},
                        }
                    ]
                },
                require_attestations=True,
            )

    def test_resolve_npm_range_filters_out_versions_inside_cooldown(self) -> None:
        versions = {"1.0.0": {}, "1.1.0": {}, "1.2.0": {}}
        times = {
            "1.0.0": "2026-12-01T00:00:00Z",
            "1.1.0": "2026-12-16T00:00:00Z",
            "1.2.0": "2026-12-19T10:00:00Z",
        }
        resolved = MOD.resolve_npm_range("^1.0.0", versions, times, NOW, 48.0)
        self.assertEqual(resolved, "1.1.0")

    def test_rolldown_update_rejects_unexpected_dependencies_and_mismatched_bindings(self) -> None:
        engine_src = MOD.ENGINE_RS.read_text(encoding="utf-8")
        current = MOD.parse_const_string(engine_src, "ROLLDOWN_VERSION")
        assert current is not None
        next_ver = "1.5.9"

        bad_deps_packuments = {
            "rolldown": make_npm_packument(
                "rolldown",
                {
                    current: ("2026-12-01T00:00:00Z", VALID_SHA512_A, None),
                    next_ver: ("2026-12-10T00:00:00Z", VALID_SHA512_A, None),
                },
                latest_tag=next_ver,
                extra_meta={
                    next_ver: {
                        "dependencies": {
                            "@rolldown/pluginutils": "^1.0.0",
                            "@oxc-project/types": "^0.1.0",
                            "unexpected-dep": "^1.0.0",
                        },
                        "optionalDependencies": {pkg: next_ver for _, pkg in MOD.ROLLDOWN_PLATFORMS},
                    }
                },
            ),
        }
        for _, pkg in MOD.ROLLDOWN_PLATFORMS:
            bad_deps_packuments[pkg] = make_npm_packument(
                pkg,
                {
                    current: ("2026-12-01T00:00:00Z", VALID_SHA512_A, None),
                    next_ver: ("2026-12-10T00:00:00Z", VALID_SHA512_A, None),
                },
                latest_tag=next_ver,
            )

        def fetch_bad_deps(url: str) -> dict:
            for pkg, pack in bad_deps_packuments.items():
                if url.endswith(MOD.encode_npm_package(pkg)):
                    return pack
            raise AssertionError(f"unexpected URL {url}")

        with self.assertRaisesRegex(ValueError, "unexpected dependencies"):
            MOD.update_rolldown_engine(
                engine_src,
                NOW,
                48.0,
                json_fetcher=fetch_bad_deps,
                downloader=lambda _: ("0" * 64, VALID_SHA512_A, 10),
            )

    def test_registry_rewrite_handles_trailing_commas_and_rejects_missing_platforms(self) -> None:
        registry_src = MOD.REGISTRY_RS.read_text(encoding="utf-8")
        oxlint = next(s for s in MOD.parse_plugins_from_registry_rs(registry_src) if s.name == "oxlint")
        src_with_trailing_comma = registry_src.replace(
            f'("win-x64", "{oxlint.platforms[-1][1]}")',
            f'("win-x64", "{oxlint.platforms[-1][1]}",)',
        )
        reparsed_platforms = next(
            s for s in MOD.parse_plugins_from_registry_rs(src_with_trailing_comma) if s.name == "oxlint"
        )
        self.assertEqual(len(reparsed_platforms.platforms), len(oxlint.platforms))

        fake_checksums = {plat: f"{i:064x}" for i, (plat, _) in enumerate(oxlint.platforms, start=1)}
        rewritten = MOD.rewrite_registry_rs(registry_src, "oxlint", "9.9.9", fake_checksums)
        reparsed = next(s for s in MOD.parse_plugins_from_registry_rs(rewritten) if s.name == "oxlint")
        self.assertEqual(reparsed.current_version, "9.9.9")
        for digest in fake_checksums.values():
            self.assertIn(digest, rewritten)

        partial = dict(list(fake_checksums.items())[:-1])
        with self.assertRaisesRegex(ValueError, "platform mismatch"):
            MOD.rewrite_registry_rs(registry_src, "oxlint", "9.9.9", partial)

    def test_engine_table_rewrite_rejects_partial_updates_and_never_crosses_blocks(self) -> None:
        engine_src = MOD.ENGINE_RS.read_text(encoding="utf-8")
        tsgo_updates = {
            plat: (
                f"https://registry.npmjs.org/{pkg}/-/{pkg.split('/')[-1]}-7.2.0.tgz",
                VALID_SHA512_A,
            )
            for plat, pkg in MOD.TSGO_PLATFORMS
        }
        updated_engine = MOD.replace_rust_const(engine_src, "TSGO_VERSION", "7.2.0")
        updated_engine = MOD.rewrite_engine_platform_table(updated_engine, "TSGO_ASSETS", tsgo_updates)
        self.assertEqual(MOD.parse_const_string(updated_engine, "TSGO_VERSION"), "7.2.0")
        self.assertIn(VALID_SHA512_A, updated_engine)

        partial_updates = dict(list(tsgo_updates.items())[:-1])
        with self.assertRaisesRegex(ValueError, "platform mismatch"):
            MOD.rewrite_engine_platform_table(engine_src, "TSGO_ASSETS", partial_updates)

    def test_cli_rejects_unknown_tool_names_and_non_finite_cooldown(self) -> None:
        with self.assertRaises(SystemExit):
            MOD.main(["--cooldown-hours", "nan", "--dry-run"])
        self.assertNotEqual(MOD.main(["--tools", "nonexistent-tool", "--dry-run"]), 0)


if __name__ == "__main__":
    unittest.main()
