#!/usr/bin/env python3
"""Update bundled tool pins in crates/lpm-plugin with release-age cooldown
and fail-closed digest verification."""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime as dt
import hashlib
import http.client
import json
import math
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from github_api import GitHubError, github  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent.parent
REGISTRY_RS = REPO_ROOT / "crates" / "lpm-plugin" / "src" / "registry.rs"
ENGINE_RS = REPO_ROOT / "crates" / "lpm-plugin" / "src" / "engine.rs"

MAX_DOWNLOAD_BYTES = 150 * 1024 * 1024
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_SIDECAR_BYTES = 64 * 1024
NPM_REGISTRY_BASE = "https://registry.npmjs.org"
GITHUB_API_BASE = "https://api.github.com"

SEMVER_STABLE_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SHA512_SRI_RE = re.compile(r"^sha512-[A-Za-z0-9+/]{86}==$")
NPM_PKG_NAME_RE = re.compile(r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+$")

TSGO_PLATFORMS = (
    ("darwin-arm64", "@typescript/typescript-darwin-arm64"),
    ("darwin-x64", "@typescript/typescript-darwin-x64"),
    ("linux-x64", "@typescript/typescript-linux-x64"),
    ("linux-arm", "@typescript/typescript-linux-arm"),
    ("linux-arm64", "@typescript/typescript-linux-arm64"),
    ("win-x64", "@typescript/typescript-win32-x64"),
    ("win-arm64", "@typescript/typescript-win32-arm64"),
)

ROLLDOWN_PLATFORMS = (
    ("darwin-arm64", "@rolldown/binding-darwin-arm64"),
    ("darwin-x64", "@rolldown/binding-darwin-x64"),
    ("linux-x64", "@rolldown/binding-linux-x64-gnu"),
    ("linux-arm64", "@rolldown/binding-linux-arm64-gnu"),
    ("win-x64", "@rolldown/binding-win32-x64-msvc"),
    ("win-arm64", "@rolldown/binding-win32-arm64-msvc"),
)

TSGOLINT_PLATFORMS = (
    ("darwin-arm64", "@oxlint-tsgolint/darwin-arm64"),
    ("darwin-x64", "@oxlint-tsgolint/darwin-x64"),
    ("linux-x64", "@oxlint-tsgolint/linux-x64"),
    ("linux-arm64", "@oxlint-tsgolint/linux-arm64"),
    ("win-x64", "@oxlint-tsgolint/win32-x64"),
    ("win-arm64", "@oxlint-tsgolint/win32-arm64"),
)

ROLLDOWN_EXPECTED_DEPS = frozenset({"@rolldown/pluginutils", "@oxc-project/types"})


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not resolved.startswith("https://"):
            raise urllib.error.URLError(f"refusing non-HTTPS redirect to {resolved!r}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


HTTPS_OPENER = urllib.request.build_opener(HttpsOnlyRedirectHandler())


@dataclasses.dataclass(frozen=True)
class PluginSpec:
    name: str
    current_version: str
    owner: str
    repo: str
    tag_prefix: str
    platforms: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class UpdateResult:
    tool: str
    old_version: str
    new_version: str
    published_at: dt.datetime
    verification: str
    notes: str = ""


@dataclasses.dataclass(frozen=True)
class DeferredRelease:
    tool: str
    current_version: str
    candidate_version: str
    published_at: dt.datetime
    age_hours: float
    reason: str = "cooldown"


def parse_stable_semver(version: str) -> tuple[int, int, int] | None:
    match = SEMVER_STABLE_RE.match(version)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def parse_iso_utc(raw: str) -> dt.datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp missing timezone: {raw!r}")
    return parsed.astimezone(dt.timezone.utc)


def is_past_cooldown(published_at: dt.datetime, now: dt.datetime, cooldown_hours: float) -> bool:
    return (now - published_at) >= dt.timedelta(hours=cooldown_hours)


def encode_npm_package(name: str) -> str:
    return urllib.parse.quote(name, safe="")


def encode_tag(tag: str) -> str:
    return urllib.parse.quote(tag, safe="/")


def canonical_npm_tarball_url(pkg_name: str, version: str) -> str:
    if not NPM_PKG_NAME_RE.match(pkg_name):
        raise ValueError(f"invalid npm package name: {pkg_name!r}")
    if parse_stable_semver(version) is None:
        raise ValueError(f"invalid stable npm version: {version!r}")
    basename = pkg_name.split("/")[-1]
    return f"{NPM_REGISTRY_BASE}/{pkg_name}/-/{basename}-{version}.tgz"


def read_bounded_response(resp: Any, max_bytes: int, url: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"response from {url} exceeded {max_bytes} byte cap")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_json(url: str, timeout: int = 30, max_bytes: int = MAX_JSON_BYTES) -> Any:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "lpm-tool-pin-updater"},
    )
    with HTTPS_OPENER.open(req, timeout=timeout) as resp:
        return json.loads(read_bounded_response(resp, max_bytes, url).decode("utf-8"))


def stream_download_hashes(url: str, max_bytes: int = MAX_DOWNLOAD_BYTES) -> tuple[str, str, int]:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS download URL: {url}")
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    total = 0
    req = urllib.request.Request(url, headers={"User-Agent": "lpm-tool-pin-updater"})
    with HTTPS_OPENER.open(req, timeout=60) as resp:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"download {url} exceeded {max_bytes} byte cap")
            sha256.update(chunk)
            sha512.update(chunk)
    sri = "sha512-" + base64.b64encode(sha512.digest()).decode("ascii")
    return sha256.hexdigest(), sri, total


def _extract_plugins_static_block(source: str) -> str:
    match = re.search(
        r"static\s+PLUGINS:\s*&\[PluginDef\]\s*=\s*&\[(.*?)\n\];",
        source,
        re.S,
    )
    if match is None:
        raise ValueError("failed to locate `static PLUGINS: &[PluginDef]` in registry.rs")
    return match.group(1)


def parse_plugins_from_registry_rs(source: str) -> list[PluginSpec]:
    plugins_body = _extract_plugins_static_block(source)
    blocks = re.split(r"(?=\bPluginDef\s*\{)", plugins_body)
    specs: list[PluginSpec] = []
    for block in blocks[1:]:
        name_m = re.search(r'name:\s*"([^"]+)"', block)
        ver_m = re.search(r'latest_version:\s*"([^"]+)"', block)
        url_m = re.search(
            r'url_template:\s*"https://github\.com/([^/]+)/([^/]+)/releases/download/\{tag\}/\{platform\}"',
            block,
        )
        prefix_m = re.search(r'prefix:\s*"([^"]+)"', block)
        pmap_m = re.search(r"platform_map:\s*&\[(.*?)\],", block, re.S)
        if not (name_m and ver_m and url_m and prefix_m and pmap_m):
            raise ValueError(f"failed to parse PluginDef block in static PLUGINS: {block[:120]!r}")
        platforms = tuple(re.findall(r'\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,?\s*\)', pmap_m.group(1)))
        if not platforms:
            raise ValueError(f"plugin {name_m.group(1)!r} has empty platform_map")
        specs.append(
            PluginSpec(
                name=name_m.group(1),
                current_version=ver_m.group(1),
                owner=url_m.group(1),
                repo=url_m.group(2),
                tag_prefix=prefix_m.group(1),
                platforms=platforms,
            )
        )
    if not specs:
        raise ValueError("failed to parse any PluginDef entries from static PLUGINS in registry.rs")
    return specs


def parse_const_string(source: str, const_name: str) -> str | None:
    match = re.search(
        rf'\bconst\s+{re.escape(const_name)}:\s*&str\s*=\s*\n?\s*"([^"]+)"\s*;',
        source,
    )
    return match.group(1) if match else None


def parse_sha256_sidecar_text(text: str, asset_name: str) -> str | None:
    non_empty_lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(non_empty_lines) == 1:
        parts = non_empty_lines[0].split()
        if len(parts) == 1 and SHA256_HEX_RE.match(parts[0].lower()):
            return parts[0].lower()

    matched_digests: set[str] = set()
    for line in non_empty_lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        if not SHA256_HEX_RE.match(digest):
            continue
        filename = parts[-1].lstrip("*")
        basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
        if filename == asset_name or basename == asset_name:
            matched_digests.add(digest)

    if len(matched_digests) > 1:
        raise ValueError(
            f"conflicting SHA-256 digests in sidecar for {asset_name}: {sorted(matched_digests)}"
        )
    return next(iter(matched_digests), None)


def fetch_github_releases(
    api_call: Callable[[str, str], Any],
    owner: str,
    repo: str,
    *,
    max_pages: int = 10,
    stop_prefixes_and_floors: list[tuple[str, tuple[int, int, int]]] | None = None,
) -> list[dict[str, Any]]:
    releases: list[dict[str, Any]] = []
    reached_floors: set[str] = set()
    for page in range(1, max_pages + 1):
        batch = api_call("GET", f"/repos/{owner}/{repo}/releases?per_page=100&page={page}")
        if not isinstance(batch, list) or not batch:
            break
        releases.extend(batch)
        if stop_prefixes_and_floors:
            for rel in batch:
                tag = rel.get("tag_name")
                if not isinstance(tag, str):
                    continue
                for prefix, floor in stop_prefixes_and_floors:
                    if tag.startswith(prefix):
                        parsed = parse_stable_semver(tag[len(prefix) :])
                        if parsed is not None and parsed <= floor:
                            reached_floors.add(prefix)
            if len(reached_floors) == len({p for p, _ in stop_prefixes_and_floors}):
                break
        if len(batch) < 100:
            break
    return releases


def _effective_github_release_timestamp(
    rel: dict[str, Any], required_asset_names: set[str]
) -> dt.datetime | None:
    published_raw = rel.get("published_at")
    if not isinstance(published_raw, str) or not published_raw:
        return None
    timestamps = [parse_iso_utc(published_raw)]

    assets = rel.get("assets") or []
    sidecar_names = {f"{name}.sha256" for name in required_asset_names}
    relevant_names = required_asset_names | sidecar_names
    found_required: set[str] = set()

    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = asset.get("name")
        if name not in relevant_names:
            continue
        if name in required_asset_names:
            found_required.add(name)
        asset_ts_found = False
        for key in ("created_at", "updated_at"):
            raw_ts = asset.get(key)
            if isinstance(raw_ts, str) and raw_ts:
                timestamps.append(parse_iso_utc(raw_ts))
                asset_ts_found = True
        if not asset_ts_found:
            return None

    if found_required != required_asset_names:
        return None
    return max(timestamps)


def select_github_release(
    spec: PluginSpec,
    releases: list[dict[str, Any]],
    now: dt.datetime,
    cooldown_hours: float,
    *,
    allow_major: bool = False,
) -> tuple[
    tuple[str, dict[str, Any], dt.datetime] | None,
    DeferredRelease | None,
    DeferredRelease | None,
]:
    current_tuple = parse_stable_semver(spec.current_version)
    if current_tuple is None:
        raise ValueError(
            f"current pinned version for {spec.name} is not stable semver: {spec.current_version}"
        )

    required_asset_names = {asset_name for _, asset_name in spec.platforms}
    best_eligible: tuple[tuple[int, int, int], str, dict[str, Any], dt.datetime] | None = None
    best_deferred: tuple[tuple[int, int, int], DeferredRelease] | None = None
    best_major: tuple[tuple[int, int, int], DeferredRelease] | None = None

    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = rel.get("tag_name")
        if not isinstance(tag, str) or not tag.startswith(spec.tag_prefix):
            continue
        version = tag[len(spec.tag_prefix) :]
        parsed = parse_stable_semver(version)
        if parsed is None or parsed <= current_tuple:
            continue

        effective_ts = _effective_github_release_timestamp(rel, required_asset_names)
        if effective_ts is None:
            continue

        age_h = max(0.0, (now - effective_ts).total_seconds() / 3600.0)
        if not allow_major and parsed[0] > current_tuple[0]:
            if best_major is None or parsed > best_major[0]:
                best_major = (
                    parsed,
                    DeferredRelease(
                        tool=spec.name,
                        current_version=spec.current_version,
                        candidate_version=version,
                        published_at=effective_ts,
                        age_hours=age_h,
                        reason="major-bump",
                    ),
                )
            continue

        if is_past_cooldown(effective_ts, now, cooldown_hours):
            if best_eligible is None or parsed > best_eligible[0]:
                best_eligible = (parsed, version, rel, effective_ts)
        else:
            if best_deferred is None or parsed > best_deferred[0]:
                best_deferred = (
                    parsed,
                    DeferredRelease(
                        tool=spec.name,
                        current_version=spec.current_version,
                        candidate_version=version,
                        published_at=effective_ts,
                        age_hours=age_h,
                        reason="cooldown",
                    ),
                )

    eligible_out = (best_eligible[1], best_eligible[2], best_eligible[3]) if best_eligible else None
    deferred_out = None
    if best_deferred is not None and (best_eligible is None or best_deferred[0] > best_eligible[0]):
        deferred_out = best_deferred[1]
    major_out = best_major[1] if best_major is not None else None
    return eligible_out, deferred_out, major_out


def verify_github_release_assets(
    spec: PluginSpec,
    version: str,
    release: dict[str, Any],
    downloader: Callable[[str], tuple[str, str, int]] = stream_download_hashes,
    sidecar_fetcher: Callable[[str], str] | None = None,
) -> tuple[dict[str, str], str]:
    tag = f"{spec.tag_prefix}{version}"
    encoded_tag = encode_tag(tag)
    assets_list = release.get("assets") or []
    sources_used: set[str] = set()
    checksums: dict[str, str] = {}

    if sidecar_fetcher is None:
        def sidecar_fetcher(url: str) -> str:
            if not url.startswith("https://"):
                raise ValueError(f"refusing non-HTTPS sidecar URL: {url}")
            req = urllib.request.Request(url, headers={"User-Agent": "lpm-tool-pin-updater"})
            with HTTPS_OPENER.open(req, timeout=30) as resp:
                return read_bounded_response(resp, MAX_SIDECAR_BYTES, url).decode(
                    "utf-8", errors="replace"
                )

    for platform, asset_name in spec.platforms:
        expected_url = (
            f"https://github.com/{spec.owner}/{spec.repo}/releases/download/{encoded_tag}/{asset_name}"
        )
        matches = [a for a in assets_list if isinstance(a, dict) and a.get("name") == asset_name]
        if len(matches) != 1:
            raise ValueError(
                f"{spec.name} {version}: expected unique asset {asset_name}, found {len(matches)}"
            )
        asset = matches[0]
        download_url = asset.get("browser_download_url")
        if download_url != expected_url:
            raise ValueError(
                f"{spec.name} {version}: asset URL mismatch for {asset_name}: "
                f"got {download_url!r}, expected {expected_url!r}"
            )

        upstream_digests: list[tuple[str, str]] = []
        raw_digest = asset.get("digest")
        if isinstance(raw_digest, str) and raw_digest.startswith("sha256:"):
            candidate = raw_digest[len("sha256:") :].lower()
            if not SHA256_HEX_RE.match(candidate):
                raise ValueError(
                    f"{spec.name} {version}: malformed GitHub digest for {asset_name}: {raw_digest!r}"
                )
            upstream_digests.append(("github-asset-digest", candidate))

        sidecar_matches = [
            a for a in assets_list if isinstance(a, dict) and a.get("name") == f"{asset_name}.sha256"
        ]
        if len(sidecar_matches) > 1:
            raise ValueError(
                f"{spec.name} {version}: expected at most 1 sidecar for {asset_name}, "
                f"found {len(sidecar_matches)}"
            )
        if len(sidecar_matches) == 1:
            sidecar_url = sidecar_matches[0].get("browser_download_url")
            expected_sidecar_url = f"{expected_url}.sha256"
            if sidecar_url != expected_sidecar_url:
                raise ValueError(f"{spec.name} {version}: unexpected sidecar URL {sidecar_url!r}")
            sidecar_digest = parse_sha256_sidecar_text(sidecar_fetcher(sidecar_url), asset_name)
            if not sidecar_digest:
                raise ValueError(f"{spec.name} {version}: could not parse digest from {asset_name}.sha256")
            upstream_digests.append(("sha256-sidecar", sidecar_digest))

        if not upstream_digests:
            raise ValueError(
                f"{spec.name} {version}: refusing unattested asset {asset_name} "
                f"(no GitHub digest or .sha256 sidecar)"
            )

        computed_sha256, _, _ = downloader(download_url)
        for src, expected_hex in upstream_digests:
            if computed_sha256 != expected_hex:
                raise ValueError(
                    f"{spec.name} {version} ({platform}): SHA-256 mismatch against {src}: "
                    f"computed {computed_sha256} != {expected_hex}"
                )
            sources_used.add(src)
        checksums[platform] = computed_sha256

    immutable_note = "immutable-release" if release.get("immutable") is True else "mutable-release"
    return checksums, " + ".join(sorted(sources_used)) + f" + byte-verified ({immutable_note})"


def resolve_npm_range(
    spec: str,
    versions: dict[str, Any],
    packument_time: dict[str, Any] | None = None,
    now: dt.datetime | None = None,
    cooldown_hours: float = 0.0,
) -> str | None:
    spec = spec.strip()
    exact_target: str | None = None
    if spec.startswith("="):
        exact_target = spec[1:].strip()
    elif parse_stable_semver(spec) is not None:
        exact_target = spec

    if exact_target is not None:
        if exact_target not in versions:
            raise ValueError(f"exact npm version {exact_target!r} not found")
        if packument_time is not None and now is not None:
            raw_t = packument_time.get(exact_target)
            if not isinstance(raw_t, str) or not is_past_cooldown(
                parse_iso_utc(raw_t), now, cooldown_hours
            ):
                return None
        return exact_target

    if spec.startswith("^"):
        base = parse_stable_semver(spec[1:].strip())
        if base is None:
            raise ValueError(f"unsupported npm range {spec!r}")
        major, minor, patch = base

        def matches(v: tuple[int, int, int]) -> bool:
            if v < (major, minor, patch):
                return False
            if major > 0:
                return v[0] == major
            if minor > 0:
                return v[0] == 0 and v[1] == minor
            return v == (0, 0, patch)
    elif spec.startswith("~"):
        base = parse_stable_semver(spec[1:].strip())
        if base is None:
            raise ValueError(f"unsupported npm range {spec!r}")
        major, minor, patch = base

        def matches(v: tuple[int, int, int]) -> bool:
            return v >= (major, minor, patch) and v[0] == major and v[1] == minor
    else:
        raise ValueError(f"unsupported npm range {spec!r}")

    any_matching = False
    candidates: list[tuple[tuple[int, int, int], str]] = []
    for ver_str, meta in versions.items():
        if isinstance(meta, dict) and meta.get("deprecated"):
            continue
        parsed = parse_stable_semver(ver_str)
        if parsed is None or not matches(parsed):
            continue
        any_matching = True
        if packument_time is not None and now is not None:
            raw_t = packument_time.get(ver_str)
            if not isinstance(raw_t, str):
                continue
            if not is_past_cooldown(parse_iso_utc(raw_t), now, cooldown_hours):
                continue
        candidates.append((parsed, ver_str))

    if not any_matching:
        raise ValueError(f"no stable non-deprecated npm version satisfies {spec!r}")
    if not candidates:
        return None
    candidates.sort()
    return candidates[-1][1]


def _sri_to_sha512_hex(sri: str) -> str:
    if not SHA512_SRI_RE.match(sri):
        raise ValueError(f"malformed sha512 SRI: {sri!r}")
    return base64.b64decode(sri[len("sha512-") :]).hex()


def verify_npm_tarball(
    pkg_name: str,
    version: str,
    version_meta: dict[str, Any],
    packument_time: dict[str, Any],
    now: dt.datetime,
    cooldown_hours: float,
    downloader: Callable[[str], tuple[str, str, int]] = stream_download_hashes,
    json_fetcher: Callable[[str], Any] = fetch_json,
    *,
    require_attestations: bool = False,
) -> tuple[str, str, dt.datetime, str]:
    if version_meta.get("deprecated"):
        raise ValueError(f"{pkg_name}@{version} is deprecated")
    raw_time = packument_time.get(version)
    if not isinstance(raw_time, str):
        raise ValueError(f"{pkg_name}@{version} missing publish timestamp in npm packument")
    published_at = parse_iso_utc(raw_time)
    if not is_past_cooldown(published_at, now, cooldown_hours):
        raise ValueError(
            f"{pkg_name}@{version} is inside cooldown window ({published_at.isoformat()})"
        )

    dist = version_meta.get("dist") or {}
    tarball_url = dist.get("tarball")
    integrity = dist.get("integrity")
    expected_url = canonical_npm_tarball_url(pkg_name, version)
    if tarball_url != expected_url:
        raise ValueError(
            f"{pkg_name}@{version}: non-canonical tarball URL {tarball_url!r} != {expected_url!r}"
        )
    if not isinstance(integrity, str) or not SHA512_SRI_RE.match(integrity):
        raise ValueError(f"{pkg_name}@{version}: missing or malformed sha512 integrity {integrity!r}")

    _, computed_sri, _ = downloader(tarball_url)
    if computed_sri != integrity:
        raise ValueError(
            f"{pkg_name}@{version}: SRI mismatch: computed {computed_sri} != {integrity}"
        )
    computed_sha512_hex = _sri_to_sha512_hex(computed_sri)

    proof_parts = ["npm-sri (byte-verified)"]
    if dist.get("signatures"):
        proof_parts.append("registry-sig-present (unverified)")

    attestations = dist.get("attestations")
    has_attestations = isinstance(attestations, dict) and isinstance(attestations.get("url"), str)
    if require_attestations and not has_attestations:
        raise ValueError(
            f"{pkg_name}@{version}: candidate dropped npm attestations present on pinned version"
        )

    if has_attestations:
        att_url = attestations["url"]
        if not att_url.startswith(f"{NPM_REGISTRY_BASE}/"):
            raise ValueError(f"{pkg_name}@{version}: unexpected attestation URL {att_url!r}")
        att_doc = json_fetcher(att_url)
        entries = att_doc.get("attestations") if isinstance(att_doc, dict) else None
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"{pkg_name}@{version}: attestation document has no entries")
        preds: list[str] = []
        subject_matched = False
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            pred = entry.get("predicateType", "")
            if isinstance(pred, str) and pred:
                preds.append(pred)
            payload_b64 = ((entry.get("bundle") or {}).get("dsseEnvelope") or {}).get("payload")
            if isinstance(payload_b64, str) and payload_b64:
                stmt = json.loads(base64.b64decode(payload_b64).decode("utf-8"))
                subjects = stmt.get("subject") if isinstance(stmt, dict) else None
                if isinstance(subjects, list):
                    for subj in subjects:
                        if not isinstance(subj, dict):
                            continue
                        digests = subj.get("digest") or {}
                        if isinstance(digests, dict) and digests.get("sha512") == computed_sha512_hex:
                            subject_matched = True
        if not subject_matched:
            raise ValueError(
                f"{pkg_name}@{version}: attestation subject digest does not match tarball sha512"
            )
        if any("slsa" in p.lower() for p in preds):
            proof_parts.append("slsa-subject-matched (sig-unverified)")
        elif preds:
            proof_parts.append("attestation-subject-matched (sig-unverified)")

    return tarball_url, integrity, published_at, "; ".join(proof_parts)


def select_npm_engine_version(
    tool_name: str,
    current_version: str,
    packuments: dict[str, dict[str, Any]],
    required_packages: list[str],
    now: dt.datetime,
    cooldown_hours: float,
    *,
    allow_major: bool = False,
) -> tuple[
    tuple[str, dt.datetime] | None,
    DeferredRelease | None,
    DeferredRelease | None,
]:
    current_tuple = parse_stable_semver(current_version)
    if current_tuple is None:
        raise ValueError(f"{tool_name}: current version is not stable semver: {current_version}")

    common_versions: set[str] | None = None
    latest_caps: list[tuple[int, int, int]] = []
    for pkg in required_packages:
        pack = packuments[pkg]
        vers = set((pack.get("versions") or {}).keys())
        common_versions = vers if common_versions is None else (common_versions & vers)
        latest_tag = (pack.get("dist-tags") or {}).get("latest")
        if isinstance(latest_tag, str):
            parsed_latest = parse_stable_semver(latest_tag)
            if parsed_latest is not None:
                latest_caps.append(parsed_latest)
    if not common_versions:
        return None, None, None

    latest_cap = min(latest_caps) if latest_caps else None

    best_eligible: tuple[tuple[int, int, int], str, dt.datetime] | None = None
    best_deferred: tuple[tuple[int, int, int], DeferredRelease] | None = None
    best_major: tuple[tuple[int, int, int], DeferredRelease] | None = None

    for ver in common_versions:
        parsed = parse_stable_semver(ver)
        if parsed is None or parsed <= current_tuple:
            continue
        if latest_cap is not None and parsed > latest_cap:
            continue
        publish_times: list[dt.datetime] = []
        deprecated = False
        missing_time = False
        for pkg in required_packages:
            meta = packuments[pkg]["versions"][ver]
            if isinstance(meta, dict) and meta.get("deprecated"):
                deprecated = True
                break
            raw_t = (packuments[pkg].get("time") or {}).get(ver)
            if not isinstance(raw_t, str):
                missing_time = True
                break
            publish_times.append(parse_iso_utc(raw_t))
        if deprecated or missing_time:
            continue

        newest_publish = max(publish_times)
        age_h = max(0.0, (now - newest_publish).total_seconds() / 3600.0)
        if not allow_major and parsed[0] > current_tuple[0]:
            if best_major is None or parsed > best_major[0]:
                best_major = (
                    parsed,
                    DeferredRelease(
                        tool=tool_name,
                        current_version=current_version,
                        candidate_version=ver,
                        published_at=newest_publish,
                        age_hours=age_h,
                        reason="major-bump",
                    ),
                )
            continue

        if is_past_cooldown(newest_publish, now, cooldown_hours):
            if best_eligible is None or parsed > best_eligible[0]:
                best_eligible = (parsed, ver, newest_publish)
        else:
            if best_deferred is None or parsed > best_deferred[0]:
                best_deferred = (
                    parsed,
                    DeferredRelease(
                        tool=tool_name,
                        current_version=current_version,
                        candidate_version=ver,
                        published_at=newest_publish,
                        age_hours=age_h,
                        reason="cooldown",
                    ),
                )

    eligible_out = (best_eligible[1], best_eligible[2]) if best_eligible else None
    deferred_out = None
    if best_deferred is not None and (best_eligible is None or best_deferred[0] > best_eligible[0]):
        deferred_out = best_deferred[1]
    major_out = best_major[1] if best_major is not None else None
    return eligible_out, deferred_out, major_out


def _has_npm_attestations(packument: dict[str, Any], version: str) -> bool:
    meta = (packument.get("versions") or {}).get(version)
    if not isinstance(meta, dict):
        return False
    att = (meta.get("dist") or {}).get("attestations")
    return isinstance(att, dict) and isinstance(att.get("url"), str)


def rewrite_registry_rs(
    source: str, plugin_name: str, new_version: str, checksums: dict[str, str]
) -> str:
    if parse_stable_semver(new_version) is None:
        raise ValueError(f"invalid version for {plugin_name!r}: {new_version!r}")
    static_match = re.search(
        r"(static\s+PLUGINS:\s*&\[PluginDef\]\s*=\s*&\[)(.*?)(\n\];)",
        source,
        re.S,
    )
    if static_match is None:
        raise ValueError("failed to locate `static PLUGINS: &[PluginDef]` in registry.rs")
    static_head, static_body, static_tail = (
        static_match.group(1),
        static_match.group(2),
        static_match.group(3),
    )

    pattern = re.compile(
        rf'(PluginDef\s*\{{\s*name:\s*"{re.escape(plugin_name)}",.*?checksums:\s*&\[)(.*?)(\],\s*\}},)',
        re.S,
    )
    matches = list(pattern.finditer(static_body))
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly 1 PluginDef block for {plugin_name!r}, found {len(matches)}"
        )
    match = matches[0]
    head, checksums_body, tail = match.group(1), match.group(2), match.group(3)

    existing_platforms = set(
        re.findall(r'\(\s*"([^"]+)"\s*,\s*"[0-9a-f]{64}"\s*,?\s*\)', checksums_body)
    )
    if existing_platforms != set(checksums.keys()):
        raise ValueError(
            f"platform mismatch for {plugin_name!r}: registry has {sorted(existing_platforms)}, "
            f"update has {sorted(checksums.keys())}"
        )

    head_updated, ver_count = re.subn(
        r'(latest_version:\s*)"[^"]+"',
        lambda m: f'{m.group(1)}"{new_version}"',
        head,
        count=1,
    )
    if ver_count != 1:
        raise ValueError(f"failed to update latest_version for {plugin_name!r}")

    for platform, digest in checksums.items():
        if not SHA256_HEX_RE.match(digest):
            raise ValueError(f"invalid SHA-256 digest for {plugin_name} {platform}: {digest!r}")
        checksums_body, count = re.subn(
            rf'(\(\s*"{re.escape(platform)}",\s*)"[0-9a-f]{{64}}"(\s*,?\s*\))',
            lambda m, d=digest: f'{m.group(1)}"{d}"{m.group(2)}',
            checksums_body,
        )
        if count != 1:
            raise ValueError(
                f"expected 1 checksum slot for {plugin_name!r} platform {platform!r}, matched {count}"
            )

    new_static_body = (
        static_body[: match.start()] + head_updated + checksums_body + tail + static_body[match.end() :]
    )
    return (
        source[: static_match.start()]
        + static_head
        + new_static_body
        + static_tail
        + source[static_match.end() :]
    )


def replace_rust_const(source: str, const_name: str, new_value: str) -> str:
    if '"' in new_value or "\\" in new_value or "\n" in new_value or "\r" in new_value:
        raise ValueError(f"unsafe string value for Rust const {const_name}: {new_value!r}")
    updated, count = re.subn(
        rf'(\bconst\s+{re.escape(const_name)}:\s*&str\s*=\s*\n?\s*)"[^"]+"(\s*;)',
        lambda m: f'{m.group(1)}"{new_value}"{m.group(2)}',
        source,
    )
    if count != 1:
        raise ValueError(f"expected 1 const {const_name} definition, matched {count}")
    return updated


def rewrite_engine_platform_table(
    source: str,
    table_name: str,
    platform_updates: dict[str, tuple[str, str]],
) -> str:
    table_re = re.compile(
        rf"(static\s+{re.escape(table_name)}:\s*&\[EnginePlatformAsset\]\s*=\s*&\[)(.*?)(\n\];)",
        re.S,
    )
    matches = list(table_re.finditer(source))
    if len(matches) != 1:
        raise ValueError(f"expected 1 {table_name} table, found {len(matches)}")
    match = matches[0]
    head, body, tail = match.group(1), match.group(2), match.group(3)

    existing_platforms = set(re.findall(r'platform:\s*"([^"]+)"', body))
    if existing_platforms != set(platform_updates.keys()):
        raise ValueError(
            f"platform mismatch in {table_name}: table has {sorted(existing_platforms)}, "
            f"update has {sorted(platform_updates.keys())}"
        )

    for platform, (tarball_url, tarball_integrity) in platform_updates.items():
        if '"' in tarball_url or "\\" in tarball_url or not SHA512_SRI_RE.match(tarball_integrity):
            raise ValueError(f"unsafe platform update values for {table_name} {platform!r}")
        plat_re = re.compile(
            rf'(platform:\s*"{re.escape(platform)}",(?:(?!platform:\s*").)*?tarball_url:\s*)'
            rf'"https://registry\.npmjs\.org/[^"]+"'
            rf'(,\s*tarball_integrity:\s*)"sha512-[^"]+"',
            re.S,
        )
        body, count = plat_re.subn(
            lambda m, u=tarball_url, s=tarball_integrity: f'{m.group(1)}"{u}"{m.group(2)}"{s}"',
            body,
        )
        if count != 1:
            raise ValueError(
                f"expected 1 literal tarball slot in {table_name} for {platform!r}, matched {count}"
            )

    return source[: match.start()] + head + body + tail + source[match.end() :]


def format_report_markdown(
    updates: list[UpdateResult],
    deferred: list[DeferredRelease],
    cooldown_hours: float,
    *,
    major_pending: list[DeferredRelease] | None = None,
    errors: list[tuple[str, str]] | None = None,
) -> str:
    lines: list[str] = ["## Bundled Tool Pin Update Report", ""]
    lines.append(f"- Release-age cooldown: **>= {cooldown_hours:g} hours**")
    lines.append("")
    if updates:
        lines.append("### Updated tools")
        lines.append("")
        lines.append("| Tool | Old | New | Published (UTC) | Verification | Notes |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for u in updates:
            pub = u.published_at.strftime("%Y-%m-%d %H:%M UTC")
            lines.append(
                f"| `{u.tool}` | `{u.old_version}` | `{u.new_version}` | {pub} | {u.verification} | {u.notes or '-'} |"
            )
        lines.append("")
    elif not errors:
        lines.append("All tracked bundled tool pins are up to date (past cooldown).")
        lines.append("")

    if deferred:
        lines.append("### Deferred by cooldown")
        lines.append("")
        lines.append("| Tool | Pinned | Candidate | Effective Timestamp (UTC) | Age |")
        lines.append("| --- | --- | --- | --- | --- |")
        for d in deferred:
            pub = d.published_at.strftime("%Y-%m-%d %H:%M UTC")
            lines.append(
                f"| `{d.tool}` | `{d.current_version}` | `{d.candidate_version}` | {pub} | {d.age_hours:.1f}h |"
            )
        lines.append("")

    if major_pending:
        lines.append("### Major upgrades requiring manual review")
        lines.append("")
        lines.append("| Tool | Pinned | Candidate | Published (UTC) |")
        lines.append("| --- | --- | --- | --- |")
        for m in major_pending:
            pub = m.published_at.strftime("%Y-%m-%d %H:%M UTC")
            lines.append(f"| `{m.tool}` | `{m.current_version}` | `{m.candidate_version}` | {pub} |")
        lines.append("")

    if errors:
        lines.append("### Errors")
        lines.append("")
        for tool, message in errors:
            lines.append(f"- `{tool}`: {message}")
        lines.append("")
    return "\n".join(lines)


def update_single_package_npm_engine(
    tool_name: str,
    const_name: str,
    table_name: str,
    platforms: tuple[tuple[str, str], ...],
    engine_source: str,
    now: dt.datetime,
    cooldown_hours: float,
    json_fetcher: Callable[[str], Any] = fetch_json,
    downloader: Callable[[str], tuple[str, str, int]] = stream_download_hashes,
    *,
    allow_major: bool = False,
) -> tuple[str, UpdateResult | None, DeferredRelease | None, DeferredRelease | None]:
    current_version = parse_const_string(engine_source, const_name)
    if current_version is None:
        return engine_source, None, None, None

    packuments: dict[str, dict[str, Any]] = {}
    pkg_names = [pkg for _, pkg in platforms]
    for pkg in pkg_names:
        packuments[pkg] = json_fetcher(f"{NPM_REGISTRY_BASE}/{encode_npm_package(pkg)}")

    eligible, deferred, major_pending = select_npm_engine_version(
        tool_name,
        current_version,
        packuments,
        pkg_names,
        now,
        cooldown_hours,
        allow_major=allow_major,
    )
    if eligible is None:
        return engine_source, None, deferred, major_pending

    new_version, newest_pub = eligible
    platform_updates: dict[str, tuple[str, str]] = {}
    proofs: set[str] = set()
    for platform, pkg in platforms:
        url, sri, _, proof = verify_npm_tarball(
            pkg,
            new_version,
            packuments[pkg]["versions"][new_version],
            packuments[pkg].get("time") or {},
            now,
            cooldown_hours,
            downloader=downloader,
            json_fetcher=json_fetcher,
            require_attestations=_has_npm_attestations(packuments[pkg], current_version),
        )
        platform_updates[platform] = (url, sri)
        proofs.add(proof)

    updated_src = replace_rust_const(engine_source, const_name, new_version)
    updated_src = rewrite_engine_platform_table(updated_src, table_name, platform_updates)
    result = UpdateResult(
        tool=tool_name,
        old_version=current_version,
        new_version=new_version,
        published_at=newest_pub,
        verification=", ".join(sorted(proofs)),
    )
    return updated_src, result, deferred, major_pending


def update_rolldown_engine(
    engine_source: str,
    now: dt.datetime,
    cooldown_hours: float,
    json_fetcher: Callable[[str], Any] = fetch_json,
    downloader: Callable[[str], tuple[str, str, int]] = stream_download_hashes,
    *,
    allow_major: bool = False,
) -> tuple[str, UpdateResult | None, DeferredRelease | None, DeferredRelease | None]:
    current_version = parse_const_string(engine_source, "ROLLDOWN_VERSION")
    if current_version is None:
        return engine_source, None, None, None

    required = ["rolldown"] + [pkg for _, pkg in ROLLDOWN_PLATFORMS]
    packuments = {
        pkg: json_fetcher(f"{NPM_REGISTRY_BASE}/{encode_npm_package(pkg)}") for pkg in required
    }
    eligible, deferred, major_pending = select_npm_engine_version(
        "rolldown",
        current_version,
        packuments,
        required,
        now,
        cooldown_hours,
        allow_major=allow_major,
    )
    if eligible is None:
        return engine_source, None, deferred, major_pending

    new_version, newest_pub = eligible
    root_meta = packuments["rolldown"]["versions"][new_version]
    deps = root_meta.get("dependencies") or {}
    if not isinstance(deps, dict) or set(deps.keys()) != ROLLDOWN_EXPECTED_DEPS:
        raise ValueError(
            f"rolldown@{new_version} has unexpected dependencies: {sorted(deps.keys()) if isinstance(deps, dict) else deps!r}"
        )
    pluginutils_spec = deps.get("@rolldown/pluginutils")
    oxc_types_spec = deps.get("@oxc-project/types")
    if not isinstance(pluginutils_spec, str) or not isinstance(oxc_types_spec, str):
        raise ValueError(f"rolldown@{new_version} missing expected string dependency specs")

    optional_deps = root_meta.get("optionalDependencies") or {}
    if not isinstance(optional_deps, dict):
        raise ValueError(f"rolldown@{new_version} missing optionalDependencies")
    for _, binding_pkg in ROLLDOWN_PLATFORMS:
        declared = optional_deps.get(binding_pkg)
        if declared != new_version:
            raise ValueError(
                f"rolldown@{new_version} optionalDependencies[{binding_pkg!r}] = {declared!r} "
                f"(expected {new_version!r})"
            )

    pluginutils_pack = json_fetcher(
        f"{NPM_REGISTRY_BASE}/{encode_npm_package('@rolldown/pluginutils')}"
    )
    oxc_types_pack = json_fetcher(
        f"{NPM_REGISTRY_BASE}/{encode_npm_package('@oxc-project/types')}"
    )
    pluginutils_ver = resolve_npm_range(
        pluginutils_spec,
        pluginutils_pack.get("versions") or {},
        pluginutils_pack.get("time") or {},
        now,
        cooldown_hours,
    )
    oxc_types_ver = resolve_npm_range(
        oxc_types_spec,
        oxc_types_pack.get("versions") or {},
        oxc_types_pack.get("time") or {},
        now,
        cooldown_hours,
    )
    if pluginutils_ver is None or oxc_types_ver is None:
        age_h = max(0.0, (now - newest_pub).total_seconds() / 3600.0)
        return (
            engine_source,
            None,
            DeferredRelease(
                tool="rolldown",
                current_version=current_version,
                candidate_version=new_version,
                published_at=newest_pub,
                age_hours=age_h,
                reason="dependency-cooldown",
            ),
            major_pending,
        )

    proofs: set[str] = set()
    root_url, root_sri, _, proof = verify_npm_tarball(
        "rolldown",
        new_version,
        root_meta,
        packuments["rolldown"].get("time") or {},
        now,
        cooldown_hours,
        downloader=downloader,
        json_fetcher=json_fetcher,
        require_attestations=_has_npm_attestations(packuments["rolldown"], current_version),
    )
    proofs.add(proof)
    pu_url, pu_sri, _, proof = verify_npm_tarball(
        "@rolldown/pluginutils",
        pluginutils_ver,
        pluginutils_pack["versions"][pluginutils_ver],
        pluginutils_pack.get("time") or {},
        now,
        cooldown_hours,
        downloader=downloader,
        json_fetcher=json_fetcher,
    )
    proofs.add(proof)
    oxc_url, oxc_sri, _, proof = verify_npm_tarball(
        "@oxc-project/types",
        oxc_types_ver,
        oxc_types_pack["versions"][oxc_types_ver],
        oxc_types_pack.get("time") or {},
        now,
        cooldown_hours,
        downloader=downloader,
        json_fetcher=json_fetcher,
    )
    proofs.add(proof)

    platform_updates: dict[str, tuple[str, str]] = {}
    for platform, pkg in ROLLDOWN_PLATFORMS:
        url, sri, _, proof = verify_npm_tarball(
            pkg,
            new_version,
            packuments[pkg]["versions"][new_version],
            packuments[pkg].get("time") or {},
            now,
            cooldown_hours,
            downloader=downloader,
            json_fetcher=json_fetcher,
            require_attestations=_has_npm_attestations(packuments[pkg], current_version),
        )
        platform_updates[platform] = (url, sri)
        proofs.add(proof)

    updated = replace_rust_const(engine_source, "ROLLDOWN_VERSION", new_version)
    updated = replace_rust_const(updated, "ROLLDOWN_ROOT_TARBALL_URL", root_url)
    updated = replace_rust_const(updated, "ROLLDOWN_ROOT_TARBALL_INTEGRITY", root_sri)
    updated = replace_rust_const(updated, "ROLLDOWN_PLUGINUTILS_TARBALL_URL", pu_url)
    updated = replace_rust_const(updated, "ROLLDOWN_PLUGINUTILS_TARBALL_INTEGRITY", pu_sri)
    updated = replace_rust_const(updated, "OXC_TYPES_TARBALL_URL", oxc_url)
    updated = replace_rust_const(updated, "OXC_TYPES_TARBALL_INTEGRITY", oxc_sri)
    updated = rewrite_engine_platform_table(updated, "ROLLDOWN_ASSETS", platform_updates)

    notes = f"pluginutils `{pluginutils_ver}`, types `{oxc_types_ver}`"
    result = UpdateResult(
        tool="rolldown",
        old_version=current_version,
        new_version=new_version,
        published_at=newest_pub,
        verification=", ".join(sorted(proofs)),
        notes=notes,
    )
    return updated, result, deferred, major_pending


def run_updates(
    registry_path: Path,
    engine_path: Path,
    cooldown_hours: float,
    tools_filter: set[str] | None,
    dry_run: bool,
    now: dt.datetime,
    gh_token: str | None,
    *,
    allow_major: bool = False,
) -> tuple[
    list[UpdateResult],
    list[DeferredRelease],
    list[DeferredRelease],
    list[tuple[str, str]],
]:
    registry_src = registry_path.read_text(encoding="utf-8")
    engine_src = engine_path.read_text(encoding="utf-8")
    original_registry_src = registry_src
    original_engine_src = engine_src

    updates: list[UpdateResult] = []
    deferred: list[DeferredRelease] = []
    major_pending: list[DeferredRelease] = []
    errors: list[tuple[str, str]] = []

    plugin_specs = parse_plugins_from_registry_rs(registry_src)
    known_tools = {spec.name for spec in plugin_specs} | {"tsgo", "rolldown"}
    if parse_const_string(engine_src, "TSGOLINT_VERSION") is not None:
        known_tools.add("tsgolint")
    if tools_filter is not None:
        unknown = sorted(tools_filter - known_tools)
        if unknown:
            raise ValueError(
                f"unknown tool(s) in --tools: {', '.join(unknown)} (known: {', '.join(sorted(known_tools))})"
            )

    selected_plugins = [
        spec for spec in plugin_specs if tools_filter is None or spec.name in tools_filter
    ]

    if selected_plugins:
        repo_releases_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
        repo_floors: dict[tuple[str, str], list[tuple[str, tuple[int, int, int]]]] = {}
        for spec in selected_plugins:
            parsed_cur = parse_stable_semver(spec.current_version)
            if parsed_cur is not None:
                repo_floors.setdefault((spec.owner, spec.repo), []).append(
                    (spec.tag_prefix, parsed_cur)
                )

        if gh_token:
            gh_api = github("", gh_token, GITHUB_API_BASE)
        else:
            def gh_api(_method: str, path: str) -> Any:
                return fetch_json(f"{GITHUB_API_BASE}/{path.lstrip('/')}")

        for spec in selected_plugins:
            repo_key = (spec.owner, spec.repo)
            try:
                if repo_key not in repo_releases_cache:
                    repo_releases_cache[repo_key] = fetch_github_releases(
                        gh_api,
                        spec.owner,
                        spec.repo,
                        stop_prefixes_and_floors=repo_floors.get(repo_key),
                    )
                eligible, maybe_deferred, maybe_major = select_github_release(
                    spec,
                    repo_releases_cache[repo_key],
                    now,
                    cooldown_hours,
                    allow_major=allow_major,
                )
                if maybe_deferred is not None:
                    deferred.append(maybe_deferred)
                if maybe_major is not None:
                    major_pending.append(maybe_major)
                if eligible is None:
                    continue
                new_version, release, published_at = eligible
                checksums, verification = verify_github_release_assets(spec, new_version, release)
                registry_src = rewrite_registry_rs(registry_src, spec.name, new_version, checksums)
                updates.append(
                    UpdateResult(
                        tool=spec.name,
                        old_version=spec.current_version,
                        new_version=new_version,
                        published_at=published_at,
                        verification=verification,
                    )
                )
            except (GitHubError, urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError) as exc:
                errors.append((spec.name, str(exc)))

    if tools_filter is None or "tsgo" in tools_filter:
        try:
            engine_src, res, def_rel, maj_rel = update_single_package_npm_engine(
                "tsgo",
                "TSGO_VERSION",
                "TSGO_ASSETS",
                TSGO_PLATFORMS,
                engine_src,
                now,
                cooldown_hours,
                allow_major=allow_major,
            )
            if def_rel:
                deferred.append(def_rel)
            if maj_rel:
                major_pending.append(maj_rel)
            if res:
                updates.append(res)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError) as exc:
            errors.append(("tsgo", str(exc)))

    if "tsgolint" in known_tools and (tools_filter is None or "tsgolint" in tools_filter):
        try:
            engine_src, res, def_rel, maj_rel = update_single_package_npm_engine(
                "tsgolint",
                "TSGOLINT_VERSION",
                "TSGOLINT_ASSETS",
                TSGOLINT_PLATFORMS,
                engine_src,
                now,
                cooldown_hours,
                allow_major=allow_major,
            )
            if def_rel:
                deferred.append(def_rel)
            if maj_rel:
                major_pending.append(maj_rel)
            if res:
                updates.append(res)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError) as exc:
            errors.append(("tsgolint", str(exc)))

    if tools_filter is None or "rolldown" in tools_filter:
        try:
            engine_src, res, def_rel, maj_rel = update_rolldown_engine(
                engine_src,
                now,
                cooldown_hours,
                allow_major=allow_major,
            )
            if def_rel:
                deferred.append(def_rel)
            if maj_rel:
                major_pending.append(maj_rel)
            if res:
                updates.append(res)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError) as exc:
            errors.append(("rolldown", str(exc)))

    if not dry_run:
        if registry_src != original_registry_src:
            registry_path.write_text(registry_src, encoding="utf-8")
        if engine_src != original_engine_src:
            engine_path.write_text(engine_src, encoding="utf-8")

    return updates, deferred, major_pending, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cooldown-hours", type=float, default=48.0)
    parser.add_argument("--allow-short-cooldown", action="store_true")
    parser.add_argument("--allow-major", action="store_true")
    parser.add_argument("--tools", default="", help="Comma-separated tool names to check")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--report-markdown", type=Path, default=None)
    args = parser.parse_args(argv)

    if not math.isfinite(args.cooldown_hours) or args.cooldown_hours < 0:
        parser.error("--cooldown-hours must be a finite number >= 0")
    if args.cooldown_hours < 48.0 and not args.allow_short_cooldown:
        parser.error("--cooldown-hours below 48 requires --allow-short-cooldown")

    tools_filter = (
        {t.strip() for t in args.tools.split(",") if t.strip()} if args.tools.strip() else None
    )
    now = dt.datetime.now(dt.timezone.utc)
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")

    try:
        updates, deferred, major_pending, errors = run_updates(
            registry_path=REGISTRY_RS,
            engine_path=ENGINE_RS,
            cooldown_hours=args.cooldown_hours,
            tools_filter=tools_filter,
            dry_run=args.dry_run,
            now=now,
            gh_token=gh_token,
            allow_major=args.allow_major,
        )
    except (GitHubError, urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = format_report_markdown(
        updates,
        deferred,
        args.cooldown_hours,
        major_pending=major_pending,
        errors=errors,
    )
    if args.report_markdown is not None:
        args.report_markdown.parent.mkdir(parents=True, exist_ok=True)
        args.report_markdown.write_text(report, encoding="utf-8")
    print(report)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
