//! The modules Node.js builds in, which code imports without a package.

use std::collections::HashSet;
use std::sync::OnceLock;

/// Node.js built-in module names, bare and `node:`-prefixed, and the
/// built-in subpaths such as `fs/promises`.
pub fn node_builtins() -> &'static HashSet<&'static str> {
    static BUILTINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    BUILTINS.get_or_init(|| {
        [
            // Bare
            "fs",
            "path",
            "os",
            "url",
            "http",
            "https",
            "crypto",
            "stream",
            "util",
            "events",
            "buffer",
            "child_process",
            "cluster",
            "dgram",
            "dns",
            "domain",
            "net",
            "querystring",
            "readline",
            "repl",
            "string_decoder",
            "tls",
            "tty",
            "v8",
            "vm",
            "zlib",
            "assert",
            "console",
            "constants",
            "module",
            "process",
            "punycode",
            "timers",
            "worker_threads",
            "perf_hooks",
            "async_hooks",
            "diagnostics_channel",
            "http2",
            "inspector",
            "sys",
            "trace_events",
            "wasi",
            "_http_agent",
            "_http_client",
            "_http_common",
            "_http_incoming",
            "_http_outgoing",
            "_http_server",
            "_stream_duplex",
            "_stream_passthrough",
            "_stream_readable",
            "_stream_transform",
            "_stream_wrap",
            "_stream_writable",
            "_tls_common",
            "_tls_wrap",
            // Built-in subpaths
            "assert/strict",
            "dns/promises",
            "fs/promises",
            "inspector/promises",
            "path/posix",
            "path/win32",
            "readline/promises",
            "stream/consumers",
            "stream/promises",
            "stream/web",
            "timers/promises",
            "util/types",
            // node:-prefixed
            "node:fs",
            "node:path",
            "node:os",
            "node:url",
            "node:http",
            "node:https",
            "node:crypto",
            "node:stream",
            "node:util",
            "node:events",
            "node:buffer",
            "node:child_process",
            "node:net",
            "node:test",
            "node:assert",
        ]
        .into_iter()
        .collect()
    })
}

/// Whether `specifier` loads a Node built-in: `node:<name>`, or exactly a
/// built-in name or subpath. Anything else, such as `punycode/` or
/// `process/browser`, loads an npm package.
#[inline]
pub fn is_node_builtin(specifier: &str) -> bool {
    specifier.starts_with("node:") || node_builtins().contains(specifier)
}

/// Whether `specifier` loads a JS runtime built-in (`node:*`, Node built-ins, or
/// Bun's bare `"bun"` / `"bun:*"` modules). Kept separate from [`is_node_builtin`]
/// so Node-specific checks (such as `@types/node` usage in `lpm tidy`) stay exact.
#[inline]
pub fn is_runtime_builtin(specifier: &str) -> bool {
    is_node_builtin(specifier) || specifier == "bun" || specifier.starts_with("bun:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_ins_and_their_subpaths_load_no_package() {
        for specifier in ["fs", "node:fs", "fs/promises", "node:sqlite", "path/posix"] {
            assert!(is_node_builtin(specifier), "{specifier}");
        }
        for specifier in ["punycode/", "process/browser", "lodash", "fs-extra"] {
            assert!(!is_node_builtin(specifier), "{specifier}");
        }
        assert!(is_runtime_builtin("bun"));
        assert!(is_runtime_builtin("bun:sqlite"));
        assert!(!is_node_builtin("bun"));
    }
}
