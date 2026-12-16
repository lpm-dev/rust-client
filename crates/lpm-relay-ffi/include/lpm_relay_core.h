#ifndef LPM_RELAY_CORE_H
#define LPM_RELAY_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LPM_RELAY_CORE_ABI_VERSION 1u

typedef struct LPMRelayHandle LPMRelayHandle;

/*
 * Status codes:
 *   0 = ok (data holds UTF-8 JSON)
 *   1 = internal error or caught panic (error_code is set)
 *   2 = invalid input (null pointer, oversize buffer, malformed JSON/frame)
 *   3 = serialization error
 *   5 = grant or runtime refusal (data holds UTF-8 JSON describing the refusal)
 *
 * Every returned LPMRelayResult MUST be passed back to lpm_relay_release(),
 * which wipes data bytes before freeing them.
 */
typedef struct {
    uint32_t status;
    uint8_t *data;
    size_t data_len;
    char *error_code;
} LPMRelayResult;

/*
 * Optional host callback invoked when a sandboxed Relay needs a connected
 * Unix-domain socket descriptor for a local PostgreSQL upstream (obtained from
 * the Agent via xpc_fd_create). Must return a newly owned connected fd >= 0
 * that the Relay will close when done, or -1 on error.
 */
typedef int32_t (*LPMRelayUnixDialFn)(
    void *user_data,
    const char *session_id,
    const char *binding_id,
    const char *socket_path
);

uint32_t lpm_relay_abi_version(void);
LPMRelayHandle *lpm_relay_create(void);
void lpm_relay_destroy(LPMRelayHandle *handle);
void lpm_relay_release(LPMRelayResult result);

/*
 * Registers or clears the optional Unix-socket upstream dial callback used by
 * sandboxed Relays for local Unix-socket PostgreSQL bindings. The callback is
 * read dynamically on each upstream dial; `user_data` must remain valid until
 * `lpm_relay_destroy` returns and any already-in-flight callback invocation
 * has returned, and `callback` must be thread-safe.
 */
LPMRelayResult lpm_relay_set_unix_dial_callback(
    LPMRelayHandle *handle,
    LPMRelayUnixDialFn callback,
    void *user_data
);

/*
 * Applies a secret-bearing "LPMF" v1 framed session grant produced by
 * LPMAgentCore. `fds` is an optional array of Agent-bound loopback listening
 * socket descriptors (passed via xpc_fd_create) referenced either by 0-based
 * `listenerFdIndex` fields in the grant JSON or, when no `listenerFdIndex` is
 * present (verbatim LPMAgentCore `relayGrantFrameBlob`), matched automatically
 * by each descriptor's bound loopback port in 23552..=23615. The caller retains
 * ownership of every fd in `fds` (LPMRelayCore duplicates each descriptor with
 * CLOEXEC). Pass `fds = NULL, fds_len = 0` when the Relay binds directly.
 */
LPMRelayResult lpm_relay_apply_grant(
    LPMRelayHandle *handle,
    const uint8_t *frame,
    size_t frame_len,
    const int32_t *fds,
    size_t fds_len
);

/* Session lifecycle, revocation, health, lease, and telemetry endpoints */
LPMRelayResult lpm_relay_revoke_session(
    LPMRelayHandle *handle,
    const uint8_t *json,
    size_t json_len
);
/*
 * Revokes all active sessions concurrently within the <= 100 ms target,
 * flushing final telemetry and scheduling asynchronous PG end-checks.
 */
LPMRelayResult lpm_relay_revoke_all(LPMRelayHandle *handle);
LPMRelayResult lpm_relay_cancel_queries(
    LPMRelayHandle *handle,
    const uint8_t *json,
    size_t json_len
);
LPMRelayResult lpm_relay_health(LPMRelayHandle *handle);
LPMRelayResult lpm_relay_poll_events(LPMRelayHandle *handle, uint32_t max_events);
LPMRelayResult lpm_relay_check_drained(
    LPMRelayHandle *handle,
    const uint8_t *json,
    size_t json_len
);

#ifdef __cplusplus
}
#endif

#endif /* LPM_RELAY_CORE_H */
