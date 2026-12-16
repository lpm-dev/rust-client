#ifndef LPM_AGENT_CORE_H
#define LPM_AGENT_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LPM_AGENT_CORE_ABI_VERSION 1u

typedef struct LPMAgentHandle LPMAgentHandle;

/*
 * Status codes:
 *   0 = ok (data holds UTF-8 JSON or an "LPMF" v1 binary frame)
 *   1 = internal error or caught panic (error_code is set)
 *   2 = invalid input (null pointer, oversize buffer, malformed JSON/frame)
 *   3 = serialization error
 *   5 = policy / state refusal (data holds UTF-8 JSON describing the refusal)
 *
 * Every returned LPMAgentResult MUST be passed back to lpm_agent_release(),
 * which wipes data bytes before freeing them.
 *
 * All `now_ms` parameters are Unix epoch timestamps in milliseconds.
 */
typedef struct {
    uint32_t status;
    uint8_t *data;
    size_t data_len;
    char *error_code;
} LPMAgentResult;

uint32_t lpm_agent_abi_version(void);
LPMAgentHandle *lpm_agent_create(void);
void lpm_agent_destroy(LPMAgentHandle *handle);
void lpm_agent_release(LPMAgentResult result);

/* Non-secret JSON endpoints */
LPMAgentResult lpm_agent_tick(LPMAgentHandle *handle, uint64_t now_ms);
LPMAgentResult lpm_agent_state_snapshot(LPMAgentHandle *handle, uint64_t now_ms);
LPMAgentResult lpm_agent_export_persistent_state(LPMAgentHandle *handle);
LPMAgentResult lpm_agent_import_persistent_state(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len
);
LPMAgentResult lpm_agent_handle_manage(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_handle_system_event(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_request_window(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_resolve_prompt(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_cancel_waiter(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len
);
LPMAgentResult lpm_agent_renew_session(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_close_session(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_session_status(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_query_session_log(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len
);
LPMAgentResult lpm_agent_record_relay_event(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_abort_failed_open(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len
);
LPMAgentResult lpm_agent_validate_batch(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_record_replay(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);

/* Secret-bearing "LPMF" v1 binary-framed endpoints (secrets live ONLY in numbered blobs) */
LPMAgentResult lpm_agent_open_session(
    LPMAgentHandle *handle,
    const uint8_t *frame,
    size_t frame_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_synthesize_relay_regrants(
    LPMAgentHandle *handle,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_locked_cache_put(
    LPMAgentHandle *handle,
    const uint8_t *frame,
    size_t frame_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_locked_cache_get(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_window_copy_put(
    LPMAgentHandle *handle,
    const uint8_t *frame,
    size_t frame_len,
    uint64_t now_ms
);
LPMAgentResult lpm_agent_window_copy_get(
    LPMAgentHandle *handle,
    const uint8_t *json,
    size_t json_len,
    uint64_t now_ms
);

#ifdef __cplusplus
}
#endif

#endif /* LPM_AGENT_CORE_H */
