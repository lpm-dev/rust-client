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

uint32_t lpm_relay_abi_version(void);
LPMRelayHandle *lpm_relay_create(void);
void lpm_relay_destroy(LPMRelayHandle *handle);
void lpm_relay_release(LPMRelayResult result);

/* Secret-bearing "LPMF" v1 binary-framed session grant */
LPMRelayResult lpm_relay_apply_grant(
    LPMRelayHandle *handle,
    const uint8_t *frame,
    size_t frame_len
);

/* Session lifecycle, revocation, health, lease, and telemetry endpoints */
LPMRelayResult lpm_relay_revoke_session(
    LPMRelayHandle *handle,
    const uint8_t *json,
    size_t json_len
);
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
