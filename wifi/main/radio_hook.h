#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint16_t pan_id;
    uint16_t short_addr;
    /* IEEE 802.15.4 extended address in little-endian wire order (matches esp_zb_ieee_addr_t and MAC headers). */
    uint8_t ext_addr[8];
    uint8_t channel;
    bool pan_id_set;
    bool short_addr_set;
    bool ext_addr_set;
    uint32_t identity_seq;
    uint32_t tx_count;
    uint32_t tx_done_count;
    uint32_t tx_fail_count;
    uint32_t tx_fail_cca_busy;
    uint32_t tx_fail_no_ack;
    uint32_t tx_fail_other;
    uint32_t tx_submit_fail;
    uint32_t tx_timeouts;
    uint8_t last_tx_err;
    uint32_t rx_count;
    uint32_t rx_bcast_dedup;
    uint32_t vtx_unicast_ok;
    uint32_t vtx_unicast_fail;
    uint32_t tx_bcast_mirrored;
    uint32_t vrx_injected;
    uint32_t vrx_dropped;
    uint32_t vrx_bcast_dedup;
} radio_hook_local_state_t;

/**
 * @brief Initialize the Spinel radio hook state and ensure the wrapper unit is linked.
 */
void radio_hook_init(void);

/**
 * @brief Return a snapshot of the local 802.15.4 identity and frame counters
 *        observed by the Spinel radio hook.
 */
void radio_hook_get_state(radio_hook_local_state_t *out_state);

#ifdef __cplusplus
}
#endif
