#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZREL_DIAG_MAX_EVENTS            6U
#define ZREL_DIAG_EVENT_MSG_LEN         36U
#define ZREL_DIAG_DISCONNECT_REASON_LEN 32U
#define ZREL_DIAG_WIRE_VERSION          1U
#define ZREL_DIAG_WIRE_LEN              468U

typedef struct {
    uint32_t uptime_sec;
    char msg[ZREL_DIAG_EVENT_MSG_LEN];
} zrel_diag_event_t;

typedef struct {
    /* System & Wi-Fi */
    uint32_t uptime_sec;
    uint32_t free_heap;
    uint32_t min_free_heap;
    int8_t wifi_rssi;
    uint8_t wifi_channel;
    uint8_t wifi_last_reason;
    uint8_t trace_enabled;
    uint32_t wifi_disconnects;

    /* Tunnel */
    uint8_t tunnel_connected;
    int32_t tunnel_rtt_ms;
    uint32_t tunnel_tx_frames;
    uint32_t tunnel_rx_frames;
    uint32_t tunnel_drop_tx_total;
    uint32_t tunnel_drop_tx_disconnected;
    uint32_t tunnel_drop_tx_queue_full;
    uint32_t tunnel_drop_tx_on_disconnect;
    uint32_t tunnel_drop_rx_total;
    uint32_t tunnel_drop_rx_queue_full;
    uint32_t tunnel_drop_rx_on_disconnect;
    uint32_t tunnel_reconnects;
    uint32_t tunnel_tls_rejected;
    char tunnel_last_disconnect_reason[ZREL_DIAG_DISCONNECT_REASON_LEN];

    /* Radio / 802.15.4 */
    uint16_t zb_pan_id;
    uint16_t zb_short_addr;
    uint8_t zb_channel;
    uint8_t radio_last_tx_err;
    uint32_t radio_tx_count;
    uint32_t radio_tx_done_count;
    uint32_t radio_tx_fail_count;
    uint32_t radio_tx_fail_cca_busy;
    uint32_t radio_tx_fail_no_ack;
    uint32_t radio_tx_fail_other;
    uint32_t radio_tx_submit_fail;
    uint32_t radio_tx_timeouts;
    uint32_t radio_rx_count;
    uint32_t radio_vtx_ok;
    uint32_t radio_vtx_fail;
    uint32_t radio_bcast_mirrored;
    uint32_t radio_vrx_injected;
    uint32_t radio_vrx_dropped;
    uint32_t radio_rx_bcast_dedup;
    uint32_t radio_vrx_bcast_dedup;

    /* Zigbee Router */
    uint8_t zb_joined;
    uint8_t zb_max_children;
    uint16_t zb_neighbor_count;
    uint16_t zb_child_count;
    uint16_t zb_route_count;
    uint8_t zb_peer_in_neighbors;
    uint8_t zb_peer_lqi;
    uint8_t zb_peer_cost;
    uint8_t zb_peer_age;
    uint32_t zb_nwk_frame_counter;
    uint32_t zb_nlme_status_total;
    uint32_t zb_nlme_no_route;
    uint32_t zb_nlme_bad_fc;
    uint32_t zb_nlme_link_fail;
    uint32_t zb_device_unavailable;
    uint32_t zb_leave_count;
    uint32_t zb_steering_fail;
    uint8_t zb_last_nlme_status;
    uint16_t zb_last_nlme_addr;

    /* Recent errors (oldest to newest) */
    uint8_t event_count;
    zrel_diag_event_t events[ZREL_DIAG_MAX_EVENTS];
} zrel_diag_snapshot_t;

/**
 * @brief Record a Wi-Fi STA disconnect counter increment and reason code.
 */
void diag_record_wifi_disconnect(uint8_t reason);

/**
 * @brief Record a short formatted error event into the fixed-size ring buffer.
 *
 * Identical consecutive messages within 5 seconds are deduplicated so error
 * bursts do not evict earlier distinct events.
 */
void diag_record_error(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/**
 * @brief Populate a complete local diagnostics snapshot without allocating.
 */
void diag_collect_local(zrel_diag_snapshot_t *out);

/**
 * @brief Serialize @p snap into little-endian wire format (@ref ZREL_DIAG_WIRE_LEN bytes).
 *
 * Returns ZREL_DIAG_WIRE_LEN on success, or 0 if @p buf_len is too small or args are invalid.
 */
size_t diag_serialize(const zrel_diag_snapshot_t *snap, uint8_t *buf, size_t buf_len);

/**
 * @brief Deserialize little-endian wire bytes into @p out.
 */
bool diag_deserialize(const uint8_t *buf, size_t buf_len, zrel_diag_snapshot_t *out);

#ifdef __cplusplus
}
#endif
