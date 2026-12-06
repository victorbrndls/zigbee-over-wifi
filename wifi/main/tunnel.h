#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TUNNEL_MAX_PSDU_LEN 127U

typedef struct {
    uint8_t channel;
    uint8_t psdu_len;
    uint8_t psdu[TUNNEL_MAX_PSDU_LEN];
} tunnel_zigbee_frame_t;

typedef struct {
    bool online;
    bool hello_received;
    uint16_t pan_id;
    uint16_t short_addr;
    /* IEEE 802.15.4 extended address in little-endian wire order. */
    uint8_t ext_addr[8];
    uint8_t channel;
    bool pan_id_set;
    bool short_addr_set;
    bool ext_addr_set;
} tunnel_peer_identity_t;

typedef struct {
    uint32_t tx_frames;
    uint32_t rx_frames;
    uint32_t dropped_tx_frames;
    uint32_t dropped_tx_disconnected;
    uint32_t dropped_tx_queue_full;
    uint32_t dropped_tx_on_disconnect;
    uint32_t dropped_rx_frames;
    uint32_t dropped_rx_queue_full;
    uint32_t dropped_rx_on_disconnect;
    uint32_t hello_tx;
    uint32_t hello_rx;
    uint32_t ping_tx;
    uint32_t pong_rx;
    uint32_t reconnects;
    uint32_t tls_rejected;
    int32_t last_rtt_ms;
} tunnel_stats_t;

typedef void (*tunnel_rx_notify_cb_t)(void *ctx);

/**
 * @brief Initialize tunnel state and start the TCP tunnel task (no-op when disabled).
 */
esp_err_t tunnel_start(void);

/**
 * @brief Notify the tunnel of IPv4 network readiness (GOT_IP vs LOST_IP/DISCONNECTED).
 */
void tunnel_set_network_up(bool up);

/**
 * @brief Return true if a TCP peer connection is currently active.
 */
bool tunnel_is_connected(void);

/**
 * @brief Copy the current peer Zigbee identity snapshot. Returns true if peer is online.
 */
bool tunnel_get_peer_identity(tunnel_peer_identity_t *out_peer);

/**
 * @brief Copy the most recently received peer HELLO identity snapshot.
 *
 * Updates @p out_peer->online to reflect the current TCP connection state.
 * Returns true if a peer HELLO has been received at least once since boot.
 */
bool tunnel_get_last_peer_identity(tunnel_peer_identity_t *out_peer);

/**
 * @brief Copy the cumulative tunnel frame, drop, keepalive, and reconnect counters.
 */
void tunnel_get_stats(tunnel_stats_t *out_stats);

/**
 * @brief Enqueue an outgoing Zigbee PSDU frame for transmission over the TCP tunnel.
 *
 * Returns ESP_ERR_INVALID_STATE if disconnected, ESP_ERR_NO_MEM if the bounded TX queue
 * is full, and ESP_ERR_INVALID_ARG if the frame length is invalid.
 */
esp_err_t tunnel_enqueue_tx_frame(const tunnel_zigbee_frame_t *frame);

/**
 * @brief Pop the oldest received Zigbee PSDU frame from the bounded RX queue.
 */
bool tunnel_dequeue_rx_frame(tunnel_zigbee_frame_t *out_frame);

/**
 * @brief Register an optional callback invoked when a tunneled Zigbee RX frame arrives.
 */
void tunnel_register_rx_callback(tunnel_rx_notify_cb_t cb, void *ctx);

#ifdef __cplusplus
}
#endif
