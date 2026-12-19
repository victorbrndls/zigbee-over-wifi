#include "diag.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "radio_hook.h"
#include "tunnel.h"
#include "zigbee_router.h"
#include "zrel_config.h"

#define DIAG_EVENT_DEDUP_WINDOW_US 5000000LL

static portMUX_TYPE s_diag_lock = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_wifi_disconnects;
static uint8_t s_wifi_last_reason;
static zrel_diag_event_t s_events[ZREL_DIAG_MAX_EVENTS];
static size_t s_event_head;
static size_t s_event_count;
static int64_t s_last_event_us;
static char s_last_event_msg[ZREL_DIAG_EVENT_MSG_LEN];

static inline void put_u8(uint8_t *buf, size_t *off, uint8_t v)
{
    buf[(*off)++] = v;
}

static inline void put_u16(uint8_t *buf, size_t *off, uint16_t v)
{
    buf[(*off)++] = (uint8_t)(v & 0xFFU);
    buf[(*off)++] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void put_u32(uint8_t *buf, size_t *off, uint32_t v)
{
    buf[(*off)++] = (uint8_t)(v & 0xFFU);
    buf[(*off)++] = (uint8_t)((v >> 8) & 0xFFU);
    buf[(*off)++] = (uint8_t)((v >> 16) & 0xFFU);
    buf[(*off)++] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void put_bytes(uint8_t *buf, size_t *off, const void *src, size_t len)
{
    memcpy(&buf[*off], src, len);
    *off += len;
}

static inline uint8_t get_u8(const uint8_t *buf, size_t *off)
{
    return buf[(*off)++];
}

static inline uint16_t get_u16(const uint8_t *buf, size_t *off)
{
    uint16_t v = (uint16_t)buf[*off] | ((uint16_t)buf[*off + 1U] << 8);
    *off += 2U;
    return v;
}

static inline uint32_t get_u32(const uint8_t *buf, size_t *off)
{
    uint32_t v = (uint32_t)buf[*off] |
                 ((uint32_t)buf[*off + 1U] << 8) |
                 ((uint32_t)buf[*off + 2U] << 16) |
                 ((uint32_t)buf[*off + 3U] << 24);
    *off += 4U;
    return v;
}

static inline void get_bytes(const uint8_t *buf, size_t *off, void *dst, size_t len)
{
    memcpy(dst, &buf[*off], len);
    *off += len;
}

void diag_record_wifi_disconnect(uint8_t reason)
{
    portENTER_CRITICAL(&s_diag_lock);
    s_wifi_disconnects++;
    s_wifi_last_reason = reason;
    portEXIT_CRITICAL(&s_diag_lock);
}

void diag_record_error(const char *fmt, ...)
{
    if (!fmt) {
        return;
    }

    char msg[ZREL_DIAG_EVENT_MSG_LEN];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
    msg[sizeof(msg) - 1U] = '\0';

    int64_t now_us = esp_timer_get_time();
    uint32_t uptime_sec = (now_us > 0) ? (uint32_t)(now_us / 1000000LL) : 0U;

    portENTER_CRITICAL(&s_diag_lock);
    if (s_event_count > 0U &&
        (now_us - s_last_event_us) < DIAG_EVENT_DEDUP_WINDOW_US &&
        strncmp(s_last_event_msg, msg, sizeof(msg)) == 0) {
        portEXIT_CRITICAL(&s_diag_lock);
        return;
    }

    s_events[s_event_head].uptime_sec = uptime_sec;
    memcpy(s_events[s_event_head].msg, msg, sizeof(msg));
    s_event_head = (s_event_head + 1U) % ZREL_DIAG_MAX_EVENTS;
    if (s_event_count < ZREL_DIAG_MAX_EVENTS) {
        s_event_count++;
    }
    s_last_event_us = now_us;
    memcpy(s_last_event_msg, msg, sizeof(msg));
    portEXIT_CRITICAL(&s_diag_lock);
}

void diag_collect_local(zrel_diag_snapshot_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));

    int64_t now_us = esp_timer_get_time();
    out->uptime_sec = (now_us > 0) ? (uint32_t)(now_us / 1000000LL) : 0U;
    out->free_heap = esp_get_free_heap_size();
    out->min_free_heap = esp_get_minimum_free_heap_size();
    out->trace_enabled = ZREL_RADIO_HOOK_TRACE ? 1U : 0U;

    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        out->wifi_rssi = ap.rssi;
        out->wifi_channel = ap.primary;
    }

    portENTER_CRITICAL(&s_diag_lock);
    out->wifi_disconnects = s_wifi_disconnects;
    out->wifi_last_reason = s_wifi_last_reason;
    out->event_count = (uint8_t)s_event_count;
    size_t start = (s_event_count == ZREL_DIAG_MAX_EVENTS) ? s_event_head : 0U;
    for (size_t i = 0; i < s_event_count; i++) {
        size_t idx = (start + i) % ZREL_DIAG_MAX_EVENTS;
        out->events[i] = s_events[idx];
        out->events[i].msg[ZREL_DIAG_EVENT_MSG_LEN - 1U] = '\0';
    }
    portEXIT_CRITICAL(&s_diag_lock);

    tunnel_stats_t tstats;
    tunnel_get_stats(&tstats);
    out->tunnel_connected = tunnel_is_connected() ? 1U : 0U;
    out->tunnel_rtt_ms = tstats.last_rtt_ms;
    out->tunnel_tx_frames = tstats.tx_frames;
    out->tunnel_rx_frames = tstats.rx_frames;
    out->tunnel_drop_tx_total = tstats.dropped_tx_frames;
    out->tunnel_drop_tx_disconnected = tstats.dropped_tx_disconnected;
    out->tunnel_drop_tx_queue_full = tstats.dropped_tx_queue_full;
    out->tunnel_drop_tx_on_disconnect = tstats.dropped_tx_on_disconnect;
    out->tunnel_drop_rx_total = tstats.dropped_rx_frames;
    out->tunnel_drop_rx_queue_full = tstats.dropped_rx_queue_full;
    out->tunnel_drop_rx_on_disconnect = tstats.dropped_rx_on_disconnect;
    out->tunnel_reconnects = tstats.reconnects;
    out->tunnel_tls_rejected = tstats.tls_rejected;
    memcpy(out->tunnel_last_disconnect_reason, tstats.last_disconnect_reason,
           sizeof(out->tunnel_last_disconnect_reason));
    out->tunnel_last_disconnect_reason[sizeof(out->tunnel_last_disconnect_reason) - 1U] = '\0';

    radio_hook_local_state_t rstate;
    radio_hook_get_state(&rstate);
    out->zb_pan_id = rstate.pan_id;
    out->zb_short_addr = rstate.short_addr;
    out->zb_channel = rstate.channel;
    out->radio_last_tx_err = rstate.last_tx_err;
    out->radio_tx_count = rstate.tx_count;
    out->radio_tx_done_count = rstate.tx_done_count;
    out->radio_tx_fail_count = rstate.tx_fail_count;
    out->radio_tx_fail_cca_busy = rstate.tx_fail_cca_busy;
    out->radio_tx_fail_no_ack = rstate.tx_fail_no_ack;
    out->radio_tx_fail_other = rstate.tx_fail_other;
    out->radio_tx_submit_fail = rstate.tx_submit_fail;
    out->radio_tx_timeouts = rstate.tx_timeouts;
    out->radio_rx_count = rstate.rx_count;
    out->radio_vtx_ok = rstate.vtx_unicast_ok;
    out->radio_vtx_fail = rstate.vtx_unicast_fail;
    out->radio_bcast_mirrored = rstate.tx_bcast_mirrored;
    out->radio_vrx_injected = rstate.vrx_injected;
    out->radio_vrx_dropped = rstate.vrx_dropped;
    out->radio_rx_bcast_dedup = rstate.rx_bcast_dedup;
    out->radio_vrx_bcast_dedup = rstate.vrx_bcast_dedup;

    zigbee_router_diag_t zdiag;
    zigbee_router_get_diag(&zdiag);
    out->zb_joined = zdiag.joined ? 1U : 0U;
    out->zb_max_children = (uint8_t)ZREL_ZB_MAX_CHILDREN;
    out->zb_neighbor_count = zdiag.neighbor_count;
    out->zb_child_count = zdiag.child_count;
    out->zb_route_count = zdiag.route_count;
    out->zb_peer_in_neighbors = zdiag.peer_in_neighbors ? 1U : 0U;
    out->zb_peer_lqi = zdiag.peer_lqi;
    out->zb_peer_cost = zdiag.peer_cost;
    out->zb_peer_age = zdiag.peer_age;
    out->zb_nwk_frame_counter = zdiag.nwk_frame_counter;
    out->zb_nlme_status_total = zdiag.nlme_status_total;
    out->zb_nlme_no_route = zdiag.nlme_no_route;
    out->zb_nlme_bad_fc = zdiag.nlme_bad_fc;
    out->zb_nlme_link_fail = zdiag.nlme_link_fail;
    out->zb_device_unavailable = zdiag.device_unavailable;
    out->zb_leave_count = zdiag.leave_count;
    out->zb_steering_fail = zdiag.steering_fail;
    out->zb_last_nlme_status = zdiag.last_nlme_status;
    out->zb_last_nlme_addr = zdiag.last_nlme_addr;
}

size_t diag_serialize(const zrel_diag_snapshot_t *snap, uint8_t *buf, size_t buf_len)
{
    if (!snap || !buf || buf_len < ZREL_DIAG_WIRE_LEN) {
        return 0U;
    }

    size_t off = 0U;
    uint8_t evt_count = (snap->event_count <= ZREL_DIAG_MAX_EVENTS) ? snap->event_count : ZREL_DIAG_MAX_EVENTS;

    /* Header (4 B) */
    put_u8(buf, &off, ZREL_DIAG_WIRE_VERSION);
    put_u8(buf, &off, evt_count);
    put_u16(buf, &off, 0U);

    /* System & Wi-Fi (20 B) */
    put_u32(buf, &off, snap->uptime_sec);
    put_u32(buf, &off, snap->free_heap);
    put_u32(buf, &off, snap->min_free_heap);
    put_u8(buf, &off, (uint8_t)snap->wifi_rssi);
    put_u8(buf, &off, snap->wifi_channel);
    put_u8(buf, &off, snap->wifi_last_reason);
    put_u8(buf, &off, snap->trace_enabled);
    put_u32(buf, &off, snap->wifi_disconnects);

    /* Tunnel (84 B) */
    put_u8(buf, &off, snap->tunnel_connected);
    put_u8(buf, &off, 0U);
    put_u16(buf, &off, 0U);
    put_u32(buf, &off, (uint32_t)snap->tunnel_rtt_ms);
    put_u32(buf, &off, snap->tunnel_tx_frames);
    put_u32(buf, &off, snap->tunnel_rx_frames);
    put_u32(buf, &off, snap->tunnel_drop_tx_total);
    put_u32(buf, &off, snap->tunnel_drop_tx_disconnected);
    put_u32(buf, &off, snap->tunnel_drop_tx_queue_full);
    put_u32(buf, &off, snap->tunnel_drop_tx_on_disconnect);
    put_u32(buf, &off, snap->tunnel_drop_rx_total);
    put_u32(buf, &off, snap->tunnel_drop_rx_queue_full);
    put_u32(buf, &off, snap->tunnel_drop_rx_on_disconnect);
    put_u32(buf, &off, snap->tunnel_reconnects);
    put_u32(buf, &off, snap->tunnel_tls_rejected);
    put_bytes(buf, &off, snap->tunnel_last_disconnect_reason, ZREL_DIAG_DISCONNECT_REASON_LEN);

    /* Radio (72 B) */
    put_u16(buf, &off, snap->zb_pan_id);
    put_u16(buf, &off, snap->zb_short_addr);
    put_u8(buf, &off, snap->zb_channel);
    put_u8(buf, &off, snap->radio_last_tx_err);
    put_u16(buf, &off, 0U);
    put_u32(buf, &off, snap->radio_tx_count);
    put_u32(buf, &off, snap->radio_tx_done_count);
    put_u32(buf, &off, snap->radio_tx_fail_count);
    put_u32(buf, &off, snap->radio_tx_fail_cca_busy);
    put_u32(buf, &off, snap->radio_tx_fail_no_ack);
    put_u32(buf, &off, snap->radio_tx_fail_other);
    put_u32(buf, &off, snap->radio_tx_submit_fail);
    put_u32(buf, &off, snap->radio_tx_timeouts);
    put_u32(buf, &off, snap->radio_rx_count);
    put_u32(buf, &off, snap->radio_vtx_ok);
    put_u32(buf, &off, snap->radio_vtx_fail);
    put_u32(buf, &off, snap->radio_bcast_mirrored);
    put_u32(buf, &off, snap->radio_vrx_injected);
    put_u32(buf, &off, snap->radio_vrx_dropped);
    put_u32(buf, &off, snap->radio_rx_bcast_dedup);
    put_u32(buf, &off, snap->radio_vrx_bcast_dedup);

    /* Zigbee (48 B) */
    put_u8(buf, &off, snap->zb_joined);
    put_u8(buf, &off, snap->zb_max_children);
    put_u16(buf, &off, snap->zb_neighbor_count);
    put_u16(buf, &off, snap->zb_child_count);
    put_u16(buf, &off, snap->zb_route_count);
    put_u8(buf, &off, snap->zb_peer_in_neighbors);
    put_u8(buf, &off, snap->zb_peer_lqi);
    put_u8(buf, &off, snap->zb_peer_cost);
    put_u8(buf, &off, snap->zb_peer_age);
    put_u32(buf, &off, snap->zb_nwk_frame_counter);
    put_u32(buf, &off, snap->zb_nlme_status_total);
    put_u32(buf, &off, snap->zb_nlme_no_route);
    put_u32(buf, &off, snap->zb_nlme_bad_fc);
    put_u32(buf, &off, snap->zb_nlme_link_fail);
    put_u32(buf, &off, snap->zb_device_unavailable);
    put_u32(buf, &off, snap->zb_leave_count);
    put_u32(buf, &off, snap->zb_steering_fail);
    put_u8(buf, &off, snap->zb_last_nlme_status);
    put_u8(buf, &off, 0U);
    put_u16(buf, &off, snap->zb_last_nlme_addr);

    /* Events (240 B) */
    for (size_t i = 0; i < ZREL_DIAG_MAX_EVENTS; i++) {
        if (i < evt_count) {
            put_u32(buf, &off, snap->events[i].uptime_sec);
            put_bytes(buf, &off, snap->events[i].msg, ZREL_DIAG_EVENT_MSG_LEN);
        } else {
            uint8_t zeros[4U + ZREL_DIAG_EVENT_MSG_LEN] = {0};
            put_bytes(buf, &off, zeros, sizeof(zeros));
        }
    }

    if (off != ZREL_DIAG_WIRE_LEN) {
        return 0U;
    }
    return off;
}

bool diag_deserialize(const uint8_t *buf, size_t buf_len, zrel_diag_snapshot_t *out)
{
    if (!buf || !out || buf_len != ZREL_DIAG_WIRE_LEN) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    size_t off = 0U;

    /* Header (4 B) */
    uint8_t version = get_u8(buf, &off);
    uint8_t evt_count = get_u8(buf, &off);
    (void)get_u16(buf, &off);
    if (version != ZREL_DIAG_WIRE_VERSION || evt_count > ZREL_DIAG_MAX_EVENTS) {
        return false;
    }
    out->event_count = evt_count;

    /* System & Wi-Fi (20 B) */
    out->uptime_sec = get_u32(buf, &off);
    out->free_heap = get_u32(buf, &off);
    out->min_free_heap = get_u32(buf, &off);
    out->wifi_rssi = (int8_t)get_u8(buf, &off);
    out->wifi_channel = get_u8(buf, &off);
    out->wifi_last_reason = get_u8(buf, &off);
    out->trace_enabled = get_u8(buf, &off);
    out->wifi_disconnects = get_u32(buf, &off);

    /* Tunnel (84 B) */
    out->tunnel_connected = get_u8(buf, &off);
    (void)get_u8(buf, &off);
    (void)get_u16(buf, &off);
    out->tunnel_rtt_ms = (int32_t)get_u32(buf, &off);
    out->tunnel_tx_frames = get_u32(buf, &off);
    out->tunnel_rx_frames = get_u32(buf, &off);
    out->tunnel_drop_tx_total = get_u32(buf, &off);
    out->tunnel_drop_tx_disconnected = get_u32(buf, &off);
    out->tunnel_drop_tx_queue_full = get_u32(buf, &off);
    out->tunnel_drop_tx_on_disconnect = get_u32(buf, &off);
    out->tunnel_drop_rx_total = get_u32(buf, &off);
    out->tunnel_drop_rx_queue_full = get_u32(buf, &off);
    out->tunnel_drop_rx_on_disconnect = get_u32(buf, &off);
    out->tunnel_reconnects = get_u32(buf, &off);
    out->tunnel_tls_rejected = get_u32(buf, &off);
    get_bytes(buf, &off, out->tunnel_last_disconnect_reason, ZREL_DIAG_DISCONNECT_REASON_LEN);
    out->tunnel_last_disconnect_reason[ZREL_DIAG_DISCONNECT_REASON_LEN - 1U] = '\0';

    /* Radio (72 B) */
    out->zb_pan_id = get_u16(buf, &off);
    out->zb_short_addr = get_u16(buf, &off);
    out->zb_channel = get_u8(buf, &off);
    out->radio_last_tx_err = get_u8(buf, &off);
    (void)get_u16(buf, &off);
    out->radio_tx_count = get_u32(buf, &off);
    out->radio_tx_done_count = get_u32(buf, &off);
    out->radio_tx_fail_count = get_u32(buf, &off);
    out->radio_tx_fail_cca_busy = get_u32(buf, &off);
    out->radio_tx_fail_no_ack = get_u32(buf, &off);
    out->radio_tx_fail_other = get_u32(buf, &off);
    out->radio_tx_submit_fail = get_u32(buf, &off);
    out->radio_tx_timeouts = get_u32(buf, &off);
    out->radio_rx_count = get_u32(buf, &off);
    out->radio_vtx_ok = get_u32(buf, &off);
    out->radio_vtx_fail = get_u32(buf, &off);
    out->radio_bcast_mirrored = get_u32(buf, &off);
    out->radio_vrx_injected = get_u32(buf, &off);
    out->radio_vrx_dropped = get_u32(buf, &off);
    out->radio_rx_bcast_dedup = get_u32(buf, &off);
    out->radio_vrx_bcast_dedup = get_u32(buf, &off);

    /* Zigbee (48 B) */
    out->zb_joined = get_u8(buf, &off);
    out->zb_max_children = get_u8(buf, &off);
    out->zb_neighbor_count = get_u16(buf, &off);
    out->zb_child_count = get_u16(buf, &off);
    out->zb_route_count = get_u16(buf, &off);
    out->zb_peer_in_neighbors = get_u8(buf, &off);
    out->zb_peer_lqi = get_u8(buf, &off);
    out->zb_peer_cost = get_u8(buf, &off);
    out->zb_peer_age = get_u8(buf, &off);
    out->zb_nwk_frame_counter = get_u32(buf, &off);
    out->zb_nlme_status_total = get_u32(buf, &off);
    out->zb_nlme_no_route = get_u32(buf, &off);
    out->zb_nlme_bad_fc = get_u32(buf, &off);
    out->zb_nlme_link_fail = get_u32(buf, &off);
    out->zb_device_unavailable = get_u32(buf, &off);
    out->zb_leave_count = get_u32(buf, &off);
    out->zb_steering_fail = get_u32(buf, &off);
    out->zb_last_nlme_status = get_u8(buf, &off);
    (void)get_u8(buf, &off);
    out->zb_last_nlme_addr = get_u16(buf, &off);

    /* Events (240 B) */
    for (size_t i = 0; i < ZREL_DIAG_MAX_EVENTS; i++) {
        uint32_t ts = get_u32(buf, &off);
        char msg[ZREL_DIAG_EVENT_MSG_LEN];
        get_bytes(buf, &off, msg, ZREL_DIAG_EVENT_MSG_LEN);
        msg[ZREL_DIAG_EVENT_MSG_LEN - 1U] = '\0';
        if (i < evt_count) {
            out->events[i].uptime_sec = ts;
            memcpy(out->events[i].msg, msg, ZREL_DIAG_EVENT_MSG_LEN);
        }
    }

    return off == ZREL_DIAG_WIRE_LEN;
}
