#include "tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_vfs_eventfd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "radio_hook.h"
#include "sdkconfig.h"

static const char *TAG = "zrel_tunnel";

#if !CONFIG_ZREL_TUNNEL_ROLE_DISABLED

#define TUNNEL_MAGIC_0           0x5AU /* 'Z' */
#define TUNNEL_MAGIC_1           0x52U /* 'R' */
#define TUNNEL_PROTO_VERSION     1U
#define TUNNEL_HDR_SIZE          8U
#define TUNNEL_MAX_PAYLOAD       160U
#define TUNNEL_MAX_PACKET_SIZE   (TUNNEL_HDR_SIZE + TUNNEL_MAX_PAYLOAD)

#define TUNNEL_HELLO_PAYLOAD_LEN 16U
#define TUNNEL_PING_PAYLOAD_LEN  8U
#define TUNNEL_FRAME_MIN_LEN     5U /* channel(1) + psdu_len(1) + min_psdu(3) */
#define TUNNEL_FRAME_MAX_LEN     (2U + TUNNEL_MAX_PSDU_LEN)

#define TUNNEL_VALID_PAN         (1U << 0)
#define TUNNEL_VALID_SHORT       (1U << 1)
#define TUNNEL_VALID_EXT         (1U << 2)
#define TUNNEL_VALID_CH          (1U << 3)

#define TUNNEL_TASK_STACK_SIZE   6144
#define TUNNEL_TASK_PRIORITY     4
#define TUNNEL_HELLO_DEBOUNCE_US 500000LL

typedef enum {
    TUNNEL_MSG_HELLO = 0x01,
    TUNNEL_MSG_PING = 0x02,
    TUNNEL_MSG_PONG = 0x03,
    TUNNEL_MSG_ZIGBEE_FRAME = 0x04,
} tunnel_msg_type_t;

typedef struct {
    int peer_fd;
    int listen_fd;
    int connecting_fd;
    char peer_ip[INET_ADDRSTRLEN];
    uint16_t peer_port;

    uint8_t rx_buf[TUNNEL_MAX_PACKET_SIZE];
    size_t rx_have;

    uint8_t tx_buf[TUNNEL_MAX_PACKET_SIZE];
    size_t tx_len;
    size_t tx_sent;
    int64_t tx_stall_start_us;

    bool hello_pending;
    bool pong_pending;
    uint32_t pong_seq;
    uint32_t pong_ts_ms;
    uint32_t ping_seq;
    uint32_t last_sent_identity_seq;
    int64_t last_hello_tx_us;
    int64_t last_rx_us;
    int64_t last_ping_tx_us;
    int64_t connect_start_us;
    int64_t next_connect_us;
    int64_t last_stats_us;
    bool ever_connected;
    bool empty_host_warned;
} tunnel_ctx_t;

static SemaphoreHandle_t s_mutex;
static QueueHandle_t s_tx_queue;
static QueueHandle_t s_rx_queue;
static int s_wake_fd = -1;
static bool s_started;
static bool s_net_up;
static bool s_connected;
static tunnel_peer_identity_t s_peer;
static tunnel_peer_identity_t s_last_peer;
static tunnel_stats_t s_stats = {
    .last_rtt_ms = -1,
};
static tunnel_rx_notify_cb_t s_rx_notify_cb;
static void *s_rx_notify_ctx;

static inline uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static const char *role_str(void)
{
#if CONFIG_ZREL_TUNNEL_ROLE_SERVER
    return "server";
#else
    return "client";
#endif
}

static int64_t get_effective_timeout_us(void)
{
    int64_t keepalive_us = (int64_t)CONFIG_ZREL_TUNNEL_KEEPALIVE_MS * 1000LL;
    int64_t timeout_us = (int64_t)CONFIG_ZREL_TUNNEL_TIMEOUT_MS * 1000LL;
    return (timeout_us >= 2LL * keepalive_us) ? timeout_us : (2LL * keepalive_us);
}

static bool peer_identity_equal(const tunnel_peer_identity_t *a, const tunnel_peer_identity_t *b)
{
    return a->online == b->online &&
           a->hello_received == b->hello_received &&
           a->pan_id == b->pan_id &&
           a->short_addr == b->short_addr &&
           a->channel == b->channel &&
           a->pan_id_set == b->pan_id_set &&
           a->short_addr_set == b->short_addr_set &&
           a->ext_addr_set == b->ext_addr_set &&
           memcmp(a->ext_addr, b->ext_addr, sizeof(a->ext_addr)) == 0;
}

static void wake_tunnel_task(void)
{
    if (s_wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(s_wake_fd, &one, sizeof(one));
        (void)wr;
    }
}

static void drain_wake_fd(void)
{
    if (s_wake_fd >= 0) {
        uint64_t val = 0;
        ssize_t rd = read(s_wake_fd, &val, sizeof(val));
        (void)rd;
    }
}

static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void configure_connected_socket(int fd)
{
    int one = 1;
    int keepidle = 5;
    int keepintvl = 2;
    int keepcnt = 3;

    if (set_nonblocking(fd) != 0) {
        ESP_LOGW(TAG, "Failed to set O_NONBLOCK on peer socket (errno=%d)", errno);
    }
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt));
}

static void drain_queues_locked(uint32_t *out_tx_dropped, uint32_t *out_rx_dropped)
{
    tunnel_zigbee_frame_t discarded;
    uint32_t tx_dropped = 0;
    uint32_t rx_dropped = 0;

    while (s_tx_queue && xQueueReceive(s_tx_queue, &discarded, 0) == pdTRUE) {
        tx_dropped++;
    }
    while (s_rx_queue && xQueueReceive(s_rx_queue, &discarded, 0) == pdTRUE) {
        rx_dropped++;
    }

    s_stats.dropped_tx_on_disconnect += tx_dropped;
    s_stats.dropped_tx_frames += tx_dropped;
    s_stats.dropped_rx_on_disconnect += rx_dropped;
    s_stats.dropped_rx_frames += rx_dropped;

    if (out_tx_dropped) {
        *out_tx_dropped = tx_dropped;
    }
    if (out_rx_dropped) {
        *out_rx_dropped = rx_dropped;
    }
}

static void disconnect_peer(tunnel_ctx_t *ctx, const char *reason)
{
    uint32_t tx_dropped = 0;
    uint32_t rx_dropped = 0;
    bool was_open = (ctx->peer_fd >= 0);

    if (was_open) {
        close(ctx->peer_fd);
        ctx->peer_fd = -1;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_connected = false;
    memset(&s_peer, 0, sizeof(s_peer));
    s_last_peer.online = false;
    s_stats.last_rtt_ms = -1;
    drain_queues_locked(&tx_dropped, &rx_dropped);
    uint32_t total_tx_drop = s_stats.dropped_tx_frames;
    uint32_t total_rx_drop = s_stats.dropped_rx_frames;
    xSemaphoreGive(s_mutex);

    ctx->rx_have = 0;
    ctx->tx_len = 0;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->hello_pending = false;
    ctx->pong_pending = false;

    if (was_open) {
        ESP_LOGW(TAG,
                 "Disconnected from %s:%u (%s); discarded %" PRIu32 " TX, %" PRIu32 " RX queued frames "
                 "(total drops: tx=%" PRIu32 ", rx=%" PRIu32 ")",
                 ctx->peer_ip[0] ? ctx->peer_ip : "peer",
                 ctx->peer_port,
                 reason,
                 tx_dropped,
                 rx_dropped,
                 total_tx_drop,
                 total_rx_drop);
    }
    ctx->peer_ip[0] = '\0';
    ctx->peer_port = 0;
#if CONFIG_ZREL_TUNNEL_ROLE_CLIENT
    ctx->next_connect_us = esp_timer_get_time() + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
#endif
}

static void on_peer_connected(tunnel_ctx_t *ctx, int fd, const char *ip_str, uint16_t port)
{
    uint32_t tx_dropped = 0;
    uint32_t rx_dropped = 0;
    int64_t now_us = esp_timer_get_time();

    configure_connected_socket(fd);

    ctx->peer_fd = fd;
    snprintf(ctx->peer_ip, sizeof(ctx->peer_ip), "%s", ip_str ? ip_str : "?");
    ctx->peer_port = port;
    ctx->rx_have = 0;
    ctx->tx_len = 0;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->hello_pending = true;
    ctx->pong_pending = false;
    ctx->last_rx_us = now_us;
    ctx->last_ping_tx_us = now_us;
    ctx->last_hello_tx_us = 0;

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    drain_queues_locked(&tx_dropped, &rx_dropped);
    s_connected = true;
    memset(&s_peer, 0, sizeof(s_peer));
    s_peer.online = true;
    s_last_peer.online = true;
    s_stats.last_rtt_ms = -1;
    if (ctx->ever_connected) {
        s_stats.reconnects++;
    } else {
        ctx->ever_connected = true;
    }
    uint32_t reconnects = s_stats.reconnects;
    xSemaphoreGive(s_mutex);

    ESP_LOGI(TAG, "Peer connected (%s): %s:%u (reconnects=%" PRIu32 ")",
             role_str(), ctx->peer_ip, ctx->peer_port, reconnects);
}

static size_t build_packet_header(uint8_t *dst, tunnel_msg_type_t type, uint16_t payload_len)
{
    dst[0] = TUNNEL_MAGIC_0;
    dst[1] = TUNNEL_MAGIC_1;
    dst[2] = TUNNEL_PROTO_VERSION;
    dst[3] = (uint8_t)type;
    write_le16(&dst[4], payload_len);
    write_le16(&dst[6], 0U);
    return TUNNEL_HDR_SIZE;
}

static void prepare_hello_packet(tunnel_ctx_t *ctx)
{
    radio_hook_local_state_t local;
    radio_hook_get_state(&local);

    uint8_t valid = 0;
    if (local.pan_id_set) {
        valid |= TUNNEL_VALID_PAN;
    }
    if (local.short_addr_set) {
        valid |= TUNNEL_VALID_SHORT;
    }
    if (local.ext_addr_set) {
        valid |= TUNNEL_VALID_EXT;
    }
    if (local.channel != 0) {
        valid |= TUNNEL_VALID_CH;
    }

    uint8_t *p = ctx->tx_buf;
    build_packet_header(p, TUNNEL_MSG_HELLO, TUNNEL_HELLO_PAYLOAD_LEN);
    write_le16(&p[TUNNEL_HDR_SIZE + 0], local.pan_id);
    write_le16(&p[TUNNEL_HDR_SIZE + 2], local.short_addr);
    memcpy(&p[TUNNEL_HDR_SIZE + 4], local.ext_addr, 8);
    p[TUNNEL_HDR_SIZE + 12] = local.channel;
    p[TUNNEL_HDR_SIZE + 13] = valid;
    write_le16(&p[TUNNEL_HDR_SIZE + 14], 0U);

    ctx->tx_len = TUNNEL_HDR_SIZE + TUNNEL_HELLO_PAYLOAD_LEN;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->hello_pending = false;
    ctx->last_sent_identity_seq = local.identity_seq;
    ctx->last_hello_tx_us = esp_timer_get_time();

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_stats.hello_tx++;
    xSemaphoreGive(s_mutex);

    ESP_LOGI(TAG,
             "Sent HELLO: PAN=0x%04x ch=%u short=0x%04x IEEE=%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x valid=0x%02x",
             local.pan_id, local.channel, local.short_addr,
             local.ext_addr[7], local.ext_addr[6], local.ext_addr[5], local.ext_addr[4],
             local.ext_addr[3], local.ext_addr[2], local.ext_addr[1], local.ext_addr[0],
             valid);
}

static void prepare_ping_or_pong_packet(tunnel_ctx_t *ctx, tunnel_msg_type_t type,
                                        uint32_t seq, uint32_t ts_ms)
{
    uint8_t *p = ctx->tx_buf;
    build_packet_header(p, type, TUNNEL_PING_PAYLOAD_LEN);
    write_le32(&p[TUNNEL_HDR_SIZE + 0], seq);
    write_le32(&p[TUNNEL_HDR_SIZE + 4], ts_ms);
    ctx->tx_len = TUNNEL_HDR_SIZE + TUNNEL_PING_PAYLOAD_LEN;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
}

static void prepare_zigbee_frame_packet(tunnel_ctx_t *ctx, const tunnel_zigbee_frame_t *frame)
{
    uint16_t payload_len = (uint16_t)(2U + frame->psdu_len);
    uint8_t *p = ctx->tx_buf;
    build_packet_header(p, TUNNEL_MSG_ZIGBEE_FRAME, payload_len);
    p[TUNNEL_HDR_SIZE + 0] = frame->channel;
    p[TUNNEL_HDR_SIZE + 1] = frame->psdu_len;
    memcpy(&p[TUNNEL_HDR_SIZE + 2], frame->psdu, frame->psdu_len);

    ctx->tx_len = TUNNEL_HDR_SIZE + payload_len;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_stats.tx_frames++;
    xSemaphoreGive(s_mutex);
}

static void load_next_tx_packet(tunnel_ctx_t *ctx, int64_t now_us)
{
    if (ctx->tx_len > ctx->tx_sent) {
        return;
    }

    if (ctx->hello_pending) {
        prepare_hello_packet(ctx);
        return;
    }

    if (ctx->pong_pending) {
        ctx->pong_pending = false;
        prepare_ping_or_pong_packet(ctx, TUNNEL_MSG_PONG, ctx->pong_seq, ctx->pong_ts_ms);
        return;
    }

    int64_t keepalive_us = (int64_t)CONFIG_ZREL_TUNNEL_KEEPALIVE_MS * 1000LL;
    if (now_us - ctx->last_ping_tx_us >= keepalive_us) {
        ctx->last_ping_tx_us = now_us;
        ctx->ping_seq++;
        uint32_t now_ms = (uint32_t)(now_us / 1000LL);
        prepare_ping_or_pong_packet(ctx, TUNNEL_MSG_PING, ctx->ping_seq, now_ms);
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_stats.ping_tx++;
        xSemaphoreGive(s_mutex);
        return;
    }

    tunnel_zigbee_frame_t frame;
    if (s_tx_queue && xQueueReceive(s_tx_queue, &frame, 0) == pdTRUE) {
        prepare_zigbee_frame_packet(ctx, &frame);
    }
}

static bool flush_tx(tunnel_ctx_t *ctx, int64_t now_us)
{
    while (ctx->peer_fd >= 0) {
        load_next_tx_packet(ctx, now_us);
        if (ctx->tx_sent >= ctx->tx_len) {
            ctx->tx_len = 0;
            ctx->tx_sent = 0;
            ctx->tx_stall_start_us = 0;
            return true;
        }

        ssize_t n = send(ctx->peer_fd, ctx->tx_buf + ctx->tx_sent, ctx->tx_len - ctx->tx_sent, 0);
        if (n > 0) {
            ctx->tx_sent += (size_t)n;
            ctx->tx_stall_start_us = 0;
            if (ctx->tx_sent >= ctx->tx_len) {
                ctx->tx_len = 0;
                ctx->tx_sent = 0;
                continue;
            }
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (ctx->tx_stall_start_us == 0) {
                ctx->tx_stall_start_us = now_us;
            }
            return true;
        } else {
            disconnect_peer(ctx, n == 0 ? "peer closed during send" : "send error");
            return false;
        }
    }
    return false;
}

static bool handle_rx_packet(tunnel_ctx_t *ctx, uint8_t msg_type, const uint8_t *payload,
                             uint16_t payload_len, int64_t now_us)
{
    switch ((tunnel_msg_type_t)msg_type) {
    case TUNNEL_MSG_HELLO: {
        if (payload_len != TUNNEL_HELLO_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid HELLO length: %u", payload_len);
            return false;
        }
        tunnel_peer_identity_t next;
        memset(&next, 0, sizeof(next));
        next.online = true;
        next.hello_received = true;
        next.pan_id = read_le16(&payload[0]);
        next.short_addr = read_le16(&payload[2]);
        memcpy(next.ext_addr, &payload[4], 8);
        next.channel = payload[12];
        next.pan_id_set = (payload[13] & TUNNEL_VALID_PAN) != 0;
        next.short_addr_set = (payload[13] & TUNNEL_VALID_SHORT) != 0;
        next.ext_addr_set = (payload[13] & TUNNEL_VALID_EXT) != 0;

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        bool changed = !peer_identity_equal(&s_peer, &next);
        s_peer = next;
        s_last_peer = next;
        s_stats.hello_rx++;
        xSemaphoreGive(s_mutex);

        if (changed) {
            ESP_LOGI(TAG,
                     "Peer HELLO: PAN=0x%04x ch=%u short=0x%04x IEEE=%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x valid=0x%02x",
                     next.pan_id, next.channel, next.short_addr,
                     next.ext_addr[7], next.ext_addr[6], next.ext_addr[5], next.ext_addr[4],
                     next.ext_addr[3], next.ext_addr[2], next.ext_addr[1], next.ext_addr[0],
                     payload[13]);
        }
        return true;
    }

    case TUNNEL_MSG_PING: {
        if (payload_len != TUNNEL_PING_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid PING length: %u", payload_len);
            return false;
        }
        ctx->pong_seq = read_le32(&payload[0]);
        ctx->pong_ts_ms = read_le32(&payload[4]);
        ctx->pong_pending = true;
        return true;
    }

    case TUNNEL_MSG_PONG: {
        if (payload_len != TUNNEL_PING_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid PONG length: %u", payload_len);
            return false;
        }
        uint32_t seq = read_le32(&payload[0]);
        uint32_t ts_ms = read_le32(&payload[4]);
        uint32_t now_ms = (uint32_t)(now_us / 1000LL);
        uint32_t diff_ms = now_ms - ts_ms;
        int32_t rtt_ms = (diff_ms <= (uint32_t)INT32_MAX) ? (int32_t)diff_ms : 0;

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_stats.pong_rx++;
        s_stats.last_rtt_ms = rtt_ms;
        xSemaphoreGive(s_mutex);

        ESP_LOGD(TAG, "PONG seq=%" PRIu32 " rtt=%" PRId32 " ms", seq, rtt_ms);
        return true;
    }

    case TUNNEL_MSG_ZIGBEE_FRAME: {
        if (payload_len < TUNNEL_FRAME_MIN_LEN || payload_len > TUNNEL_FRAME_MAX_LEN) {
            ESP_LOGE(TAG, "Invalid ZIGBEE_FRAME payload length: %u", payload_len);
            return false;
        }
        uint8_t ch = payload[0];
        uint8_t psdu_len = payload[1];
        if (psdu_len < 3U || psdu_len > TUNNEL_MAX_PSDU_LEN || payload_len != (uint16_t)(2U + psdu_len)) {
            ESP_LOGE(TAG, "Malformed ZIGBEE_FRAME header (payload=%u, psdu=%u)", payload_len, psdu_len);
            return false;
        }

        tunnel_zigbee_frame_t frame;
        memset(&frame, 0, sizeof(frame));
        frame.channel = ch;
        frame.psdu_len = psdu_len;
        memcpy(frame.psdu, &payload[2], psdu_len);

        tunnel_rx_notify_cb_t cb = NULL;
        void *cb_ctx = NULL;
        bool queued = false;

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        if (s_connected && s_rx_queue) {
            if (xQueueSend(s_rx_queue, &frame, 0) == pdTRUE) {
                s_stats.rx_frames++;
                queued = true;
                cb = s_rx_notify_cb;
                cb_ctx = s_rx_notify_ctx;
            } else {
                s_stats.dropped_rx_queue_full++;
                s_stats.dropped_rx_frames++;
            }
        } else {
            s_stats.dropped_rx_frames++;
        }
        xSemaphoreGive(s_mutex);

        if (queued && cb) {
            cb(cb_ctx);
        }
        return true;
    }

    default:
        ESP_LOGE(TAG, "Unknown message type: 0x%02x", msg_type);
        return false;
    }
}

static bool process_rx(tunnel_ctx_t *ctx, int64_t now_us)
{
    while (ctx->peer_fd >= 0) {
        ssize_t n = recv(ctx->peer_fd, ctx->rx_buf + ctx->rx_have,
                         sizeof(ctx->rx_buf) - ctx->rx_have, 0);
        if (n > 0) {
            ctx->rx_have += (size_t)n;
            ctx->last_rx_us = now_us;

            size_t offset = 0;
            while (ctx->rx_have - offset >= TUNNEL_HDR_SIZE) {
                const uint8_t *hdr = ctx->rx_buf + offset;
                if (hdr[0] != TUNNEL_MAGIC_0 || hdr[1] != TUNNEL_MAGIC_1 || hdr[2] != TUNNEL_PROTO_VERSION) {
                    ESP_LOGE(TAG, "Protocol header mismatch (%02x %02x v%u)", hdr[0], hdr[1], hdr[2]);
                    disconnect_peer(ctx, "protocol framing error");
                    return false;
                }
                uint8_t msg_type = hdr[3];
                uint16_t payload_len = read_le16(&hdr[4]);
                if (payload_len > TUNNEL_MAX_PAYLOAD) {
                    ESP_LOGE(TAG, "Payload too large: %u", payload_len);
                    disconnect_peer(ctx, "oversized payload");
                    return false;
                }

                size_t total_len = TUNNEL_HDR_SIZE + (size_t)payload_len;
                if (ctx->rx_have - offset < total_len) {
                    break;
                }

                if (!handle_rx_packet(ctx, msg_type, hdr + TUNNEL_HDR_SIZE, payload_len, now_us)) {
                    disconnect_peer(ctx, "invalid packet");
                    return false;
                }
                offset += total_len;
            }

            if (offset > 0) {
                size_t rem = ctx->rx_have - offset;
                if (rem > 0) {
                    memmove(ctx->rx_buf, ctx->rx_buf + offset, rem);
                }
                ctx->rx_have = rem;
            }
        } else if (n == 0) {
            disconnect_peer(ctx, "peer closed connection");
            return false;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        } else {
            ESP_LOGW(TAG, "recv failed (errno=%d)", errno);
            disconnect_peer(ctx, "recv error");
            return false;
        }
    }
    return true;
}

#if CONFIG_ZREL_TUNNEL_ROLE_SERVER
static void close_listener(tunnel_ctx_t *ctx)
{
    if (ctx->listen_fd >= 0) {
        close(ctx->listen_fd);
        ctx->listen_fd = -1;
        ESP_LOGI(TAG, "Stopped TCP server listener");
    }
}

static void ensure_listener(tunnel_ctx_t *ctx)
{
    if (ctx->listen_fd >= 0) {
        return;
    }

    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) {
        ESP_LOGE(TAG, "socket() failed for server: errno=%d", errno);
        return;
    }

    int reuse = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (set_nonblocking(fd) != 0) {
        ESP_LOGE(TAG, "Failed to set O_NONBLOCK on listen socket");
        close(fd);
        return;
    }

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)CONFIG_ZREL_TUNNEL_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        ESP_LOGE(TAG, "bind(port=%d) failed: errno=%d", CONFIG_ZREL_TUNNEL_PORT, errno);
        close(fd);
        return;
    }
    if (listen(fd, 2) != 0) {
        ESP_LOGE(TAG, "listen(port=%d) failed: errno=%d", CONFIG_ZREL_TUNNEL_PORT, errno);
        close(fd);
        return;
    }

    ctx->listen_fd = fd;
    ESP_LOGI(TAG, "TCP server listening on 0.0.0.0:%d", CONFIG_ZREL_TUNNEL_PORT);
}

static void accept_pending_client(tunnel_ctx_t *ctx)
{
    while (ctx->listen_fd >= 0) {
        struct sockaddr_in remote_addr;
        socklen_t addr_len = sizeof(remote_addr);
        int client_fd = accept(ctx->listen_fd, (struct sockaddr *)&remote_addr, &addr_len);
        if (client_fd < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                ESP_LOGW(TAG, "accept() failed: errno=%d", errno);
            }
            break;
        }

        char ip_str[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &remote_addr.sin_addr, ip_str, sizeof(ip_str));
        uint16_t port = ntohs(remote_addr.sin_port);

        if (ctx->peer_fd >= 0) {
            disconnect_peer(ctx, "replaced by new client");
        }
        on_peer_connected(ctx, client_fd, ip_str, port);
    }
}
#endif /* CONFIG_ZREL_TUNNEL_ROLE_SERVER */

#if CONFIG_ZREL_TUNNEL_ROLE_CLIENT
static void abort_connecting(tunnel_ctx_t *ctx, int64_t now_us)
{
    if (ctx->connecting_fd >= 0) {
        close(ctx->connecting_fd);
        ctx->connecting_fd = -1;
        ctx->peer_ip[0] = '\0';
        ctx->peer_port = 0;
        ctx->next_connect_us = now_us + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
    }
}

static void start_client_connect(tunnel_ctx_t *ctx, int64_t now_us)
{
    const char *host = CONFIG_ZREL_TUNNEL_SERVER_HOST;
    if (!host || host[0] == '\0') {
        if (!ctx->empty_host_warned) {
            ESP_LOGW(TAG, "Tunnel client role selected but CONFIG_ZREL_TUNNEL_SERVER_HOST is empty");
            ctx->empty_host_warned = true;
        }
        ctx->next_connect_us = now_us + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
        return;
    }
    ctx->empty_host_warned = false;

    struct sockaddr_in server_addr = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)CONFIG_ZREL_TUNNEL_PORT),
    };
    char resolved_ip[INET_ADDRSTRLEN] = {0};

    if (inet_pton(AF_INET, host, &server_addr.sin_addr) == 1) {
        snprintf(resolved_ip, sizeof(resolved_ip), "%s", host);
    } else {
        struct addrinfo hints = {
            .ai_family = AF_INET,
            .ai_socktype = SOCK_STREAM,
        };
        struct addrinfo *res = NULL;
        char port_str[8];
        snprintf(port_str, sizeof(port_str), "%d", CONFIG_ZREL_TUNNEL_PORT);
        int gai = getaddrinfo(host, port_str, &hints, &res);
        if (gai != 0 || !res) {
            ESP_LOGW(TAG, "DNS lookup failed for '%s': err=%d; retrying in %d ms",
                     host, gai, CONFIG_ZREL_TUNNEL_RECONNECT_MS);
            ctx->next_connect_us = now_us + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
            return;
        }
        const struct sockaddr_in *sa = (const struct sockaddr_in *)res->ai_addr;
        server_addr.sin_addr = sa->sin_addr;
        inet_ntop(AF_INET, &server_addr.sin_addr, resolved_ip, sizeof(resolved_ip));
        freeaddrinfo(res);
    }

    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) {
        ESP_LOGW(TAG, "socket() failed for client: errno=%d", errno);
        ctx->next_connect_us = now_us + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
        return;
    }
    if (set_nonblocking(fd) != 0) {
        close(fd);
        ctx->next_connect_us = now_us + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
        return;
    }

    ESP_LOGI(TAG, "Connecting to server %s:%d (%s)...",
             host, CONFIG_ZREL_TUNNEL_PORT, resolved_ip);
    snprintf(ctx->peer_ip, sizeof(ctx->peer_ip), "%s", resolved_ip);
    ctx->peer_port = (uint16_t)CONFIG_ZREL_TUNNEL_PORT;

    int rc = connect(fd, (const struct sockaddr *)&server_addr, sizeof(server_addr));
    if (rc == 0) {
        on_peer_connected(ctx, fd, resolved_ip, (uint16_t)CONFIG_ZREL_TUNNEL_PORT);
    } else if (errno == EINPROGRESS) {
        ctx->connecting_fd = fd;
        ctx->connect_start_us = now_us;
    } else {
        ESP_LOGW(TAG, "connect(%s:%d) failed: errno=%d; retrying in %d ms",
                 resolved_ip, CONFIG_ZREL_TUNNEL_PORT, errno, CONFIG_ZREL_TUNNEL_RECONNECT_MS);
        close(fd);
        ctx->peer_ip[0] = '\0';
        ctx->peer_port = 0;
        ctx->next_connect_us = now_us + (int64_t)CONFIG_ZREL_TUNNEL_RECONNECT_MS * 1000LL;
    }
}

static void finish_client_connect(tunnel_ctx_t *ctx, int64_t now_us)
{
    int so_err = 0;
    socklen_t len = sizeof(so_err);
    if (getsockopt(ctx->connecting_fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0) {
        so_err = errno;
    }

    if (so_err == 0) {
        int fd = ctx->connecting_fd;
        char ip_copy[INET_ADDRSTRLEN];
        uint16_t port = ctx->peer_port;
        snprintf(ip_copy, sizeof(ip_copy), "%s", ctx->peer_ip);
        ctx->connecting_fd = -1;
        on_peer_connected(ctx, fd, ip_copy, port);
    } else {
        ESP_LOGW(TAG, "TCP connect to %s:%u failed: err=%d; retrying in %d ms",
                 ctx->peer_ip, ctx->peer_port, so_err, CONFIG_ZREL_TUNNEL_RECONNECT_MS);
        abort_connecting(ctx, now_us);
    }
}
#endif /* CONFIG_ZREL_TUNNEL_ROLE_CLIENT */

static void maybe_log_stats(tunnel_ctx_t *ctx, int64_t now_us, bool net_up)
{
#if CONFIG_ZREL_TUNNEL_STATS_INTERVAL_SEC > 0
    int64_t interval_us = (int64_t)CONFIG_ZREL_TUNNEL_STATS_INTERVAL_SEC * 1000000LL;
    if (now_us - ctx->last_stats_us < interval_us) {
        return;
    }
    ctx->last_stats_us = now_us;

    tunnel_stats_t stats;
    tunnel_peer_identity_t peer;
    radio_hook_local_state_t local;
    bool connected = tunnel_get_peer_identity(&peer);
    tunnel_get_stats(&stats);
    radio_hook_get_state(&local);

    if (connected && peer.hello_received) {
        ESP_LOGI(TAG,
                 "Stats [%s] UP (%s:%u peer=0x%04x PAN=0x%04x ch=%u IEEE=%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x) "
                 "tx=%" PRIu32 " rx=%" PRIu32 " drop_tx=%" PRIu32 " drop_rx=%" PRIu32
                 " hello=%" PRIu32 "/%" PRIu32 " ping=%" PRIu32 "/%" PRIu32
                 " rtt=%" PRId32 "ms rec=%" PRIu32
                 " vtx=%" PRIu32 "/%" PRIu32 " mir=%" PRIu32 " vrx=%" PRIu32 "/%" PRIu32,
                 role_str(),
                 ctx->peer_ip, ctx->peer_port,
                 peer.short_addr, peer.pan_id, peer.channel,
                 peer.ext_addr[7], peer.ext_addr[6], peer.ext_addr[5], peer.ext_addr[4],
                 peer.ext_addr[3], peer.ext_addr[2], peer.ext_addr[1], peer.ext_addr[0],
                 stats.tx_frames, stats.rx_frames,
                 stats.dropped_tx_frames, stats.dropped_rx_frames,
                 stats.hello_tx, stats.hello_rx,
                 stats.ping_tx, stats.pong_rx,
                 stats.last_rtt_ms, stats.reconnects,
                 local.vtx_unicast_ok, local.vtx_unicast_fail,
                 local.tx_bcast_mirrored,
                 local.vrx_injected, local.vrx_dropped);
    } else {
        ESP_LOGI(TAG,
                 "Stats [%s] %s net=%s tx=%" PRIu32 " rx=%" PRIu32
                 " drop_tx=%" PRIu32 " drop_rx=%" PRIu32 " rec=%" PRIu32
                 " vtx=%" PRIu32 "/%" PRIu32 " mir=%" PRIu32 " vrx=%" PRIu32 "/%" PRIu32,
                 role_str(),
                 connected ? "UP(no-hello)" : "DOWN",
                 net_up ? "up" : "down",
                 stats.tx_frames, stats.rx_frames,
                 stats.dropped_tx_frames, stats.dropped_rx_frames,
                 stats.reconnects,
                 local.vtx_unicast_ok, local.vtx_unicast_fail,
                 local.tx_bcast_mirrored,
                 local.vrx_injected, local.vrx_dropped);
    }
#else
    (void)ctx;
    (void)now_us;
    (void)net_up;
#endif
}

static int64_t min_positive_delay_us(int64_t current_best, int64_t candidate_deadline, int64_t now_us)
{
    int64_t delta = candidate_deadline - now_us;
    if (delta < 10000LL) {
        delta = 10000LL;
    }
    return (delta < current_best) ? delta : current_best;
}

static int64_t compute_wait_us(const tunnel_ctx_t *ctx, int64_t now_us, bool net_up,
                               int64_t keepalive_us, int64_t timeout_us)
{
    int64_t wait_us = 1000000LL;

    if (ctx->peer_fd >= 0) {
        /* Poll identity_seq within 500ms so Zigbee address/channel updates propagate promptly. */
        wait_us = 500000LL;
        wait_us = min_positive_delay_us(wait_us, ctx->last_ping_tx_us + keepalive_us, now_us);
        wait_us = min_positive_delay_us(wait_us, ctx->last_rx_us + timeout_us, now_us);
        if (ctx->tx_stall_start_us != 0) {
            wait_us = min_positive_delay_us(wait_us, ctx->tx_stall_start_us + timeout_us, now_us);
        }
    }
#if CONFIG_ZREL_TUNNEL_ROLE_CLIENT
    else if (net_up && ctx->connecting_fd >= 0) {
        wait_us = min_positive_delay_us(wait_us, ctx->connect_start_us + timeout_us, now_us);
    } else if (net_up && ctx->next_connect_us > now_us) {
        wait_us = min_positive_delay_us(wait_us, ctx->next_connect_us, now_us);
    }
#else
    (void)net_up;
    (void)keepalive_us;
    (void)timeout_us;
#endif

#if CONFIG_ZREL_TUNNEL_STATS_INTERVAL_SEC > 0
    int64_t stats_deadline = ctx->last_stats_us + (int64_t)CONFIG_ZREL_TUNNEL_STATS_INTERVAL_SEC * 1000000LL;
    wait_us = min_positive_delay_us(wait_us, stats_deadline, now_us);
#endif
    return wait_us;
}

static void tunnel_task(void *arg)
{
    (void)arg;

    tunnel_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.peer_fd = -1;
    ctx.listen_fd = -1;
    ctx.connecting_fd = -1;
    ctx.last_stats_us = esp_timer_get_time();

    const int64_t keepalive_us = (int64_t)CONFIG_ZREL_TUNNEL_KEEPALIVE_MS * 1000LL;
    const int64_t timeout_us = get_effective_timeout_us();

    ESP_LOGI(TAG,
             "TCP tunnel task started (role=%s, port=%d, keepalive=%dms, timeout=%" PRId64 "ms, q=%d)",
             role_str(), CONFIG_ZREL_TUNNEL_PORT,
             CONFIG_ZREL_TUNNEL_KEEPALIVE_MS, timeout_us / 1000LL,
             CONFIG_ZREL_TUNNEL_QUEUE_DEPTH);

    while (true) {
        int64_t now_us = esp_timer_get_time();

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        bool net_up = s_net_up;
        xSemaphoreGive(s_mutex);

        if (!net_up) {
            if (ctx.peer_fd >= 0) {
                disconnect_peer(&ctx, "network down");
            }
#if CONFIG_ZREL_TUNNEL_ROLE_SERVER
            close_listener(&ctx);
#else
            abort_connecting(&ctx, now_us);
            ctx.next_connect_us = 0;
#endif
        } else {
#if CONFIG_ZREL_TUNNEL_ROLE_SERVER
            ensure_listener(&ctx);
#else
            if (ctx.peer_fd < 0 && ctx.connecting_fd < 0 && now_us >= ctx.next_connect_us) {
                start_client_connect(&ctx, now_us);
            }
#endif
        }

#if CONFIG_ZREL_TUNNEL_ROLE_CLIENT
        if (ctx.connecting_fd >= 0 && (now_us - ctx.connect_start_us) >= timeout_us) {
            ESP_LOGW(TAG, "TCP connect timeout to %s:%u; retrying in %d ms",
                     ctx.peer_ip, ctx.peer_port, CONFIG_ZREL_TUNNEL_RECONNECT_MS);
            abort_connecting(&ctx, now_us);
        }
#endif

        if (ctx.peer_fd >= 0) {
            if ((now_us - ctx.last_rx_us) >= timeout_us) {
                disconnect_peer(&ctx, "inactivity timeout");
            } else if (ctx.tx_stall_start_us != 0 &&
                       (now_us - ctx.tx_stall_start_us) >= timeout_us) {
                disconnect_peer(&ctx, "TX stall timeout");
            } else {
                radio_hook_local_state_t local;
                radio_hook_get_state(&local);
                if (local.identity_seq != ctx.last_sent_identity_seq &&
                    (now_us - ctx.last_hello_tx_us) >= TUNNEL_HELLO_DEBOUNCE_US) {
                    ctx.hello_pending = true;
                }
                flush_tx(&ctx, now_us);
            }
        }

        maybe_log_stats(&ctx, now_us, net_up);

        fd_set rfds;
        fd_set wfds;
        fd_set efds;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        FD_ZERO(&efds);

        int max_fd = -1;
        if (s_wake_fd >= 0) {
            FD_SET(s_wake_fd, &rfds);
            if (s_wake_fd > max_fd) {
                max_fd = s_wake_fd;
            }
        }
        if (ctx.listen_fd >= 0) {
            FD_SET(ctx.listen_fd, &rfds);
            if (ctx.listen_fd > max_fd) {
                max_fd = ctx.listen_fd;
            }
        }
        if (ctx.connecting_fd >= 0) {
            FD_SET(ctx.connecting_fd, &wfds);
            FD_SET(ctx.connecting_fd, &efds);
            if (ctx.connecting_fd > max_fd) {
                max_fd = ctx.connecting_fd;
            }
        }
        if (ctx.peer_fd >= 0) {
            FD_SET(ctx.peer_fd, &rfds);
            FD_SET(ctx.peer_fd, &efds);
            if (ctx.tx_sent < ctx.tx_len) {
                FD_SET(ctx.peer_fd, &wfds);
            }
            if (ctx.peer_fd > max_fd) {
                max_fd = ctx.peer_fd;
            }
        }

        int64_t wait_us = compute_wait_us(&ctx, now_us, net_up, keepalive_us, timeout_us);
        struct timeval tv = {
            .tv_sec = (time_t)(wait_us / 1000000LL),
            .tv_usec = (suseconds_t)(wait_us % 1000000LL),
        };

        int ready = select(max_fd + 1, &rfds, &wfds, &efds, &tv);
        if (ready < 0) {
            if (errno != EINTR) {
                ESP_LOGW(TAG, "select() error: errno=%d", errno);
                vTaskDelay(pdMS_TO_TICKS(100));
            }
            continue;
        }
        if (ready == 0) {
            continue;
        }

        now_us = esp_timer_get_time();

        if (s_wake_fd >= 0 && FD_ISSET(s_wake_fd, &rfds)) {
            drain_wake_fd();
        }
#if CONFIG_ZREL_TUNNEL_ROLE_SERVER
        if (ctx.listen_fd >= 0 && FD_ISSET(ctx.listen_fd, &rfds)) {
            accept_pending_client(&ctx);
        }
#endif
#if CONFIG_ZREL_TUNNEL_ROLE_CLIENT
        if (ctx.connecting_fd >= 0 &&
            (FD_ISSET(ctx.connecting_fd, &wfds) || FD_ISSET(ctx.connecting_fd, &efds))) {
            finish_client_connect(&ctx, now_us);
        }
#endif
        if (ctx.peer_fd >= 0 && FD_ISSET(ctx.peer_fd, &efds)) {
            disconnect_peer(&ctx, "socket exception");
        }
        if (ctx.peer_fd >= 0 && FD_ISSET(ctx.peer_fd, &rfds)) {
            process_rx(&ctx, now_us);
        }
        if (ctx.peer_fd >= 0 &&
            (FD_ISSET(ctx.peer_fd, &wfds) || ctx.pong_pending || ctx.hello_pending || ctx.tx_len > ctx.tx_sent)) {
            flush_tx(&ctx, now_us);
        }
    }
}

esp_err_t tunnel_start(void)
{
    if (s_started) {
        return ESP_OK;
    }

    s_mutex = xSemaphoreCreateMutex();
    if (!s_mutex) {
        return ESP_ERR_NO_MEM;
    }

    s_tx_queue = xQueueCreate(CONFIG_ZREL_TUNNEL_QUEUE_DEPTH, sizeof(tunnel_zigbee_frame_t));
    s_rx_queue = xQueueCreate(CONFIG_ZREL_TUNNEL_QUEUE_DEPTH, sizeof(tunnel_zigbee_frame_t));
    if (!s_tx_queue || !s_rx_queue) {
        return ESP_ERR_NO_MEM;
    }

    s_wake_fd = eventfd(0, 0);
    if (s_wake_fd < 0) {
        ESP_LOGE(TAG, "Failed to create wakeup eventfd (errno=%d)", errno);
        return ESP_FAIL;
    }

    BaseType_t created = xTaskCreate(
        tunnel_task, "zrel_tunnel", TUNNEL_TASK_STACK_SIZE, NULL, TUNNEL_TASK_PRIORITY, NULL);
    if (created != pdPASS) {
        return ESP_ERR_NO_MEM;
    }

    s_started = true;
    return ESP_OK;
}

void tunnel_set_network_up(bool up)
{
    if (s_mutex) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_net_up = up;
        xSemaphoreGive(s_mutex);
        wake_tunnel_task();
    } else {
        s_net_up = up;
    }
}

bool tunnel_is_connected(void)
{
    if (!s_mutex) {
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool connected = s_connected;
    xSemaphoreGive(s_mutex);
    return connected;
}

bool tunnel_get_peer_identity(tunnel_peer_identity_t *out_peer)
{
    if (!out_peer) {
        return false;
    }
    if (!s_mutex) {
        memset(out_peer, 0, sizeof(*out_peer));
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    *out_peer = s_peer;
    bool online = s_connected && s_peer.online;
    xSemaphoreGive(s_mutex);
    return online;
}

bool tunnel_get_last_peer_identity(tunnel_peer_identity_t *out_peer)
{
    if (!out_peer) {
        return false;
    }
    if (!s_mutex) {
        memset(out_peer, 0, sizeof(*out_peer));
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    *out_peer = s_last_peer;
    out_peer->online = s_connected;
    bool has_hello = s_last_peer.hello_received;
    xSemaphoreGive(s_mutex);
    return has_hello;
}

void tunnel_get_stats(tunnel_stats_t *out_stats)
{
    if (!out_stats) {
        return;
    }
    if (!s_mutex) {
        memset(out_stats, 0, sizeof(*out_stats));
        out_stats->last_rtt_ms = -1;
        return;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    *out_stats = s_stats;
    xSemaphoreGive(s_mutex);
}

esp_err_t tunnel_enqueue_tx_frame(const tunnel_zigbee_frame_t *frame)
{
    if (!frame || frame->psdu_len < 3U || frame->psdu_len > TUNNEL_MAX_PSDU_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mutex || !s_tx_queue) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_err_t err = ESP_OK;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_connected) {
        s_stats.dropped_tx_disconnected++;
        s_stats.dropped_tx_frames++;
        err = ESP_ERR_INVALID_STATE;
    } else if (xQueueSend(s_tx_queue, frame, 0) != pdTRUE) {
        s_stats.dropped_tx_queue_full++;
        s_stats.dropped_tx_frames++;
        err = ESP_ERR_NO_MEM;
    }
    xSemaphoreGive(s_mutex);

    if (err == ESP_OK) {
        wake_tunnel_task();
    }
    return err;
}

bool tunnel_dequeue_rx_frame(tunnel_zigbee_frame_t *out_frame)
{
    if (!out_frame || !s_mutex || !s_rx_queue) {
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool popped = (xQueueReceive(s_rx_queue, out_frame, 0) == pdTRUE);
    xSemaphoreGive(s_mutex);
    return popped;
}

void tunnel_register_rx_callback(tunnel_rx_notify_cb_t cb, void *ctx)
{
    if (!s_mutex) {
        s_rx_notify_cb = cb;
        s_rx_notify_ctx = ctx;
        return;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_rx_notify_cb = cb;
    s_rx_notify_ctx = ctx;
    xSemaphoreGive(s_mutex);
}

#else /* CONFIG_ZREL_TUNNEL_ROLE_DISABLED */

esp_err_t tunnel_start(void)
{
    ESP_LOGI(TAG, "TCP tunnel disabled by configuration");
    return ESP_OK;
}

void tunnel_set_network_up(bool up)
{
    (void)up;
}

bool tunnel_is_connected(void)
{
    return false;
}

bool tunnel_get_peer_identity(tunnel_peer_identity_t *out_peer)
{
    if (out_peer) {
        memset(out_peer, 0, sizeof(*out_peer));
    }
    return false;
}

bool tunnel_get_last_peer_identity(tunnel_peer_identity_t *out_peer)
{
    if (out_peer) {
        memset(out_peer, 0, sizeof(*out_peer));
    }
    return false;
}

void tunnel_get_stats(tunnel_stats_t *out_stats)
{
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
        out_stats->last_rtt_ms = -1;
    }
}

esp_err_t tunnel_enqueue_tx_frame(const tunnel_zigbee_frame_t *frame)
{
    (void)frame;
    return ESP_ERR_INVALID_STATE;
}

bool tunnel_dequeue_rx_frame(tunnel_zigbee_frame_t *out_frame)
{
    (void)out_frame;
    return false;
}

void tunnel_register_rx_callback(tunnel_rx_notify_cb_t cb, void *ctx)
{
    (void)cb;
    (void)ctx;
}

#endif /* !CONFIG_ZREL_TUNNEL_ROLE_DISABLED */
