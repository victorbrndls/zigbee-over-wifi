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
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_app_desc.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_vfs_eventfd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "diag.h"
#include "ota.h"
#include "radio_hook.h"
#include "zrel_config.h"

#if ZREL_TUNNEL_TLS_PSK && !ZREL_ACTIVE_ROLE_DISABLED
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_ciphersuites.h"

#if !defined(MBEDTLS_SSL_HANDSHAKE_WITH_PSK_ENABLED)
#error "mbedTLS PSK support must be enabled for ZREL_TUNNEL_TLS_PSK"
#endif

_Static_assert(sizeof(ZREL_TUNNEL_PSK) >= 33 && sizeof(ZREL_TUNNEL_PSK) <= 129 &&
                   ((sizeof(ZREL_TUNNEL_PSK) - 1U) % 2U) == 0U,
               "ZREL_TUNNEL_PSK must be an even-length hex string representing 16-64 bytes");
_Static_assert(sizeof(ZREL_TUNNEL_PSK_ID) >= 2 && sizeof(ZREL_TUNNEL_PSK_ID) <= 65,
               "ZREL_TUNNEL_PSK_ID must contain 1-64 bytes");

#if !((defined(MBEDTLS_KEY_EXCHANGE_ECDHE_PSK_ENABLED) && defined(MBEDTLS_CHACHAPOLY_C)) || \
      (defined(MBEDTLS_KEY_EXCHANGE_PSK_ENABLED) && defined(MBEDTLS_GCM_C)))
#error "No supported TLS-PSK AEAD ciphersuite enabled in mbedTLS configuration"
#endif
#endif /* ZREL_TUNNEL_TLS_PSK && !ZREL_ACTIVE_ROLE_DISABLED */

static const char *TAG = "zrel_tunnel";

#if !ZREL_ACTIVE_ROLE_DISABLED

#define TUNNEL_MAGIC_0               0x5AU /* 'Z' */
#define TUNNEL_MAGIC_1               0x52U /* 'R' */
#define TUNNEL_PROTO_VERSION         1U
#define TUNNEL_HDR_SIZE              8U
#define TUNNEL_MAX_PAYLOAD           (8U + TUNNEL_OTA_CHUNK_MAX)
#define TUNNEL_MAX_PACKET_SIZE       (TUNNEL_HDR_SIZE + TUNNEL_MAX_PAYLOAD)

#define TUNNEL_HELLO_PAYLOAD_LEN     16U
#define TUNNEL_PING_PAYLOAD_LEN      8U
#define TUNNEL_PEER_INFO_PAYLOAD_LEN 64U
#define TUNNEL_PEER_CAP_DIAG         (1U << 0)
#define TUNNEL_DIAG_RESP_PAYLOAD_LEN ZREL_DIAG_WIRE_LEN
#define TUNNEL_OTA_BEGIN_PAYLOAD_LEN 8U
#define TUNNEL_OTA_DATA_HDR_LEN      8U
#define TUNNEL_OTA_END_PAYLOAD_LEN   8U
#define TUNNEL_OTA_ABORT_PAYLOAD_LEN 4U
#define TUNNEL_OTA_ACK_PAYLOAD_LEN   12U
#define TUNNEL_OTA_DATA_FLAG_ACK_REQ 0x8000U
#define TUNNEL_OTA_ACK_TIMEOUT_MS    15000U
#define TUNNEL_FRAME_MIN_LEN         5U /* channel(1) + psdu_len(1) + min_psdu(3) */
#define TUNNEL_FRAME_MAX_LEN         (2U + TUNNEL_MAX_PSDU_LEN)

#define TUNNEL_VALID_PAN             (1U << 0)
#define TUNNEL_VALID_SHORT           (1U << 1)
#define TUNNEL_VALID_EXT             (1U << 2)
#define TUNNEL_VALID_CH              (1U << 3)

#define TUNNEL_TASK_STACK_SIZE       12288
#define TUNNEL_TASK_PRIORITY         4
#define TUNNEL_HELLO_DEBOUNCE_US     500000LL

_Static_assert(TUNNEL_DIAG_RESP_PAYLOAD_LEN <= TUNNEL_MAX_PAYLOAD,
               "ZREL_DIAG_WIRE_LEN must fit inside TUNNEL_MAX_PAYLOAD");

#if ZREL_TUNNEL_TLS_PSK
#if ZREL_ACTIVE_ROLE_SERVER
#define TUNNEL_MAX_PENDING 2
#else
#define TUNNEL_MAX_PENDING 1
#endif
#endif

typedef enum {
    TUNNEL_MSG_HELLO = 0x01,
    TUNNEL_MSG_PING = 0x02,
    TUNNEL_MSG_PONG = 0x03,
    TUNNEL_MSG_ZIGBEE_FRAME = 0x04,
    TUNNEL_MSG_PEER_INFO = 0x05,
    TUNNEL_MSG_DIAG_REQ = 0x06,
    TUNNEL_MSG_DIAG_RESP = 0x07,
    TUNNEL_MSG_OTA_BEGIN = 0x10,
    TUNNEL_MSG_OTA_DATA = 0x11,
    TUNNEL_MSG_OTA_END = 0x12,
    TUNNEL_MSG_OTA_ABORT = 0x13,
    TUNNEL_MSG_OTA_ACK = 0x14,
} tunnel_msg_type_t;

typedef enum {
    TUNNEL_OTA_STAGE_BEGIN = 1,
    TUNNEL_OTA_STAGE_DATA = 2,
    TUNNEL_OTA_STAGE_END = 3,
} tunnel_ota_stage_t;

typedef struct {
    int fd;
    char ip[INET_ADDRSTRLEN];
    uint16_t port;
#if ZREL_TUNNEL_TLS_PSK
    mbedtls_ssl_context ssl;
    bool tls_want_read;
    bool tls_want_write;
    bool tls_read_wants_write;
    bool tls_write_wants_read;
    int64_t handshake_start_us;
#endif
} tunnel_conn_t;

#if ZREL_TUNNEL_TLS_PSK
typedef struct {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_config ssl_conf;
    uint8_t psk[64];
    size_t psk_len;
    char psk_id[65];
    size_t psk_id_len;
} tunnel_tls_shared_t;
#endif

typedef struct {
    tunnel_conn_t *peer;
    int listen_fd;
    int connecting_fd;
    char connect_ip[INET_ADDRSTRLEN];
    uint16_t connect_port;
#if ZREL_TUNNEL_TLS_PSK
    tunnel_tls_shared_t tls;
    tunnel_conn_t *pending[TUNNEL_MAX_PENDING];
#endif

    uint8_t rx_buf[TUNNEL_MAX_PACKET_SIZE];
    size_t rx_have;

    uint8_t tx_buf[TUNNEL_MAX_PACKET_SIZE];
    size_t tx_len;
    size_t tx_sent;
    int64_t tx_stall_start_us;

    bool hello_pending;
    bool peer_info_pending;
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
#if ZREL_ACTIVE_ROLE_CLIENT
    uint32_t reconnect_backoff_ms;
#endif
    int64_t last_stats_us;
    bool ever_connected;
    bool empty_host_warned;
#if ZREL_ACTIVE_ROLE_CLIENT
    ota_writer_t ota_writer;
    bool ota_session_active;
    bool ota_failed_session;
    uint16_t ota_session_id;
    bool ota_ack_pending;
    uint16_t ota_ack_session_id;
    uint8_t ota_ack_stage;
    uint8_t ota_ack_status;
    uint32_t ota_ack_offset;
    int32_t ota_ack_err;
    bool ota_reboot_pending;
    bool tx_is_ota_final_ack;
    bool diag_resp_pending;
#endif
} tunnel_ctx_t;

#if ZREL_ACTIVE_ROLE_SERVER
typedef struct {
    bool pending;
    tunnel_msg_type_t type;
    uint16_t session_id;
    uint8_t target_role;
    bool ack_req;
    uint32_t offset;
    uint32_t total_size;
    uint16_t data_len;
    uint8_t data[TUNNEL_OTA_CHUNK_MAX];
} tunnel_ota_tx_req_t;

typedef struct {
    bool valid;
    uint16_t session_id;
    uint8_t stage;
    tunnel_ota_status_t status;
    uint32_t acked_offset;
    int32_t esp_err;
} tunnel_ota_rx_ack_t;
#endif

static SemaphoreHandle_t s_mutex;
static QueueHandle_t s_tx_queue;
static QueueHandle_t s_rx_queue;
static int s_wake_fd = -1;
static bool s_started;
static bool s_net_up;
static bool s_connected;
static uint32_t s_conn_gen;
static tunnel_peer_identity_t s_peer;
static tunnel_peer_identity_t s_last_peer;
static tunnel_peer_fw_info_t s_peer_fw_info;
static tunnel_stats_t s_stats = {
    .last_rtt_ms = -1,
};
static tunnel_rx_notify_cb_t s_rx_notify_cb;
static void *s_rx_notify_ctx;

#if ZREL_ACTIVE_ROLE_SERVER
static tunnel_ota_tx_req_t s_ota_tx_req;
static tunnel_ota_rx_ack_t s_ota_rx_ack;
static SemaphoreHandle_t s_ota_tx_queued_sem;
static SemaphoreHandle_t s_ota_ack_sem;
static uint16_t s_next_ota_session_id = 1;
static bool s_diag_req_pending;
static bool s_diag_resp_valid;
static zrel_diag_snapshot_t s_diag_resp;
static SemaphoreHandle_t s_diag_resp_sem;
#endif

#if ZREL_TUNNEL_TLS_PSK
static const int s_tls_ciphersuites[] = {
#if defined(MBEDTLS_KEY_EXCHANGE_ECDHE_PSK_ENABLED) && defined(MBEDTLS_CHACHAPOLY_C)
    MBEDTLS_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
#endif
#if defined(MBEDTLS_KEY_EXCHANGE_PSK_ENABLED) && defined(MBEDTLS_GCM_C)
    MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
#endif
    0,
};
#endif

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
#if ZREL_ACTIVE_ROLE_SERVER
    return "server";
#else
    return "client";
#endif
}

static uint16_t get_effective_port(void)
{
    return (uint16_t)ZREL_ACTIVE_TUNNEL_PORT;
}

#if ZREL_ACTIVE_ROLE_CLIENT
static const char *get_client_server_host(void)
{
    return ZREL_ACTIVE_SERVER_HOST;
}
#endif

static bool tunnel_server_has_ota_tx_pending(void)
{
#if ZREL_ACTIVE_ROLE_SERVER
    if (!s_mutex) {
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool pending = s_ota_tx_req.pending;
    xSemaphoreGive(s_mutex);
    return pending;
#else
    return false;
#endif
}

static bool tunnel_server_has_diag_req_pending(void)
{
#if ZREL_ACTIVE_ROLE_SERVER
    if (!s_mutex) {
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool pending = s_diag_req_pending;
    xSemaphoreGive(s_mutex);
    return pending;
#else
    return false;
#endif
}

static int64_t get_effective_timeout_us(void)
{
    int64_t keepalive_us = (int64_t)ZREL_TUNNEL_KEEPALIVE_MS * 1000LL;
    int64_t timeout_us = (int64_t)ZREL_TUNNEL_TIMEOUT_MS * 1000LL;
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
    int timeout_sec = (int)(get_effective_timeout_us() / 1000000LL);
    int keepidle = (timeout_sec > 10) ? timeout_sec : 10;
    int keepintvl = (timeout_sec / 5 > 2) ? (timeout_sec / 5) : 2;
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

#if ZREL_TUNNEL_TLS_PSK
static int decode_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool decode_hex_psk(const char *hex, uint8_t *out, size_t max_out, size_t *out_len)
{
    size_t len = hex ? strlen(hex) : 0U;
    if (len < 32U || len > max_out * 2U || (len % 2U) != 0U) {
        return false;
    }
    uint8_t nonzero = 0U;
    for (size_t i = 0; i < len / 2U; i++) {
        int hi = decode_hex_nibble(hex[i * 2U]);
        int lo = decode_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
        nonzero |= out[i];
    }
    if (nonzero == 0U) {
        return false;
    }
    *out_len = len / 2U;
    return true;
}

#if ZREL_ACTIVE_ROLE_SERVER
static bool ct_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    uint8_t diff = (uint8_t)(a_len != b_len);
    size_t max_len = (a_len < b_len) ? b_len : a_len;
    for (size_t i = 0; i < max_len; i++) {
        uint8_t av = (i < a_len) ? a[i] : 0U;
        uint8_t bv = (i < b_len) ? b[i] : 0U;
        diff |= (uint8_t)(av ^ bv);
    }
    return diff == 0U;
}

static int tls_server_psk_cb(void *p_psk, mbedtls_ssl_context *ssl,
                             const unsigned char *psk_identity, size_t identity_len)
{
    const tunnel_tls_shared_t *tls = (const tunnel_tls_shared_t *)p_psk;
    if (!tls || !psk_identity ||
        !ct_equal(psk_identity, identity_len,
                  (const uint8_t *)tls->psk_id, tls->psk_id_len)) {
        return -1;
    }
    return mbedtls_ssl_set_hs_psk(ssl, tls->psk, tls->psk_len);
}
#endif /* ZREL_ACTIVE_ROLE_SERVER */

static int tls_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    int fd = *(const int *)ctx;
    ssize_t n = send(fd, buf, len, 0);
    if (n >= 0) {
        return (int)n;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (errno == EPIPE || errno == ECONNRESET) {
        return MBEDTLS_ERR_NET_CONN_RESET;
    }
    return MBEDTLS_ERR_NET_SEND_FAILED;
}

static int tls_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    int fd = *(const int *)ctx;
    ssize_t n = recv(fd, buf, len, 0);
    if (n > 0) {
        return (int)n;
    }
    if (n == 0) {
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (errno == ECONNRESET || errno == EPIPE) {
        return MBEDTLS_ERR_NET_CONN_RESET;
    }
    return MBEDTLS_ERR_NET_RECV_FAILED;
}

static void log_tls_err(const char *prefix, const char *ip, uint16_t port, int err)
{
    char err_buf[96];
    mbedtls_strerror(err, err_buf, sizeof(err_buf));
    ESP_LOGW(TAG, "%s (%s:%u): %s (-0x%04x)",
             prefix, ip ? ip : "peer", port, err_buf, (unsigned)(-err));
}

static esp_err_t init_tls_shared(tunnel_tls_shared_t *tls)
{
    memset(tls, 0, sizeof(*tls));
    mbedtls_entropy_init(&tls->entropy);
    mbedtls_ctr_drbg_init(&tls->ctr_drbg);
    mbedtls_ssl_config_init(&tls->ssl_conf);

    if (!decode_hex_psk(ZREL_TUNNEL_PSK, tls->psk, sizeof(tls->psk), &tls->psk_len)) {
        ESP_LOGE(TAG, "Invalid ZREL_TUNNEL_PSK in wifi_secrets.h (expected non-zero hex key)");
        return ESP_ERR_INVALID_ARG;
    }
    tls->psk_id_len = strlen(ZREL_TUNNEL_PSK_ID);
    memcpy(tls->psk_id, ZREL_TUNNEL_PSK_ID, tls->psk_id_len + 1U);

    static const unsigned char pers[] = "zrel_tunnel";
    int rc = mbedtls_ctr_drbg_seed(&tls->ctr_drbg, mbedtls_entropy_func, &tls->entropy,
                                   pers, sizeof(pers) - 1U);
    if (rc != 0) {
        log_tls_err("mbedtls_ctr_drbg_seed failed", "local", 0, rc);
        return ESP_FAIL;
    }

#if ZREL_ACTIVE_ROLE_SERVER
    const int endpoint = MBEDTLS_SSL_IS_SERVER;
#else
    const int endpoint = MBEDTLS_SSL_IS_CLIENT;
#endif
    rc = mbedtls_ssl_config_defaults(&tls->ssl_conf, endpoint,
                                     MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        log_tls_err("mbedtls_ssl_config_defaults failed", "local", 0, rc);
        return ESP_FAIL;
    }

    mbedtls_ssl_conf_min_tls_version(&tls->ssl_conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&tls->ssl_conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_rng(&tls->ssl_conf, mbedtls_ctr_drbg_random, &tls->ctr_drbg);
    mbedtls_ssl_conf_ciphersuites(&tls->ssl_conf, s_tls_ciphersuites);

#if defined(MBEDTLS_SSL_RENEGOTIATION)
    mbedtls_ssl_conf_renegotiation(&tls->ssl_conf, MBEDTLS_SSL_RENEGOTIATION_DISABLED);
#endif
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C) && ZREL_ACTIVE_ROLE_CLIENT
    mbedtls_ssl_conf_session_tickets(&tls->ssl_conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
#endif

#if ZREL_ACTIVE_ROLE_SERVER
    mbedtls_ssl_conf_psk_cb(&tls->ssl_conf, tls_server_psk_cb, tls);
#else
    rc = mbedtls_ssl_conf_psk(&tls->ssl_conf, tls->psk, tls->psk_len,
                              (const unsigned char *)tls->psk_id, tls->psk_id_len);
    if (rc != 0) {
        log_tls_err("mbedtls_ssl_conf_psk failed", "local", 0, rc);
        return ESP_FAIL;
    }
#endif

    ESP_LOGI(TAG, "TLS-PSK initialized (id='%s', key=%u bytes)",
             tls->psk_id, (unsigned)tls->psk_len);
    return ESP_OK;
}
#endif /* ZREL_TUNNEL_TLS_PSK */

static void conn_destroy(tunnel_conn_t *conn, bool send_close_notify)
{
    if (!conn) {
        return;
    }
#if ZREL_TUNNEL_TLS_PSK
    if (send_close_notify && conn->fd >= 0) {
        (void)mbedtls_ssl_close_notify(&conn->ssl);
    }
    mbedtls_ssl_free(&conn->ssl);
#else
    (void)send_close_notify;
#endif
    if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
    free(conn);
}

static tunnel_conn_t *conn_create(tunnel_ctx_t *ctx, int fd, const char *ip_str, uint16_t port,
                                  int64_t now_us)
{
    configure_connected_socket(fd);

    tunnel_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) {
        ESP_LOGE(TAG, "Out of memory allocating tunnel connection");
        close(fd);
        return NULL;
    }

    conn->fd = fd;
    snprintf(conn->ip, sizeof(conn->ip), "%s", ip_str ? ip_str : "?");
    conn->port = port;

#if ZREL_TUNNEL_TLS_PSK
    mbedtls_ssl_init(&conn->ssl);
    int rc = mbedtls_ssl_setup(&conn->ssl, &ctx->tls.ssl_conf);
    if (rc != 0) {
        log_tls_err("mbedtls_ssl_setup failed", conn->ip, conn->port, rc);
        conn_destroy(conn, false);
        return NULL;
    }
    mbedtls_ssl_set_bio(&conn->ssl, &conn->fd, tls_bio_send, tls_bio_recv, NULL);
    conn->tls_want_read = true;
    conn->tls_want_write = false;
    conn->tls_read_wants_write = false;
    conn->tls_write_wants_read = false;
    conn->handshake_start_us = now_us;
#else
    (void)ctx;
    (void)now_us;
#endif

    return conn;
}

/* Returns >0 bytes read, 0 on clean EOF, -2 on would-block, -1 on fatal error. */
static int conn_read(tunnel_conn_t *conn, uint8_t *buf, size_t len)
{
#if ZREL_TUNNEL_TLS_PSK
    int rc = mbedtls_ssl_read(&conn->ssl, buf, len);
    if (rc > 0) {
        conn->tls_read_wants_write = false;
        return rc;
    }
    if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        conn->tls_read_wants_write = false;
        return 0;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        conn->tls_want_read = true;
        conn->tls_read_wants_write = false;
        return -2;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        conn->tls_read_wants_write = true;
        return -2;
    }
    if (rc == MBEDTLS_ERR_SSL_CONN_EOF) {
        conn->tls_read_wants_write = false;
        return 0;
    }
    conn->tls_read_wants_write = false;
    log_tls_err("TLS read error", conn->ip, conn->port, rc);
    return -1;
#else
    ssize_t n = recv(conn->fd, buf, len, 0);
    if (n > 0) {
        return (int)n;
    }
    if (n == 0) {
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return -2;
    }
    ESP_LOGW(TAG, "recv failed (%s:%u, errno=%d)", conn->ip, conn->port, errno);
    return -1;
#endif
}

/* Returns >0 bytes written, 0 on clean close, -2 on would-block, -1 on fatal error. */
static int conn_write(tunnel_conn_t *conn, const uint8_t *buf, size_t len)
{
#if ZREL_TUNNEL_TLS_PSK
    int rc = mbedtls_ssl_write(&conn->ssl, buf, len);
    if (rc > 0) {
        conn->tls_want_write = false;
        conn->tls_write_wants_read = false;
        return rc;
    }
    if (rc == 0) {
        conn->tls_want_write = true;
        conn->tls_write_wants_read = false;
        return -2;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        conn->tls_want_read = true;
        conn->tls_want_write = false;
        conn->tls_write_wants_read = true;
        return -2;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        conn->tls_want_write = true;
        conn->tls_write_wants_read = false;
        return -2;
    }
    conn->tls_want_write = false;
    conn->tls_write_wants_read = false;
    log_tls_err("TLS write error", conn->ip, conn->port, rc);
    return -1;
#else
    ssize_t n = send(conn->fd, buf, len, 0);
    if (n > 0) {
        return (int)n;
    }
    if (n == 0) {
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return -2;
    }
    ESP_LOGW(TAG, "send failed (%s:%u, errno=%d)", conn->ip, conn->port, errno);
    return -1;
#endif
}

static bool conn_wants_write(const tunnel_conn_t *conn)
{
#if ZREL_TUNNEL_TLS_PSK
    return conn && (conn->tls_want_write || conn->tls_read_wants_write);
#else
    (void)conn;
    return false;
#endif
}

static bool conn_read_wants_write(const tunnel_conn_t *conn)
{
#if ZREL_TUNNEL_TLS_PSK
    return conn && conn->tls_read_wants_write;
#else
    (void)conn;
    return false;
#endif
}

static bool conn_write_wants_read(const tunnel_conn_t *conn)
{
#if ZREL_TUNNEL_TLS_PSK
    return conn && conn->tls_write_wants_read;
#else
    (void)conn;
    return false;
#endif
}

static const char *conn_cipher_str(const tunnel_conn_t *conn)
{
#if ZREL_TUNNEL_TLS_PSK
    const char *cs = conn ? mbedtls_ssl_get_ciphersuite(&conn->ssl) : NULL;
    return cs ? cs : "tls";
#else
    (void)conn;
    return "plain-tcp";
#endif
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

#if ZREL_ACTIVE_ROLE_CLIENT
static void reset_client_backoff(tunnel_ctx_t *ctx)
{
    ctx->reconnect_backoff_ms = 0;
}

static uint32_t schedule_client_reconnect(tunnel_ctx_t *ctx, int64_t now_us)
{
    uint32_t base_ms = (uint32_t)ZREL_CLIENT_RECONNECT_MS;
    uint32_t max_ms = ((uint32_t)ZREL_CLIENT_RECONNECT_MAX_MS > base_ms)
                          ? (uint32_t)ZREL_CLIENT_RECONNECT_MAX_MS
                          : base_ms;
    uint32_t cur_ms = (ctx->reconnect_backoff_ms >= base_ms) ? ctx->reconnect_backoff_ms : base_ms;
    if (cur_ms > max_ms) {
        cur_ms = max_ms;
    }

    /* Apply +/-20% uniform jitter so reconnects do not lockstep on outage recovery. */
    uint32_t spread = cur_ms / 5U;
    uint32_t delay_ms = (cur_ms - spread) + (esp_random() % (2U * spread + 1U));
    ctx->next_connect_us = now_us + (int64_t)delay_ms * 1000LL;
    ctx->reconnect_backoff_ms = (cur_ms >= max_ms / 2U) ? max_ms : (cur_ms * 2U);
    return delay_ms;
}
#endif /* ZREL_ACTIVE_ROLE_CLIENT */

static void disconnect_peer(tunnel_ctx_t *ctx, const char *reason, bool graceful)
{
    uint32_t tx_dropped = 0;
    uint32_t rx_dropped = 0;
    tunnel_conn_t *old_peer = ctx->peer;
    char peer_ip[INET_ADDRSTRLEN] = "peer";
    uint16_t peer_port = 0;

    if (old_peer) {
        snprintf(peer_ip, sizeof(peer_ip), "%s", old_peer->ip[0] ? old_peer->ip : "peer");
        peer_port = old_peer->port;
        ctx->peer = NULL;
        conn_destroy(old_peer, graceful);
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_connected = false;
    memset(&s_peer, 0, sizeof(s_peer));
    s_last_peer.online = false;
    memset(&s_peer_fw_info, 0, sizeof(s_peer_fw_info));
    s_stats.last_rtt_ms = -1;
    if (old_peer && reason) {
        snprintf(s_stats.last_disconnect_reason, sizeof(s_stats.last_disconnect_reason), "%s", reason);
    }
    drain_queues_locked(&tx_dropped, &rx_dropped);
    uint32_t total_tx_drop = s_stats.dropped_tx_frames;
    uint32_t total_rx_drop = s_stats.dropped_rx_frames;
#if ZREL_ACTIVE_ROLE_SERVER
    s_ota_tx_req.pending = false;
    s_ota_rx_ack.valid = false;
    s_diag_req_pending = false;
    s_diag_resp_valid = false;
#endif
    xSemaphoreGive(s_mutex);

#if ZREL_ACTIVE_ROLE_SERVER
    if (s_ota_tx_queued_sem) {
        (void)xSemaphoreGive(s_ota_tx_queued_sem);
    }
    if (s_ota_ack_sem) {
        (void)xSemaphoreGive(s_ota_ack_sem);
    }
    if (s_diag_resp_sem) {
        (void)xSemaphoreGive(s_diag_resp_sem);
    }
#endif

#if ZREL_ACTIVE_ROLE_CLIENT
    if (ctx->ota_session_active) {
        ota_writer_abort(&ctx->ota_writer);
        ctx->ota_session_active = false;
        ota_release_lock();
    }
    ctx->ota_failed_session = false;
    ctx->ota_ack_pending = false;
    ctx->tx_is_ota_final_ack = false;
    ctx->diag_resp_pending = false;
    if (ctx->ota_reboot_pending) {
        ctx->ota_reboot_pending = false;
        (void)ota_schedule_reboot_ms(800);
    }
#endif

    ctx->rx_have = 0;
    ctx->tx_len = 0;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->hello_pending = false;
    ctx->peer_info_pending = false;
    ctx->pong_pending = false;

    if (old_peer) {
        diag_record_error("tunnel disc: %s", reason ? reason : "?");
        ESP_LOGW(TAG,
                 "Disconnected from %s:%u (%s); discarded %" PRIu32 " TX, %" PRIu32 " RX queued frames "
                 "(total drops: tx=%" PRIu32 ", rx=%" PRIu32 ")",
                 peer_ip,
                 peer_port,
                 reason,
                 tx_dropped,
                 rx_dropped,
                 total_tx_drop,
                 total_rx_drop);
    }
#if ZREL_ACTIVE_ROLE_CLIENT
    (void)schedule_client_reconnect(ctx, esp_timer_get_time());
#endif
}

static void on_peer_connected(tunnel_ctx_t *ctx, tunnel_conn_t *conn)
{
    uint32_t tx_dropped = 0;
    uint32_t rx_dropped = 0;
    int64_t now_us = esp_timer_get_time();

    ctx->peer = conn;
#if ZREL_TUNNEL_TLS_PSK
    conn->tls_want_read = true;
    conn->tls_want_write = false;
    conn->tls_read_wants_write = false;
    conn->tls_write_wants_read = false;
#endif
#if ZREL_ACTIVE_ROLE_CLIENT
    reset_client_backoff(ctx);
#endif
    ctx->rx_have = 0;
    ctx->tx_len = 0;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->hello_pending = true;
    ctx->peer_info_pending = true;
    ctx->pong_pending = false;
    ctx->last_rx_us = now_us;
    ctx->last_ping_tx_us = now_us;
    ctx->last_hello_tx_us = 0;
#if ZREL_ACTIVE_ROLE_CLIENT
    if (ctx->ota_session_active) {
        ota_writer_abort(&ctx->ota_writer);
        ctx->ota_session_active = false;
        ota_release_lock();
    }
    ctx->ota_failed_session = false;
    ctx->ota_ack_pending = false;
    ctx->ota_reboot_pending = false;
    ctx->tx_is_ota_final_ack = false;
    ctx->diag_resp_pending = false;
#endif

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    drain_queues_locked(&tx_dropped, &rx_dropped);
    s_connected = true;
    s_conn_gen++;
    memset(&s_peer, 0, sizeof(s_peer));
    s_peer.online = true;
    s_last_peer.online = true;
    memset(&s_peer_fw_info, 0, sizeof(s_peer_fw_info));
    s_stats.last_rtt_ms = -1;
#if ZREL_ACTIVE_ROLE_SERVER
    s_ota_tx_req.pending = false;
    s_ota_rx_ack.valid = false;
    s_diag_req_pending = false;
    s_diag_resp_valid = false;
#endif
    if (ctx->ever_connected) {
        s_stats.reconnects++;
    } else {
        ctx->ever_connected = true;
    }
    uint32_t reconnects = s_stats.reconnects;
    xSemaphoreGive(s_mutex);

    ESP_LOGI(TAG, "Peer connected (%s, %s): %s:%u (reconnects=%" PRIu32 ")",
             role_str(), conn_cipher_str(conn), conn->ip, conn->port, reconnects);
}

#if ZREL_TUNNEL_TLS_PSK
static void record_tls_rejected(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_stats.tls_rejected++;
    xSemaphoreGive(s_mutex);
}

static void reject_pending_slot(tunnel_ctx_t *ctx, int slot, int64_t now_us, const char *reason, int tls_err)
{
    tunnel_conn_t *conn = ctx->pending[slot];
    if (!conn) {
        return;
    }
    ctx->pending[slot] = NULL;

#if ZREL_ACTIVE_ROLE_CLIENT
    uint32_t retry_ms = schedule_client_reconnect(ctx, now_us);
#else
    (void)now_us;
#endif

    if (tls_err != 0) {
        char err_buf[96];
        mbedtls_strerror(tls_err, err_buf, sizeof(err_buf));
#if ZREL_ACTIVE_ROLE_SERVER
        ESP_LOGW(TAG, "Rejected unauthenticated peer %s:%u (%s: %s / -0x%04x)",
                 conn->ip, conn->port, reason, err_buf, (unsigned)(-tls_err));
#else
        ESP_LOGW(TAG, "TLS handshake failed with %s:%u (%s: %s / -0x%04x); retrying in %" PRIu32 " ms",
                 conn->ip, conn->port, reason, err_buf, (unsigned)(-tls_err), retry_ms);
#endif
    } else {
#if ZREL_ACTIVE_ROLE_SERVER
        ESP_LOGW(TAG, "Rejected unauthenticated peer %s:%u (%s)",
                 conn->ip, conn->port, reason);
#else
        ESP_LOGW(TAG, "TLS handshake failed with %s:%u (%s); retrying in %" PRIu32 " ms",
                 conn->ip, conn->port, reason, retry_ms);
#endif
    }

    conn_destroy(conn, false);
    record_tls_rejected();
}

static void destroy_all_pending(tunnel_ctx_t *ctx)
{
    for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
        if (ctx->pending[i]) {
            conn_destroy(ctx->pending[i], false);
            ctx->pending[i] = NULL;
        }
    }
}

#if ZREL_ACTIVE_ROLE_CLIENT
static bool has_pending_handshakes(const tunnel_ctx_t *ctx)
{
    for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
        if (ctx->pending[i] != NULL) {
            return true;
        }
    }
    return false;
}
#endif

static void step_pending_slot(tunnel_ctx_t *ctx, int slot, int64_t now_us)
{
    tunnel_conn_t *conn = ctx->pending[slot];
    if (!conn) {
        return;
    }

    int rc = mbedtls_ssl_handshake(&conn->ssl);
    if (rc == 0) {
        ctx->pending[slot] = NULL;
#if ZREL_ACTIVE_ROLE_SERVER
        if (ctx->peer) {
            disconnect_peer(ctx, "replaced by authenticated peer", true);
        }
#endif
        on_peer_connected(ctx, conn);
        return;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        conn->tls_want_read = true;
        conn->tls_want_write = false;
        return;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        conn->tls_want_read = false;
        conn->tls_want_write = true;
        return;
    }

    reject_pending_slot(ctx, slot, now_us, "handshake failed", rc);
}

static void check_pending_timeouts(tunnel_ctx_t *ctx, int64_t now_us)
{
    const int64_t hs_timeout_us = (int64_t)ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS * 1000LL;
    for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
        tunnel_conn_t *conn = ctx->pending[i];
        if (conn && (now_us - conn->handshake_start_us) >= hs_timeout_us) {
            reject_pending_slot(ctx, i, now_us, "handshake timeout", 0);
        }
    }
}
#endif /* ZREL_TUNNEL_TLS_PSK */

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

static void prepare_peer_info_packet(tunnel_ctx_t *ctx)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_app_desc_t *app_desc = esp_app_get_description();
    char sha_hex[17] = {0};
    (void)esp_app_get_elf_sha256(sha_hex, sizeof(sha_hex));

    uint8_t *p = ctx->tx_buf;
    build_packet_header(p, TUNNEL_MSG_PEER_INFO, TUNNEL_PEER_INFO_PAYLOAD_LEN);
    uint8_t *body = &p[TUNNEL_HDR_SIZE];
    memset(body, 0, TUNNEL_PEER_INFO_PAYLOAD_LEN);
    body[0] = (uint8_t)ota_get_running_role();
    body[1] = (esp_ota_get_next_update_partition(NULL) != NULL) ? 1U : 0U;
    body[2] = TUNNEL_PEER_CAP_DIAG;
    if (running && running->label[0] != '\0') {
        size_t n = strnlen(running->label, 16);
        memcpy(&body[4], running->label, n);
    }
    if (app_desc && app_desc->version[0] != '\0') {
        size_t n = strnlen(app_desc->version, 32);
        memcpy(&body[20], app_desc->version, n);
    }
    if (sha_hex[0] != '\0') {
        size_t n = strnlen(sha_hex, 12);
        memcpy(&body[52], sha_hex, n);
    }

    ctx->tx_len = TUNNEL_HDR_SIZE + TUNNEL_PEER_INFO_PAYLOAD_LEN;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->peer_info_pending = false;
}

#if ZREL_ACTIVE_ROLE_CLIENT
static tunnel_ota_status_t map_ota_err_to_status(esp_err_t err)
{
    switch (err) {
    case ESP_OK:
        return TUNNEL_OTA_OK;
    case ESP_ERR_INVALID_STATE:
        return TUNNEL_OTA_ERR_ROLE_MISMATCH;
    case ESP_ERR_INVALID_SIZE:
        return TUNNEL_OTA_ERR_TOO_LARGE;
    case ESP_ERR_OTA_VALIDATE_FAILED:
        return TUNNEL_OTA_ERR_INVALID_IMAGE;
    default:
        return TUNNEL_OTA_ERR_FLASH;
    }
}

static void queue_client_ota_ack(tunnel_ctx_t *ctx, uint16_t session_id, uint8_t stage,
                                 tunnel_ota_status_t status, uint32_t acked_offset, esp_err_t err)
{
    ctx->ota_ack_pending = true;
    ctx->ota_ack_session_id = session_id;
    ctx->ota_ack_stage = stage;
    ctx->ota_ack_status = (uint8_t)status;
    ctx->ota_ack_offset = acked_offset;
    ctx->ota_ack_err = (int32_t)err;
}

static void prepare_ota_ack_packet(tunnel_ctx_t *ctx)
{
    uint8_t *p = ctx->tx_buf;
    build_packet_header(p, TUNNEL_MSG_OTA_ACK, TUNNEL_OTA_ACK_PAYLOAD_LEN);
    write_le16(&p[TUNNEL_HDR_SIZE + 0], ctx->ota_ack_session_id);
    p[TUNNEL_HDR_SIZE + 2] = ctx->ota_ack_stage;
    p[TUNNEL_HDR_SIZE + 3] = ctx->ota_ack_status;
    write_le32(&p[TUNNEL_HDR_SIZE + 4], ctx->ota_ack_offset);
    write_le32(&p[TUNNEL_HDR_SIZE + 8], (uint32_t)ctx->ota_ack_err);

    ctx->tx_len = TUNNEL_HDR_SIZE + TUNNEL_OTA_ACK_PAYLOAD_LEN;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->ota_ack_pending = false;
    ctx->tx_is_ota_final_ack =
        ctx->ota_reboot_pending &&
        (ctx->ota_ack_stage == TUNNEL_OTA_STAGE_END) &&
        (ctx->ota_ack_status == TUNNEL_OTA_OK);
}
#endif

#if ZREL_ACTIVE_ROLE_CLIENT
static void prepare_diag_resp_packet(tunnel_ctx_t *ctx)
{
    zrel_diag_snapshot_t snap;
    diag_collect_local(&snap);

    uint8_t *p = ctx->tx_buf;
    build_packet_header(p, TUNNEL_MSG_DIAG_RESP, (uint16_t)TUNNEL_DIAG_RESP_PAYLOAD_LEN);
    size_t n = diag_serialize(&snap, &p[TUNNEL_HDR_SIZE], TUNNEL_DIAG_RESP_PAYLOAD_LEN);
    if (n != TUNNEL_DIAG_RESP_PAYLOAD_LEN) {
        ctx->diag_resp_pending = false;
        return;
    }

    ctx->tx_len = TUNNEL_HDR_SIZE + TUNNEL_DIAG_RESP_PAYLOAD_LEN;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    ctx->diag_resp_pending = false;
}
#endif

#if ZREL_ACTIVE_ROLE_SERVER
static bool try_prepare_server_diag_req_packet(tunnel_ctx_t *ctx)
{
    bool send_req = false;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_diag_req_pending) {
        s_diag_req_pending = false;
        send_req = true;
    }
    xSemaphoreGive(s_mutex);

    if (!send_req) {
        return false;
    }

    build_packet_header(ctx->tx_buf, TUNNEL_MSG_DIAG_REQ, 0U);
    ctx->tx_len = TUNNEL_HDR_SIZE;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    return true;
}

static bool try_prepare_server_ota_packet(tunnel_ctx_t *ctx)
{
    bool has_req = false;
    tunnel_msg_type_t req_type = TUNNEL_MSG_OTA_ABORT;
    uint16_t session_id = 0;
    uint8_t target_role = 0;
    bool ack_req = false;
    uint32_t offset = 0;
    uint32_t total_size = 0;
    uint16_t data_len = 0;

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_ota_tx_req.pending) {
        has_req = true;
        req_type = s_ota_tx_req.type;
        session_id = s_ota_tx_req.session_id;
        target_role = s_ota_tx_req.target_role;
        ack_req = s_ota_tx_req.ack_req;
        offset = s_ota_tx_req.offset;
        total_size = s_ota_tx_req.total_size;
        data_len = s_ota_tx_req.data_len;
        if (req_type == TUNNEL_MSG_OTA_DATA && data_len > 0 && data_len <= TUNNEL_OTA_CHUNK_MAX) {
            memcpy(&ctx->tx_buf[TUNNEL_HDR_SIZE + TUNNEL_OTA_DATA_HDR_LEN],
                   s_ota_tx_req.data, data_len);
        }
        s_ota_tx_req.pending = false;
    }
    xSemaphoreGive(s_mutex);

    if (!has_req) {
        return false;
    }

    uint8_t *p = ctx->tx_buf;
    uint16_t payload_len = 0;
    switch (req_type) {
    case TUNNEL_MSG_OTA_BEGIN:
        payload_len = TUNNEL_OTA_BEGIN_PAYLOAD_LEN;
        build_packet_header(p, TUNNEL_MSG_OTA_BEGIN, payload_len);
        write_le16(&p[TUNNEL_HDR_SIZE + 0], session_id);
        p[TUNNEL_HDR_SIZE + 2] = target_role;
        p[TUNNEL_HDR_SIZE + 3] = 0U;
        write_le32(&p[TUNNEL_HDR_SIZE + 4], total_size);
        break;

    case TUNNEL_MSG_OTA_DATA: {
        uint16_t len_and_flags = (uint16_t)(data_len & 0x7FFFU);
        if (ack_req) {
            len_and_flags |= TUNNEL_OTA_DATA_FLAG_ACK_REQ;
        }
        payload_len = (uint16_t)(TUNNEL_OTA_DATA_HDR_LEN + data_len);
        build_packet_header(p, TUNNEL_MSG_OTA_DATA, payload_len);
        write_le16(&p[TUNNEL_HDR_SIZE + 0], session_id);
        write_le16(&p[TUNNEL_HDR_SIZE + 2], len_and_flags);
        write_le32(&p[TUNNEL_HDR_SIZE + 4], offset);
        break;
    }

    case TUNNEL_MSG_OTA_END:
        payload_len = TUNNEL_OTA_END_PAYLOAD_LEN;
        build_packet_header(p, TUNNEL_MSG_OTA_END, payload_len);
        write_le16(&p[TUNNEL_HDR_SIZE + 0], session_id);
        write_le16(&p[TUNNEL_HDR_SIZE + 2], 0U);
        write_le32(&p[TUNNEL_HDR_SIZE + 4], total_size);
        break;

    case TUNNEL_MSG_OTA_ABORT:
    default:
        payload_len = TUNNEL_OTA_ABORT_PAYLOAD_LEN;
        build_packet_header(p, TUNNEL_MSG_OTA_ABORT, payload_len);
        write_le16(&p[TUNNEL_HDR_SIZE + 0], session_id);
        write_le16(&p[TUNNEL_HDR_SIZE + 2], 0U);
        break;
    }

    ctx->tx_len = TUNNEL_HDR_SIZE + payload_len;
    ctx->tx_sent = 0;
    ctx->tx_stall_start_us = 0;
    if (s_ota_tx_queued_sem) {
        (void)xSemaphoreGive(s_ota_tx_queued_sem);
    }
    return true;
}
#endif

static void load_next_tx_packet(tunnel_ctx_t *ctx, int64_t now_us)
{
    if (ctx->tx_len > ctx->tx_sent) {
        return;
    }

    if (ctx->hello_pending) {
        prepare_hello_packet(ctx);
        return;
    }

    if (ctx->peer_info_pending) {
        prepare_peer_info_packet(ctx);
        return;
    }

#if ZREL_ACTIVE_ROLE_CLIENT
    if (ctx->ota_ack_pending) {
        prepare_ota_ack_packet(ctx);
        return;
    }
#endif

    if (ctx->pong_pending) {
        ctx->pong_pending = false;
        prepare_ping_or_pong_packet(ctx, TUNNEL_MSG_PONG, ctx->pong_seq, ctx->pong_ts_ms);
        return;
    }

    int64_t keepalive_us = (int64_t)ZREL_TUNNEL_KEEPALIVE_MS * 1000LL;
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

#if ZREL_ACTIVE_ROLE_SERVER
    if (try_prepare_server_diag_req_packet(ctx)) {
        return;
    }
    if (try_prepare_server_ota_packet(ctx)) {
        return;
    }
#endif

#if ZREL_ACTIVE_ROLE_CLIENT
    if (ctx->diag_resp_pending) {
        prepare_diag_resp_packet(ctx);
        return;
    }
#endif

    tunnel_zigbee_frame_t frame;
    if (s_tx_queue && xQueueReceive(s_tx_queue, &frame, 0) == pdTRUE) {
        prepare_zigbee_frame_packet(ctx, &frame);
    }
}

static bool flush_tx(tunnel_ctx_t *ctx, int64_t now_us)
{
    while (ctx->peer != NULL) {
        load_next_tx_packet(ctx, now_us);
        if (ctx->tx_sent >= ctx->tx_len) {
            ctx->tx_len = 0;
            ctx->tx_sent = 0;
            ctx->tx_stall_start_us = 0;
#if ZREL_TUNNEL_TLS_PSK
            ctx->peer->tls_want_write = false;
            ctx->peer->tls_write_wants_read = false;
#endif
            return true;
        }

        int n = conn_write(ctx->peer, ctx->tx_buf + ctx->tx_sent, ctx->tx_len - ctx->tx_sent);
        if (n > 0) {
            ctx->tx_sent += (size_t)n;
            ctx->tx_stall_start_us = 0;
            if (ctx->tx_sent >= ctx->tx_len) {
                ctx->tx_len = 0;
                ctx->tx_sent = 0;
#if ZREL_ACTIVE_ROLE_CLIENT
                if (ctx->tx_is_ota_final_ack) {
                    ctx->tx_is_ota_final_ack = false;
                    ctx->ota_reboot_pending = false;
                    ESP_LOGI(TAG, "Final OTA_ACK flushed; scheduling reboot in 800 ms");
                    (void)ota_schedule_reboot_ms(800);
                }
#endif
                continue;
            }
        } else if (n == -2) {
            if (ctx->tx_stall_start_us == 0) {
                ctx->tx_stall_start_us = now_us;
            }
            return true;
        } else {
            disconnect_peer(ctx, n == 0 ? "peer closed during send" : "send error", false);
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
        bool qfull = false;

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
                qfull = true;
            }
        } else {
            s_stats.dropped_rx_frames++;
        }
        xSemaphoreGive(s_mutex);

        if (qfull) {
            diag_record_error("tunnel rx q full");
        }
        if (queued && cb) {
            cb(cb_ctx);
        }
        return true;
    }

    case TUNNEL_MSG_PEER_INFO: {
        if (payload_len != TUNNEL_PEER_INFO_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid PEER_INFO length: %u", payload_len);
            return false;
        }
        tunnel_peer_fw_info_t info;
        memset(&info, 0, sizeof(info));
        info.received = true;
        info.role = payload[0];
        info.ota_capable = payload[1] != 0;
        info.diag_capable = (payload[2] & TUNNEL_PEER_CAP_DIAG) != 0U;
        memcpy(info.partition, &payload[4], 16);
        info.partition[16] = '\0';
        memcpy(info.version, &payload[20], 32);
        info.version[32] = '\0';
        memcpy(info.elf_sha256, &payload[52], 12);
        info.elf_sha256[12] = '\0';

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_peer_fw_info = info;
        xSemaphoreGive(s_mutex);

        ESP_LOGI(TAG, "Peer FW: role=%s ota=%s part=%s ver=%s sha=%s",
                 ota_role_to_str((zrel_app_role_t)info.role),
                 info.ota_capable ? "yes" : "no",
                 info.partition[0] ? info.partition : "?",
                 info.version[0] ? info.version : "?",
                 info.elf_sha256[0] ? info.elf_sha256 : "?");
        return true;
    }

#if ZREL_ACTIVE_ROLE_CLIENT
    case TUNNEL_MSG_DIAG_REQ: {
        if (payload_len != 0U) {
            ESP_LOGE(TAG, "Invalid DIAG_REQ length: %u", payload_len);
            return false;
        }
        ctx->diag_resp_pending = true;
        return true;
    }

    case TUNNEL_MSG_OTA_BEGIN: {
        if (payload_len != TUNNEL_OTA_BEGIN_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid OTA_BEGIN length: %u", payload_len);
            return false;
        }
        uint16_t session_id = read_le16(&payload[0]);
        uint8_t target_role = payload[2];
        uint32_t total_size = read_le32(&payload[4]);

        if (ctx->ota_session_active) {
            ota_writer_abort(&ctx->ota_writer);
            ctx->ota_session_active = false;
            ota_release_lock();
        }
        ctx->ota_failed_session = false;
        ctx->ota_session_id = session_id;

        if (target_role != (uint8_t)ota_get_running_role()) {
            ESP_LOGW(TAG, "Rejected OTA_BEGIN (session=%u): target_role=%u != running=%u",
                     session_id, target_role, (unsigned)ota_get_running_role());
            ctx->ota_failed_session = true;
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_BEGIN,
                                 TUNNEL_OTA_ERR_ROLE_MISMATCH, 0, ESP_ERR_INVALID_STATE);
            return true;
        }
        if (!ota_try_acquire_lock("tunnel_ota")) {
            ctx->ota_failed_session = true;
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_BEGIN,
                                 TUNNEL_OTA_ERR_BUSY, 0, ESP_ERR_INVALID_STATE);
            return true;
        }

        char err_msg[96] = {0};
        esp_err_t err = ota_writer_begin(&ctx->ota_writer, total_size, ota_get_running_role(),
                                         err_msg, sizeof(err_msg));
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "OTA_BEGIN failed: %s", err_msg);
            ota_release_lock();
            ctx->ota_failed_session = true;
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_BEGIN,
                                 map_ota_err_to_status(err), 0, err);
            return true;
        }

        ctx->ota_session_active = true;
        queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_BEGIN, TUNNEL_OTA_OK, 0, ESP_OK);
        return true;
    }

    case TUNNEL_MSG_OTA_DATA: {
        if (payload_len < TUNNEL_OTA_DATA_HDR_LEN) {
            ESP_LOGE(TAG, "Invalid OTA_DATA length: %u", payload_len);
            return false;
        }
        uint16_t session_id = read_le16(&payload[0]);
        uint16_t len_and_flags = read_le16(&payload[2]);
        bool ack_req = (len_and_flags & TUNNEL_OTA_DATA_FLAG_ACK_REQ) != 0U;
        uint16_t chunk_len = len_and_flags & 0x7FFFU;
        uint32_t offset = read_le32(&payload[4]);

        if (chunk_len == 0U || chunk_len > TUNNEL_OTA_CHUNK_MAX ||
            payload_len != (uint16_t)(TUNNEL_OTA_DATA_HDR_LEN + chunk_len)) {
            ESP_LOGE(TAG, "Malformed OTA_DATA (payload=%u, chunk=%u)", payload_len, chunk_len);
            return false;
        }
        if (ctx->ota_failed_session && session_id == ctx->ota_session_id) {
            return true;
        }
        if (!ctx->ota_session_active || session_id != ctx->ota_session_id) {
            if (ack_req) {
                queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_DATA,
                                     TUNNEL_OTA_ERR_BUSY, 0, ESP_ERR_INVALID_STATE);
            }
            return true;
        }
        if (offset != ctx->ota_writer.written) {
            uint32_t expected = ctx->ota_writer.written;
            ESP_LOGE(TAG, "OTA_DATA offset mismatch: got=%" PRIu32 ", expected=%" PRIu32,
                     offset, expected);
            ota_writer_abort(&ctx->ota_writer);
            ctx->ota_session_active = false;
            ctx->ota_failed_session = true;
            ota_release_lock();
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_DATA,
                                 TUNNEL_OTA_ERR_OFFSET, expected, ESP_ERR_INVALID_ARG);
            return true;
        }

        char err_msg[96] = {0};
        esp_err_t err = ota_writer_write(&ctx->ota_writer, &payload[TUNNEL_OTA_DATA_HDR_LEN],
                                         chunk_len, err_msg, sizeof(err_msg));
        if (err != ESP_OK) {
            uint32_t written_snap = ctx->ota_writer.written;
            ESP_LOGE(TAG, "OTA_DATA write failed at offset %" PRIu32 ": %s", offset, err_msg);
            ota_writer_abort(&ctx->ota_writer);
            ctx->ota_session_active = false;
            ctx->ota_failed_session = true;
            ota_release_lock();
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_DATA,
                                 map_ota_err_to_status(err), written_snap, err);
            return true;
        }

        if (ack_req) {
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_DATA,
                                 TUNNEL_OTA_OK, ctx->ota_writer.written, ESP_OK);
        }
        return true;
    }

    case TUNNEL_MSG_OTA_END: {
        if (payload_len != TUNNEL_OTA_END_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid OTA_END length: %u", payload_len);
            return false;
        }
        uint16_t session_id = read_le16(&payload[0]);
        uint32_t total_size = read_le32(&payload[4]);

        if (!ctx->ota_session_active || session_id != ctx->ota_session_id || ctx->ota_failed_session) {
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_END,
                                 TUNNEL_OTA_ERR_BUSY, 0, ESP_ERR_INVALID_STATE);
            return true;
        }
        if (total_size != ctx->ota_writer.total_size) {
            uint32_t expected = ctx->ota_writer.total_size;
            ota_writer_abort(&ctx->ota_writer);
            ctx->ota_session_active = false;
            ota_release_lock();
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_END,
                                 TUNNEL_OTA_ERR_TOO_LARGE, expected, ESP_ERR_INVALID_SIZE);
            return true;
        }

        char err_msg[96] = {0};
        uint32_t written_snap = ctx->ota_writer.written;
        esp_err_t err = ota_writer_finish(&ctx->ota_writer, err_msg, sizeof(err_msg));
        ctx->ota_session_active = false;
        ota_release_lock();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "OTA_END failed: %s", err_msg);
            ota_writer_abort(&ctx->ota_writer);
            queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_END,
                                 map_ota_err_to_status(err), written_snap, err);
            return true;
        }

        ctx->ota_reboot_pending = true;
        queue_client_ota_ack(ctx, session_id, TUNNEL_OTA_STAGE_END,
                             TUNNEL_OTA_OK, written_snap, ESP_OK);
        return true;
    }

    case TUNNEL_MSG_OTA_ABORT: {
        if (payload_len != TUNNEL_OTA_ABORT_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid OTA_ABORT length: %u", payload_len);
            return false;
        }
        uint16_t session_id = read_le16(&payload[0]);
        if (ctx->ota_session_active && session_id == ctx->ota_session_id) {
            ota_writer_abort(&ctx->ota_writer);
            ctx->ota_session_active = false;
            ota_release_lock();
        }
        if (session_id == ctx->ota_session_id) {
            ctx->ota_failed_session = false;
        }
        return true;
    }
#endif /* ZREL_ACTIVE_ROLE_CLIENT */

#if ZREL_ACTIVE_ROLE_SERVER
    case TUNNEL_MSG_DIAG_RESP: {
        if (payload_len != TUNNEL_DIAG_RESP_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid DIAG_RESP length: %u", payload_len);
            return false;
        }
        zrel_diag_snapshot_t snap;
        if (!diag_deserialize(payload, payload_len, &snap)) {
            ESP_LOGE(TAG, "Malformed DIAG_RESP payload");
            return false;
        }
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_diag_resp = snap;
        s_diag_resp_valid = true;
        xSemaphoreGive(s_mutex);
        if (s_diag_resp_sem) {
            (void)xSemaphoreGive(s_diag_resp_sem);
        }
        return true;
    }

    case TUNNEL_MSG_OTA_ACK: {
        if (payload_len != TUNNEL_OTA_ACK_PAYLOAD_LEN) {
            ESP_LOGE(TAG, "Invalid OTA_ACK length: %u", payload_len);
            return false;
        }
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_ota_rx_ack.valid = true;
        s_ota_rx_ack.session_id = read_le16(&payload[0]);
        s_ota_rx_ack.stage = payload[2];
        s_ota_rx_ack.status = (tunnel_ota_status_t)payload[3];
        s_ota_rx_ack.acked_offset = read_le32(&payload[4]);
        s_ota_rx_ack.esp_err = (int32_t)read_le32(&payload[8]);
        xSemaphoreGive(s_mutex);
        if (s_ota_ack_sem) {
            (void)xSemaphoreGive(s_ota_ack_sem);
        }
        return true;
    }
#endif /* ZREL_ACTIVE_ROLE_SERVER */

    default:
        ESP_LOGE(TAG, "Unknown message type: 0x%02x", msg_type);
        return false;
    }
}

static bool process_rx(tunnel_ctx_t *ctx, int64_t now_us)
{
    while (ctx->peer != NULL) {
        int n = conn_read(ctx->peer, ctx->rx_buf + ctx->rx_have,
                          sizeof(ctx->rx_buf) - ctx->rx_have);
        if (n > 0) {
            ctx->rx_have += (size_t)n;
            ctx->last_rx_us = now_us;

            size_t offset = 0;
            while (ctx->rx_have - offset >= TUNNEL_HDR_SIZE) {
                const uint8_t *hdr = ctx->rx_buf + offset;
                if (hdr[0] != TUNNEL_MAGIC_0 || hdr[1] != TUNNEL_MAGIC_1 || hdr[2] != TUNNEL_PROTO_VERSION) {
                    ESP_LOGE(TAG, "Protocol header mismatch (%02x %02x v%u)", hdr[0], hdr[1], hdr[2]);
                    disconnect_peer(ctx, "protocol framing error", false);
                    return false;
                }
                uint8_t msg_type = hdr[3];
                uint16_t payload_len = read_le16(&hdr[4]);
                if (payload_len > TUNNEL_MAX_PAYLOAD) {
                    ESP_LOGE(TAG, "Payload too large: %u", payload_len);
                    disconnect_peer(ctx, "oversized payload", false);
                    return false;
                }

                size_t total_len = TUNNEL_HDR_SIZE + (size_t)payload_len;
                if (ctx->rx_have - offset < total_len) {
                    break;
                }

                if (!handle_rx_packet(ctx, msg_type, hdr + TUNNEL_HDR_SIZE, payload_len, now_us)) {
                    disconnect_peer(ctx, "invalid packet", false);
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
            disconnect_peer(ctx, "peer closed connection", false);
            return false;
        } else if (n == -2) {
            break;
        } else {
            disconnect_peer(ctx, "recv error", false);
            return false;
        }
    }
    return true;
}

#if ZREL_ACTIVE_ROLE_SERVER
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

    uint16_t listen_port = get_effective_port();
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(listen_port),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        ESP_LOGE(TAG, "bind(port=%u) failed: errno=%d", listen_port, errno);
        close(fd);
        return;
    }
    if (listen(fd, 4) != 0) {
        ESP_LOGE(TAG, "listen(port=%u) failed: errno=%d", listen_port, errno);
        close(fd);
        return;
    }

    ctx->listen_fd = fd;
    ESP_LOGI(TAG, "TCP server listening on 0.0.0.0:%u", listen_port);
}

static void accept_pending_client(tunnel_ctx_t *ctx, int64_t now_us)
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

#if ZREL_TUNNEL_TLS_PSK
        int free_slot = -1;
        for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
            if (!ctx->pending[i]) {
                free_slot = i;
                break;
            }
        }
        if (free_slot < 0) {
            ESP_LOGW(TAG, "Rejected connection from %s:%u (pending handshake slots full)",
                     ip_str, port);
            close(client_fd);
            record_tls_rejected();
            continue;
        }

        tunnel_conn_t *conn = conn_create(ctx, client_fd, ip_str, port, now_us);
        if (!conn) {
            record_tls_rejected();
            continue;
        }
        ctx->pending[free_slot] = conn;
        step_pending_slot(ctx, free_slot, now_us);
#else
        if (ctx->peer) {
            disconnect_peer(ctx, "replaced by new client", true);
        }
        tunnel_conn_t *conn = conn_create(ctx, client_fd, ip_str, port, now_us);
        if (conn) {
            on_peer_connected(ctx, conn);
        }
#endif
    }
}
#endif /* ZREL_ACTIVE_ROLE_SERVER */

#if ZREL_ACTIVE_ROLE_CLIENT
static void close_connecting_socket(tunnel_ctx_t *ctx)
{
    if (ctx->connecting_fd >= 0) {
        close(ctx->connecting_fd);
        ctx->connecting_fd = -1;
        ctx->connect_ip[0] = '\0';
        ctx->connect_port = 0;
    }
}

static void on_client_tcp_established(tunnel_ctx_t *ctx, int fd, const char *ip_str,
                                      uint16_t port, int64_t now_us)
{
    tunnel_conn_t *conn = conn_create(ctx, fd, ip_str, port, now_us);
    if (!conn) {
        (void)schedule_client_reconnect(ctx, now_us);
        return;
    }
#if ZREL_TUNNEL_TLS_PSK
    ctx->pending[0] = conn;
    step_pending_slot(ctx, 0, now_us);
#else
    on_peer_connected(ctx, conn);
#endif
}

static void start_client_connect(tunnel_ctx_t *ctx, int64_t *io_now_us)
{
    int64_t now_us = *io_now_us;
    const char *host = get_client_server_host();
    uint16_t target_port = get_effective_port();
    if (!host || host[0] == '\0') {
        if (!ctx->empty_host_warned) {
            ESP_LOGW(TAG, "Tunnel client role selected but ZREL_CLIENT_SERVER_HOST in board_config.h is empty");
            ctx->empty_host_warned = true;
        }
        (void)schedule_client_reconnect(ctx, now_us);
        return;
    }
    ctx->empty_host_warned = false;

    struct sockaddr_in server_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(target_port),
    };
    char resolved_ip[INET_ADDRSTRLEN] = {0};

    if (inet_pton(AF_INET, host, &server_addr.sin_addr) == 1) {
        inet_ntop(AF_INET, &server_addr.sin_addr, resolved_ip, sizeof(resolved_ip));
    } else {
        struct addrinfo hints = {
            .ai_family = AF_INET,
            .ai_socktype = SOCK_STREAM,
        };
        struct addrinfo *res = NULL;
        char port_str[8];
        snprintf(port_str, sizeof(port_str), "%u", target_port);
        int gai = getaddrinfo(host, port_str, &hints, &res);
        now_us = esp_timer_get_time();
        *io_now_us = now_us;
        if (gai != 0 || !res) {
            if (res) {
                freeaddrinfo(res);
            }
            uint32_t retry_ms = schedule_client_reconnect(ctx, now_us);
            ESP_LOGW(TAG, "DNS lookup failed for '%s': err=%d; retrying in %" PRIu32 " ms",
                     host, gai, retry_ms);
            return;
        }
        const struct sockaddr_in *sa = (const struct sockaddr_in *)res->ai_addr;
        server_addr.sin_addr = sa->sin_addr;
        inet_ntop(AF_INET, &server_addr.sin_addr, resolved_ip, sizeof(resolved_ip));
        freeaddrinfo(res);

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        bool net_still_up = s_net_up;
        xSemaphoreGive(s_mutex);
        if (!net_still_up) {
            return;
        }
    }

    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) {
        uint32_t retry_ms = schedule_client_reconnect(ctx, now_us);
        ESP_LOGW(TAG, "socket() failed for client: errno=%d; retrying in %" PRIu32 " ms",
                 errno, retry_ms);
        return;
    }
    if (set_nonblocking(fd) != 0) {
        close(fd);
        (void)schedule_client_reconnect(ctx, now_us);
        return;
    }

    ESP_LOGI(TAG, "Connecting to server %s:%u (%s)...",
             host, target_port, resolved_ip);
    snprintf(ctx->connect_ip, sizeof(ctx->connect_ip), "%s", resolved_ip);
    ctx->connect_port = target_port;

    int rc = connect(fd, (const struct sockaddr *)&server_addr, sizeof(server_addr));
    if (rc == 0) {
        ctx->connect_ip[0] = '\0';
        ctx->connect_port = 0;
        on_client_tcp_established(ctx, fd, resolved_ip, target_port, now_us);
    } else if (errno == EINPROGRESS) {
        ctx->connecting_fd = fd;
        ctx->connect_start_us = now_us;
    } else {
        uint32_t retry_ms = schedule_client_reconnect(ctx, now_us);
        ESP_LOGW(TAG, "connect(%s:%u) failed: errno=%d; retrying in %" PRIu32 " ms",
                 resolved_ip, target_port, errno, retry_ms);
        close(fd);
        ctx->connect_ip[0] = '\0';
        ctx->connect_port = 0;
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
        uint16_t port = ctx->connect_port;
        snprintf(ip_copy, sizeof(ip_copy), "%s", ctx->connect_ip);
        ctx->connecting_fd = -1;
        ctx->connect_ip[0] = '\0';
        ctx->connect_port = 0;
        on_client_tcp_established(ctx, fd, ip_copy, port, now_us);
    } else {
        uint32_t retry_ms = schedule_client_reconnect(ctx, now_us);
        ESP_LOGW(TAG, "TCP connect to %s:%u failed: err=%d; retrying in %" PRIu32 " ms",
                 ctx->connect_ip, ctx->connect_port, so_err, retry_ms);
        close_connecting_socket(ctx);
    }
}
#endif /* ZREL_ACTIVE_ROLE_CLIENT */

static void maybe_log_stats(tunnel_ctx_t *ctx, int64_t now_us, bool net_up)
{
#if ZREL_TUNNEL_STATS_INTERVAL_SEC > 0
    int64_t interval_us = (int64_t)ZREL_TUNNEL_STATS_INTERVAL_SEC * 1000000LL;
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

    if (connected && peer.hello_received && ctx->peer) {
        ESP_LOGI(TAG,
                 "Stats [%s] UP (%s:%u peer=0x%04x PAN=0x%04x ch=%u IEEE=%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x) "
                 "tx=%" PRIu32 " rx=%" PRIu32 " drop_tx=%" PRIu32 " drop_rx=%" PRIu32
                 " hello=%" PRIu32 "/%" PRIu32 " ping=%" PRIu32 "/%" PRIu32
                 " rtt=%" PRId32 "ms rec=%" PRIu32
#if ZREL_TUNNEL_TLS_PSK
                 " rej=%" PRIu32
#endif
                 " vtx=%" PRIu32 "/%" PRIu32 " mir=%" PRIu32 " vrx=%" PRIu32 "/%" PRIu32
                 " dedup=%" PRIu32 "/%" PRIu32,
                 role_str(),
                 ctx->peer->ip, ctx->peer->port,
                 peer.short_addr, peer.pan_id, peer.channel,
                 peer.ext_addr[7], peer.ext_addr[6], peer.ext_addr[5], peer.ext_addr[4],
                 peer.ext_addr[3], peer.ext_addr[2], peer.ext_addr[1], peer.ext_addr[0],
                 stats.tx_frames, stats.rx_frames,
                 stats.dropped_tx_frames, stats.dropped_rx_frames,
                 stats.hello_tx, stats.hello_rx,
                 stats.ping_tx, stats.pong_rx,
                 stats.last_rtt_ms, stats.reconnects,
#if ZREL_TUNNEL_TLS_PSK
                 stats.tls_rejected,
#endif
                 local.vtx_unicast_ok, local.vtx_unicast_fail,
                 local.tx_bcast_mirrored,
                 local.vrx_injected, local.vrx_dropped,
                 local.rx_bcast_dedup, local.vrx_bcast_dedup);
    } else {
        ESP_LOGI(TAG,
                 "Stats [%s] %s net=%s tx=%" PRIu32 " rx=%" PRIu32
                 " drop_tx=%" PRIu32 " drop_rx=%" PRIu32 " rec=%" PRIu32
#if ZREL_TUNNEL_TLS_PSK
                 " rej=%" PRIu32
#endif
                 " vtx=%" PRIu32 "/%" PRIu32 " mir=%" PRIu32 " vrx=%" PRIu32 "/%" PRIu32
                 " dedup=%" PRIu32 "/%" PRIu32,
                 role_str(),
                 connected ? "UP(no-hello)" : "DOWN",
                 net_up ? "up" : "down",
                 stats.tx_frames, stats.rx_frames,
                 stats.dropped_tx_frames, stats.dropped_rx_frames,
                 stats.reconnects,
#if ZREL_TUNNEL_TLS_PSK
                 stats.tls_rejected,
#endif
                 local.vtx_unicast_ok, local.vtx_unicast_fail,
                 local.tx_bcast_mirrored,
                 local.vrx_injected, local.vrx_dropped,
                 local.rx_bcast_dedup, local.vrx_bcast_dedup);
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

    if (ctx->peer != NULL) {
        /* Poll identity_seq within 500ms so Zigbee address/channel updates propagate promptly. */
        wait_us = 500000LL;
        wait_us = min_positive_delay_us(wait_us, ctx->last_ping_tx_us + keepalive_us, now_us);
        wait_us = min_positive_delay_us(wait_us, ctx->last_rx_us + timeout_us, now_us);
        if (ctx->tx_stall_start_us != 0) {
            wait_us = min_positive_delay_us(wait_us, ctx->tx_stall_start_us + timeout_us, now_us);
        }
    }
#if ZREL_ACTIVE_ROLE_CLIENT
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

#if ZREL_TUNNEL_TLS_PSK
    const int64_t hs_timeout_us = (int64_t)ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS * 1000LL;
    for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
        if (ctx->pending[i] != NULL) {
            wait_us = min_positive_delay_us(
                wait_us, ctx->pending[i]->handshake_start_us + hs_timeout_us, now_us);
        }
    }
#endif

#if ZREL_TUNNEL_STATS_INTERVAL_SEC > 0
    int64_t stats_deadline = ctx->last_stats_us + (int64_t)ZREL_TUNNEL_STATS_INTERVAL_SEC * 1000000LL;
    wait_us = min_positive_delay_us(wait_us, stats_deadline, now_us);
#endif
    return wait_us;
}

static void tunnel_task(void *arg)
{
    (void)arg;

    tunnel_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        ESP_LOGE(TAG, "Out of memory allocating tunnel task context");
        vTaskDelete(NULL);
        return;
    }
    ctx->listen_fd = -1;
    ctx->connecting_fd = -1;
    ctx->last_stats_us = esp_timer_get_time();

#if ZREL_TUNNEL_TLS_PSK
    if (init_tls_shared(&ctx->tls) != ESP_OK) {
        ESP_LOGE(TAG, "TLS-PSK initialization failed; tunnel task exiting");
        free(ctx);
        vTaskDelete(NULL);
        return;
    }
#endif

    const int64_t keepalive_us = (int64_t)ZREL_TUNNEL_KEEPALIVE_MS * 1000LL;
    const int64_t timeout_us = get_effective_timeout_us();

    ESP_LOGI(TAG,
             "Tunnel task started (role=%s, mode=%s, port=%u, keepalive=%dms, timeout=%" PRId64 "ms, q=%d)",
             role_str(),
#if ZREL_TUNNEL_TLS_PSK
             "tls-psk",
#else
             "plain-tcp",
#endif
             get_effective_port(),
             ZREL_TUNNEL_KEEPALIVE_MS, timeout_us / 1000LL,
             ZREL_TUNNEL_QUEUE_DEPTH);

    while (true) {
        int64_t now_us = esp_timer_get_time();

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        bool net_up = s_net_up;
        xSemaphoreGive(s_mutex);

        if (!net_up) {
            if (ctx->peer != NULL) {
                disconnect_peer(ctx, "network down", false);
            }
#if ZREL_TUNNEL_TLS_PSK
            destroy_all_pending(ctx);
#endif
#if ZREL_ACTIVE_ROLE_SERVER
            close_listener(ctx);
#else
            close_connecting_socket(ctx);
            ctx->next_connect_us = 0;
            reset_client_backoff(ctx);
#endif
        } else {
#if ZREL_ACTIVE_ROLE_SERVER
            ensure_listener(ctx);
#else
            bool busy = (ctx->peer != NULL) || (ctx->connecting_fd >= 0);
#if ZREL_TUNNEL_TLS_PSK
            if (!busy && has_pending_handshakes(ctx)) {
                busy = true;
            }
#endif
            if (!busy && now_us >= ctx->next_connect_us) {
                start_client_connect(ctx, &now_us);
            }
#endif
        }

#if ZREL_ACTIVE_ROLE_CLIENT
        if (ctx->connecting_fd >= 0 && (now_us - ctx->connect_start_us) >= timeout_us) {
            uint32_t retry_ms = schedule_client_reconnect(ctx, now_us);
            ESP_LOGW(TAG, "TCP connect timeout to %s:%u; retrying in %" PRIu32 " ms",
                     ctx->connect_ip, ctx->connect_port, retry_ms);
            close_connecting_socket(ctx);
        }
#endif

#if ZREL_TUNNEL_TLS_PSK
        check_pending_timeouts(ctx, now_us);
#endif

        if (ctx->peer != NULL) {
            if ((now_us - ctx->last_rx_us) >= timeout_us) {
                disconnect_peer(ctx, "inactivity timeout", false);
            } else if (ctx->tx_stall_start_us != 0 &&
                       (now_us - ctx->tx_stall_start_us) >= timeout_us) {
                disconnect_peer(ctx, "TX stall timeout", false);
            } else {
                radio_hook_local_state_t local;
                radio_hook_get_state(&local);
                if (local.identity_seq != ctx->last_sent_identity_seq &&
                    (now_us - ctx->last_hello_tx_us) >= TUNNEL_HELLO_DEBOUNCE_US) {
                    ctx->hello_pending = true;
                }
                flush_tx(ctx, now_us);
            }
        }

#if ZREL_TUNNEL_TLS_PSK
        /* Drain any decrypted application data still buffered in mbedTLS before sleeping in select(). */
        if (ctx->peer != NULL && mbedtls_ssl_get_bytes_avail(&ctx->peer->ssl) > 0) {
            process_rx(ctx, now_us);
            flush_tx(ctx, now_us);
        }
#endif

        maybe_log_stats(ctx, now_us, net_up);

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
        if (ctx->listen_fd >= 0) {
            FD_SET(ctx->listen_fd, &rfds);
            if (ctx->listen_fd > max_fd) {
                max_fd = ctx->listen_fd;
            }
        }
        if (ctx->connecting_fd >= 0) {
            FD_SET(ctx->connecting_fd, &wfds);
            FD_SET(ctx->connecting_fd, &efds);
            if (ctx->connecting_fd > max_fd) {
                max_fd = ctx->connecting_fd;
            }
        }

        tunnel_conn_t *peer_snap = ctx->peer;
        int peer_fd_snap = (peer_snap != NULL) ? peer_snap->fd : -1;
        if (peer_fd_snap >= 0) {
            FD_SET(peer_fd_snap, &rfds);
            FD_SET(peer_fd_snap, &efds);
            if ((ctx->tx_sent < ctx->tx_len && !conn_write_wants_read(peer_snap)) ||
                conn_wants_write(peer_snap)) {
                FD_SET(peer_fd_snap, &wfds);
            }
            if (peer_fd_snap > max_fd) {
                max_fd = peer_fd_snap;
            }
        }

#if ZREL_TUNNEL_TLS_PSK
        tunnel_conn_t *pending_snap[TUNNEL_MAX_PENDING] = {0};
        int pending_fd_snap[TUNNEL_MAX_PENDING];
        for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
            pending_fd_snap[i] = -1;
            tunnel_conn_t *p = ctx->pending[i];
            if (p != NULL && p->fd >= 0) {
                pending_snap[i] = p;
                pending_fd_snap[i] = p->fd;
                FD_SET(p->fd, &efds);
                if (p->tls_want_read) {
                    FD_SET(p->fd, &rfds);
                }
                if (p->tls_want_write) {
                    FD_SET(p->fd, &wfds);
                }
                if (p->fd > max_fd) {
                    max_fd = p->fd;
                }
            }
        }
#endif

        int64_t wait_us = compute_wait_us(ctx, now_us, net_up, keepalive_us, timeout_us);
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

        /* Handle existing peer I/O BEFORE accepting/promoting pending peers. */
        if (peer_fd_snap >= 0 && ctx->peer == peer_snap) {
            if (FD_ISSET(peer_fd_snap, &efds)) {
                int so_err = 0;
                socklen_t so_len = sizeof(so_err);
                char reason_buf[48];
                if (getsockopt(peer_fd_snap, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err != 0) {
                    snprintf(reason_buf, sizeof(reason_buf), "socket exception (err=%d)", so_err);
                } else {
                    snprintf(reason_buf, sizeof(reason_buf), "socket exception");
                }
                disconnect_peer(ctx, reason_buf, false);
            }
            if (ctx->peer == peer_snap &&
                (FD_ISSET(peer_fd_snap, &rfds) ||
                 (FD_ISSET(peer_fd_snap, &wfds) && conn_read_wants_write(peer_snap)))) {
                process_rx(ctx, now_us);
            }
            if (ctx->peer == peer_snap &&
                (FD_ISSET(peer_fd_snap, &wfds) || ctx->pong_pending || ctx->hello_pending ||
                 ctx->peer_info_pending ||
#if ZREL_ACTIVE_ROLE_CLIENT
                 ctx->ota_ack_pending || ctx->diag_resp_pending ||
#endif
                 tunnel_server_has_ota_tx_pending() || tunnel_server_has_diag_req_pending() ||
                 (ctx->tx_len > ctx->tx_sent &&
                  (!conn_write_wants_read(peer_snap) || FD_ISSET(peer_fd_snap, &rfds))))) {
                flush_tx(ctx, now_us);
            }
        }

#if ZREL_ACTIVE_ROLE_CLIENT
        if (ctx->connecting_fd >= 0 &&
            (FD_ISSET(ctx->connecting_fd, &wfds) || FD_ISSET(ctx->connecting_fd, &efds))) {
            finish_client_connect(ctx, now_us);
        }
#endif

#if ZREL_TUNNEL_TLS_PSK
        for (int i = 0; i < TUNNEL_MAX_PENDING; i++) {
            int pfd = pending_fd_snap[i];
            if (pfd >= 0 && ctx->pending[i] == pending_snap[i]) {
                if (FD_ISSET(pfd, &efds)) {
                    reject_pending_slot(ctx, i, now_us, "socket exception", 0);
                } else if (FD_ISSET(pfd, &rfds) || FD_ISSET(pfd, &wfds)) {
                    step_pending_slot(ctx, i, now_us);
                }
            }
        }
#endif

#if ZREL_ACTIVE_ROLE_SERVER
        if (ctx->listen_fd >= 0 && FD_ISSET(ctx->listen_fd, &rfds)) {
            accept_pending_client(ctx, now_us);
        }
#endif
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

    s_tx_queue = xQueueCreate(ZREL_TUNNEL_QUEUE_DEPTH, sizeof(tunnel_zigbee_frame_t));
    s_rx_queue = xQueueCreate(ZREL_TUNNEL_QUEUE_DEPTH, sizeof(tunnel_zigbee_frame_t));
    if (!s_tx_queue || !s_rx_queue) {
        return ESP_ERR_NO_MEM;
    }

#if ZREL_ACTIVE_ROLE_SERVER
    s_ota_tx_queued_sem = xSemaphoreCreateBinary();
    s_ota_ack_sem = xSemaphoreCreateBinary();
    s_diag_resp_sem = xSemaphoreCreateBinary();
    if (!s_ota_tx_queued_sem || !s_ota_ack_sem || !s_diag_resp_sem) {
        return ESP_ERR_NO_MEM;
    }
#endif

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
    bool qfull = false;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_connected) {
        s_stats.dropped_tx_disconnected++;
        s_stats.dropped_tx_frames++;
        err = ESP_ERR_INVALID_STATE;
    } else if (xQueueSend(s_tx_queue, frame, 0) != pdTRUE) {
        s_stats.dropped_tx_queue_full++;
        s_stats.dropped_tx_frames++;
        err = ESP_ERR_NO_MEM;
        qfull = true;
    }
    xSemaphoreGive(s_mutex);

    if (qfull) {
        diag_record_error("tunnel tx q full");
    }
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

bool tunnel_get_peer_fw_info(tunnel_peer_fw_info_t *out_info)
{
    if (!out_info) {
        return false;
    }
    if (!s_mutex) {
        memset(out_info, 0, sizeof(*out_info));
        return false;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    *out_info = s_peer_fw_info;
    bool ok = s_connected && s_peer_fw_info.received;
    xSemaphoreGive(s_mutex);
    return ok;
}

const char *tunnel_ota_status_to_str(tunnel_ota_status_t status)
{
    switch (status) {
    case TUNNEL_OTA_OK:
        return "ok";
    case TUNNEL_OTA_ERR_BUSY:
        return "busy";
    case TUNNEL_OTA_ERR_ROLE_MISMATCH:
        return "role_mismatch";
    case TUNNEL_OTA_ERR_TOO_LARGE:
        return "too_large";
    case TUNNEL_OTA_ERR_INVALID_IMAGE:
        return "invalid_image";
    case TUNNEL_OTA_ERR_OFFSET:
        return "offset_mismatch";
    case TUNNEL_OTA_ERR_FLASH:
        return "flash_error";
    case TUNNEL_OTA_ERR_DISCONNECTED:
        return "disconnected";
    case TUNNEL_OTA_ERR_TIMEOUT:
        return "timeout";
    default:
        return "unknown";
    }
}

#if ZREL_ACTIVE_ROLE_SERVER
static esp_err_t server_ota_send_and_maybe_wait(tunnel_msg_type_t type, uint16_t session_id,
                                                uint8_t target_role, uint32_t offset,
                                                uint32_t total_size, const uint8_t *data,
                                                size_t data_len, bool ack_req,
                                                bool wait_for_ack, uint8_t expected_stage,
                                                tunnel_ota_status_t *out_status,
                                                int32_t *out_peer_err)
{
    if (out_status) {
        *out_status = TUNNEL_OTA_OK;
    }
    if (out_peer_err) {
        *out_peer_err = 0;
    }
    if (!s_mutex || !s_ota_tx_queued_sem || !s_ota_ack_sem) {
        if (out_status) {
            *out_status = TUNNEL_OTA_ERR_DISCONNECTED;
        }
        return ESP_ERR_INVALID_STATE;
    }

    uint32_t expected_gen = 0;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_connected) {
        xSemaphoreGive(s_mutex);
        if (out_status) {
            *out_status = TUNNEL_OTA_ERR_DISCONNECTED;
        }
        return ESP_ERR_INVALID_STATE;
    }
    expected_gen = s_conn_gen;

    /* Fail fast if peer already reported an async error ACK on an un-acked chunk. */
    if (type != TUNNEL_MSG_OTA_BEGIN && type != TUNNEL_MSG_OTA_ABORT &&
        s_ota_rx_ack.valid && s_ota_rx_ack.session_id == session_id &&
        s_ota_rx_ack.status != TUNNEL_OTA_OK) {
        if (out_status) {
            *out_status = s_ota_rx_ack.status;
        }
        if (out_peer_err) {
            *out_peer_err = s_ota_rx_ack.esp_err;
        }
        s_ota_rx_ack.valid = false;
        xSemaphoreGive(s_mutex);
        return ESP_FAIL;
    }

    if (s_ota_tx_req.pending) {
        xSemaphoreGive(s_mutex);
        if (out_status) {
            *out_status = TUNNEL_OTA_ERR_BUSY;
        }
        return ESP_ERR_INVALID_STATE;
    }

    (void)xSemaphoreTake(s_ota_tx_queued_sem, 0);
    if (wait_for_ack) {
        s_ota_rx_ack.valid = false;
        (void)xSemaphoreTake(s_ota_ack_sem, 0);
    }

    s_ota_tx_req.type = type;
    s_ota_tx_req.session_id = session_id;
    s_ota_tx_req.target_role = target_role;
    s_ota_tx_req.ack_req = ack_req;
    s_ota_tx_req.offset = offset;
    s_ota_tx_req.total_size = total_size;
    s_ota_tx_req.data_len = (uint16_t)data_len;
    if (data && data_len > 0) {
        memcpy(s_ota_tx_req.data, data, data_len);
    }
    s_ota_tx_req.pending = true;
    xSemaphoreGive(s_mutex);

    wake_tunnel_task();

    const TickType_t timeout_ticks = pdMS_TO_TICKS(TUNNEL_OTA_ACK_TIMEOUT_MS);
    if (xSemaphoreTake(s_ota_tx_queued_sem, timeout_ticks) != pdTRUE) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_ota_tx_req.pending = false;
        xSemaphoreGive(s_mutex);
        if (out_status) {
            *out_status = TUNNEL_OTA_ERR_TIMEOUT;
        }
        return ESP_ERR_TIMEOUT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool still_up = s_connected && (s_conn_gen == expected_gen);
    xSemaphoreGive(s_mutex);
    if (!still_up) {
        if (out_status) {
            *out_status = TUNNEL_OTA_ERR_DISCONNECTED;
        }
        return ESP_ERR_INVALID_STATE;
    }

    if (!wait_for_ack) {
        return ESP_OK;
    }

    while (true) {
        if (xSemaphoreTake(s_ota_ack_sem, timeout_ticks) != pdTRUE) {
            if (out_status) {
                *out_status = TUNNEL_OTA_ERR_TIMEOUT;
            }
            return ESP_ERR_TIMEOUT;
        }

        xSemaphoreTake(s_mutex, portMAX_DELAY);
        still_up = s_connected && (s_conn_gen == expected_gen);
        tunnel_ota_rx_ack_t ack = s_ota_rx_ack;
        if (ack.valid && ack.session_id == session_id) {
            s_ota_rx_ack.valid = false;
        }
        xSemaphoreGive(s_mutex);

        if (!still_up) {
            if (out_status) {
                *out_status = TUNNEL_OTA_ERR_DISCONNECTED;
            }
            return ESP_ERR_INVALID_STATE;
        }
        if (!ack.valid || ack.session_id != session_id) {
            continue;
        }
        if (ack.status != TUNNEL_OTA_OK) {
            if (out_status) {
                *out_status = ack.status;
            }
            if (out_peer_err) {
                *out_peer_err = ack.esp_err;
            }
            return ESP_FAIL;
        }
        if (ack.stage == expected_stage) {
            if (out_status) {
                *out_status = TUNNEL_OTA_OK;
            }
            return ESP_OK;
        }
    }
}

esp_err_t tunnel_ota_begin(uint32_t total_size, uint8_t target_role,
                           uint16_t *out_session_id,
                           tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    if (!out_session_id || total_size == 0U) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mutex) {
        return ESP_ERR_INVALID_STATE;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint16_t sid = s_next_ota_session_id++;
    if (s_next_ota_session_id == 0U) {
        s_next_ota_session_id = 1U;
    }
    s_ota_rx_ack.valid = false;
    xSemaphoreGive(s_mutex);

    *out_session_id = sid;
    return server_ota_send_and_maybe_wait(TUNNEL_MSG_OTA_BEGIN, sid, target_role, 0, total_size,
                                          NULL, 0, true, true, TUNNEL_OTA_STAGE_BEGIN,
                                          out_status, out_peer_err);
}

esp_err_t tunnel_ota_write_chunk(uint16_t session_id, uint32_t offset,
                                 const uint8_t *data, size_t len, bool ack_req,
                                 tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    if (!data || len == 0U || len > TUNNEL_OTA_CHUNK_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    return server_ota_send_and_maybe_wait(TUNNEL_MSG_OTA_DATA, session_id, 0, offset, 0,
                                          data, len, ack_req, ack_req, TUNNEL_OTA_STAGE_DATA,
                                          out_status, out_peer_err);
}

esp_err_t tunnel_ota_end(uint16_t session_id, uint32_t total_size,
                         tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    return server_ota_send_and_maybe_wait(TUNNEL_MSG_OTA_END, session_id, 0, 0, total_size,
                                          NULL, 0, true, true, TUNNEL_OTA_STAGE_END,
                                          out_status, out_peer_err);
}

void tunnel_ota_abort(uint16_t session_id)
{
    (void)server_ota_send_and_maybe_wait(TUNNEL_MSG_OTA_ABORT, session_id, 0, 0, 0,
                                         NULL, 0, false, false, 0, NULL, NULL);
}

esp_err_t tunnel_fetch_peer_diag(zrel_diag_snapshot_t *out_diag, uint32_t timeout_ms)
{
    if (!out_diag) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mutex || !s_diag_resp_sem) {
        return ESP_ERR_INVALID_STATE;
    }

    uint32_t expected_gen = 0;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_connected) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    if (!s_peer_fw_info.received || !s_peer_fw_info.diag_capable) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_SUPPORTED;
    }
    expected_gen = s_conn_gen;
    s_diag_resp_valid = false;
    (void)xSemaphoreTake(s_diag_resp_sem, 0);
    s_diag_req_pending = true;
    xSemaphoreGive(s_mutex);

    wake_tunnel_task();

    TickType_t ticks = pdMS_TO_TICKS(timeout_ms);
    if (xSemaphoreTake(s_diag_resp_sem, ticks) != pdTRUE) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        s_diag_req_pending = false;
        xSemaphoreGive(s_mutex);
        return ESP_ERR_TIMEOUT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool ok = s_connected && (s_conn_gen == expected_gen) && s_diag_resp_valid;
    if (ok) {
        *out_diag = s_diag_resp;
        s_diag_resp_valid = false;
    }
    xSemaphoreGive(s_mutex);

    return ok ? ESP_OK : ESP_ERR_INVALID_STATE;
}

#else /* !ZREL_ACTIVE_ROLE_SERVER */

esp_err_t tunnel_ota_begin(uint32_t total_size, uint8_t target_role,
                           uint16_t *out_session_id,
                           tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    (void)total_size;
    (void)target_role;
    (void)out_session_id;
    (void)out_status;
    (void)out_peer_err;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t tunnel_ota_write_chunk(uint16_t session_id, uint32_t offset,
                                 const uint8_t *data, size_t len, bool ack_req,
                                 tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    (void)session_id;
    (void)offset;
    (void)data;
    (void)len;
    (void)ack_req;
    (void)out_status;
    (void)out_peer_err;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t tunnel_ota_end(uint16_t session_id, uint32_t total_size,
                         tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    (void)session_id;
    (void)total_size;
    (void)out_status;
    (void)out_peer_err;
    return ESP_ERR_NOT_SUPPORTED;
}

void tunnel_ota_abort(uint16_t session_id)
{
    (void)session_id;
}

esp_err_t tunnel_fetch_peer_diag(zrel_diag_snapshot_t *out_diag, uint32_t timeout_ms)
{
    (void)out_diag;
    (void)timeout_ms;
    return ESP_ERR_NOT_SUPPORTED;
}

#endif /* ZREL_ACTIVE_ROLE_SERVER */

#else /* ZREL_ACTIVE_ROLE_DISABLED */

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

bool tunnel_get_peer_fw_info(tunnel_peer_fw_info_t *out_info)
{
    if (out_info) {
        memset(out_info, 0, sizeof(*out_info));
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

const char *tunnel_ota_status_to_str(tunnel_ota_status_t status)
{
    (void)status;
    return "disabled";
}

esp_err_t tunnel_ota_begin(uint32_t total_size, uint8_t target_role,
                           uint16_t *out_session_id,
                           tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    (void)total_size;
    (void)target_role;
    (void)out_session_id;
    (void)out_status;
    (void)out_peer_err;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t tunnel_ota_write_chunk(uint16_t session_id, uint32_t offset,
                                 const uint8_t *data, size_t len, bool ack_req,
                                 tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    (void)session_id;
    (void)offset;
    (void)data;
    (void)len;
    (void)ack_req;
    (void)out_status;
    (void)out_peer_err;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t tunnel_ota_end(uint16_t session_id, uint32_t total_size,
                         tunnel_ota_status_t *out_status, int32_t *out_peer_err)
{
    (void)session_id;
    (void)total_size;
    (void)out_status;
    (void)out_peer_err;
    return ESP_ERR_NOT_SUPPORTED;
}

void tunnel_ota_abort(uint16_t session_id)
{
    (void)session_id;
}

esp_err_t tunnel_fetch_peer_diag(zrel_diag_snapshot_t *out_diag, uint32_t timeout_ms)
{
    (void)out_diag;
    (void)timeout_ms;
    return ESP_ERR_NOT_SUPPORTED;
}

#endif /* !ZREL_ACTIVE_ROLE_DISABLED */
