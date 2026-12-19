#include "radio_hook.h"

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

#include "diag.h"
#include "esp_err.h"
#include "esp_ieee802154_types.h"
#include "esp_log.h"
#include "esp_radio_spinel.h"
#include "esp_timer.h"
#include "esp_vfs_eventfd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "tunnel.h"
#include "zrel_config.h"

#define BCAST_DEDUP_SIZE        64U
#define BCAST_DEDUP_WINDOW_US   2000000LL
#define VRX_MAX_BATCH           8
#define TX_IN_FLIGHT_TIMEOUT_US 2000000LL

static const char *TAG = "zrel_radio_hook";

/* Real symbols provided by ESP-IDF's openthread component via -Wl,--wrap */
void __real_esp_radio_spinel_set_callbacks(const esp_radio_spinel_callbacks_t aCallbacks,
                                           esp_radio_spinel_idx_t idx);
esp_err_t __real_esp_radio_spinel_set_panid(uint16_t panid, esp_radio_spinel_idx_t idx);
esp_err_t __real_esp_radio_spinel_set_short_address(uint16_t short_address, esp_radio_spinel_idx_t idx);
esp_err_t __real_esp_radio_spinel_set_extended_address(uint8_t *ext_address, esp_radio_spinel_idx_t idx);
esp_err_t __real_esp_radio_spinel_receive(uint8_t channel, esp_radio_spinel_idx_t idx);
esp_err_t __real_esp_radio_spinel_transmit(uint8_t *frame, uint8_t channel, bool cca,
                                           esp_radio_spinel_idx_t idx);
void __real_esp_radio_spinel_radio_update(esp_radio_spinel_mainloop_context_t *mainloop_context,
                                          esp_radio_spinel_idx_t idx);
void __real_esp_radio_spinel_radio_process(esp_radio_spinel_mainloop_context_t *mainloop_context,
                                           esp_radio_spinel_idx_t idx);

static esp_radio_spinel_callbacks_t s_real_callbacks[ESP_RADIO_SPINEL_MAX];
static portMUX_TYPE s_state_lock = portMUX_INITIALIZER_UNLOCKED;
static radio_hook_local_state_t s_state;
static bool s_tx_in_flight;
static int64_t s_tx_start_us;
static uint8_t s_tx_channel;
static bool s_deferred_rx;
static uint8_t s_deferred_rx_channel;

static int s_zb_wake_fd = -1;
static bool s_rx_deferred_by_tx;

static bool s_vtx_pending;
static uint8_t s_vtx_frame[1 + TUNNEL_MAX_PSDU_LEN];
static uint8_t s_vtx_channel;
static uint8_t s_vtx_seq;
static bool s_vtx_ack_req;
static bool s_vtx_ok;
static esp_ieee802154_tx_error_t s_vtx_err;

typedef struct {
    bool valid;
    uint8_t src_mode;
    uint16_t src_short;
    uint8_t src_ext[8];
    uint8_t seq;
    uint8_t psdu_len;
    int64_t ts_us;
} bcast_dedup_entry_t;

static bcast_dedup_entry_t s_bcast_dedup[BCAST_DEDUP_SIZE];
static size_t s_bcast_dedup_head;

typedef struct {
    bool valid;
    uint8_t frame_type;
    bool sec_enabled;
    bool frame_pending;
    bool ack_req;
    bool pan_comp;
    uint8_t seq;
    uint8_t dst_mode;
    uint16_t dst_pan;
    uint16_t dst_short;
    uint8_t dst_ext[8];
    uint8_t src_mode;
    uint16_t src_pan;
    uint16_t src_short;
    uint8_t src_ext[8];
    bool has_mac_cmd;
    uint8_t mac_cmd;
    bool has_nwk_fc;
    uint32_t nwk_fc;
} mac_hdr_info_t;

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

static uint16_t ieee802154_crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = 0x0000U;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (uint8_t b = 0; b < 8U; b++) {
            if ((crc & 0x0001U) != 0U) {
                crc = (uint16_t)((crc >> 1) ^ 0x8408U);
            } else {
                crc >>= 1;
            }
        }
    }
    return crc;
}

static void wake_zigbee_mainloop(void)
{
    if (s_zb_wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(s_zb_wake_fd, &one, sizeof(one));
        (void)wr;
    }
}

static void drain_zb_wake_fd(void)
{
    if (s_zb_wake_fd >= 0) {
        uint64_t val = 0;
        ssize_t rd = read(s_zb_wake_fd, &val, sizeof(val));
        (void)rd;
    }
}

static void on_tunnel_rx_notify(void *ctx)
{
    (void)ctx;
    wake_zigbee_mainloop();
}

static bool parse_mac_header(const uint8_t *frame, mac_hdr_info_t *info)
{
    memset(info, 0, sizeof(*info));
    if (!frame) {
        return false;
    }

    uint8_t psdu_len = frame[0];
    const uint8_t *psdu = frame + 1;
    if (psdu_len < 3) {
        return false;
    }

    uint16_t fcf = read_le16(psdu);
    info->frame_type = (uint8_t)(fcf & 0x07U);
    info->sec_enabled = ((fcf >> 3) & 0x01U) != 0;
    info->frame_pending = ((fcf >> 4) & 0x01U) != 0;
    info->ack_req = ((fcf >> 5) & 0x01U) != 0;
    info->pan_comp = ((fcf >> 6) & 0x01U) != 0;
    info->dst_mode = (uint8_t)((fcf >> 10) & 0x03U);
    info->src_mode = (uint8_t)((fcf >> 14) & 0x03U);
    info->seq = psdu[2];

    uint8_t pos = 3;
    if (info->dst_mode != 0) {
        if (pos + 2 > psdu_len) {
            return false;
        }
        info->dst_pan = read_le16(&psdu[pos]);
        pos += 2;

        if (info->dst_mode == 2) {
            if (pos + 2 > psdu_len) {
                return false;
            }
            info->dst_short = read_le16(&psdu[pos]);
            pos += 2;
        } else if (info->dst_mode == 3) {
            if (pos + 8 > psdu_len) {
                return false;
            }
            memcpy(info->dst_ext, &psdu[pos], 8);
            pos += 8;
        } else {
            return false;
        }
    }

    if (info->src_mode != 0) {
        if (!(info->pan_comp && info->dst_mode != 0)) {
            if (pos + 2 > psdu_len) {
                return false;
            }
            info->src_pan = read_le16(&psdu[pos]);
            pos += 2;
        } else {
            info->src_pan = info->dst_pan;
        }

        if (info->src_mode == 2) {
            if (pos + 2 > psdu_len) {
                return false;
            }
            info->src_short = read_le16(&psdu[pos]);
            pos += 2;
        } else if (info->src_mode == 3) {
            if (pos + 8 > psdu_len) {
                return false;
            }
            memcpy(info->src_ext, &psdu[pos], 8);
            pos += 8;
        } else {
            return false;
        }
    }

    if (info->frame_type == 3 && !info->sec_enabled && pos < psdu_len) {
        info->has_mac_cmd = true;
        info->mac_cmd = psdu[pos];
    } else if (info->frame_type == 1 && !info->sec_enabled && psdu_len >= (uint8_t)(pos + 10U)) {
        const uint8_t *nwk = psdu + pos;
        size_t nwk_len = (size_t)(psdu_len - pos - 2U); /* Exclude 2-byte MAC FCS. */
        if (nwk_len >= 8U) {
            uint16_t nwk_fcf = read_le16(nwk);
            if (((nwk_fcf >> 2) & 0x0FU) == 2U && (nwk_fcf & 0x0200U) != 0U) {
                size_t noff = 8U;
                if ((nwk_fcf & 0x0800U) != 0U) {
                    noff += 8U;
                }
                if ((nwk_fcf & 0x1000U) != 0U) {
                    noff += 8U;
                }
                if ((nwk_fcf & 0x2000U) != 0U) {
                    noff += 1U;
                }
                if ((nwk_fcf & 0x0400U) != 0U) {
                    if (noff < nwk_len) {
                        noff += 2U + 2U * (size_t)nwk[noff];
                    } else {
                        noff = nwk_len;
                    }
                }
                if (noff + 5U <= nwk_len) {
                    info->has_nwk_fc = true;
                    info->nwk_fc = read_le32(&nwk[noff + 1U]);
                }
            }
        }
    }

    info->valid = true;
    return true;
}

#if ZREL_RADIO_HOOK_TRACE
static const char *mac_type_str(uint8_t type)
{
    switch (type) {
    case 0:
        return "BEACON";
    case 1:
        return "DATA";
    case 2:
        return "ACK";
    case 3:
        return "CMD";
    default:
        return "OTHER";
    }
}

static const char *mac_cmd_str(uint8_t cmd)
{
    switch (cmd) {
    case 0x01:
        return "AssocReq";
    case 0x02:
        return "AssocResp";
    case 0x03:
        return "Disassoc";
    case 0x04:
        return "DataReq";
    case 0x05:
        return "PanConflict";
    case 0x06:
        return "OrphanNotif";
    case 0x07:
        return "BeaconReq";
    case 0x08:
        return "CoordRealign";
    default:
        return "MacCmd";
    }
}

static const char *tx_err_str(esp_ieee802154_tx_error_t err)
{
    switch (err) {
    case ESP_IEEE802154_TX_ERR_NONE:
        return "NONE";
    case ESP_IEEE802154_TX_ERR_CCA_BUSY:
        return "CCA_BUSY";
    case ESP_IEEE802154_TX_ERR_ABORT:
        return "ABORT";
    case ESP_IEEE802154_TX_ERR_NO_ACK:
        return "NO_ACK";
    case ESP_IEEE802154_TX_ERR_INVALID_ACK:
        return "INVALID_ACK";
    case ESP_IEEE802154_TX_ERR_COEXIST:
        return "COEXIST";
    case ESP_IEEE802154_TX_ERR_SECURITY:
        return "SECURITY";
    default:
        return "UNKNOWN";
    }
}

static void format_addr(uint8_t mode, uint16_t pan, uint16_t short_addr, const uint8_t *ext,
                        bool include_pan, char *buf, size_t buf_len)
{
    if (mode == 0) {
        snprintf(buf, buf_len, "-");
    } else if (mode == 2) {
        if (include_pan) {
            snprintf(buf, buf_len, "0x%04x:0x%04x", pan, short_addr);
        } else {
            snprintf(buf, buf_len, "0x%04x", short_addr);
        }
    } else if (mode == 3) {
        if (include_pan) {
            snprintf(buf, buf_len, "0x%04x:%02x%02x%02x%02x%02x%02x%02x%02x",
                     pan,
                     ext[7], ext[6], ext[5], ext[4], ext[3], ext[2], ext[1], ext[0]);
        } else {
            snprintf(buf, buf_len, "%02x%02x%02x%02x%02x%02x%02x%02x",
                     ext[7], ext[6], ext[5], ext[4], ext[3], ext[2], ext[1], ext[0]);
        }
    } else {
        snprintf(buf, buf_len, "?");
    }
}

static void format_mac_summary(const uint8_t *frame, char *out, size_t out_len)
{
    mac_hdr_info_t hdr;
    if (!parse_mac_header(frame, &hdr)) {
        snprintf(out, out_len, "(unparsed)");
        return;
    }

    char dst[32];
    char src[32];
    format_addr(hdr.dst_mode, hdr.dst_pan, hdr.dst_short, hdr.dst_ext, true, dst, sizeof(dst));
    format_addr(hdr.src_mode, hdr.src_pan, hdr.src_short, hdr.src_ext, !hdr.pan_comp, src, sizeof(src));

    if (hdr.has_mac_cmd) {
        snprintf(out, out_len, "type=%s(%s:0x%02x) seq=%u ack=%u dst=%s src=%s",
                 mac_type_str(hdr.frame_type), mac_cmd_str(hdr.mac_cmd), hdr.mac_cmd,
                 hdr.seq, hdr.ack_req ? 1U : 0U, dst, src);
    } else if (hdr.has_nwk_fc) {
        snprintf(out, out_len, "type=%s seq=%u ack=%u dst=%s src=%s nwk_fc=%" PRIu32,
                 mac_type_str(hdr.frame_type), hdr.seq, hdr.ack_req ? 1U : 0U, dst, src, hdr.nwk_fc);
    } else {
        snprintf(out, out_len, "type=%s seq=%u ack=%u dst=%s src=%s",
                 mac_type_str(hdr.frame_type), hdr.seq, hdr.ack_req ? 1U : 0U, dst, src);
    }
}
#endif /* ZREL_RADIO_HOOK_TRACE */

static bool is_dup_broadcast_and_record(const mac_hdr_info_t *hdr, uint8_t psdu_len, int64_t now_us)
{
    if (!hdr || !hdr->valid || hdr->dst_mode != 2 || hdr->dst_short != 0xFFFFU) {
        return false;
    }

    bool dup = false;
    portENTER_CRITICAL(&s_state_lock);
    for (size_t i = 0; i < BCAST_DEDUP_SIZE; i++) {
        const bcast_dedup_entry_t *e = &s_bcast_dedup[i];
        if (!e->valid || (now_us - e->ts_us) > BCAST_DEDUP_WINDOW_US) {
            continue;
        }
        if (e->seq != hdr->seq || e->psdu_len != psdu_len || e->src_mode != hdr->src_mode) {
            continue;
        }
        if (hdr->src_mode == 2 && e->src_short == hdr->src_short) {
            dup = true;
            break;
        }
        if (hdr->src_mode == 3 && memcmp(e->src_ext, hdr->src_ext, 8) == 0) {
            dup = true;
            break;
        }
        if (hdr->src_mode == 0) {
            dup = true;
            break;
        }
    }

    if (!dup) {
        s_bcast_dedup[s_bcast_dedup_head] = (bcast_dedup_entry_t){
            .valid = true,
            .src_mode = hdr->src_mode,
            .src_short = hdr->src_short,
            .seq = hdr->seq,
            .psdu_len = psdu_len,
            .ts_us = now_us,
        };
        if (hdr->src_mode == 3) {
            memcpy(s_bcast_dedup[s_bcast_dedup_head].src_ext, hdr->src_ext, 8);
        }
        s_bcast_dedup_head = (s_bcast_dedup_head + 1U) % BCAST_DEDUP_SIZE;
    }
    portEXIT_CRITICAL(&s_state_lock);
    return dup;
}

static void hook_receive_done(const uint8_t *frame, esp_ieee802154_frame_info_t *frame_info)
{
    if (frame) {
        mac_hdr_info_t hdr;
        if (parse_mac_header(frame, &hdr) &&
            hdr.dst_mode == 2 && hdr.dst_short == 0xFFFFU &&
            is_dup_broadcast_and_record(&hdr, frame[0], esp_timer_get_time())) {
            portENTER_CRITICAL(&s_state_lock);
            s_state.rx_bcast_dedup++;
            portEXIT_CRITICAL(&s_state_lock);
            return;
        }
    }

    portENTER_CRITICAL(&s_state_lock);
    s_state.rx_count++;
    uint8_t cached_ch = s_state.channel;
    portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
    char summary[128];
    uint8_t len = frame ? frame[0] : 0;
    int rssi = frame_info ? frame_info->rssi : 0;
    unsigned int lqi = frame_info ? frame_info->lqi : 0;
    unsigned int ch = cached_ch;
    unsigned int fp = (frame_info && frame_info->pending) ? 1U : 0U;

    format_mac_summary(frame, summary, sizeof(summary));
    ESP_LOGI(TAG, "RX len=%u rssi=%d lqi=%u ch=%u fp=%u %s",
             len, rssi, lqi, ch, fp, summary);
#else
    (void)cached_ch;
#endif

    if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].receive_done) {
        s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].receive_done(frame, frame_info);
    }
}

static void flush_deferred_rx(void)
{
    bool deferred = false;
    bool wake_rx = false;
    uint8_t deferred_ch = 0;
    uint8_t tx_ch = 0;

    portENTER_CRITICAL(&s_state_lock);
    s_tx_in_flight = false;
    s_tx_start_us = 0;
    deferred = s_deferred_rx;
    s_deferred_rx = false;
    deferred_ch = s_deferred_rx_channel;
    tx_ch = s_tx_channel;
    wake_rx = s_rx_deferred_by_tx;
    s_rx_deferred_by_tx = false;
    portEXIT_CRITICAL(&s_state_lock);

    if (deferred) {
        if (deferred_ch != tx_ch) {
            esp_err_t err = __real_esp_radio_spinel_receive(deferred_ch, ESP_RADIO_SPINEL_ZIGBEE);
            if (err == ESP_OK) {
                portENTER_CRITICAL(&s_state_lock);
                if (s_state.channel != deferred_ch) {
                    s_state.channel = deferred_ch;
                    s_state.identity_seq++;
                }
                portEXIT_CRITICAL(&s_state_lock);
            }
            ESP_LOGI(TAG, "RX_LISTEN(deferred) ch=%u -> %s", deferred_ch, esp_err_to_name(err));
        } else {
            portENTER_CRITICAL(&s_state_lock);
            if (s_state.channel != deferred_ch) {
                s_state.channel = deferred_ch;
                s_state.identity_seq++;
            }
            portEXIT_CRITICAL(&s_state_lock);
        }
    }

    if (wake_rx) {
        wake_zigbee_mainloop();
    }
}

static void check_tx_in_flight_timeout(int64_t now_us, bool restore_deferred_rx)
{
    bool expired = false;
    int64_t elapsed_ms = 0;
    uint8_t tx_ch = 0;
    bool deferred = false;
    uint8_t deferred_ch = 0;
    bool wake_rx = false;

    portENTER_CRITICAL(&s_state_lock);
    if (s_tx_in_flight && (now_us - s_tx_start_us) >= TX_IN_FLIGHT_TIMEOUT_US) {
        expired = true;
        elapsed_ms = (now_us - s_tx_start_us) / 1000LL;
        tx_ch = s_tx_channel;
        deferred = s_deferred_rx;
        deferred_ch = s_deferred_rx_channel;
        wake_rx = s_rx_deferred_by_tx;
        s_tx_in_flight = false;
        s_tx_start_us = 0;
        s_deferred_rx = false;
        s_rx_deferred_by_tx = false;
    }
    portEXIT_CRITICAL(&s_state_lock);

    if (!expired) {
        return;
    }

    portENTER_CRITICAL(&s_state_lock);
    s_state.tx_timeouts++;
    portEXIT_CRITICAL(&s_state_lock);

    diag_record_error("radio tx timeout ch=%u", tx_ch);
    ESP_LOGW(TAG, "TX in-flight safety timeout after %" PRId64 " ms (ch=%u); force-clearing",
             elapsed_ms, tx_ch);

    if (restore_deferred_rx && deferred) {
        esp_err_t err = __real_esp_radio_spinel_receive(deferred_ch, ESP_RADIO_SPINEL_ZIGBEE);
        if (err == ESP_OK) {
            portENTER_CRITICAL(&s_state_lock);
            if (s_state.channel != deferred_ch) {
                s_state.channel = deferred_ch;
                s_state.identity_seq++;
            }
            portEXIT_CRITICAL(&s_state_lock);
        }
        ESP_LOGI(TAG, "RX_LISTEN(timeout-recovery) ch=%u -> %s", deferred_ch, esp_err_to_name(err));
    }

    if (!restore_deferred_rx && wake_rx) {
        wake_zigbee_mainloop();
    }
}

static void hook_transmit_done(const uint8_t *frame, const uint8_t *ack,
                               esp_ieee802154_frame_info_t *ack_frame_info)
{
    portENTER_CRITICAL(&s_state_lock);
    s_state.tx_done_count++;
    portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
    uint8_t len = frame ? frame[0] : 0;
    uint8_t seq = (frame && len >= 3) ? frame[3] : 0;
    if (ack && ack[0] >= 3) {
        uint8_t ack_len = ack[0];
        uint8_t ack_fp = (ack[1] >> 4) & 0x01U;
        uint8_t ack_seq = ack[3];
        ESP_LOGI(TAG, "TX_DONE len=%u seq=%u ack_len=%u ack_seq=%u fp=%u",
                 len, seq, ack_len, ack_seq, ack_fp);
    } else {
        ESP_LOGI(TAG, "TX_DONE len=%u seq=%u ack=none", len, seq);
    }
#endif

    flush_deferred_rx();

    if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_done) {
        s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_done(frame, ack, ack_frame_info);
    }
}

static void hook_transmit_failed(esp_ieee802154_tx_error_t error)
{
    portENTER_CRITICAL(&s_state_lock);
    s_state.tx_fail_count++;
    s_state.last_tx_err = (uint8_t)error;
    if (error == ESP_IEEE802154_TX_ERR_CCA_BUSY) {
        s_state.tx_fail_cca_busy++;
    } else if (error == ESP_IEEE802154_TX_ERR_NO_ACK) {
        s_state.tx_fail_no_ack++;
    } else {
        s_state.tx_fail_other++;
    }
    portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
    ESP_LOGW(TAG, "TX_FAIL err=%s (%d)", tx_err_str(error), (int)error);
#endif

    flush_deferred_rx();

    if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_failed) {
        s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_failed(error);
    }
}

static void hook_transmit_started(const uint8_t *frame)
{
    if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_started) {
        s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_started(frame);
    }
}

void radio_hook_init(void)
{
    portENTER_CRITICAL(&s_state_lock);
    memset(&s_state, 0, sizeof(s_state));
    s_tx_in_flight = false;
    s_tx_start_us = 0;
    s_tx_channel = 0;
    s_deferred_rx = false;
    s_deferred_rx_channel = 0;
    s_rx_deferred_by_tx = false;
    s_vtx_pending = false;
    memset(s_vtx_frame, 0, sizeof(s_vtx_frame));
    memset(s_bcast_dedup, 0, sizeof(s_bcast_dedup));
    s_bcast_dedup_head = 0;
    portEXIT_CRITICAL(&s_state_lock);

    if (s_zb_wake_fd < 0) {
        s_zb_wake_fd = eventfd(0, 0);
        if (s_zb_wake_fd < 0) {
            ESP_LOGE(TAG, "Failed to create Zigbee wakeup eventfd (errno=%d)", errno);
        }
    }
    tunnel_register_rx_callback(on_tunnel_rx_notify, NULL);
    ESP_LOGI(TAG, "Spinel radio hook ready (wake_fd=%d)", s_zb_wake_fd);
}

void radio_hook_get_state(radio_hook_local_state_t *out_state)
{
    if (!out_state) {
        return;
    }
    portENTER_CRITICAL(&s_state_lock);
    *out_state = s_state;
    portEXIT_CRITICAL(&s_state_lock);
}

void __wrap_esp_radio_spinel_set_callbacks(const esp_radio_spinel_callbacks_t aCallbacks,
                                           esp_radio_spinel_idx_t idx)
{
    if (idx < 0 || idx >= ESP_RADIO_SPINEL_MAX) {
        __real_esp_radio_spinel_set_callbacks(aCallbacks, idx);
        return;
    }

    s_real_callbacks[idx] = aCallbacks;
    if (idx != ESP_RADIO_SPINEL_ZIGBEE) {
        __real_esp_radio_spinel_set_callbacks(aCallbacks, idx);
        return;
    }

    esp_radio_spinel_callbacks_t wrapped = aCallbacks;
    if (aCallbacks.receive_done) {
        wrapped.receive_done = hook_receive_done;
    }
    if (aCallbacks.transmit_done) {
        wrapped.transmit_done = hook_transmit_done;
    }
    if (aCallbacks.transmit_failed) {
        wrapped.transmit_failed = hook_transmit_failed;
    }
    if (aCallbacks.transmit_started) {
        wrapped.transmit_started = hook_transmit_started;
    }

    ESP_LOGI(TAG, "Spinel radio hook installed (rx=%p tx_done=%p tx_fail=%p tx_start=%p)",
             aCallbacks.receive_done, aCallbacks.transmit_done,
             aCallbacks.transmit_failed, aCallbacks.transmit_started);
    __real_esp_radio_spinel_set_callbacks(wrapped, idx);
}

esp_err_t __wrap_esp_radio_spinel_set_panid(uint16_t panid, esp_radio_spinel_idx_t idx)
{
    esp_err_t err = __real_esp_radio_spinel_set_panid(panid, idx);
    if (idx == ESP_RADIO_SPINEL_ZIGBEE) {
        bool ok = (err == ESP_OK);
        portENTER_CRITICAL(&s_state_lock);
        if (s_state.pan_id != panid || s_state.pan_id_set != ok) {
            s_state.pan_id = panid;
            s_state.pan_id_set = ok;
            s_state.identity_seq++;
        }
        portEXIT_CRITICAL(&s_state_lock);
        ESP_LOGI(TAG, "SET PAN=0x%04x -> %s", panid, esp_err_to_name(err));
    }
    return err;
}

esp_err_t __wrap_esp_radio_spinel_set_short_address(uint16_t short_address, esp_radio_spinel_idx_t idx)
{
    esp_err_t err = __real_esp_radio_spinel_set_short_address(short_address, idx);
    if (idx == ESP_RADIO_SPINEL_ZIGBEE) {
        bool ok = (err == ESP_OK);
        portENTER_CRITICAL(&s_state_lock);
        if (s_state.short_addr != short_address || s_state.short_addr_set != ok) {
            s_state.short_addr = short_address;
            s_state.short_addr_set = ok;
            s_state.identity_seq++;
        }
        portEXIT_CRITICAL(&s_state_lock);
        ESP_LOGI(TAG, "SET SHORT=0x%04x -> %s", short_address, esp_err_to_name(err));
    }
    return err;
}

esp_err_t __wrap_esp_radio_spinel_set_extended_address(uint8_t *ext_address, esp_radio_spinel_idx_t idx)
{
    esp_err_t err = __real_esp_radio_spinel_set_extended_address(ext_address, idx);
    if (idx == ESP_RADIO_SPINEL_ZIGBEE && ext_address) {
        bool ok = (err == ESP_OK);
        /* OpenThread Spinel receives big-endian otExtAddress; store little-endian wire order. */
        uint8_t le_ext[8];
        for (size_t i = 0; i < sizeof(le_ext); i++) {
            le_ext[i] = ext_address[7 - i];
        }
        portENTER_CRITICAL(&s_state_lock);
        if (memcmp(s_state.ext_addr, le_ext, sizeof(le_ext)) != 0 || s_state.ext_addr_set != ok) {
            memcpy(s_state.ext_addr, le_ext, sizeof(le_ext));
            s_state.ext_addr_set = ok;
            s_state.identity_seq++;
        }
        portEXIT_CRITICAL(&s_state_lock);
        ESP_LOGI(TAG, "SET EXT=%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x -> %s",
                 le_ext[7], le_ext[6], le_ext[5], le_ext[4],
                 le_ext[3], le_ext[2], le_ext[1], le_ext[0],
                 esp_err_to_name(err));
    }
    return err;
}

esp_err_t __wrap_esp_radio_spinel_receive(uint8_t channel, esp_radio_spinel_idx_t idx)
{
    if (idx == ESP_RADIO_SPINEL_ZIGBEE) {
        check_tx_in_flight_timeout(esp_timer_get_time(), false);

        bool tx_busy = false;
        uint8_t tx_ch = 0;

        portENTER_CRITICAL(&s_state_lock);
        if (s_tx_in_flight) {
            tx_busy = true;
            tx_ch = s_tx_channel;
            s_deferred_rx = true;
            s_deferred_rx_channel = channel;
        }
        portEXIT_CRITICAL(&s_state_lock);

        if (tx_busy) {
            ESP_LOGW(TAG, "Deferring RX_LISTEN ch=%u while TX in flight (ch=%u)", channel, tx_ch);
            return ESP_OK;
        }
    }

    esp_err_t err = __real_esp_radio_spinel_receive(channel, idx);
    if (idx == ESP_RADIO_SPINEL_ZIGBEE) {
        bool changed = false;
        portENTER_CRITICAL(&s_state_lock);
        if (s_state.channel != channel) {
            s_state.channel = channel;
            s_state.identity_seq++;
            changed = true;
        }
        portEXIT_CRITICAL(&s_state_lock);
        if (changed || err != ESP_OK) {
            ESP_LOGI(TAG, "RX_LISTEN ch=%u -> %s", channel, esp_err_to_name(err));
        }
    }
    return err;
}

static bool build_tunnel_frame_from_psdu(const uint8_t *frame, uint8_t channel,
                                         tunnel_zigbee_frame_t *out_tframe)
{
    if (!frame || !out_tframe || frame[0] < 3U || frame[0] > TUNNEL_MAX_PSDU_LEN) {
        return false;
    }
    memset(out_tframe, 0, sizeof(*out_tframe));
    out_tframe->channel = channel;
    out_tframe->psdu_len = frame[0];
    memcpy(out_tframe->psdu, frame + 1, out_tframe->psdu_len);
    if (out_tframe->psdu_len >= 5U) {
        uint16_t fcs = ieee802154_crc16(out_tframe->psdu, (size_t)(out_tframe->psdu_len - 2U));
        out_tframe->psdu[out_tframe->psdu_len - 2U] = (uint8_t)(fcs & 0xFFU);
        out_tframe->psdu[out_tframe->psdu_len - 1U] = (uint8_t)((fcs >> 8) & 0xFFU);
    }
    return true;
}

esp_err_t __wrap_esp_radio_spinel_transmit(uint8_t *frame, uint8_t channel, bool cca,
                                           esp_radio_spinel_idx_t idx)
{
    if (idx == ESP_RADIO_SPINEL_ZIGBEE) {
        mac_hdr_info_t hdr;
        bool parsed = parse_mac_header(frame, &hdr);

        radio_hook_local_state_t local;
        portENTER_CRITICAL(&s_state_lock);
        local = s_state;
        portEXIT_CRITICAL(&s_state_lock);

        tunnel_peer_identity_t peer;
        bool has_peer = tunnel_get_last_peer_identity(&peer);

        bool local_joined = local.pan_id_set && local.pan_id != 0xFFFFU &&
                            local.short_addr_set && local.short_addr != 0xFFFEU;
        bool same_pan_peer = local_joined && has_peer && peer.hello_received &&
                             peer.pan_id_set && peer.pan_id == local.pan_id;

        bool dst_matches_peer = false;
        if (same_pan_peer && parsed && hdr.dst_mode != 0 &&
            (hdr.dst_pan == local.pan_id || hdr.dst_pan == 0xFFFFU)) {
            if (hdr.dst_mode == 2 && peer.short_addr_set &&
                peer.short_addr != 0xFFFFU && peer.short_addr != 0xFFFEU &&
                peer.short_addr != local.short_addr &&
                hdr.dst_short == peer.short_addr) {
                dst_matches_peer = true;
            } else if (hdr.dst_mode == 3 && peer.ext_addr_set &&
                       (!local.ext_addr_set || memcmp(hdr.dst_ext, local.ext_addr, 8) != 0) &&
                       memcmp(hdr.dst_ext, peer.ext_addr, 8) == 0) {
                dst_matches_peer = true;
            }
        }

        if (dst_matches_peer && frame && frame[0] >= 3U && frame[0] <= TUNNEL_MAX_PSDU_LEN) {
            bool busy = false;
            portENTER_CRITICAL(&s_state_lock);
            busy = s_vtx_pending;
            portEXIT_CRITICAL(&s_state_lock);
            if (busy) {
                portENTER_CRITICAL(&s_state_lock);
                s_state.tx_submit_fail++;
                portEXIT_CRITICAL(&s_state_lock);
                diag_record_error("radio vtx busy");
                ESP_LOGW(TAG, "Virtual TX already pending; rejecting concurrent peer TX");
                return ESP_FAIL;
            }

            tunnel_zigbee_frame_t tframe;
            build_tunnel_frame_from_psdu(frame, channel, &tframe);
            esp_err_t qerr = tunnel_enqueue_tx_frame(&tframe);

            portENTER_CRITICAL(&s_state_lock);
            if (s_vtx_pending) {
                s_state.tx_submit_fail++;
                portEXIT_CRITICAL(&s_state_lock);
                diag_record_error("radio vtx busy");
                ESP_LOGW(TAG, "Virtual TX raced while enqueueing");
                return ESP_FAIL;
            }
            s_vtx_frame[0] = frame[0];
            memcpy(s_vtx_frame + 1, frame + 1, frame[0]);
            s_vtx_channel = channel;
            s_vtx_seq = hdr.seq;
            s_vtx_ack_req = hdr.ack_req;
            s_vtx_ok = (qerr == ESP_OK);
            s_vtx_err = ESP_IEEE802154_TX_ERR_NO_ACK;
            s_vtx_pending = true;

            s_state.tx_count++;
            if (qerr == ESP_OK) {
                s_state.vtx_unicast_ok++;
            } else {
                s_state.vtx_unicast_fail++;
            }
            portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
            char summary[128];
            format_mac_summary(frame, summary, sizeof(summary));
            ESP_LOGI(TAG, "VTX ch=%u len=%u queued=%s %s",
                     channel, frame[0], esp_err_to_name(qerr), summary);
#endif
            wake_zigbee_mainloop();
            return ESP_OK;
        }

        bool should_mirror = false;
        tunnel_zigbee_frame_t mirror_tframe;
        if (peer.online && same_pan_peer && parsed &&
            hdr.frame_type == 1 && hdr.dst_mode == 2 &&
            hdr.dst_short == 0xFFFFU && hdr.dst_pan == local.pan_id &&
            (peer.channel == 0 || peer.channel == channel) &&
            frame[0] >= 5U && frame[0] <= TUNNEL_MAX_PSDU_LEN &&
            build_tunnel_frame_from_psdu(frame, channel, &mirror_tframe)) {
            should_mirror = true;
        }

        int64_t tx_now_us = esp_timer_get_time();
        portENTER_CRITICAL(&s_state_lock);
        s_state.tx_count++;
        s_tx_in_flight = true;
        s_tx_start_us = tx_now_us;
        s_tx_channel = channel;
        s_deferred_rx = false;
        portEXIT_CRITICAL(&s_state_lock);

        esp_err_t err = __real_esp_radio_spinel_transmit(frame, channel, cca, idx);
        if (err == ESP_OK) {
            esp_err_t mirror_err = ESP_ERR_INVALID_STATE;
            if (should_mirror) {
                mirror_err = tunnel_enqueue_tx_frame(&mirror_tframe);
                if (mirror_err == ESP_OK) {
                    portENTER_CRITICAL(&s_state_lock);
                    s_state.tx_bcast_mirrored++;
                    portEXIT_CRITICAL(&s_state_lock);
                }
            }
#if ZREL_RADIO_HOOK_TRACE
            char summary[128];
            uint8_t len = frame ? frame[0] : 0;
            format_mac_summary(frame, summary, sizeof(summary));
            if (should_mirror) {
                ESP_LOGI(TAG, "TX+MIRROR(%s) ch=%u len=%u cca=%d %s",
                         esp_err_to_name(mirror_err), channel, len, cca ? 1 : 0, summary);
            } else {
                ESP_LOGI(TAG, "TX ch=%u len=%u cca=%d %s", channel, len, cca ? 1 : 0, summary);
            }
#endif
        } else {
            portENTER_CRITICAL(&s_state_lock);
            s_tx_in_flight = false;
            s_tx_start_us = 0;
            s_deferred_rx = false;
            s_state.tx_submit_fail++;
            portEXIT_CRITICAL(&s_state_lock);
            diag_record_error("radio tx submit %s", esp_err_to_name(err));
            ESP_LOGW(TAG, "TX submit failed (ch=%u): %s", channel, esp_err_to_name(err));
        }
        return err;
    }

    return __real_esp_radio_spinel_transmit(frame, channel, cca, idx);
}

static void deliver_pending_virtual_tx(void)
{
    bool pending = false;
    uint8_t frame_copy[1 + TUNNEL_MAX_PSDU_LEN];
    uint8_t ch = 0;
    uint8_t seq = 0;
    bool ack_req = false;
    bool ok = false;
    esp_ieee802154_tx_error_t tx_err = ESP_IEEE802154_TX_ERR_NO_ACK;

    portENTER_CRITICAL(&s_state_lock);
    if (s_vtx_pending) {
        pending = true;
        memcpy(frame_copy, s_vtx_frame, sizeof(frame_copy));
        ch = s_vtx_channel;
        seq = s_vtx_seq;
        ack_req = s_vtx_ack_req;
        ok = s_vtx_ok;
        tx_err = s_vtx_err;
        s_vtx_pending = false;
    }
    portEXIT_CRITICAL(&s_state_lock);

    if (!pending) {
        return;
    }

    if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_started) {
        s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_started(frame_copy);
    }

    if (ok) {
        uint8_t ack[6] = {0};
        if (ack_req) {
            ack[0] = 5;
            ack[1] = 0x02;
            ack[2] = 0x00;
            ack[3] = seq;
            uint16_t fcs = ieee802154_crc16(&ack[1], 3);
            ack[4] = (uint8_t)(fcs & 0xFFU);
            ack[5] = (uint8_t)((fcs >> 8) & 0xFFU);
        }

        esp_ieee802154_frame_info_t ack_info;
        memset(&ack_info, 0, sizeof(ack_info));
        ack_info.pending = false;
        ack_info.process = true;
        ack_info.channel = ch;
        ack_info.rssi = -30;
        ack_info.lqi = 255;
        ack_info.timestamp = (uint64_t)esp_timer_get_time();

        portENTER_CRITICAL(&s_state_lock);
        s_state.tx_done_count++;
        portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
        if (ack_req) {
            ESP_LOGI(TAG, "VTX_DONE len=%u seq=%u ack_len=5 ack_seq=%u fp=0",
                     frame_copy[0], seq, seq);
        } else {
            ESP_LOGI(TAG, "VTX_DONE len=%u seq=%u ack=none", frame_copy[0], seq);
        }
#endif
        if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_done) {
            s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_done(
                frame_copy, ack_req ? ack : NULL, &ack_info);
        }
    } else {
        portENTER_CRITICAL(&s_state_lock);
        s_state.tx_fail_count++;
        portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
        ESP_LOGW(TAG, "VTX_FAIL err=%s (%d) seq=%u", tx_err_str(tx_err), (int)tx_err, seq);
#endif
        if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_failed) {
            s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].transmit_failed(tx_err);
        }
    }
}

static void drain_tunneled_rx(void)
{
    int processed = 0;

    for (; processed < VRX_MAX_BATCH; processed++) {
        bool tx_busy = false;
        portENTER_CRITICAL(&s_state_lock);
        if (s_tx_in_flight) {
            tx_busy = true;
            s_rx_deferred_by_tx = true;
        }
        portEXIT_CRITICAL(&s_state_lock);
        if (tx_busy) {
            return;
        }

        tunnel_zigbee_frame_t tframe;
        if (!tunnel_dequeue_rx_frame(&tframe)) {
            break;
        }

        if (tframe.psdu_len < 3U || tframe.psdu_len > TUNNEL_MAX_PSDU_LEN) {
            portENTER_CRITICAL(&s_state_lock);
            s_state.vrx_dropped++;
            portEXIT_CRITICAL(&s_state_lock);
            continue;
        }

        uint8_t rx_frame[1 + TUNNEL_MAX_PSDU_LEN];
        rx_frame[0] = tframe.psdu_len;
        memcpy(rx_frame + 1, tframe.psdu, tframe.psdu_len);

        mac_hdr_info_t hdr;
        if (!parse_mac_header(rx_frame, &hdr)) {
            portENTER_CRITICAL(&s_state_lock);
            s_state.vrx_dropped++;
            portEXIT_CRITICAL(&s_state_lock);
            continue;
        }

        radio_hook_local_state_t local;
        portENTER_CRITICAL(&s_state_lock);
        local = s_state;
        portEXIT_CRITICAL(&s_state_lock);

        bool joined = local.pan_id_set && local.pan_id != 0xFFFFU;
        bool ch_ok = (tframe.channel == 0 || local.channel == 0 || tframe.channel == local.channel);
        bool pan_ok = (hdr.dst_mode == 0 || hdr.dst_pan == local.pan_id || hdr.dst_pan == 0xFFFFU);
        bool dst_ok = true;
        if (hdr.dst_mode == 2 && hdr.dst_short != 0xFFFFU) {
            dst_ok = local.short_addr_set && (hdr.dst_short == local.short_addr);
        } else if (hdr.dst_mode == 3) {
            dst_ok = local.ext_addr_set && (memcmp(hdr.dst_ext, local.ext_addr, 8) == 0);
        }
        bool self_src = (hdr.src_mode == 2 && local.short_addr_set && hdr.src_short == local.short_addr) ||
                        (hdr.src_mode == 3 && local.ext_addr_set && memcmp(hdr.src_ext, local.ext_addr, 8) == 0);

        if (!joined || !ch_ok || hdr.frame_type == 2 || !pan_ok || !dst_ok || self_src) {
            portENTER_CRITICAL(&s_state_lock);
            s_state.vrx_dropped++;
            portEXIT_CRITICAL(&s_state_lock);
            continue;
        }

        int64_t now_us = esp_timer_get_time();
        if (is_dup_broadcast_and_record(&hdr, tframe.psdu_len, now_us)) {
            portENTER_CRITICAL(&s_state_lock);
            s_state.vrx_bcast_dedup++;
            portEXIT_CRITICAL(&s_state_lock);
            continue;
        }

        uint8_t rx_ch = local.channel ? local.channel : tframe.channel;
        esp_ieee802154_frame_info_t frame_info;
        memset(&frame_info, 0, sizeof(frame_info));
        frame_info.pending = false;
        frame_info.process = true;
        frame_info.channel = rx_ch;
        frame_info.rssi = -30;
        frame_info.lqi = 255;
        frame_info.timestamp = (uint64_t)now_us;

        portENTER_CRITICAL(&s_state_lock);
        s_state.rx_count++;
        s_state.vrx_injected++;
        portEXIT_CRITICAL(&s_state_lock);

#if ZREL_RADIO_HOOK_TRACE
        char summary[96];
        format_mac_summary(rx_frame, summary, sizeof(summary));
        ESP_LOGI(TAG, "VRX len=%u ch=%u %s", rx_frame[0], rx_ch, summary);
#endif
        if (s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].receive_done) {
            s_real_callbacks[ESP_RADIO_SPINEL_ZIGBEE].receive_done(rx_frame, &frame_info);
        }
    }

    if (processed == VRX_MAX_BATCH) {
        wake_zigbee_mainloop();
    }
}

void __wrap_esp_radio_spinel_radio_update(esp_radio_spinel_mainloop_context_t *mainloop_context,
                                          esp_radio_spinel_idx_t idx)
{
    __real_esp_radio_spinel_radio_update(mainloop_context, idx);
    if (idx == ESP_RADIO_SPINEL_ZIGBEE && mainloop_context) {
        if (s_zb_wake_fd >= 0) {
            FD_SET(s_zb_wake_fd, &mainloop_context->read_fds);
            if (s_zb_wake_fd > mainloop_context->max_fd) {
                mainloop_context->max_fd = s_zb_wake_fd;
            }
        }
        bool pending = false;
        bool tx_in_flight = false;
        int64_t tx_start_us = 0;
        portENTER_CRITICAL(&s_state_lock);
        pending = s_vtx_pending;
        tx_in_flight = s_tx_in_flight;
        tx_start_us = s_tx_start_us;
        portEXIT_CRITICAL(&s_state_lock);
        if (pending) {
            mainloop_context->timeout.tv_sec = 0;
            mainloop_context->timeout.tv_usec = 0;
        } else if (tx_in_flight) {
            int64_t now_us = esp_timer_get_time();
            int64_t deadline_us = tx_start_us + TX_IN_FLIGHT_TIMEOUT_US;
            int64_t rem_us = (deadline_us > now_us) ? (deadline_us - now_us) : 0;
            time_t rem_sec = (time_t)(rem_us / 1000000LL);
            suseconds_t rem_usec = (suseconds_t)(rem_us % 1000000LL);
            if (mainloop_context->timeout.tv_sec < 0 ||
                mainloop_context->timeout.tv_sec > rem_sec ||
                (mainloop_context->timeout.tv_sec == rem_sec &&
                 mainloop_context->timeout.tv_usec > rem_usec)) {
                mainloop_context->timeout.tv_sec = rem_sec;
                mainloop_context->timeout.tv_usec = rem_usec;
            }
        }
    }
}

void __wrap_esp_radio_spinel_radio_process(esp_radio_spinel_mainloop_context_t *mainloop_context,
                                           esp_radio_spinel_idx_t idx)
{
    __real_esp_radio_spinel_radio_process(mainloop_context, idx);
    if (idx == ESP_RADIO_SPINEL_ZIGBEE) {
        if (s_zb_wake_fd >= 0 && mainloop_context &&
            FD_ISSET(s_zb_wake_fd, &mainloop_context->read_fds)) {
            drain_zb_wake_fd();
        }
        check_tx_in_flight_timeout(esp_timer_get_time(), true);
        deliver_pending_virtual_tx();
        drain_tunneled_rx();
    }
}
