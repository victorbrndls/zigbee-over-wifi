#include "ota_http.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "diag.h"
#include "esp_app_desc.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "ota.h"
#include "tunnel.h"
#include "zrel_config.h"

static const char *TAG = "zrel_ota_http";

#if ZREL_ACTIVE_OTA_HTTP_ENABLED

#define OTA_MAX_IMAGE_BYTES (3U * 1024U * 1024U)

static httpd_handle_t s_httpd;

static esp_err_t send_json_resp(httpd_req_t *req, const char *http_status, bool close_conn,
                                const char *json)
{
    httpd_resp_set_status(req, http_status);
    httpd_resp_set_type(req, "application/json");
    if (close_conn) {
        httpd_resp_set_hdr(req, "Connection", "close");
    }
    return httpd_resp_send(req, json, HTTPD_RESP_USE_STRLEN);
}

static void json_escape(const char *src, char *dst, size_t dst_len)
{
    if (!dst || dst_len == 0U) {
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src && src[i] != '\0' && j + 2U < dst_len; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
        } else if ((unsigned char)c < 0x20U) {
            c = ' ';
        }
        dst[j++] = c;
    }
    dst[j] = '\0';
}

static esp_err_t send_json_error(httpd_req_t *req, const char *http_status, const char *msg)
{
    char body[256];
    char safe_msg[180];
    json_escape(msg, safe_msg, sizeof(safe_msg));
    snprintf(body, sizeof(body), "{\"status\":\"error\",\"error\":\"%s\"}\n", safe_msg);
    return send_json_resp(req, http_status, true, body);
}

static const char *map_tunnel_status_http(tunnel_ota_status_t st, esp_err_t err)
{
    if (err == ESP_ERR_TIMEOUT || st == TUNNEL_OTA_ERR_TIMEOUT) {
        return "504 Gateway Timeout";
    }
    if (st == TUNNEL_OTA_ERR_DISCONNECTED) {
        return "503 Service Unavailable";
    }
    if (st == TUNNEL_OTA_ERR_BUSY) {
        return "409 Conflict";
    }
    if (st == TUNNEL_OTA_ERR_ROLE_MISMATCH || st == TUNNEL_OTA_ERR_INVALID_IMAGE ||
        st == TUNNEL_OTA_ERR_TOO_LARGE || st == TUNNEL_OTA_ERR_OFFSET) {
        return "400 Bad Request";
    }
    return "502 Bad Gateway";
}

static int recv_exact_chunk(httpd_req_t *req, uint8_t *buf, size_t want)
{
    size_t got = 0;
    int timeouts = 0;
    while (got < want) {
        int r = httpd_req_recv(req, (char *)(buf + got), want - got);
        if (r > 0) {
            got += (size_t)r;
            timeouts = 0;
            continue;
        }
        if (r == HTTPD_SOCK_ERR_TIMEOUT && timeouts < 2) {
            timeouts++;
            continue;
        }
        return -1;
    }
    return (int)got;
}

static bool buf_appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    if (!buf || !pos || *pos >= cap) {
        return false;
    }
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= cap - *pos) {
        return false;
    }
    *pos += (size_t)n;
    return true;
}

static bool append_diag_node(char *buf, size_t cap, size_t *pos, const zrel_diag_snapshot_t *d)
{
    char disc_esc[ZREL_DIAG_DISCONNECT_REASON_LEN * 2U];
    json_escape(d->tunnel_last_disconnect_reason, disc_esc, sizeof(disc_esc));

    if (!buf_appendf(buf, cap, pos,
                     "{\"status\":\"ok\","
                     "\"uptime_sec\":%" PRIu32 ","
                     "\"free_heap\":%" PRIu32 ","
                     "\"min_free_heap\":%" PRIu32 ","
                     "\"trace_enabled\":%s,"
                     "\"wifi\":{"
                     "\"rssi\":%d,"
                     "\"channel\":%u,"
                     "\"disconnects\":%" PRIu32 ","
                     "\"last_reason\":%u"
                     "},"
                     "\"tunnel\":{"
                     "\"connected\":%s,"
                     "\"rtt_ms\":%" PRId32 ","
                     "\"tx_frames\":%" PRIu32 ","
                     "\"rx_frames\":%" PRIu32 ","
                     "\"drop_tx\":%" PRIu32 ","
                     "\"drop_tx_disconnected\":%" PRIu32 ","
                     "\"drop_tx_queue_full\":%" PRIu32 ","
                     "\"drop_tx_on_disconnect\":%" PRIu32 ","
                     "\"drop_rx\":%" PRIu32 ","
                     "\"drop_rx_queue_full\":%" PRIu32 ","
                     "\"drop_rx_on_disconnect\":%" PRIu32 ","
                     "\"reconnects\":%" PRIu32 ","
                     "\"tls_rejected\":%" PRIu32 ","
                     "\"last_disconnect_reason\":\"%s\""
                     "},"
                     "\"radio\":{"
                     "\"pan_id\":\"0x%04x\","
                     "\"short_addr\":\"0x%04x\","
                     "\"channel\":%u,"
                     "\"tx\":%" PRIu32 ","
                     "\"tx_done\":%" PRIu32 ","
                     "\"tx_fail\":%" PRIu32 ","
                     "\"tx_fail_cca_busy\":%" PRIu32 ","
                     "\"tx_fail_no_ack\":%" PRIu32 ","
                     "\"tx_fail_other\":%" PRIu32 ","
                     "\"tx_submit_fail\":%" PRIu32 ","
                     "\"tx_timeouts\":%" PRIu32 ","
                     "\"last_tx_err\":%u,"
                     "\"rx\":%" PRIu32 ","
                     "\"vtx_ok\":%" PRIu32 ","
                     "\"vtx_fail\":%" PRIu32 ","
                     "\"bcast_mirrored\":%" PRIu32 ","
                     "\"vrx_injected\":%" PRIu32 ","
                     "\"vrx_dropped\":%" PRIu32 ","
                     "\"rx_bcast_dedup\":%" PRIu32 ","
                     "\"vrx_bcast_dedup\":%" PRIu32
                     "},"
                     "\"zigbee\":{"
                     "\"joined\":%s,"
                     "\"max_children\":%u,"
                     "\"neighbors\":%u,"
                     "\"children\":%u,"
                     "\"routes\":%u,"
                     "\"nwk_fc\":%" PRIu32 ","
                     "\"peer_in_neighbors\":%s,"
                     "\"peer_lqi\":%u,"
                     "\"peer_cost\":%u,"
                     "\"peer_age\":%u,"
                     "\"nlme_status_total\":%" PRIu32 ","
                     "\"nlme_no_route\":%" PRIu32 ","
                     "\"nlme_bad_fc\":%" PRIu32 ","
                     "\"nlme_link_fail\":%" PRIu32 ","
                     "\"device_unavailable\":%" PRIu32 ","
                     "\"leave_count\":%" PRIu32 ","
                     "\"steering_fail\":%" PRIu32 ","
                     "\"last_nlme_status\":%u,"
                     "\"last_nlme_addr\":\"0x%04x\""
                     "},"
                     "\"recent_errors\":[",
                     d->uptime_sec,
                     d->free_heap,
                     d->min_free_heap,
                     d->trace_enabled ? "true" : "false",
                     (int)d->wifi_rssi,
                     (unsigned)d->wifi_channel,
                     d->wifi_disconnects,
                     (unsigned)d->wifi_last_reason,
                     d->tunnel_connected ? "true" : "false",
                     d->tunnel_rtt_ms,
                     d->tunnel_tx_frames,
                     d->tunnel_rx_frames,
                     d->tunnel_drop_tx_total,
                     d->tunnel_drop_tx_disconnected,
                     d->tunnel_drop_tx_queue_full,
                     d->tunnel_drop_tx_on_disconnect,
                     d->tunnel_drop_rx_total,
                     d->tunnel_drop_rx_queue_full,
                     d->tunnel_drop_rx_on_disconnect,
                     d->tunnel_reconnects,
                     d->tunnel_tls_rejected,
                     disc_esc,
                     (unsigned)d->zb_pan_id,
                     (unsigned)d->zb_short_addr,
                     (unsigned)d->zb_channel,
                     d->radio_tx_count,
                     d->radio_tx_done_count,
                     d->radio_tx_fail_count,
                     d->radio_tx_fail_cca_busy,
                     d->radio_tx_fail_no_ack,
                     d->radio_tx_fail_other,
                     d->radio_tx_submit_fail,
                     d->radio_tx_timeouts,
                     (unsigned)d->radio_last_tx_err,
                     d->radio_rx_count,
                     d->radio_vtx_ok,
                     d->radio_vtx_fail,
                     d->radio_bcast_mirrored,
                     d->radio_vrx_injected,
                     d->radio_vrx_dropped,
                     d->radio_rx_bcast_dedup,
                     d->radio_vrx_bcast_dedup,
                     d->zb_joined ? "true" : "false",
                     (unsigned)d->zb_max_children,
                     (unsigned)d->zb_neighbor_count,
                     (unsigned)d->zb_child_count,
                     (unsigned)d->zb_route_count,
                     d->zb_nwk_frame_counter,
                     d->zb_peer_in_neighbors ? "true" : "false",
                     (unsigned)d->zb_peer_lqi,
                     (unsigned)d->zb_peer_cost,
                     (unsigned)d->zb_peer_age,
                     d->zb_nlme_status_total,
                     d->zb_nlme_no_route,
                     d->zb_nlme_bad_fc,
                     d->zb_nlme_link_fail,
                     d->zb_device_unavailable,
                     d->zb_leave_count,
                     d->zb_steering_fail,
                     (unsigned)d->zb_last_nlme_status,
                     (unsigned)d->zb_last_nlme_addr)) {
        return false;
    }

    uint8_t count = (d->event_count <= ZREL_DIAG_MAX_EVENTS) ? d->event_count : ZREL_DIAG_MAX_EVENTS;
    for (uint8_t i = 0; i < count; i++) {
        char msg_esc[ZREL_DIAG_EVENT_MSG_LEN * 2U];
        json_escape(d->events[i].msg, msg_esc, sizeof(msg_esc));
        if (!buf_appendf(buf, cap, pos, "%s{\"uptime_sec\":%" PRIu32 ",\"msg\":\"%s\"}",
                         (i == 0U) ? "" : ",",
                         d->events[i].uptime_sec,
                         msg_esc)) {
            return false;
        }
    }

    return buf_appendf(buf, cap, pos, "]}");
}

static esp_err_t handle_diag(httpd_req_t *req)
{
    zrel_diag_snapshot_t local_diag;
    diag_collect_local(&local_diag);

    zrel_diag_snapshot_t remote_diag;
    esp_err_t rem_err = tunnel_fetch_peer_diag(&remote_diag, 2000U);

    const size_t resp_cap = 4096U;
    char *resp = malloc(resp_cap);
    if (!resp) {
        return send_json_error(req, "500 Internal Server Error", "Out of memory");
    }

    size_t pos = 0U;
    bool ok = buf_appendf(resp, resp_cap, &pos, "{\"local\":") &&
              append_diag_node(resp, resp_cap, &pos, &local_diag) &&
              buf_appendf(resp, resp_cap, &pos, ",\"remote\":");

    if (ok) {
        if (rem_err == ESP_OK) {
            ok = append_diag_node(resp, resp_cap, &pos, &remote_diag);
        } else {
            const char *rem_status = "disconnected";
            if (rem_err == ESP_ERR_NOT_SUPPORTED) {
                rem_status = "unsupported";
            } else if (rem_err == ESP_ERR_TIMEOUT) {
                rem_status = "timeout";
            }
            ok = buf_appendf(resp, resp_cap, &pos, "{\"status\":\"%s\"}", rem_status);
        }
    }
    if (ok) {
        ok = buf_appendf(resp, resp_cap, &pos, "}\n");
    }

    if (!ok) {
        free(resp);
        return send_json_error(req, "500 Internal Server Error", "Diagnostics response overflow");
    }

    esp_err_t send_err = send_json_resp(req, "200 OK", false, resp);
    free(resp);
    return send_err;
}

static esp_err_t handle_ota_status(httpd_req_t *req)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    const esp_app_desc_t *app_desc = esp_app_get_description();
    char sha_hex[17] = {0};
    (void)esp_app_get_elf_sha256(sha_hex, sizeof(sha_hex));

    bool tunnel_up = tunnel_is_connected();
    tunnel_peer_identity_t peer_id = {0};
    bool peer_online = tunnel_get_peer_identity(&peer_id);
    tunnel_peer_fw_info_t peer_fw = {0};
    bool peer_fw_ok = tunnel_get_peer_fw_info(&peer_fw);

    char resp[768];
    int n = snprintf(resp, sizeof(resp),
                     "{"
                     "\"local\":{"
                     "\"role\":\"%s\","
                     "\"partition\":\"%s\","
                     "\"next_partition\":\"%s\","
                     "\"version\":\"%s\","
                     "\"idf_ver\":\"%s\","
                     "\"compile_date\":\"%s\","
                     "\"compile_time\":\"%s\","
                     "\"elf_sha256\":\"%s\","
                     "\"ota_busy\":%s"
                     "},"
                     "\"remote\":{"
                     "\"tunnel_connected\":%s,"
                     "\"zigbee_hello_received\":%s,"
                     "\"short_addr\":\"0x%04x\","
                     "\"pan_id\":\"0x%04x\","
                     "\"channel\":%u,"
                     "\"fw_info_received\":%s,"
                     "\"role\":\"%s\","
                     "\"ota_capable\":%s,"
                     "\"partition\":\"%s\","
                     "\"version\":\"%s\","
                     "\"elf_sha256\":\"%s\""
                     "}"
                     "}\n",
                     ota_role_to_str(ota_get_running_role()),
                     running ? running->label : "",
                     next ? next->label : "",
                     app_desc ? app_desc->version : "",
                     app_desc ? app_desc->idf_ver : "",
                     app_desc ? app_desc->date : "",
                     app_desc ? app_desc->time : "",
                     sha_hex,
                     ota_is_busy() ? "true" : "false",
                     tunnel_up ? "true" : "false",
                     (peer_online && peer_id.hello_received) ? "true" : "false",
                     peer_id.short_addr,
                     peer_id.pan_id,
                     peer_id.channel,
                     peer_fw_ok ? "true" : "false",
                     peer_fw_ok ? ota_role_to_str((zrel_app_role_t)peer_fw.role) : "",
                     (peer_fw_ok && peer_fw.ota_capable) ? "true" : "false",
                     peer_fw_ok ? peer_fw.partition : "",
                     peer_fw_ok ? peer_fw.version : "",
                     peer_fw_ok ? peer_fw.elf_sha256 : "");
    if (n < 0 || n >= (int)sizeof(resp)) {
        return send_json_error(req, "500 Internal Server Error", "Status response overflow");
    }
    return send_json_resp(req, "200 OK", false, resp);
}

static esp_err_t handle_ota_local(httpd_req_t *req)
{
    if (req->content_len < (int)ZREL_OTA_HEADER_PREFIX_LEN) {
        return send_json_error(req, "400 Bad Request", "Content-Length missing or smaller than 320 bytes");
    }
    if ((uint32_t)req->content_len > OTA_MAX_IMAGE_BYTES) {
        return send_json_error(req, "400 Bad Request", "Firmware exceeds 3 MiB OTA slot size");
    }
    if (!ota_try_acquire_lock("http_local")) {
        return send_json_error(req, "409 Conflict", "Another OTA update is already in progress");
    }

    uint8_t *buf = malloc(TUNNEL_OTA_CHUNK_MAX);
    if (!buf) {
        ota_release_lock();
        return send_json_error(req, "500 Internal Server Error", "Out of memory");
    }

    uint32_t total = (uint32_t)req->content_len;
    size_t first_len = (total < TUNNEL_OTA_CHUNK_MAX) ? total : TUNNEL_OTA_CHUNK_MAX;
    if (recv_exact_chunk(req, buf, first_len) != (int)first_len) {
        free(buf);
        ota_release_lock();
        return send_json_error(req, "400 Bad Request", "HTTP upload aborted while reading image header");
    }

    char err_msg[128] = {0};
    esp_err_t err = ota_validate_image_prefix(buf, first_len, ZREL_APP_ROLE_SERVER,
                                              err_msg, sizeof(err_msg));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Rejected /ota/local upload: %s", err_msg);
        free(buf);
        ota_release_lock();
        return send_json_error(req, "400 Bad Request", err_msg);
    }

    ota_writer_t writer;
    err = ota_writer_begin(&writer, total, ZREL_APP_ROLE_SERVER, err_msg, sizeof(err_msg));
    if (err != ESP_OK) {
        free(buf);
        ota_release_lock();
        return send_json_error(req, "500 Internal Server Error", err_msg);
    }

    err = ota_writer_write(&writer, buf, first_len, err_msg, sizeof(err_msg));
    if (err != ESP_OK) {
        ota_writer_abort(&writer);
        free(buf);
        ota_release_lock();
        return send_json_error(req, "500 Internal Server Error", err_msg);
    }

    uint32_t offset = (uint32_t)first_len;
    while (offset < total) {
        uint32_t rem = total - offset;
        size_t want = (rem < TUNNEL_OTA_CHUNK_MAX) ? rem : TUNNEL_OTA_CHUNK_MAX;
        if (recv_exact_chunk(req, buf, want) != (int)want) {
            ota_writer_abort(&writer);
            free(buf);
            ota_release_lock();
            return send_json_error(req, "400 Bad Request", "HTTP upload interrupted before completion");
        }
        err = ota_writer_write(&writer, buf, want, err_msg, sizeof(err_msg));
        if (err != ESP_OK) {
            ota_writer_abort(&writer);
            free(buf);
            ota_release_lock();
            return send_json_error(req, "500 Internal Server Error", err_msg);
        }
        offset += (uint32_t)want;
    }

    const char *target_label = writer.part ? writer.part->label : "";
    err = ota_writer_finish(&writer, err_msg, sizeof(err_msg));
    free(buf);
    if (err != ESP_OK) {
        ota_writer_abort(&writer);
        ota_release_lock();
        return send_json_error(req,
                               err == ESP_ERR_OTA_VALIDATE_FAILED ? "400 Bad Request" : "500 Internal Server Error",
                               err_msg);
    }

    char resp[192];
    snprintf(resp, sizeof(resp),
             "{\"status\":\"ok\",\"target\":\"local\",\"partition\":\"%s\",\"bytes\":%" PRIu32 ",\"reboot_ms\":600}\n",
             target_label, total);
    esp_err_t resp_err = send_json_resp(req, "200 OK", true, resp);
    ota_release_lock();
    (void)ota_schedule_reboot_ms(600);
    return resp_err;
}

static esp_err_t handle_ota_remote(httpd_req_t *req)
{
    if (!tunnel_is_connected()) {
        return send_json_error(req, "503 Service Unavailable", "Site B tunnel peer is not connected");
    }
    if (req->content_len < (int)ZREL_OTA_HEADER_PREFIX_LEN) {
        return send_json_error(req, "400 Bad Request", "Content-Length missing or smaller than 320 bytes");
    }
    if ((uint32_t)req->content_len > OTA_MAX_IMAGE_BYTES) {
        return send_json_error(req, "400 Bad Request", "Firmware exceeds 3 MiB OTA slot size");
    }
    if (!ota_try_acquire_lock("http_remote")) {
        return send_json_error(req, "409 Conflict", "Another OTA update is already in progress");
    }

    uint8_t *buf = malloc(TUNNEL_OTA_CHUNK_MAX);
    if (!buf) {
        ota_release_lock();
        return send_json_error(req, "500 Internal Server Error", "Out of memory");
    }

    uint32_t total = (uint32_t)req->content_len;
    size_t first_len = (total < TUNNEL_OTA_CHUNK_MAX) ? total : TUNNEL_OTA_CHUNK_MAX;
    if (recv_exact_chunk(req, buf, first_len) != (int)first_len) {
        free(buf);
        ota_release_lock();
        return send_json_error(req, "400 Bad Request", "HTTP upload aborted while reading image header");
    }

    char err_msg[128] = {0};
    esp_err_t err = ota_validate_image_prefix(buf, first_len, ZREL_APP_ROLE_CLIENT,
                                              err_msg, sizeof(err_msg));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Rejected /ota/remote upload: %s", err_msg);
        free(buf);
        ota_release_lock();
        return send_json_error(req, "400 Bad Request", err_msg);
    }

    uint16_t session_id = 0;
    tunnel_ota_status_t ota_status = TUNNEL_OTA_OK;
    int32_t peer_err = 0;
    err = tunnel_ota_begin(total, (uint8_t)ZREL_APP_ROLE_CLIENT, &session_id,
                           &ota_status, &peer_err);
    if (err != ESP_OK) {
        snprintf(err_msg, sizeof(err_msg), "Remote OTA_BEGIN failed: %s (peer_err=%" PRId32 ")",
                 tunnel_ota_status_to_str(ota_status), peer_err);
        free(buf);
        ota_release_lock();
        return send_json_error(req, map_tunnel_status_http(ota_status, err), err_msg);
    }

    ESP_LOGI(TAG, "Streaming remote OTA session=%u (%" PRIu32 " bytes) to Site B", session_id, total);

    err = tunnel_ota_write_chunk(session_id, 0, buf, first_len, true, &ota_status, &peer_err);
    if (err != ESP_OK) {
        snprintf(err_msg, sizeof(err_msg), "Remote chunk 0 failed: %s (peer_err=%" PRId32 ")",
                 tunnel_ota_status_to_str(ota_status), peer_err);
        tunnel_ota_abort(session_id);
        free(buf);
        ota_release_lock();
        return send_json_error(req, map_tunnel_status_http(ota_status, err), err_msg);
    }

    uint32_t offset = (uint32_t)first_len;
    uint32_t chunk_idx = 1;
    while (offset < total) {
        uint32_t rem = total - offset;
        size_t want = (rem < TUNNEL_OTA_CHUNK_MAX) ? rem : TUNNEL_OTA_CHUNK_MAX;
        if (recv_exact_chunk(req, buf, want) != (int)want) {
            tunnel_ota_abort(session_id);
            free(buf);
            ota_release_lock();
            return send_json_error(req, "400 Bad Request", "HTTP upload interrupted before completion");
        }
        bool ack_req = ((chunk_idx % 4U) == 0U) || ((offset + (uint32_t)want) == total);
        err = tunnel_ota_write_chunk(session_id, offset, buf, want, ack_req,
                                     &ota_status, &peer_err);
        if (err != ESP_OK) {
            snprintf(err_msg, sizeof(err_msg),
                     "Remote chunk at offset %" PRIu32 " failed: %s (peer_err=%" PRId32 ")",
                     offset, tunnel_ota_status_to_str(ota_status), peer_err);
            tunnel_ota_abort(session_id);
            free(buf);
            ota_release_lock();
            return send_json_error(req, map_tunnel_status_http(ota_status, err), err_msg);
        }
        offset += (uint32_t)want;
        chunk_idx++;
    }

    free(buf);
    err = tunnel_ota_end(session_id, total, &ota_status, &peer_err);
    if (err != ESP_OK) {
        snprintf(err_msg, sizeof(err_msg), "Remote OTA_END failed: %s (peer_err=%" PRId32 ")",
                 tunnel_ota_status_to_str(ota_status), peer_err);
        ota_release_lock();
        return send_json_error(req, map_tunnel_status_http(ota_status, err), err_msg);
    }

    ESP_LOGI(TAG, "Remote OTA session=%u succeeded (%" PRIu32 " bytes); Site B rebooting",
             session_id, total);
    char resp[192];
    snprintf(resp, sizeof(resp),
             "{\"status\":\"ok\",\"target\":\"remote\",\"session_id\":%u,\"bytes\":%" PRIu32 ",\"peer_reboot_ms\":800}\n",
             session_id, total);
    esp_err_t resp_err = send_json_resp(req, "200 OK", true, resp);
    ota_release_lock();
    return resp_err;
}

esp_err_t ota_http_start(void)
{
    if (s_httpd) {
        return ESP_OK;
    }

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = ZREL_ACTIVE_OTA_HTTP_PORT;
    config.stack_size = 8192;
    config.recv_wait_timeout = 15;
    config.send_wait_timeout = 15;

    esp_err_t err = httpd_start(&s_httpd, &config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start OTA HTTP server on port %d: %s",
                 ZREL_ACTIVE_OTA_HTTP_PORT, esp_err_to_name(err));
        return err;
    }

    static const httpd_uri_t diag_uri = {
        .uri = "/diag",
        .method = HTTP_GET,
        .handler = handle_diag,
        .user_ctx = NULL,
    };
    static const httpd_uri_t status_uri = {
        .uri = "/ota/status",
        .method = HTTP_GET,
        .handler = handle_ota_status,
        .user_ctx = NULL,
    };
    static const httpd_uri_t local_uri = {
        .uri = "/ota/local",
        .method = HTTP_POST,
        .handler = handle_ota_local,
        .user_ctx = NULL,
    };
    static const httpd_uri_t remote_uri = {
        .uri = "/ota/remote",
        .method = HTTP_POST,
        .handler = handle_ota_remote,
        .user_ctx = NULL,
    };

    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &diag_uri));
    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &status_uri));
    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &local_uri));
    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &remote_uri));

    ESP_LOGI(TAG, "OTA HTTP server started on port %d (GET /diag, GET /ota/status, POST /ota/local, POST /ota/remote)",
             ZREL_ACTIVE_OTA_HTTP_PORT);
    return ESP_OK;
}

#else /* !ZREL_ACTIVE_OTA_HTTP_ENABLED */

esp_err_t ota_http_start(void)
{
    return ESP_OK;
}

#endif
