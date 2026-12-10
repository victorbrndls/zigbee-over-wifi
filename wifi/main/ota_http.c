#include "ota_http.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "ota.h"
#include "sdkconfig.h"
#include "tunnel.h"

static const char *TAG = "zrel_ota_http";

#if CONFIG_ZREL_TUNNEL_ROLE_SERVER && CONFIG_ZREL_OTA_HTTP_SERVER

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

static esp_err_t send_json_error(httpd_req_t *req, const char *http_status, const char *msg)
{
    char body[256];
    char safe_msg[180];
    size_t j = 0;
    for (size_t i = 0; msg && msg[i] != '\0' && j + 2 < sizeof(safe_msg); i++) {
        char c = msg[i];
        if (c == '"' || c == '\\') {
            safe_msg[j++] = '\\';
        } else if ((unsigned char)c < 0x20U) {
            c = ' ';
        }
        safe_msg[j++] = c;
    }
    safe_msg[j] = '\0';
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
    config.server_port = CONFIG_ZREL_OTA_HTTP_PORT;
    config.stack_size = 8192;
    config.recv_wait_timeout = 15;
    config.send_wait_timeout = 15;

    esp_err_t err = httpd_start(&s_httpd, &config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start OTA HTTP server on port %d: %s",
                 CONFIG_ZREL_OTA_HTTP_PORT, esp_err_to_name(err));
        return err;
    }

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

    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &status_uri));
    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &local_uri));
    ESP_ERROR_CHECK(httpd_register_uri_handler(s_httpd, &remote_uri));

    ESP_LOGI(TAG, "OTA HTTP server started on port %d (GET /ota/status, POST /ota/local, POST /ota/remote)",
             CONFIG_ZREL_OTA_HTTP_PORT);
    return ESP_OK;
}

#else /* !(CONFIG_ZREL_TUNNEL_ROLE_SERVER && CONFIG_ZREL_OTA_HTTP_SERVER) */

esp_err_t ota_http_start(void)
{
    return ESP_OK;
}

#endif
