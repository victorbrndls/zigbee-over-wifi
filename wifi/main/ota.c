#include "ota.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_check.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sdkconfig.h"

#if CONFIG_ZREL_TUNNEL_ROLE_SERVER
#define ZREL_COMPILED_ROLE ZREL_APP_ROLE_SERVER
#elif CONFIG_ZREL_TUNNEL_ROLE_CLIENT
#define ZREL_COMPILED_ROLE ZREL_APP_ROLE_CLIENT
#else
#define ZREL_COMPILED_ROLE ZREL_APP_ROLE_DISABLED
#endif

static const char *TAG = "zrel_ota";

const __attribute__((used, section(".rodata_custom_desc"))) zrel_custom_app_desc_t zrel_custom_app_desc = {
    .magic = ZREL_APP_DESC_MAGIC,
    .struct_ver = ZREL_APP_DESC_VERSION,
    .role = (uint8_t)ZREL_COMPILED_ROLE,
    .reserved = {0},
};

static SemaphoreHandle_t s_ota_mutex;
static bool s_ota_busy;
static char s_ota_owner[24];
static esp_timer_handle_t s_reboot_timer;

static void set_err_msg(char *err_msg, size_t err_msg_len, const char *msg)
{
    if (err_msg && err_msg_len > 0) {
        snprintf(err_msg, err_msg_len, "%s", msg ? msg : "");
    }
}

static void reboot_timer_cb(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "Rebooting into new OTA partition...");
    esp_restart();
}

esp_err_t ota_init(void)
{
    if (!s_ota_mutex) {
        s_ota_mutex = xSemaphoreCreateMutex();
        if (!s_ota_mutex) {
            return ESP_ERR_NO_MEM;
        }
    }

    if (!s_reboot_timer) {
        const esp_timer_create_args_t timer_args = {
            .callback = reboot_timer_cb,
            .name = "ota_reboot",
        };
        ESP_RETURN_ON_ERROR(esp_timer_create(&timer_args, &s_reboot_timer),
                            TAG, "Failed to create OTA reboot timer");
    }

    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_app_desc_t *app_desc = esp_app_get_description();
    char sha_hex[17] = {0};
    (void)esp_app_get_elf_sha256(sha_hex, sizeof(sha_hex));

    ESP_LOGI(TAG, "Firmware: role=%s ver=%s sha=%s running=%s (0x%06" PRIx32 ", %" PRIu32 " KiB)",
             ota_role_to_str(ota_get_running_role()),
             app_desc ? app_desc->version : "?",
             sha_hex,
             running ? running->label : "?",
             running ? running->address : 0U,
             running ? (running->size / 1024U) : 0U);
    return ESP_OK;
}

zrel_app_role_t ota_get_running_role(void)
{
    return (zrel_app_role_t)zrel_custom_app_desc.role;
}

const char *ota_role_to_str(zrel_app_role_t role)
{
    switch (role) {
    case ZREL_APP_ROLE_SERVER:
        return "server";
    case ZREL_APP_ROLE_CLIENT:
        return "client";
    default:
        return "disabled";
    }
}

bool ota_try_acquire_lock(const char *owner)
{
    if (!s_ota_mutex) {
        return false;
    }
    bool acquired = false;
    xSemaphoreTake(s_ota_mutex, portMAX_DELAY);
    if (!s_ota_busy) {
        s_ota_busy = true;
        snprintf(s_ota_owner, sizeof(s_ota_owner), "%s", owner ? owner : "ota");
        acquired = true;
    }
    xSemaphoreGive(s_ota_mutex);
    return acquired;
}

void ota_release_lock(void)
{
    if (!s_ota_mutex) {
        return;
    }
    xSemaphoreTake(s_ota_mutex, portMAX_DELAY);
    s_ota_busy = false;
    s_ota_owner[0] = '\0';
    xSemaphoreGive(s_ota_mutex);
}

bool ota_is_busy(void)
{
    if (!s_ota_mutex) {
        return false;
    }
    xSemaphoreTake(s_ota_mutex, portMAX_DELAY);
    bool busy = s_ota_busy;
    xSemaphoreGive(s_ota_mutex);
    return busy;
}

esp_err_t ota_validate_image_prefix(const uint8_t *prefix, size_t len,
                                    zrel_app_role_t expected_role,
                                    char *err_msg, size_t err_msg_len)
{
    if (!prefix || len < ZREL_OTA_HEADER_PREFIX_LEN) {
        set_err_msg(err_msg, err_msg_len, "Image header prefix shorter than 320 bytes");
        return ESP_ERR_INVALID_ARG;
    }

    esp_image_header_t img_hdr;
    memcpy(&img_hdr, prefix, sizeof(img_hdr));
    if (img_hdr.magic != ESP_IMAGE_HEADER_MAGIC) {
        set_err_msg(err_msg, err_msg_len, "Invalid ESP image magic byte (expected 0xE9)");
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }
    if (img_hdr.chip_id != ESP_CHIP_ID_ESP32S3) {
        set_err_msg(err_msg, err_msg_len, "Firmware binary is not built for ESP32-S3");
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }

    const size_t app_desc_off = sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t);
    esp_app_desc_t app_desc;
    memcpy(&app_desc, prefix + app_desc_off, sizeof(app_desc));
    if (app_desc.magic_word != ESP_APP_DESC_MAGIC_WORD) {
        set_err_msg(err_msg, err_msg_len, "Missing esp_app_desc_t magic word");
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }
    if (strncmp(app_desc.project_name, "zrel_wifi", sizeof(app_desc.project_name)) != 0) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "Unexpected project_name '%.31s' (expected 'zrel_wifi')",
                     app_desc.project_name);
        }
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }

    const size_t custom_desc_off = app_desc_off + sizeof(esp_app_desc_t);
    zrel_custom_app_desc_t custom;
    memcpy(&custom, prefix + custom_desc_off, sizeof(custom));
    if (custom.magic != ZREL_APP_DESC_MAGIC || custom.struct_ver != ZREL_APP_DESC_VERSION) {
        set_err_msg(err_msg, err_msg_len, "Missing ZREL custom role descriptor in firmware binary");
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }

    if (custom.role != (uint8_t)expected_role) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "Role mismatch: image is '%s', expected '%s'",
                     ota_role_to_str((zrel_app_role_t)custom.role),
                     ota_role_to_str(expected_role));
        }
        return ESP_ERR_INVALID_STATE;
    }

    set_err_msg(err_msg, err_msg_len, "");
    return ESP_OK;
}

esp_err_t ota_writer_begin(ota_writer_t *w, uint32_t total_size,
                           zrel_app_role_t expected_role,
                           char *err_msg, size_t err_msg_len)
{
    if (!w) {
        return ESP_ERR_INVALID_ARG;
    }
    memset(w, 0, sizeof(*w));

    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) {
        set_err_msg(err_msg, err_msg_len, "No next OTA partition found (flash partition table lacks ota_0/ota_1)");
        return ESP_ERR_NOT_FOUND;
    }
    if (total_size < ZREL_OTA_HEADER_PREFIX_LEN) {
        set_err_msg(err_msg, err_msg_len, "Image too small to contain valid firmware header");
        return ESP_ERR_INVALID_SIZE;
    }
    if (total_size > part->size) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "Image size %" PRIu32 " exceeds partition '%s' size %" PRIu32,
                     total_size, part->label, part->size);
        }
        return ESP_ERR_INVALID_SIZE;
    }

    esp_ota_handle_t handle = 0;
    /* Incremental 4 KB erase avoids blocking the calling task for seconds upfront. */
    esp_err_t err = esp_ota_begin(part, OTA_WITH_SEQUENTIAL_WRITES, &handle);
    if (err != ESP_OK) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "esp_ota_begin(%s) failed: %s",
                     part->label, esp_err_to_name(err));
        }
        return err;
    }

    w->part = part;
    w->handle = handle;
    w->active = true;
    w->expected_role = expected_role;
    w->total_size = total_size;
    ESP_LOGI(TAG, "Started OTA write to %s (size=%" PRIu32 ", expected_role=%s)",
             part->label, total_size, ota_role_to_str(expected_role));
    return ESP_OK;
}

esp_err_t ota_writer_write(ota_writer_t *w, const uint8_t *data, size_t len,
                           char *err_msg, size_t err_msg_len)
{
    if (!w || !w->active || (!data && len > 0)) {
        return ESP_ERR_INVALID_STATE;
    }
    if (len == 0) {
        return ESP_OK;
    }
    if (len > (size_t)(w->total_size - w->written)) {
        set_err_msg(err_msg, err_msg_len, "Received more bytes than declared OTA total size");
        return ESP_ERR_INVALID_SIZE;
    }

    const uint8_t *write_ptr = data;
    size_t write_len = len;

    if (!w->header_validated) {
        size_t need = ZREL_OTA_HEADER_PREFIX_LEN - w->hdr_len;
        size_t take = (len < need) ? len : need;
        memcpy(w->hdr_buf + w->hdr_len, data, take);
        w->hdr_len += take;
        write_ptr += take;
        write_len -= take;

        if (w->hdr_len < ZREL_OTA_HEADER_PREFIX_LEN) {
            w->written += (uint32_t)len;
            return ESP_OK;
        }

        esp_err_t verr = ota_validate_image_prefix(w->hdr_buf, w->hdr_len, w->expected_role,
                                                   err_msg, err_msg_len);
        if (verr != ESP_OK) {
            return verr;
        }
        w->header_validated = true;

        esp_err_t werr = esp_ota_write(w->handle, w->hdr_buf, w->hdr_len);
        if (werr != ESP_OK) {
            if (err_msg && err_msg_len > 0) {
                snprintf(err_msg, err_msg_len, "esp_ota_write(header) failed: %s",
                         esp_err_to_name(werr));
            }
            return werr;
        }
    }

    if (write_len > 0) {
        esp_err_t werr = esp_ota_write(w->handle, write_ptr, write_len);
        if (werr != ESP_OK) {
            if (err_msg && err_msg_len > 0) {
                snprintf(err_msg, err_msg_len, "esp_ota_write failed: %s", esp_err_to_name(werr));
            }
            return werr;
        }
    }

    w->written += (uint32_t)len;
    return ESP_OK;
}

esp_err_t ota_writer_finish(ota_writer_t *w, char *err_msg, size_t err_msg_len)
{
    if (!w || !w->active) {
        set_err_msg(err_msg, err_msg_len, "No active OTA write session");
        return ESP_ERR_INVALID_STATE;
    }
    if (!w->header_validated || w->written != w->total_size) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "Incomplete OTA image (%" PRIu32 "/%" PRIu32 " bytes)",
                     w->written, w->total_size);
        }
        return ESP_ERR_INVALID_SIZE;
    }

    const esp_partition_t *target = w->part;
    esp_ota_handle_t handle = w->handle;
    w->active = false;
    w->handle = 0;

    esp_err_t err = esp_ota_end(handle);
    if (err != ESP_OK) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "esp_ota_end failed: %s", esp_err_to_name(err));
        }
        return err;
    }

    err = esp_ota_set_boot_partition(target);
    if (err != ESP_OK) {
        if (err_msg && err_msg_len > 0) {
            snprintf(err_msg, err_msg_len, "esp_ota_set_boot_partition failed: %s",
                     esp_err_to_name(err));
        }
        return err;
    }

    ESP_LOGI(TAG, "OTA complete: %s set as next boot partition (%" PRIu32 " bytes)",
             target->label, w->written);
    return ESP_OK;
}

void ota_writer_abort(ota_writer_t *w)
{
    if (!w) {
        return;
    }
    if (w->active) {
        ESP_LOGW(TAG, "Aborting OTA write to %s after %" PRIu32 "/%" PRIu32 " bytes",
                 w->part ? w->part->label : "?", w->written, w->total_size);
        (void)esp_ota_abort(w->handle);
    }
    memset(w, 0, sizeof(*w));
}

esp_err_t ota_schedule_reboot_ms(uint32_t delay_ms)
{
    if (!s_reboot_timer) {
        return ESP_ERR_INVALID_STATE;
    }
    (void)esp_timer_stop(s_reboot_timer);
    uint64_t delay_us = (uint64_t)(delay_ms > 0 ? delay_ms : 1U) * 1000ULL;
    return esp_timer_start_once(s_reboot_timer, delay_us);
}
