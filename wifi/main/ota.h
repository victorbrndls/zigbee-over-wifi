#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_err.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZREL_APP_DESC_MAGIC        0x4C45525AU /* "ZREL" little-endian */
#define ZREL_APP_DESC_VERSION      1U
#define ZREL_OTA_HEADER_PREFIX_LEN (sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) + \
                                    sizeof(esp_app_desc_t) + sizeof(zrel_custom_app_desc_t))

typedef enum {
    ZREL_APP_ROLE_DISABLED = 0,
    ZREL_APP_ROLE_SERVER = 1,
    ZREL_APP_ROLE_CLIENT = 2,
} zrel_app_role_t;

typedef struct {
    uint32_t magic;
    uint8_t struct_ver;
    uint8_t role;
    uint8_t reserved[26];
} zrel_custom_app_desc_t;

_Static_assert(sizeof(zrel_custom_app_desc_t) == 32, "zrel_custom_app_desc_t must be 32 bytes");

extern const zrel_custom_app_desc_t zrel_custom_app_desc;

typedef struct {
    const esp_partition_t *part;
    esp_ota_handle_t handle;
    bool active;
    bool header_validated;
    zrel_app_role_t expected_role;
    uint32_t total_size;
    uint32_t written;
    uint8_t hdr_buf[ZREL_OTA_HEADER_PREFIX_LEN];
    size_t hdr_len;
} ota_writer_t;

/**
 * @brief Initialize OTA lock/reboot timer and log running partition and version info.
 */
esp_err_t ota_init(void);

/**
 * @brief Return the compiled tunnel role of this firmware image.
 */
zrel_app_role_t ota_get_running_role(void);

/**
 * @brief Return a short lowercase role string ("server", "client", or "disabled").
 */
const char *ota_role_to_str(zrel_app_role_t role);

/**
 * @brief Acquire the global single-session OTA lock.
 */
bool ota_try_acquire_lock(const char *owner);

/**
 * @brief Release the global single-session OTA lock.
 */
void ota_release_lock(void);

/**
 * @brief Return true if an OTA session currently holds the global lock.
 */
bool ota_is_busy(void);

/**
 * @brief Validate the leading 320-byte image/app/ZREL header of a candidate .bin.
 *
 * Returns ESP_OK on success, ESP_ERR_INVALID_STATE on ZREL role mismatch,
 * or ESP_ERR_OTA_VALIDATE_FAILED on malformed/wrong-chip/wrong-project header.
 */
esp_err_t ota_validate_image_prefix(const uint8_t *prefix, size_t len,
                                    zrel_app_role_t expected_role,
                                    char *err_msg, size_t err_msg_len);

/**
 * @brief Begin a sequential OTA write session targeting the next inactive OTA slot.
 */
esp_err_t ota_writer_begin(ota_writer_t *w, uint32_t total_size,
                           zrel_app_role_t expected_role,
                           char *err_msg, size_t err_msg_len);

/**
 * @brief Validate header prefix (once 320 bytes arrive) and stream bytes to flash.
 */
esp_err_t ota_writer_write(ota_writer_t *w, const uint8_t *data, size_t len,
                           char *err_msg, size_t err_msg_len);

/**
 * @brief Verify full image length + SHA-256 and update otadata boot partition.
 */
esp_err_t ota_writer_finish(ota_writer_t *w, char *err_msg, size_t err_msg_len);

/**
 * @brief Abort an active OTA session (safe to call on zero-initialized/inactive writers).
 */
void ota_writer_abort(ota_writer_t *w);

/**
 * @brief Schedule an esp_restart() after delay_ms using a one-shot esp_timer.
 */
esp_err_t ota_schedule_reboot_ms(uint32_t delay_ms);

#ifdef __cplusplus
}
#endif
