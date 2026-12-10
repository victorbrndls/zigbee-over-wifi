#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Start the Site A LAN HTTP OTA server when enabled (no-op on Client/Disabled).
 */
esp_err_t ota_http_start(void);

#ifdef __cplusplus
}
#endif
