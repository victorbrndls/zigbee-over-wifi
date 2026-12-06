#pragma once

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Configure the UART Spinel RCP platform and start the Zigbee Router task.
 */
esp_err_t zigbee_router_start(void);

#ifdef __cplusplus
}
#endif
