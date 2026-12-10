#pragma once

#include "esp_err.h"

/**
 * @brief Start periodic RCP status evaluation and transition the LED to WAITING_HOST.
 */
esp_err_t rcp_status_start(void);

/**
 * @brief Flag a fatal RCP/radio error and immediately drive the status LED to ERROR.
 */
void rcp_status_set_fatal_error(const char *reason);
