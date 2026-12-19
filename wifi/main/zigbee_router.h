#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool joined;
    uint16_t neighbor_count;
    uint16_t child_count;
    uint16_t route_count;
    bool peer_in_neighbors;
    uint8_t peer_lqi;
    uint8_t peer_cost;
    uint8_t peer_age;
    uint32_t nwk_frame_counter;
    uint32_t nlme_status_total;
    uint32_t nlme_no_route;
    uint32_t nlme_bad_fc;
    uint32_t nlme_link_fail;
    uint32_t device_unavailable;
    uint32_t leave_count;
    uint32_t steering_fail;
    uint8_t last_nlme_status;
    uint16_t last_nlme_addr;
} zigbee_router_diag_t;

/**
 * @brief Configure the UART Spinel RCP platform and start the Zigbee Router task.
 */
esp_err_t zigbee_router_start(void);

/**
 * @brief Return a thread-safe snapshot of cached Zigbee router tables and error counters.
 */
void zigbee_router_get_diag(zigbee_router_diag_t *out);

#ifdef __cplusplus
}
#endif
