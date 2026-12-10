#pragma once

#include "esp_err.h"

typedef enum {
    RCP_LED_OFF = 0,
    RCP_LED_WAITING_HOST, /* Blinking amber (500 ms): RCP ready, waiting for S3 host */
    RCP_LED_SCANNING,     /* Blinking blue  (300 ms): S3 linked, scanning / not joined */
    RCP_LED_JOINED,       /* Steady green (+ optional brief cyan RF activity flash) */
    RCP_LED_ERROR,        /* Steady red: RCP/radio fault or S3 host silent timeout */
} rcp_led_state_t;

/**
 * @brief Initialize the onboard WS2812B RGB status LED on the given GPIO.
 *
 * Passing a negative GPIO number disables the status LED cleanly.
 */
esp_err_t status_led_init(int gpio_num);

/**
 * @brief Set the desired status LED state without blocking the caller.
 */
void status_led_set_state(rcp_led_state_t state);

/**
 * @brief Trigger a brief rate-limited cyan RF activity flash when joined.
 */
void status_led_pulse_rf_activity(void);
