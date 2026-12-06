#pragma once

#include "esp_err.h"

typedef enum {
    STATUS_LED_OFF = 0,
    STATUS_LED_CONNECTING,
    STATUS_LED_CONNECTED,
    STATUS_LED_ERROR,
} status_led_state_t;

/**
 * @brief Initialize the onboard WS2812B RGB status LED on the given GPIO.
 */
esp_err_t status_led_init(int gpio_num);

/**
 * @brief Set the status LED state (off, blinking blue, steady green, or steady red).
 */
void status_led_set_state(status_led_state_t state);
