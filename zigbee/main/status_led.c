#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "driver/rmt_encoder.h"
#include "driver/rmt_tx.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"
#include "status_led.h"

#define WS2812_RMT_RESOLUTION_HZ      10000000 // 10 MHz -> 0.1 us per tick
#define STATUS_LED_BRIGHTNESS         24
#define WAITING_BLINK_HALF_PERIOD_US  500000LL
#define SCANNING_BLINK_HALF_PERIOD_US 300000LL
#define RF_ACTIVITY_FLASH_US          50000LL
#define RF_ACTIVITY_MIN_INTERVAL_US   150000LL
#define LED_TICK_PERIOD_US            50000ULL

static const char *TAG = "status_led";

typedef struct {
    rmt_encoder_t base;
    rmt_encoder_t *bytes_encoder;
    rmt_encoder_t *copy_encoder;
    int state;
    rmt_symbol_word_t reset_code;
} ws2812_encoder_t;

static rmt_channel_handle_t s_channel;
static rmt_encoder_handle_t s_encoder;
static esp_timer_handle_t s_led_timer;
static portMUX_TYPE s_led_lock = portMUX_INITIALIZER_UNLOCKED;

static bool s_initialized;
static rcp_led_state_t s_state = RCP_LED_OFF;
static int64_t s_state_entered_us;
static int64_t s_flash_until_us;
static int64_t s_last_flash_us;

/* Cached last transmitted color; accessed only in init and single-threaded timer cb. */
static bool s_last_valid;
static uint8_t s_last_r;
static uint8_t s_last_g;
static uint8_t s_last_b;

RMT_ENCODER_FUNC_ATTR
static size_t ws2812_encode(rmt_encoder_t *encoder, rmt_channel_handle_t channel,
                            const void *primary_data, size_t data_size,
                            rmt_encode_state_t *ret_state)
{
    ws2812_encoder_t *led_encoder = __containerof(encoder, ws2812_encoder_t, base);
    rmt_encode_state_t session_state = RMT_ENCODING_RESET;
    rmt_encode_state_t state = RMT_ENCODING_RESET;
    size_t encoded_symbols = 0;

    switch (led_encoder->state) {
    case 0: // Send GRB pixel data.
        encoded_symbols += led_encoder->bytes_encoder->encode(
            led_encoder->bytes_encoder, channel, primary_data, data_size, &session_state);
        if (session_state & RMT_ENCODING_COMPLETE) {
            led_encoder->state = 1;
        }
        if (session_state & RMT_ENCODING_MEM_FULL) {
            state |= RMT_ENCODING_MEM_FULL;
            goto out;
        }
    // fall-through
    case 1: // Send >280 us reset pulse so WS2812B and WS2812B-V5 latch reliably.
        encoded_symbols += led_encoder->copy_encoder->encode(
            led_encoder->copy_encoder, channel, &led_encoder->reset_code,
            sizeof(led_encoder->reset_code), &session_state);
        if (session_state & RMT_ENCODING_COMPLETE) {
            led_encoder->state = RMT_ENCODING_RESET;
            state |= RMT_ENCODING_COMPLETE;
        }
        if (session_state & RMT_ENCODING_MEM_FULL) {
            state |= RMT_ENCODING_MEM_FULL;
            goto out;
        }
    }

out:
    *ret_state = state;
    return encoded_symbols;
}

static esp_err_t ws2812_del(rmt_encoder_t *encoder)
{
    ws2812_encoder_t *led_encoder = __containerof(encoder, ws2812_encoder_t, base);
    rmt_del_encoder(led_encoder->bytes_encoder);
    rmt_del_encoder(led_encoder->copy_encoder);
    free(led_encoder);
    return ESP_OK;
}

RMT_ENCODER_FUNC_ATTR
static esp_err_t ws2812_reset(rmt_encoder_t *encoder)
{
    ws2812_encoder_t *led_encoder = __containerof(encoder, ws2812_encoder_t, base);
    rmt_encoder_reset(led_encoder->bytes_encoder);
    rmt_encoder_reset(led_encoder->copy_encoder);
    led_encoder->state = RMT_ENCODING_RESET;
    return ESP_OK;
}

static esp_err_t new_ws2812_encoder(rmt_encoder_handle_t *ret_encoder)
{
    esp_err_t ret = ESP_OK;
    ws2812_encoder_t *led_encoder = rmt_alloc_encoder_mem(sizeof(ws2812_encoder_t));
    ESP_GOTO_ON_FALSE(led_encoder, ESP_ERR_NO_MEM, err, TAG, "no mem for ws2812 encoder");

    led_encoder->base.encode = ws2812_encode;
    led_encoder->base.del = ws2812_del;
    led_encoder->base.reset = ws2812_reset;

    rmt_bytes_encoder_config_t bytes_config = {
        .bit0 = {
            .level0 = 1,
            .duration0 = 3, // 0.3 us
            .level1 = 0,
            .duration1 = 9, // 0.9 us
        },
        .bit1 = {
            .level0 = 1,
            .duration0 = 9, // 0.9 us
            .level1 = 0,
            .duration1 = 3, // 0.3 us
        },
        .flags.msb_first = 1,
    };
    ESP_GOTO_ON_ERROR(rmt_new_bytes_encoder(&bytes_config, &led_encoder->bytes_encoder),
                      err, TAG, "create bytes encoder failed");

    rmt_copy_encoder_config_t copy_config = {};
    ESP_GOTO_ON_ERROR(rmt_new_copy_encoder(&copy_config, &led_encoder->copy_encoder),
                      err, TAG, "create copy encoder failed");

    // 300 us low reset pulse (1500 + 1500 ticks at 10 MHz).
    led_encoder->reset_code = (rmt_symbol_word_t) {
        .level0 = 0,
        .duration0 = 1500,
        .level1 = 0,
        .duration1 = 1500,
    };
    *ret_encoder = &led_encoder->base;
    return ESP_OK;

err:
    if (led_encoder) {
        if (led_encoder->bytes_encoder) {
            rmt_del_encoder(led_encoder->bytes_encoder);
        }
        if (led_encoder->copy_encoder) {
            rmt_del_encoder(led_encoder->copy_encoder);
        }
        free(led_encoder);
    }
    return ret;
}

static void write_rgb(uint8_t r, uint8_t g, uint8_t b)
{
    uint8_t grb[3] = {g, r, b};
    rmt_transmit_config_t tx_config = {
        .loop_count = 0,
    };
    esp_err_t err = rmt_transmit(s_channel, s_encoder, grb, sizeof(grb), &tx_config);
    if (err == ESP_OK) {
        err = rmt_tx_wait_all_done(s_channel, portMAX_DELAY);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "LED transmit failed: %s", esp_err_to_name(err));
    }
}

static void compute_target_rgb(rcp_led_state_t state, int64_t now_us,
                               int64_t entered_us, int64_t flash_until_us,
                               uint8_t *r, uint8_t *g, uint8_t *b)
{
    *r = 0;
    *g = 0;
    *b = 0;

    switch (state) {
    case RCP_LED_OFF:
        break;

    case RCP_LED_WAITING_HOST: {
        int64_t elapsed = now_us - entered_us;
        if (elapsed < 0 || ((elapsed / WAITING_BLINK_HALF_PERIOD_US) % 2) == 0) {
            *r = STATUS_LED_BRIGHTNESS;
            *g = 14;
        }
        break;
    }

    case RCP_LED_SCANNING: {
        int64_t elapsed = now_us - entered_us;
        if (elapsed < 0 || ((elapsed / SCANNING_BLINK_HALF_PERIOD_US) % 2) == 0) {
            *b = STATUS_LED_BRIGHTNESS;
        }
        break;
    }

    case RCP_LED_JOINED:
        *g = STATUS_LED_BRIGHTNESS;
#if CONFIG_ZREL_RCP_STATUS_LED_ACTIVITY_FLASH
        if (now_us < flash_until_us) {
            *b = STATUS_LED_BRIGHTNESS;
        }
#else
        (void)flash_until_us;
#endif
        break;

    case RCP_LED_ERROR:
        *r = STATUS_LED_BRIGHTNESS;
        break;
    }
}

static void led_timer_cb(void *arg)
{
    (void)arg;

    rcp_led_state_t state;
    int64_t entered_us;
    int64_t flash_until_us;

    portENTER_CRITICAL(&s_led_lock);
    if (!s_initialized) {
        portEXIT_CRITICAL(&s_led_lock);
        return;
    }
    state = s_state;
    entered_us = s_state_entered_us;
    flash_until_us = s_flash_until_us;
    portEXIT_CRITICAL(&s_led_lock);

    int64_t now_us = esp_timer_get_time();
    uint8_t r = 0;
    uint8_t g = 0;
    uint8_t b = 0;
    compute_target_rgb(state, now_us, entered_us, flash_until_us, &r, &g, &b);

    if (!s_last_valid || r != s_last_r || g != s_last_g || b != s_last_b) {
        write_rgb(r, g, b);
        s_last_r = r;
        s_last_g = g;
        s_last_b = b;
        s_last_valid = true;
    }
}

esp_err_t status_led_init(int gpio_num)
{
    if (gpio_num < 0) {
        ESP_LOGI(TAG, "Status LED disabled (GPIO < 0)");
        return ESP_OK;
    }

    rmt_tx_channel_config_t tx_chan_config = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .gpio_num = gpio_num,
        .mem_block_symbols = SOC_RMT_MEM_WORDS_PER_CHANNEL,
        .resolution_hz = WS2812_RMT_RESOLUTION_HZ,
        .trans_queue_depth = 4,
    };
    ESP_RETURN_ON_ERROR(rmt_new_tx_channel(&tx_chan_config, &s_channel),
                        TAG, "create RMT TX channel failed");
    ESP_RETURN_ON_ERROR(new_ws2812_encoder(&s_encoder),
                        TAG, "create WS2812 encoder failed");
    ESP_RETURN_ON_ERROR(rmt_enable(s_channel), TAG, "enable RMT channel failed");

    const esp_timer_create_args_t timer_args = {
        .callback = led_timer_cb,
        .name = "rcp_led",
    };
    ESP_RETURN_ON_ERROR(esp_timer_create(&timer_args, &s_led_timer),
                        TAG, "create LED timer failed");

    portENTER_CRITICAL(&s_led_lock);
    s_state = RCP_LED_OFF;
    s_state_entered_us = esp_timer_get_time();
    s_flash_until_us = 0;
    s_last_flash_us = 0;
    s_initialized = true;
    portEXIT_CRITICAL(&s_led_lock);

    write_rgb(0, 0, 0);
    s_last_r = 0;
    s_last_g = 0;
    s_last_b = 0;
    s_last_valid = true;

    ESP_RETURN_ON_ERROR(esp_timer_start_periodic(s_led_timer, LED_TICK_PERIOD_US),
                        TAG, "start LED timer failed");
    ESP_LOGI(TAG, "Initialized WS2812B status LED on GPIO %d", gpio_num);
    return ESP_OK;
}

void status_led_set_state(rcp_led_state_t state)
{
    int64_t now_us = esp_timer_get_time();
    portENTER_CRITICAL(&s_led_lock);
    if (s_initialized && s_state != state) {
        s_state = state;
        s_state_entered_us = now_us;
        if (state != RCP_LED_JOINED) {
            s_flash_until_us = 0;
        }
    }
    portEXIT_CRITICAL(&s_led_lock);
}

void status_led_pulse_rf_activity(void)
{
#if CONFIG_ZREL_RCP_STATUS_LED_ACTIVITY_FLASH
    int64_t now_us = esp_timer_get_time();
    portENTER_CRITICAL(&s_led_lock);
    if (s_initialized && s_state == RCP_LED_JOINED &&
        (now_us - s_last_flash_us) >= RF_ACTIVITY_MIN_INTERVAL_US) {
        s_last_flash_us = now_us;
        s_flash_until_us = now_us + RF_ACTIVITY_FLASH_US;
    }
    portEXIT_CRITICAL(&s_led_lock);
#endif
}
