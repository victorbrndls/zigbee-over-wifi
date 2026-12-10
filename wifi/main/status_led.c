#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "driver/rmt_encoder.h"
#include "driver/rmt_tx.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "status_led.h"

#define WS2812_RMT_RESOLUTION_HZ   10000000 // 10 MHz -> 0.1 us per tick
#define STATUS_LED_BRIGHTNESS      24
#define STATUS_LED_BLINK_PERIOD_US 300000
#define STATUS_LED_TX_QUEUE_DEPTH  4
#define STATUS_LED_WAIT_TIMEOUT_MS 50
#define STATUS_LED_MUTEX_TICKS \
    (pdMS_TO_TICKS(STATUS_LED_WAIT_TIMEOUT_MS) > 0 ? pdMS_TO_TICKS(STATUS_LED_WAIT_TIMEOUT_MS) : (TickType_t)1)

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
static esp_timer_handle_t s_blink_timer;
static SemaphoreHandle_t s_mutex;
static status_led_state_t s_state = STATUS_LED_OFF;
static bool s_blink_on;
static uint8_t s_grb_bufs[STATUS_LED_TX_QUEUE_DEPTH][3];
static size_t s_grb_slot;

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
    uint8_t *grb = s_grb_bufs[s_grb_slot];
    s_grb_slot = (s_grb_slot + 1U) % STATUS_LED_TX_QUEUE_DEPTH;
    grb[0] = g;
    grb[1] = r;
    grb[2] = b;

    rmt_transmit_config_t tx_config = {
        .loop_count = 0,
        .flags.queue_nonblocking = 1,
    };
    esp_err_t err = rmt_transmit(s_channel, s_encoder, grb, 3U, &tx_config);
    if (err == ESP_OK) {
        err = rmt_tx_wait_all_done(s_channel, STATUS_LED_WAIT_TIMEOUT_MS);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "LED transmit failed: %s", esp_err_to_name(err));
    }
}

static void blink_timer_cb(void *arg)
{
    (void)arg;
    if (xSemaphoreTake(s_mutex, STATUS_LED_MUTEX_TICKS) == pdTRUE) {
        if (s_state == STATUS_LED_CONNECTING) {
            s_blink_on = !s_blink_on;
            write_rgb(0, 0, s_blink_on ? STATUS_LED_BRIGHTNESS : 0);
        }
        xSemaphoreGive(s_mutex);
    }
}

esp_err_t status_led_init(int gpio_num)
{
    s_mutex = xSemaphoreCreateMutex();
    if (!s_mutex) {
        return ESP_ERR_NO_MEM;
    }

    rmt_tx_channel_config_t tx_chan_config = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .gpio_num = gpio_num,
        .mem_block_symbols = 64,
        .resolution_hz = WS2812_RMT_RESOLUTION_HZ,
        .trans_queue_depth = STATUS_LED_TX_QUEUE_DEPTH,
    };
    ESP_RETURN_ON_ERROR(rmt_new_tx_channel(&tx_chan_config, &s_channel),
                        TAG, "create RMT TX channel failed");
    ESP_RETURN_ON_ERROR(new_ws2812_encoder(&s_encoder),
                        TAG, "create WS2812 encoder failed");
    ESP_RETURN_ON_ERROR(rmt_enable(s_channel), TAG, "enable RMT channel failed");

    const esp_timer_create_args_t timer_args = {
        .callback = blink_timer_cb,
        .name = "led_blink",
    };
    ESP_RETURN_ON_ERROR(esp_timer_create(&timer_args, &s_blink_timer),
                        TAG, "create blink timer failed");

    s_state = STATUS_LED_OFF;
    write_rgb(0, 0, 0);
    ESP_LOGI(TAG, "Initialized WS2812B status LED on GPIO %d", gpio_num);
    return ESP_OK;
}

void status_led_set_state(status_led_state_t state)
{
    if (!s_mutex || !s_channel) {
        return;
    }
    if (xSemaphoreTake(s_mutex, STATUS_LED_MUTEX_TICKS) != pdTRUE) {
        ESP_LOGW(TAG, "Timed out acquiring status LED mutex");
        return;
    }
    if (state == s_state) {
        xSemaphoreGive(s_mutex);
        return;
    }

    esp_timer_stop(s_blink_timer);
    s_state = state;

    switch (state) {
    case STATUS_LED_OFF:
        write_rgb(0, 0, 0);
        break;
    case STATUS_LED_CONNECTING:
        s_blink_on = true;
        write_rgb(0, 0, STATUS_LED_BRIGHTNESS);
        ESP_ERROR_CHECK(esp_timer_start_periodic(s_blink_timer, STATUS_LED_BLINK_PERIOD_US));
        break;
    case STATUS_LED_CONNECTED:
        write_rgb(0, STATUS_LED_BRIGHTNESS, 0);
        break;
    case STATUS_LED_ERROR:
        write_rgb(STATUS_LED_BRIGHTNESS, 0, 0);
        break;
    }

    xSemaphoreGive(s_mutex);
}
