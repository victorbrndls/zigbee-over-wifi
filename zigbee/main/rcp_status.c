#include "rcp_status.h"

#include <stdbool.h>
#include <stdint.h>

#include "esp_check.h"
#include "esp_ieee802154.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "openthread/platform/radio.h"
#include "sdkconfig.h"
#include "status_led.h"

#define RCP_STATUS_POLL_PERIOD_US 100000ULL

static const char *TAG = "zrel_rcp_status";

/* Real symbols provided by ESP-IDF's openthread component via -Wl,--wrap */
otError __real_otPlatRadioEnable(otInstance *aInstance);
otError __real_otPlatRadioDisable(otInstance *aInstance);
void __real_otPlatRadioSetPanId(otInstance *aInstance, otPanId aPanId);
void __real_otPlatRadioSetShortAddress(otInstance *aInstance, otShortAddress aShortAddress);
void __real_otPlatRadioSetExtendedAddress(otInstance *aInstance, const otExtAddress *aExtAddress);
otError __real_otPlatRadioReceive(otInstance *aInstance, uint8_t aChannel);
otError __real_otPlatRadioTransmit(otInstance *aInstance, otRadioFrame *aFrame);
otError __real_otPlatRadioEnergyScan(otInstance *aInstance, uint8_t aScanChannel, uint16_t aScanDuration);
void __real_otPlatRadioTxDone(otInstance *aInstance, otRadioFrame *aFrame, otRadioFrame *aAckFrame, otError aError);
void __real_otPlatRadioReceiveDone(otInstance *aInstance, otRadioFrame *aFrame, otError aError);

typedef struct {
    bool started;
    bool host_seen;
    bool phy_enabled;
    bool pan_id_set;
    uint16_t pan_id;
    bool short_addr_set;
    uint16_t short_addr;
    int64_t last_host_cmd_us;
    bool fatal_error;
    bool rf_activity_pending;
} rcp_status_state_t;

typedef enum {
    ERR_REASON_NONE = 0,
    ERR_REASON_FATAL,
    ERR_REASON_RADIO_DISABLED,
    ERR_REASON_HOST_SILENT,
} rcp_err_reason_t;

static portMUX_TYPE s_state_lock = portMUX_INITIALIZER_UNLOCKED;
static rcp_status_state_t s_state;
static esp_timer_handle_t s_poll_timer;
static rcp_led_state_t s_logged_state = RCP_LED_OFF;
static rcp_err_reason_t s_logged_err_reason = ERR_REASON_NONE;

static void record_host_activity(void)
{
    int64_t now_us = esp_timer_get_time();
    portENTER_CRITICAL(&s_state_lock);
    s_state.host_seen = true;
    s_state.phy_enabled = true;
    s_state.last_host_cmd_us = now_us;
    portEXIT_CRITICAL(&s_state_lock);
}

otError __wrap_otPlatRadioEnable(otInstance *aInstance)
{
    otError err = __real_otPlatRadioEnable(aInstance);
    if (err == OT_ERROR_NONE) {
        record_host_activity();
    }
    return err;
}

otError __wrap_otPlatRadioDisable(otInstance *aInstance)
{
    otError err = __real_otPlatRadioDisable(aInstance);
    if (err == OT_ERROR_NONE) {
        int64_t now_us = esp_timer_get_time();
        portENTER_CRITICAL(&s_state_lock);
        s_state.host_seen = true;
        s_state.phy_enabled = false;
        s_state.pan_id_set = false;
        s_state.short_addr_set = false;
        s_state.last_host_cmd_us = now_us;
        portEXIT_CRITICAL(&s_state_lock);
    }
    return err;
}

void __wrap_otPlatRadioSetPanId(otInstance *aInstance, otPanId aPanId)
{
    __real_otPlatRadioSetPanId(aInstance, aPanId);
    int64_t now_us = esp_timer_get_time();
    portENTER_CRITICAL(&s_state_lock);
    s_state.host_seen = true;
    s_state.phy_enabled = true;
    s_state.pan_id_set = true;
    s_state.pan_id = aPanId;
    s_state.last_host_cmd_us = now_us;
    portEXIT_CRITICAL(&s_state_lock);
}

void __wrap_otPlatRadioSetShortAddress(otInstance *aInstance, otShortAddress aShortAddress)
{
    __real_otPlatRadioSetShortAddress(aInstance, aShortAddress);
    int64_t now_us = esp_timer_get_time();
    portENTER_CRITICAL(&s_state_lock);
    s_state.host_seen = true;
    s_state.phy_enabled = true;
    s_state.short_addr_set = true;
    s_state.short_addr = aShortAddress;
    s_state.last_host_cmd_us = now_us;
    portEXIT_CRITICAL(&s_state_lock);
}

void __wrap_otPlatRadioSetExtendedAddress(otInstance *aInstance, const otExtAddress *aExtAddress)
{
    __real_otPlatRadioSetExtendedAddress(aInstance, aExtAddress);
    record_host_activity();
}

otError __wrap_otPlatRadioReceive(otInstance *aInstance, uint8_t aChannel)
{
    otError err = __real_otPlatRadioReceive(aInstance, aChannel);
    if (err == OT_ERROR_NONE) {
        record_host_activity();
    }
    return err;
}

otError __wrap_otPlatRadioTransmit(otInstance *aInstance, otRadioFrame *aFrame)
{
    otError err = __real_otPlatRadioTransmit(aInstance, aFrame);
    if (err == OT_ERROR_NONE) {
        record_host_activity();
    }
    return err;
}

otError __wrap_otPlatRadioEnergyScan(otInstance *aInstance, uint8_t aScanChannel, uint16_t aScanDuration)
{
    otError err = __real_otPlatRadioEnergyScan(aInstance, aScanChannel, aScanDuration);
    if (err == OT_ERROR_NONE) {
        record_host_activity();
    }
    return err;
}

void __wrap_otPlatRadioTxDone(otInstance *aInstance, otRadioFrame *aFrame, otRadioFrame *aAckFrame, otError aError)
{
    if (aFrame != NULL) {
        portENTER_CRITICAL(&s_state_lock);
        s_state.rf_activity_pending = true;
        portEXIT_CRITICAL(&s_state_lock);
    }
    __real_otPlatRadioTxDone(aInstance, aFrame, aAckFrame, aError);
}

void __wrap_otPlatRadioReceiveDone(otInstance *aInstance, otRadioFrame *aFrame, otError aError)
{
    if (aFrame != NULL && aError == OT_ERROR_NONE) {
        portENTER_CRITICAL(&s_state_lock);
        s_state.rf_activity_pending = true;
        portEXIT_CRITICAL(&s_state_lock);
    }
    __real_otPlatRadioReceiveDone(aInstance, aFrame, aError);
}

static const char *err_reason_str(rcp_err_reason_t reason)
{
    switch (reason) {
    case ERR_REASON_FATAL:
        return "fatal RCP error";
    case ERR_REASON_RADIO_DISABLED:
        return "802.15.4 radio disabled";
    case ERR_REASON_HOST_SILENT:
        return "host silent";
    default:
        return "unknown";
    }
}

static void rcp_status_poll_cb(void *arg)
{
    (void)arg;

    rcp_status_state_t snap;
    bool rf_activity = false;

    portENTER_CRITICAL(&s_state_lock);
    snap = s_state;
    rf_activity = s_state.rf_activity_pending;
    s_state.rf_activity_pending = false;
    portEXIT_CRITICAL(&s_state_lock);

    if (!snap.started) {
        return;
    }

    int64_t now_us = esp_timer_get_time();
    rcp_led_state_t next_state;
    rcp_err_reason_t err_reason = ERR_REASON_NONE;

    if (snap.fatal_error) {
        next_state = RCP_LED_ERROR;
        err_reason = ERR_REASON_FATAL;
    } else if (esp_ieee802154_get_state() == ESP_IEEE802154_RADIO_DISABLE) {
        next_state = RCP_LED_ERROR;
        err_reason = ERR_REASON_RADIO_DISABLED;
    } else if (!snap.host_seen) {
        next_state = RCP_LED_WAITING_HOST;
    } else if (CONFIG_ZREL_RCP_HOST_TIMEOUT_SEC > 0 &&
               (now_us - snap.last_host_cmd_us) >= ((int64_t)CONFIG_ZREL_RCP_HOST_TIMEOUT_SEC * 1000000LL)) {
        next_state = RCP_LED_ERROR;
        err_reason = ERR_REASON_HOST_SILENT;
    } else if (snap.phy_enabled &&
               snap.pan_id_set && snap.pan_id != 0xFFFFU &&
               snap.short_addr_set && snap.short_addr != 0xFFFEU && snap.short_addr != 0xFFFFU) {
        next_state = RCP_LED_JOINED;
    } else {
        next_state = RCP_LED_SCANNING;
    }

    status_led_set_state(next_state);
    if (next_state == RCP_LED_JOINED && rf_activity) {
        status_led_pulse_rf_activity();
    }

    if (next_state != s_logged_state ||
        (next_state == RCP_LED_ERROR && err_reason != s_logged_err_reason)) {
        s_logged_state = next_state;
        s_logged_err_reason = err_reason;

        switch (next_state) {
        case RCP_LED_WAITING_HOST:
            ESP_LOGI(TAG, "RCP status -> WAITING_HOST");
            break;
        case RCP_LED_SCANNING:
            ESP_LOGI(TAG, "RCP status -> SCANNING (host linked)");
            break;
        case RCP_LED_JOINED:
            ESP_LOGI(TAG, "RCP status -> JOINED (PAN=0x%04x, short=0x%04x)",
                     snap.pan_id, snap.short_addr);
            break;
        case RCP_LED_ERROR:
            ESP_LOGW(TAG, "RCP status -> ERROR (%s)", err_reason_str(err_reason));
            break;
        default:
            break;
        }
    }
}

esp_err_t rcp_status_start(void)
{
    portENTER_CRITICAL(&s_state_lock);
    if (s_state.started) {
        portEXIT_CRITICAL(&s_state_lock);
        return ESP_OK;
    }
    s_state.started = true;
    bool already_fatal = s_state.fatal_error;
    portEXIT_CRITICAL(&s_state_lock);

    if (already_fatal) {
        status_led_set_state(RCP_LED_ERROR);
    } else {
        status_led_set_state(RCP_LED_WAITING_HOST);
        s_logged_state = RCP_LED_WAITING_HOST;
        ESP_LOGI(TAG, "RCP status -> WAITING_HOST");
    }

    const esp_timer_create_args_t timer_args = {
        .callback = rcp_status_poll_cb,
        .name = "rcp_status",
    };
    ESP_RETURN_ON_ERROR(esp_timer_create(&timer_args, &s_poll_timer),
                        TAG, "create status poll timer failed");
    ESP_RETURN_ON_ERROR(esp_timer_start_periodic(s_poll_timer, RCP_STATUS_POLL_PERIOD_US),
                        TAG, "start status poll timer failed");
    return ESP_OK;
}

void rcp_status_set_fatal_error(const char *reason)
{
    portENTER_CRITICAL(&s_state_lock);
    s_state.fatal_error = true;
    portEXIT_CRITICAL(&s_state_lock);

    ESP_LOGE(TAG, "RCP status -> ERROR (%s)", reason ? reason : "fatal error");
    status_led_set_state(RCP_LED_ERROR);
}
