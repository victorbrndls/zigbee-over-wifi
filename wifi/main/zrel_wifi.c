#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_vfs_eventfd.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "ota.h"
#include "ota_http.h"
#include "sdkconfig.h"
#include "status_led.h"
#include "tunnel.h"
#include "wifi_secrets.h"
#include "zigbee_router.h"

#define WIFI_RECONNECT_INTERVAL_US ((uint64_t)CONFIG_ZREL_WIFI_RETRY_INTERVAL_SEC * 1000000ULL)

#if CONFIG_ZREL_TUNNEL_ROLE_CLIENT && defined(ZREL_CLIENT_WIFI_SSID) && defined(ZREL_CLIENT_WIFI_PASSWORD)
#define ZREL_ACTIVE_WIFI_SSID     ZREL_CLIENT_WIFI_SSID
#define ZREL_ACTIVE_WIFI_PASSWORD ZREL_CLIENT_WIFI_PASSWORD
#else
#define ZREL_ACTIVE_WIFI_SSID     ZREL_WIFI_SSID
#define ZREL_ACTIVE_WIFI_PASSWORD ZREL_WIFI_PASSWORD
#endif

_Static_assert(sizeof(ZREL_ACTIVE_WIFI_SSID) > 1 && sizeof(ZREL_ACTIVE_WIFI_SSID) <= 33,
               "Wi-Fi SSID must contain 1-32 bytes");
_Static_assert(sizeof(ZREL_ACTIVE_WIFI_PASSWORD) >= 9 && sizeof(ZREL_ACTIVE_WIFI_PASSWORD) <= 64,
               "Wi-Fi passphrase must contain 8-63 bytes");

static const char *TAG = "zrel_wifi";
static esp_netif_t *s_sta;
static esp_timer_handle_t s_reconnect_timer;
static bool s_scan_before_connect;
static bool s_boot_scan = true;

static void schedule_reconnect(void)
{
    esp_timer_stop(s_reconnect_timer);
    ESP_ERROR_CHECK(esp_timer_start_once(s_reconnect_timer, WIFI_RECONNECT_INTERVAL_US));
}

static void reconnect(void *arg)
{
    (void)arg;
    status_led_set_state(STATUS_LED_CONNECTING);
    if (s_scan_before_connect) {
        s_scan_before_connect = false;
        wifi_scan_config_t scan = {
            .show_hidden = true,
            .scan_type = WIFI_SCAN_TYPE_PASSIVE,
            .scan_time.passive = 360,
        };
        if (esp_wifi_scan_start(&scan, false) == ESP_OK) {
            return; // Connect after WIFI_EVENT_SCAN_DONE.
        }
    }
    esp_err_t err = esp_wifi_connect();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Connect request failed: %s", esp_err_to_name(err));
        status_led_set_state(STATUS_LED_ERROR);
        schedule_reconnect();
    }
}

static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        esp_timer_stop(s_reconnect_timer);
        const ip_event_got_ip_t *event = data;
        ESP_LOGI(TAG, "Got IP: " IPSTR ", netmask: " IPSTR ", gw: " IPSTR,
                 IP2STR(&event->ip_info.ip),
                 IP2STR(&event->ip_info.netmask),
                 IP2STR(&event->ip_info.gw));
#if CONFIG_ZREL_TUNNEL_ROLE_SERVER && CONFIG_ZREL_OTA_HTTP_SERVER
        ESP_LOGI(TAG, "OTA HTTP server ready: http://" IPSTR ":%d/ota/status",
                 IP2STR(&event->ip_info.ip), CONFIG_ZREL_OTA_HTTP_PORT);
#endif
        status_led_set_state(STATUS_LED_CONNECTED);
        tunnel_set_network_up(true);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP) {
        ESP_LOGW(TAG, "Lost IP address");
        status_led_set_state(STATUS_LED_ERROR);
        tunnel_set_network_up(false);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_SCAN_DONE) {
        const wifi_event_sta_scan_done_t *event = data;
        ESP_LOGI(TAG, "Scan finished (status %lu)", (unsigned long)event->status);
        uint16_t count = 0;
        if (esp_wifi_scan_get_ap_num(&count) == ESP_OK) {
            ESP_LOGI(TAG, "Diagnostic scan: %u nearby networks", count);
            wifi_ap_record_t record;
            while (esp_wifi_scan_get_ap_record(&record) == ESP_OK) {
                ESP_LOGI(TAG, "Found SSID '%s', channel %u, RSSI %d, auth %u",
                         record.ssid, record.primary, record.rssi, record.authmode);
            }
        }
        esp_wifi_clear_ap_list();
        s_boot_scan = false;
        reconnect(NULL);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        s_scan_before_connect = s_boot_scan;
        reconnect(NULL);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *event = data;
        s_scan_before_connect = event->reason == WIFI_REASON_NO_AP_FOUND;
        ESP_LOGW(TAG, "Disconnected (reason %u); retrying in %d seconds",
                 event->reason, CONFIG_ZREL_WIFI_RETRY_INTERVAL_SEC);
        status_led_set_state(STATUS_LED_ERROR);
        tunnel_set_network_up(false);
        schedule_reconnect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        wifi_ap_record_t upstream;
        if (esp_wifi_sta_get_ap_info(&upstream) == ESP_OK) {
            ESP_LOGI(TAG, "Associated with '%s', channel %u, RSSI %d; waiting for IP",
                     upstream.ssid, upstream.primary, upstream.rssi);
        }
    }
}

void app_main(void)
{
    esp_log_level_set("wpa", ESP_LOG_INFO);
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(ota_init());
    ESP_ERROR_CHECK(status_led_init(CONFIG_ZREL_STATUS_LED_GPIO));
    status_led_set_state(STATUS_LED_CONNECTING);

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_sta = esp_netif_create_default_wifi_sta();
    assert(s_sta);

    const esp_timer_create_args_t timer_args = {
        .callback = reconnect,
        .name = "wifi_reconnect",
    };
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &s_reconnect_timer));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP, wifi_event, NULL));

    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    // Do not load saved Wi-Fi connection state from another firmware/network.
    init.nvs_enable = 0;
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    // Brazil: include channels 12/13; follow the upstream country information.
    ESP_ERROR_CHECK(esp_wifi_set_country_code("BR", true));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    wifi_config_t sta = {
        .sta = {
            .ssid = ZREL_ACTIVE_WIFI_SSID,
            .password = ZREL_ACTIVE_WIFI_PASSWORD,
            .scan_method = WIFI_ALL_CHANNEL_SCAN,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
            .sae_pwe_h2e = WPA3_SAE_PWE_BOTH,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta));
    ESP_ERROR_CHECK(esp_wifi_set_protocol(WIFI_IF_STA,
        WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N));
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    // 0.25 dBm units: cap Wi-Fi transmit power at 16.5 dBm.
    ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(66));
    ESP_LOGI(TAG, "Wi-Fi: fresh connection state, b/g/n, 20 MHz, max TX 16.5 dBm");
    ESP_LOGI(TAG, "Connecting to %s", ZREL_ACTIVE_WIFI_SSID);

    esp_vfs_eventfd_config_t eventfd_config = {
        .max_fds = 8,
    };
    esp_err_t eventfd_err = esp_vfs_eventfd_register(&eventfd_config);
    if (eventfd_err != ESP_OK && eventfd_err != ESP_ERR_INVALID_STATE) {
        ESP_ERROR_CHECK(eventfd_err);
    }

    ESP_ERROR_CHECK(zigbee_router_start());
    ESP_ERROR_CHECK(tunnel_start());
    ESP_ERROR_CHECK(ota_http_start());
}
