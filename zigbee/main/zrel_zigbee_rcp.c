#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_openthread.h"
#include "esp_vfs_eventfd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "rcp_status.h"
#include "sdkconfig.h"
#include "status_led.h"
#include "zrel_zigbee_rcp.h"

#if !SOC_IEEE802154_SUPPORTED
#error "RCP is only supported for SoCs with an IEEE 802.15.4 radio"
#endif

static const char *TAG = "zrel_zigbee_rcp";

extern void otAppNcpInit(otInstance *instance);

static void rcp_task(void *arg)
{
    (void)arg;
    esp_openthread_platform_config_t config = {
        .radio_config = ZREL_RCP_RADIO_CONFIG(),
        .host_config = ZREL_RCP_HOST_CONFIG(),
        .port_config = ZREL_RCP_PORT_CONFIG(),
    };

    esp_err_t err = esp_openthread_init(&config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_openthread_init failed: %s", esp_err_to_name(err));
        rcp_status_set_fatal_error("esp_openthread_init failed");
        esp_vfs_eventfd_unregister();
        vTaskDelete(NULL);
        return;
    }

    otAppNcpInit(esp_openthread_get_instance());

    esp_err_t status_err = rcp_status_start();
    if (status_err != ESP_OK) {
        ESP_LOGW(TAG, "RCP status monitor failed to start: %s", esp_err_to_name(status_err));
    }

    ESP_LOGI(TAG, "802.15.4 RCP running on UART%d (RX=GPIO%d, TX=GPIO%d, %d baud, LED=GPIO%d)",
             CONFIG_ZREL_RCP_UART_PORT,
             CONFIG_ZREL_RCP_UART_RX_PIN,
             CONFIG_ZREL_RCP_UART_TX_PIN,
             CONFIG_ZREL_RCP_UART_BAUD_RATE,
             CONFIG_ZREL_RCP_STATUS_LED_GPIO);

    err = esp_openthread_launch_mainloop();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_openthread_launch_mainloop failed: %s", esp_err_to_name(err));
        rcp_status_set_fatal_error("esp_openthread_launch_mainloop failed");
    }

    esp_vfs_eventfd_unregister();
    vTaskDelete(NULL);
}

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    esp_err_t led_err = status_led_init(CONFIG_ZREL_RCP_STATUS_LED_GPIO);
    if (led_err != ESP_OK) {
        ESP_LOGW(TAG, "Status LED init failed on GPIO %d: %s",
                 CONFIG_ZREL_RCP_STATUS_LED_GPIO, esp_err_to_name(led_err));
    }

    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_vfs_eventfd_config_t eventfd_config = {
        .max_fds = 2,
    };
    ESP_ERROR_CHECK(esp_vfs_eventfd_register(&eventfd_config));

    BaseType_t result = xTaskCreate(rcp_task, "zrel_rcp", 4096, NULL, 5, NULL);
    if (result != pdPASS) {
        rcp_status_set_fatal_error("failed to create rcp_task");
    }
}
