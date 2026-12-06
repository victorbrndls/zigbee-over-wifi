#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_openthread.h"
#include "esp_vfs_eventfd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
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

    ESP_ERROR_CHECK(esp_openthread_init(&config));
    otAppNcpInit(esp_openthread_get_instance());

    ESP_LOGI(TAG, "802.15.4 RCP running on UART%d (RX=GPIO%d, TX=GPIO%d, %d baud)",
             CONFIG_ZREL_RCP_UART_PORT,
             CONFIG_ZREL_RCP_UART_RX_PIN,
             CONFIG_ZREL_RCP_UART_TX_PIN,
             CONFIG_ZREL_RCP_UART_BAUD_RATE);

    esp_openthread_launch_mainloop();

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

    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_vfs_eventfd_config_t eventfd_config = {
        .max_fds = 2,
    };
    ESP_ERROR_CHECK(esp_vfs_eventfd_register(&eventfd_config));

    BaseType_t result = xTaskCreate(rcp_task, "zrel_rcp", 4096, NULL, 5, NULL);
    ESP_ERROR_CHECK(result == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
}
