#include "zigbee_router.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>

#include "driver/uart.h"
#include "esp_check.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_vfs_eventfd.h"
#include "esp_zigbee_core.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "ha/esp_zigbee_ha_standard.h"
#include "radio_hook.h"
#include "sdkconfig.h"
#include "zcl/esp_zigbee_zcl_basic.h"

#define ZIGBEE_ROUTER_ENDPOINT        1
#define ZIGBEE_TASK_STACK_SIZE        8192
#define ZIGBEE_TASK_PRIORITY          5
#define ZIGBEE_INIT_RETRY_DELAY_MS    1000
#define ZIGBEE_STEER_RETRY_DELAY_MS   3000

static const char *TAG = "zrel_zb_router";

static const char *bdb_status_to_str(esp_zb_bdb_commissioning_status_t status)
{
    switch (status) {
    case ESP_ZB_BDB_STATUS_SUCCESS:
        return "SUCCESS";
    case ESP_ZB_BDB_STATUS_IN_PROGRESS:
        return "IN_PROGRESS";
    case ESP_ZB_BDB_STATUS_NOT_AA_CAPABLE:
        return "NOT_AA_CAPABLE";
    case ESP_ZB_BDB_STATUS_NO_NETWORK:
        return "NO_NETWORK";
    case ESP_ZB_BDB_STATUS_TARGET_FAILURE:
        return "TARGET_FAILURE";
    case ESP_ZB_BDB_STATUS_FORMATION_FAILURE:
        return "FORMATION_FAILURE";
    case ESP_ZB_BDB_STATUS_NO_IDENTIFY_QUERY_RESPONSE:
        return "NO_IDENTIFY_QUERY_RESPONSE";
    case ESP_ZB_BDB_STATUS_BINDING_TABLE_FULL:
        return "BINDING_TABLE_FULL";
    case ESP_ZB_BDB_STATUS_NO_SCAN_RESPONSE:
        return "NO_SCAN_RESPONSE";
    case ESP_ZB_BDB_STATUS_NOT_PERMITTED:
        return "NOT_PERMITTED";
    case ESP_ZB_BDB_STATUS_TCLK_EX_FAILURE:
        return "TCLK_EX_FAILURE";
    case ESP_ZB_BDB_STATUS_NOT_ON_A_NETWORK:
        return "NOT_ON_A_NETWORK";
    case ESP_ZB_BDB_STATUS_ON_A_NETWORK:
        return "ON_A_NETWORK";
    case ESP_ZB_BDB_STATUS_CANCELLED:
        return "CANCELLED";
    case ESP_ZB_BDB_STATUS_DEV_ANNCE_SEND_FAILURE:
        return "DEV_ANNCE_SEND_FAILURE";
    default:
        return "UNKNOWN";
    }
}

static void bdb_start_commissioning_cb(uint8_t mode_mask)
{
    esp_err_t err = esp_zb_bdb_start_top_level_commissioning(mode_mask);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to start BDB commissioning (0x%02x): %s",
                 mode_mask, esp_err_to_name(err));
    }
}

static void log_network_info(const char *prefix)
{
    esp_zb_ieee_addr_t ext_pan_id = {0};
    esp_zb_ieee_addr_t ieee_addr = {0};
    esp_zb_get_extended_pan_id(ext_pan_id);
    esp_zb_get_long_address(ieee_addr);

    ESP_LOGI(TAG,
             "%s (PAN ID: 0x%04x, ExtPAN: %02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x, "
             "Channel: %u, Short: 0x%04x, IEEE: %02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x)",
             prefix,
             esp_zb_get_pan_id(),
             ext_pan_id[7], ext_pan_id[6], ext_pan_id[5], ext_pan_id[4],
             ext_pan_id[3], ext_pan_id[2], ext_pan_id[1], ext_pan_id[0],
             esp_zb_get_current_channel(),
             esp_zb_get_short_address(),
             ieee_addr[7], ieee_addr[6], ieee_addr[5], ieee_addr[4],
             ieee_addr[3], ieee_addr[2], ieee_addr[1], ieee_addr[0]);
}

static esp_zb_ep_list_t *create_router_endpoints(void)
{
    static char manufacturer_name[] = "\x04ZREL";
    static char model_identifier[] = "\x0f" "ESP32-S3-Router";

    esp_zb_basic_cluster_cfg_t basic_cfg = {
        .zcl_version = ESP_ZB_ZCL_BASIC_ZCL_VERSION_DEFAULT_VALUE,
        .power_source = ESP_ZB_ZCL_BASIC_POWER_SOURCE_MAINS_SINGLE_PHASE,
    };
    esp_zb_attribute_list_t *basic_cluster = esp_zb_basic_cluster_create(&basic_cfg);
    ESP_ERROR_CHECK(esp_zb_basic_cluster_add_attr(
        basic_cluster, ESP_ZB_ZCL_ATTR_BASIC_MANUFACTURER_NAME_ID, manufacturer_name));
    ESP_ERROR_CHECK(esp_zb_basic_cluster_add_attr(
        basic_cluster, ESP_ZB_ZCL_ATTR_BASIC_MODEL_IDENTIFIER_ID, model_identifier));

    esp_zb_identify_cluster_cfg_t identify_cfg = {
        .identify_time = ESP_ZB_ZCL_IDENTIFY_IDENTIFY_TIME_DEFAULT_VALUE,
    };
    esp_zb_attribute_list_t *identify_cluster = esp_zb_identify_cluster_create(&identify_cfg);

    esp_zb_cluster_list_t *cluster_list = esp_zb_zcl_cluster_list_create();
    ESP_ERROR_CHECK(esp_zb_cluster_list_add_basic_cluster(
        cluster_list, basic_cluster, ESP_ZB_ZCL_CLUSTER_SERVER_ROLE));
    ESP_ERROR_CHECK(esp_zb_cluster_list_add_identify_cluster(
        cluster_list, identify_cluster, ESP_ZB_ZCL_CLUSTER_SERVER_ROLE));

    esp_zb_endpoint_config_t ep_cfg = {
        .endpoint = ZIGBEE_ROUTER_ENDPOINT,
        .app_profile_id = ESP_ZB_AF_HA_PROFILE_ID,
        .app_device_id = ESP_ZB_HA_RANGE_EXTENDER_DEVICE_ID,
        .app_device_version = 0,
    };
    esp_zb_ep_list_t *ep_list = esp_zb_ep_list_create();
    ESP_ERROR_CHECK(esp_zb_ep_list_add_ep(ep_list, cluster_list, ep_cfg));
    return ep_list;
}

void esp_zb_app_signal_handler(esp_zb_app_signal_t *signal_struct)
{
    uint32_t *p_sg_p = signal_struct->p_app_signal;
    esp_err_t err_status = signal_struct->esp_err_status;
    esp_zb_app_signal_type_t sig_type = *p_sg_p;

    switch (sig_type) {
    case ESP_ZB_ZDO_SIGNAL_SKIP_STARTUP:
        ESP_LOGI(TAG, "Zigbee stack initialized; starting BDB commissioning init");
        esp_zb_bdb_start_top_level_commissioning(ESP_ZB_BDB_MODE_INITIALIZATION);
        break;

    case ESP_ZB_BDB_SIGNAL_DEVICE_FIRST_START:
    case ESP_ZB_BDB_SIGNAL_DEVICE_REBOOT:
        if (err_status == ESP_OK) {
            if (esp_zb_bdb_is_factory_new()) {
                ESP_LOGI(TAG, "Device is factory new; starting network steering");
                esp_zb_bdb_start_top_level_commissioning(ESP_ZB_BDB_MODE_NETWORK_STEERING);
            } else {
                log_network_info("Device rebooted on existing network");
            }
        } else {
            ESP_LOGW(TAG, "Zigbee startup failed (%s); retrying init in %d ms",
                     esp_err_to_name(err_status), ZIGBEE_INIT_RETRY_DELAY_MS);
            esp_zb_scheduler_alarm(
                bdb_start_commissioning_cb, ESP_ZB_BDB_MODE_INITIALIZATION, ZIGBEE_INIT_RETRY_DELAY_MS);
        }
        break;

    case ESP_ZB_BDB_SIGNAL_STEERING:
        if (err_status == ESP_OK) {
            log_network_info("Joined Zigbee network");
        } else {
            esp_zb_bdb_commissioning_status_t bdb_status = esp_zb_get_bdb_commissioning_status();
            ESP_LOGW(TAG,
                     "Network steering failed (%s, BDB: %s [0x%02x]); retrying in %d ms (open Permit Join on Z2M)",
                     esp_err_to_name(err_status),
                     bdb_status_to_str(bdb_status),
                     (unsigned int)bdb_status,
                     ZIGBEE_STEER_RETRY_DELAY_MS);
            esp_zb_scheduler_alarm(
                bdb_start_commissioning_cb, ESP_ZB_BDB_MODE_NETWORK_STEERING, ZIGBEE_STEER_RETRY_DELAY_MS);
        }
        break;

    case ESP_ZB_ZDO_SIGNAL_DEVICE_ANNCE: {
        const esp_zb_zdo_signal_device_annce_params_t *annce =
            (const esp_zb_zdo_signal_device_annce_params_t *)esp_zb_app_signal_get_params(p_sg_p);
        if (annce) {
            ESP_LOGI(TAG, "Device announced (short: 0x%04x, cap: 0x%02x)",
                     annce->device_short_addr, annce->capability);
        }
        break;
    }

    case ESP_ZB_NWK_SIGNAL_PERMIT_JOIN_STATUS:
        if (err_status == ESP_OK) {
            const uint8_t *duration = (const uint8_t *)esp_zb_app_signal_get_params(p_sg_p);
            if (duration && *duration) {
                ESP_LOGI(TAG, "Network open for joining (%u s)", *duration);
            } else {
                ESP_LOGI(TAG, "Network closed for joining");
            }
        }
        break;

    case ESP_ZB_ZDO_SIGNAL_LEAVE: {
        const esp_zb_zdo_signal_leave_params_t *leave =
            (const esp_zb_zdo_signal_leave_params_t *)esp_zb_app_signal_get_params(p_sg_p);
        ESP_LOGW(TAG,
                 "Left Zigbee network (type: %u, status: %s, PAN: 0x%04x, ch: %u, short: 0x%04x)",
                 leave ? leave->leave_type : 0,
                 esp_err_to_name(err_status),
                 esp_zb_get_pan_id(),
                 esp_zb_get_current_channel(),
                 esp_zb_get_short_address());
        break;
    }

    case ESP_ZB_ZDO_DEVICE_UNAVAILABLE: {
        const esp_zb_zdo_device_unavailable_params_t *unavail =
            (const esp_zb_zdo_device_unavailable_params_t *)esp_zb_app_signal_get_params(p_sg_p);
        if (unavail) {
            ESP_LOGW(TAG,
                     "ZDO Device Unavailable (short: 0x%04x, IEEE: %02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x, status: %s)",
                     unavail->short_addr,
                     unavail->long_addr[7], unavail->long_addr[6], unavail->long_addr[5], unavail->long_addr[4],
                     unavail->long_addr[3], unavail->long_addr[2], unavail->long_addr[1], unavail->long_addr[0],
                     esp_err_to_name(err_status));
        } else {
            ESP_LOGW(TAG, "ZDO Device Unavailable (no params, status: %s)", esp_err_to_name(err_status));
        }
        break;
    }

    case ESP_ZB_NLME_STATUS_INDICATION: {
        const esp_zb_zdo_signal_nwk_status_indication_params_t *nwk =
            (const esp_zb_zdo_signal_nwk_status_indication_params_t *)esp_zb_app_signal_get_params(p_sg_p);
        if (nwk) {
            ESP_LOGW(TAG,
                     "NLME status indication (nwk_status: 0x%02x, nwk_addr: 0x%04x, unknown_cmd: 0x%02x, status: %s)",
                     nwk->status, nwk->network_addr, nwk->unknown_command_id, esp_err_to_name(err_status));
        } else {
            ESP_LOGW(TAG, "NLME status indication (no params, status: %s)", esp_err_to_name(err_status));
        }
        break;
    }

    default:
        ESP_LOGI(TAG, "ZDO signal: %s (0x%x), status: %s",
                 esp_zb_zdo_signal_to_string(sig_type), sig_type, esp_err_to_name(err_status));
        break;
    }
}

static void zigbee_router_task(void *arg)
{
    (void)arg;

    esp_zb_cfg_t zb_nwk_cfg = {
        .esp_zb_role = ESP_ZB_DEVICE_TYPE_ROUTER,
        .install_code_policy = false,
        .nwk_cfg.zczr_cfg = {
            .max_children = CONFIG_ZREL_ZB_MAX_CHILDREN,
        },
    };
    esp_zb_init(&zb_nwk_cfg);

    ESP_ERROR_CHECK(esp_zb_device_register(create_router_endpoints()));
    ESP_ERROR_CHECK(esp_zb_set_primary_network_channel_set(CONFIG_ZREL_ZB_CHANNEL_MASK));

    ESP_LOGI(TAG, "Starting Zigbee Router (UART%d RX=GPIO%d TX=GPIO%d @ %d baud, channel mask 0x%08" PRIx32 ")",
             CONFIG_ZREL_ZB_RCP_UART_PORT,
             CONFIG_ZREL_ZB_RCP_UART_RX_PIN,
             CONFIG_ZREL_ZB_RCP_UART_TX_PIN,
             CONFIG_ZREL_ZB_RCP_UART_BAUD_RATE,
             (uint32_t)CONFIG_ZREL_ZB_CHANNEL_MASK);

    ESP_ERROR_CHECK(esp_zb_start(false));
    esp_zb_set_node_descriptor_power_source(true);

    esp_zb_stack_main_loop();
    vTaskDelete(NULL);
}

esp_err_t zigbee_router_start(void)
{
    radio_hook_init();

    esp_vfs_eventfd_config_t eventfd_config = {
        .max_fds = 8,
    };
    esp_err_t err = esp_vfs_eventfd_register(&eventfd_config);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "Failed to register eventfd VFS: %s", esp_err_to_name(err));
        return err;
    }

    esp_zb_platform_config_t platform_cfg = {
        .radio_config = {
            .radio_mode = ZB_RADIO_MODE_UART_RCP,
            .radio_uart_config = {
                .port = CONFIG_ZREL_ZB_RCP_UART_PORT,
                .rx_pin = CONFIG_ZREL_ZB_RCP_UART_RX_PIN,
                .tx_pin = CONFIG_ZREL_ZB_RCP_UART_TX_PIN,
                .uart_config = {
                    .baud_rate = CONFIG_ZREL_ZB_RCP_UART_BAUD_RATE,
                    .data_bits = UART_DATA_8_BITS,
                    .parity = UART_PARITY_DISABLE,
                    .stop_bits = UART_STOP_BITS_1,
                    .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
                    .rx_flow_ctrl_thresh = 0,
                    .source_clk = UART_SCLK_DEFAULT,
                },
            },
        },
        .host_config = {
            .host_connection_mode = ZB_HOST_CONNECTION_MODE_NONE,
        },
    };
    ESP_RETURN_ON_ERROR(esp_zb_platform_config(&platform_cfg), TAG, "Zigbee platform config failed");

    BaseType_t created = xTaskCreate(
        zigbee_router_task, "zrel_zb_router", ZIGBEE_TASK_STACK_SIZE, NULL, ZIGBEE_TASK_PRIORITY, NULL);
    return created == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
