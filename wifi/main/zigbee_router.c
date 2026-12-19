#include "zigbee_router.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "diag.h"
#include "driver/uart.h"
#include "esp_check.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_vfs_eventfd.h"
#include "esp_zigbee_core.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "ha/esp_zigbee_ha_standard.h"
#include "nwk/esp_zigbee_nwk.h"
#include "radio_hook.h"
#include "tunnel.h"
#include "zcl/esp_zigbee_zcl_basic.h"
#include "zrel_config.h"

#define ZIGBEE_ROUTER_ENDPOINT        1
#define ZIGBEE_TASK_STACK_SIZE        8192
#define ZIGBEE_TASK_PRIORITY          5
#define ZIGBEE_INIT_RETRY_DELAY_MS      1000
#define ZIGBEE_STEER_RETRY_DELAY_MS     3000
#define ZIGBEE_TABLE_FIRST_REFRESH_MS   3000
#define ZIGBEE_TABLE_REFRESH_INTERVAL_MS 10000
#define ZIGBEE_NEIGHBOR_LOG_EVERY_TICKS 3U

static const char *TAG = "zrel_zb_router";
static bool s_neighbor_log_scheduled;
static uint32_t s_table_refresh_ticks;
static portMUX_TYPE s_diag_lock = portMUX_INITIALIZER_UNLOCKED;
static zigbee_router_diag_t s_zb_diag;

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

static const char *rel_to_str(uint8_t rel)
{
    switch (rel) {
    case ESP_ZB_NWK_RELATIONSHIP_PARENT:
        return "parent";
    case ESP_ZB_NWK_RELATIONSHIP_CHILD:
        return "child";
    case ESP_ZB_NWK_RELATIONSHIP_SIBLING:
        return "sibling";
    default:
        return "other";
    }
}

static const char *nwk_status_to_str(uint8_t status)
{
    switch (status) {
    case ESP_ZB_NWK_COMMAND_STATUS_NO_ROUTE_AVAILABLE:
        return "NO_ROUTE_AVAILABLE";
    case ESP_ZB_NWK_COMMAND_STATUS_TREE_LINK_FAILURE:
        return "TREE_LINK_FAILURE";
    case ESP_ZB_NWK_COMMAND_STATUS_NONE_TREE_LINK_FAILURE:
        return "NONE_TREE_LINK_FAILURE";
    case ESP_ZB_NWK_COMMAND_STATUS_LOW_BATTERY_LEVEL:
        return "LOW_BATTERY_LEVEL";
    case ESP_ZB_NWK_COMMAND_STATUS_NO_ROUTING_CAPACITY:
        return "NO_ROUTING_CAPACITY";
    case ESP_ZB_NWK_COMMAND_STATUS_NO_INDIRECT_CAPACITY:
        return "NO_INDIRECT_CAPACITY";
    case ESP_ZB_NWK_COMMAND_STATUS_INDIRECT_TRANSACTION_EXPIRY:
        return "INDIRECT_TRANSACTION_EXPIRY";
    case ESP_ZB_NWK_COMMAND_STATUS_TARGET_DEVICE_UNAVAILABLE:
        return "TARGET_DEVICE_UNAVAILABLE";
    case ESP_ZB_NWK_COMMAND_STATUS_TARGET_ADDRESS_UNALLOCATED:
        return "TARGET_ADDRESS_UNALLOCATED";
    case ESP_ZB_NWK_COMMAND_STATUS_PARENT_LINK_FAILURE:
        return "PARENT_LINK_FAILURE";
    case ESP_ZB_NWK_COMMAND_STATUS_VALIDATE_ROUTE:
        return "VALIDATE_ROUTE";
    case ESP_ZB_NWK_COMMAND_STATUS_SOURCE_ROUTE_FAILURE:
        return "SOURCE_ROUTE_FAILURE";
    case ESP_ZB_NWK_COMMAND_STATUS_MANY_TO_ONE_ROUTE_FAILURE:
        return "MANY_TO_ONE_ROUTE_FAILURE";
    case ESP_ZB_NWK_COMMAND_STATUS_ADDRESS_CONFLICT:
        return "ADDRESS_CONFLICT";
    case ESP_ZB_NWK_COMMAND_STATUS_VERIFY_ADDRESS:
        return "VERIFY_ADDRESS";
    case ESP_ZB_NWK_COMMAND_STATUS_PAN_IDENTIFIER_UPDATE:
        return "PAN_IDENTIFIER_UPDATE";
    case ESP_ZB_NWK_COMMAND_STATUS_NETWORK_ADDRESS_UPDATE:
        return "NETWORK_ADDRESS_UPDATE";
    case ESP_ZB_NWK_COMMAND_STATUS_BAD_FRAME_COUNTER:
        return "BAD_FRAME_COUNTER";
    case ESP_ZB_NWK_COMMAND_STATUS_BAD_KEY_SEQUENCE_NUMBER:
        return "BAD_KEY_SEQUENCE_NUMBER";
    case ESP_ZB_NWK_COMMAND_STATUS_UNKNOWN_COMMAND:
        return "UNKNOWN_COMMAND";
    default:
        return "UNKNOWN";
    }
}

static void log_neighbor_and_route_tables(uint8_t param)
{
    (void)param;
    esp_zb_scheduler_alarm(log_neighbor_and_route_tables, 0, ZIGBEE_TABLE_REFRESH_INTERVAL_MS);
    s_table_refresh_ticks++;
    bool do_log = (s_table_refresh_ticks % ZIGBEE_NEIGHBOR_LOG_EVERY_TICKS) == 0U;

    tunnel_peer_identity_t peer;
    bool has_peer = tunnel_get_last_peer_identity(&peer) &&
                    peer.short_addr_set && peer.short_addr != 0xFFFFU && peer.short_addr != 0xFFFEU;

    esp_zb_nwk_info_iterator_t iter = ESP_ZB_NWK_INFO_ITERATOR_INIT;
    esp_zb_nwk_neighbor_info_t nbr;
    esp_zb_nwk_neighbor_info_t nbrs[32];
    size_t log_count = 0;
    uint16_t total_neighbors = 0;
    uint16_t child_count = 0;
    bool peer_found = false;
    uint8_t peer_lqi = 0;
    uint8_t peer_cost = 0;
    uint8_t peer_age = 0;

    for (size_t i = 0; i < 64 && esp_zb_nwk_get_next_neighbor(&iter, &nbr) == ESP_OK; i++) {
        total_neighbors++;
        if (nbr.relationship == ESP_ZB_NWK_RELATIONSHIP_CHILD) {
            child_count++;
        }
        if (has_peer && nbr.short_addr == peer.short_addr) {
            peer_found = true;
            peer_lqi = nbr.lqi;
            peer_cost = nbr.outgoing_cost;
            peer_age = nbr.age;
        }
        if (log_count < 32) {
            nbrs[log_count++] = nbr;
        }
    }

    uint32_t fc = esp_zb_nwk_get_frame_counter();
    if (do_log) {
        if (log_count == 0) {
            ESP_LOGI(TAG, "Neighbors (0, fc=%" PRIu32 ")", fc);
        } else if (log_count <= 4) {
            char line[256];
            size_t off = 0;
            for (size_t i = 0; i < log_count && off + 1 < sizeof(line); i++) {
                int n = snprintf(line + off, sizeof(line) - off,
                                 "%s[0x%04x %s lqi=%u rssi=%d cost=%u age=%u]",
                                 i == 0 ? "" : " ",
                                 nbrs[i].short_addr,
                                 rel_to_str(nbrs[i].relationship),
                                 nbrs[i].lqi,
                                 (int)nbrs[i].rssi,
                                 nbrs[i].outgoing_cost,
                                 nbrs[i].age);
                if (n < 0 || (size_t)n >= sizeof(line) - off) {
                    off = sizeof(line) - 1;
                    break;
                }
                off += (size_t)n;
            }
            ESP_LOGI(TAG, "Neighbors (%u, fc=%" PRIu32 "): %s", (unsigned int)total_neighbors, fc, line);
        } else {
            ESP_LOGI(TAG, "Neighbors (%u, fc=%" PRIu32 "):", (unsigned int)total_neighbors, fc);
            for (size_t i = 0; i < log_count; i++) {
                ESP_LOGI(TAG, "  [0x%04x %s lqi=%u rssi=%d cost=%u age=%u]",
                         nbrs[i].short_addr,
                         rel_to_str(nbrs[i].relationship),
                         nbrs[i].lqi,
                         (int)nbrs[i].rssi,
                         nbrs[i].outgoing_cost,
                         nbrs[i].age);
            }
        }
    }

    esp_zb_nwk_info_iterator_t riter = ESP_ZB_NWK_INFO_ITERATOR_INIT;
    esp_zb_nwk_route_info_t route;
    char rline[256];
    size_t roff = 0;
    uint16_t rcount = 0;
    for (size_t i = 0; i < 64 && esp_zb_nwk_get_next_route(&riter, &route) == ESP_OK; i++) {
        if (route.dest_addr == 0xFFFFU && route.next_hop_addr == 0xFFFFU) {
            continue;
        }
        rcount++;
        if (do_log && roff + 1 < sizeof(rline)) {
            int n = snprintf(rline + roff, sizeof(rline) - roff,
                             "%s[dst=0x%04x via=0x%04x st=%u]",
                             rcount == 1 ? "" : " ",
                             route.dest_addr,
                             route.next_hop_addr,
                             (unsigned int)route.flags.status);
            if (n > 0 && (size_t)n < sizeof(rline) - roff) {
                roff += (size_t)n;
            } else {
                roff = sizeof(rline) - 1;
            }
        }
    }
    if (do_log && rcount > 0) {
        ESP_LOGI(TAG, "Routes (%u): %s", (unsigned int)rcount, rline);
    }

    portENTER_CRITICAL(&s_diag_lock);
    s_zb_diag.neighbor_count = total_neighbors;
    s_zb_diag.child_count = child_count;
    s_zb_diag.route_count = rcount;
    s_zb_diag.peer_in_neighbors = peer_found;
    s_zb_diag.peer_lqi = peer_lqi;
    s_zb_diag.peer_cost = peer_cost;
    s_zb_diag.peer_age = peer_age;
    s_zb_diag.nwk_frame_counter = fc;
    portEXIT_CRITICAL(&s_diag_lock);
}

static void ensure_neighbor_logger_started(void)
{
    if (!s_neighbor_log_scheduled) {
        s_neighbor_log_scheduled = true;
        esp_zb_scheduler_alarm(log_neighbor_and_route_tables, 0, ZIGBEE_TABLE_FIRST_REFRESH_MS);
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
             "Channel: %u, Short: 0x%04x, IEEE: %02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x, FC: %" PRIu32 ")",
             prefix,
             esp_zb_get_pan_id(),
             ext_pan_id[7], ext_pan_id[6], ext_pan_id[5], ext_pan_id[4],
             ext_pan_id[3], ext_pan_id[2], ext_pan_id[1], ext_pan_id[0],
             esp_zb_get_current_channel(),
             esp_zb_get_short_address(),
             ieee_addr[7], ieee_addr[6], ieee_addr[5], ieee_addr[4],
             ieee_addr[3], ieee_addr[2], ieee_addr[1], ieee_addr[0],
             esp_zb_nwk_get_frame_counter());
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
                portENTER_CRITICAL(&s_diag_lock);
                s_zb_diag.joined = true;
                portEXIT_CRITICAL(&s_diag_lock);
                log_network_info("Device rebooted on existing network");
                ensure_neighbor_logger_started();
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
            portENTER_CRITICAL(&s_diag_lock);
            s_zb_diag.joined = true;
            portEXIT_CRITICAL(&s_diag_lock);
            log_network_info("Joined Zigbee network");
            ensure_neighbor_logger_started();
        } else {
            esp_zb_bdb_commissioning_status_t bdb_status = esp_zb_get_bdb_commissioning_status();
            portENTER_CRITICAL(&s_diag_lock);
            s_zb_diag.steering_fail++;
            portEXIT_CRITICAL(&s_diag_lock);
            diag_record_error("zb steer fail %s", bdb_status_to_str(bdb_status));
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
        portENTER_CRITICAL(&s_diag_lock);
        s_zb_diag.joined = false;
        s_zb_diag.leave_count++;
        portEXIT_CRITICAL(&s_diag_lock);
        diag_record_error("zb leave type=%u", leave ? leave->leave_type : 0);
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
        portENTER_CRITICAL(&s_diag_lock);
        s_zb_diag.device_unavailable++;
        portEXIT_CRITICAL(&s_diag_lock);
        diag_record_error("zdo unavail 0x%04x", unavail ? unavail->short_addr : 0xFFFFU);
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
            uint32_t local_fc = esp_zb_nwk_get_frame_counter();
            portENTER_CRITICAL(&s_diag_lock);
            s_zb_diag.nlme_status_total++;
            s_zb_diag.last_nlme_status = nwk->status;
            s_zb_diag.last_nlme_addr = nwk->network_addr;
            switch (nwk->status) {
            case ESP_ZB_NWK_COMMAND_STATUS_NO_ROUTE_AVAILABLE:
            case ESP_ZB_NWK_COMMAND_STATUS_NO_ROUTING_CAPACITY:
            case ESP_ZB_NWK_COMMAND_STATUS_SOURCE_ROUTE_FAILURE:
            case ESP_ZB_NWK_COMMAND_STATUS_MANY_TO_ONE_ROUTE_FAILURE:
                s_zb_diag.nlme_no_route++;
                break;
            case ESP_ZB_NWK_COMMAND_STATUS_BAD_FRAME_COUNTER:
                s_zb_diag.nlme_bad_fc++;
                break;
            case ESP_ZB_NWK_COMMAND_STATUS_TREE_LINK_FAILURE:
            case ESP_ZB_NWK_COMMAND_STATUS_NONE_TREE_LINK_FAILURE:
            case ESP_ZB_NWK_COMMAND_STATUS_PARENT_LINK_FAILURE:
            case ESP_ZB_NWK_COMMAND_STATUS_TARGET_DEVICE_UNAVAILABLE:
                s_zb_diag.nlme_link_fail++;
                break;
            default:
                break;
            }
            portEXIT_CRITICAL(&s_diag_lock);
            diag_record_error("nlme %s 0x%04x", nwk_status_to_str(nwk->status), nwk->network_addr);
            ESP_LOGW(TAG,
                     "NLME status indication (%s [0x%02x], nwk_addr: 0x%04x, unknown_cmd: 0x%02x, local_fc: %" PRIu32 ", status: %s)",
                     nwk_status_to_str(nwk->status), nwk->status, nwk->network_addr,
                     nwk->unknown_command_id, local_fc, esp_err_to_name(err_status));
            if (nwk->status == ESP_ZB_NWK_COMMAND_STATUS_BAD_FRAME_COUNTER) {
                tunnel_peer_identity_t peer;
                if (tunnel_get_last_peer_identity(&peer) &&
                    peer.short_addr_set && nwk->network_addr == peer.short_addr) {
                    ESP_LOGE(TAG,
                             "Tunnel peer 0x%04x frames are being rejected for BAD_FRAME_COUNTER "
                             "(peer outgoing NWK frame counter is behind our cached incoming counter)",
                             peer.short_addr);
                }
            }
        } else {
            portENTER_CRITICAL(&s_diag_lock);
            s_zb_diag.nlme_status_total++;
            portEXIT_CRITICAL(&s_diag_lock);
            diag_record_error("nlme status (no params)");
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
            .max_children = ZREL_ZB_MAX_CHILDREN,
        },
    };
    esp_zb_init(&zb_nwk_cfg);

    ESP_ERROR_CHECK(esp_zb_device_register(create_router_endpoints()));
    ESP_ERROR_CHECK(esp_zb_set_primary_network_channel_set(ZREL_ZB_CHANNEL_MASK));

    ESP_LOGI(TAG, "Starting Zigbee Router (UART%d RX=GPIO%d TX=GPIO%d @ %d baud, channel mask 0x%08" PRIx32 ")",
             ZREL_ZB_RCP_UART_PORT,
             ZREL_ZB_RCP_UART_RX_PIN,
             ZREL_ZB_RCP_UART_TX_PIN,
             ZREL_ZB_RCP_UART_BAUD_RATE,
             (uint32_t)ZREL_ZB_CHANNEL_MASK);

    ESP_ERROR_CHECK(esp_zb_start(false));
    esp_zb_set_node_descriptor_power_source(true);

    esp_zb_stack_main_loop();
    vTaskDelete(NULL);
}

esp_err_t zigbee_router_start(void)
{
    esp_vfs_eventfd_config_t eventfd_config = {
        .max_fds = 8,
    };
    esp_err_t err = esp_vfs_eventfd_register(&eventfd_config);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "Failed to register eventfd VFS: %s", esp_err_to_name(err));
        return err;
    }

    radio_hook_init();

    esp_zb_platform_config_t platform_cfg = {
        .radio_config = {
            .radio_mode = ZB_RADIO_MODE_UART_RCP,
            .radio_uart_config = {
                .port = ZREL_ZB_RCP_UART_PORT,
                .rx_pin = ZREL_ZB_RCP_UART_RX_PIN,
                .tx_pin = ZREL_ZB_RCP_UART_TX_PIN,
                .uart_config = {
                    .baud_rate = ZREL_ZB_RCP_UART_BAUD_RATE,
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

void zigbee_router_get_diag(zigbee_router_diag_t *out)
{
    if (!out) {
        return;
    }
    portENTER_CRITICAL(&s_diag_lock);
    *out = s_zb_diag;
    portEXIT_CRITICAL(&s_diag_lock);
}
