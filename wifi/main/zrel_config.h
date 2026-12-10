#pragma once

#include <stdbool.h>

#include "sdkconfig.h"

#if !__has_include("board_config.h")
#error "Missing wifi/main/board_config.h — copy wifi/main/board_config.h.example to wifi/main/board_config.h and configure your two boards"
#endif

#if !__has_include("wifi_secrets.h")
#error "Missing wifi/main/wifi_secrets.h — copy wifi/main/wifi_secrets.h.example to wifi/main/wifi_secrets.h and fill in your credentials"
#endif

#include "board_config.h"
#include "wifi_secrets.h"

/* Resolve active role: CMake -DZREL_ROLE_OVERRIDE=0|1|2 takes precedence over board_config.h */
#if defined(ZREL_ROLE_OVERRIDE)
#if ZREL_ROLE_OVERRIDE == 1
#define ZREL_ACTIVE_ROLE_SERVER   1
#define ZREL_ACTIVE_ROLE_CLIENT   0
#define ZREL_ACTIVE_ROLE_DISABLED 0
#elif ZREL_ROLE_OVERRIDE == 2
#define ZREL_ACTIVE_ROLE_SERVER   0
#define ZREL_ACTIVE_ROLE_CLIENT   1
#define ZREL_ACTIVE_ROLE_DISABLED 0
#elif ZREL_ROLE_OVERRIDE == 0
#define ZREL_ACTIVE_ROLE_SERVER   0
#define ZREL_ACTIVE_ROLE_CLIENT   0
#define ZREL_ACTIVE_ROLE_DISABLED 1
#else
#error "ZREL_ROLE_OVERRIDE must be 0 (disabled), 1 (server), or 2 (client)"
#endif
#else /* !defined(ZREL_ROLE_OVERRIDE) */
#if !(ZREL_TUNNEL_ENABLED)
#define ZREL_ACTIVE_ROLE_SERVER   0
#define ZREL_ACTIVE_ROLE_CLIENT   0
#define ZREL_ACTIVE_ROLE_DISABLED 1
#elif (ZREL_FLASH_SERVER)
#define ZREL_ACTIVE_ROLE_SERVER   1
#define ZREL_ACTIVE_ROLE_CLIENT   0
#define ZREL_ACTIVE_ROLE_DISABLED 0
#else
#define ZREL_ACTIVE_ROLE_SERVER   0
#define ZREL_ACTIVE_ROLE_CLIENT   1
#define ZREL_ACTIVE_ROLE_DISABLED 0
#endif
#endif /* defined(ZREL_ROLE_OVERRIDE) */

/* Resolve active per-board settings so inactive credentials/hosts are never compiled */
#if ZREL_ACTIVE_ROLE_CLIENT
#define ZREL_ACTIVE_STATUS_LED_GPIO  ZREL_CLIENT_STATUS_LED_GPIO
#define ZREL_ACTIVE_TUNNEL_PORT      ZREL_CLIENT_TUNNEL_PORT
#define ZREL_ACTIVE_SERVER_HOST      ZREL_CLIENT_SERVER_HOST
#define ZREL_ACTIVE_OTA_HTTP_ENABLED 0
#define ZREL_ACTIVE_OTA_HTTP_PORT    0
#if defined(ZREL_CLIENT_WIFI_SSID) && defined(ZREL_CLIENT_WIFI_PASSWORD)
#define ZREL_ACTIVE_WIFI_SSID        ZREL_CLIENT_WIFI_SSID
#define ZREL_ACTIVE_WIFI_PASSWORD    ZREL_CLIENT_WIFI_PASSWORD
#else
#define ZREL_ACTIVE_WIFI_SSID        ZREL_WIFI_SSID
#define ZREL_ACTIVE_WIFI_PASSWORD    ZREL_WIFI_PASSWORD
#endif
#else /* ZREL_ACTIVE_ROLE_SERVER || ZREL_ACTIVE_ROLE_DISABLED */
#define ZREL_ACTIVE_STATUS_LED_GPIO  ZREL_SERVER_STATUS_LED_GPIO
#define ZREL_ACTIVE_TUNNEL_PORT      ZREL_SERVER_TUNNEL_PORT
#define ZREL_ACTIVE_OTA_HTTP_ENABLED (ZREL_ACTIVE_ROLE_SERVER && (ZREL_SERVER_OTA_HTTP_ENABLED))
#define ZREL_ACTIVE_OTA_HTTP_PORT    ZREL_SERVER_OTA_HTTP_PORT
#define ZREL_ACTIVE_WIFI_SSID        ZREL_WIFI_SSID
#define ZREL_ACTIVE_WIFI_PASSWORD    ZREL_WIFI_PASSWORD
#endif

/* Compile-time range and dependency validation */
#if (ZREL_ACTIVE_STATUS_LED_GPIO) < 0 || (ZREL_ACTIVE_STATUS_LED_GPIO) > 48
#error "ZREL_ACTIVE_STATUS_LED_GPIO must be in range 0..48"
#endif

#if (ZREL_WIFI_RETRY_INTERVAL_SEC) < 5 || (ZREL_WIFI_RETRY_INTERVAL_SEC) > 60
#error "ZREL_WIFI_RETRY_INTERVAL_SEC must be in range 5..60"
#endif

#if (ZREL_ZB_RCP_UART_PORT) < 1 || (ZREL_ZB_RCP_UART_PORT) > 2
#error "ZREL_ZB_RCP_UART_PORT must be 1 or 2"
#endif

#if (ZREL_ZB_RCP_UART_RX_PIN) < 0 || (ZREL_ZB_RCP_UART_RX_PIN) > 48 || \
    (ZREL_ZB_RCP_UART_TX_PIN) < 0 || (ZREL_ZB_RCP_UART_TX_PIN) > 48
#error "ZREL_ZB_RCP_UART_RX_PIN and ZREL_ZB_RCP_UART_TX_PIN must be in range 0..48"
#endif

#if (ZREL_ZB_MAX_CHILDREN) < 1 || (ZREL_ZB_MAX_CHILDREN) > 32
#error "ZREL_ZB_MAX_CHILDREN must be in range 1..32"
#endif

#if !ZREL_ACTIVE_ROLE_DISABLED
#if (ZREL_ACTIVE_TUNNEL_PORT) < 1024 || (ZREL_ACTIVE_TUNNEL_PORT) > 65535
#error "ZREL_ACTIVE_TUNNEL_PORT must be in range 1024..65535"
#endif

#if (ZREL_TUNNEL_KEEPALIVE_MS) < 1000 || (ZREL_TUNNEL_KEEPALIVE_MS) > 60000
#error "ZREL_TUNNEL_KEEPALIVE_MS must be in range 1000..60000"
#endif

#if (ZREL_TUNNEL_TIMEOUT_MS) < 3000 || (ZREL_TUNNEL_TIMEOUT_MS) > 180000
#error "ZREL_TUNNEL_TIMEOUT_MS must be in range 3000..180000"
#endif

#if (ZREL_TUNNEL_QUEUE_DEPTH) < 4 || (ZREL_TUNNEL_QUEUE_DEPTH) > 64
#error "ZREL_TUNNEL_QUEUE_DEPTH must be in range 4..64"
#endif

#if (ZREL_TUNNEL_STATS_INTERVAL_SEC) < 0 || (ZREL_TUNNEL_STATS_INTERVAL_SEC) > 300
#error "ZREL_TUNNEL_STATS_INTERVAL_SEC must be in range 0..300"
#endif

#if ZREL_TUNNEL_TLS_PSK
#if !defined(CONFIG_MBEDTLS_PSK_MODES)
#error "CONFIG_MBEDTLS_PSK_MODES must be enabled in sdkconfig for ZREL_TUNNEL_TLS_PSK"
#endif
#if (ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS) < 1000 || (ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS) > 15000
#error "ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS must be in range 1000..15000"
#endif
#ifndef ZREL_TUNNEL_PSK
#error "ZREL_TUNNEL_PSK must be defined as a hex string in wifi_secrets.h when ZREL_TUNNEL_TLS_PSK is true"
#endif
#ifndef ZREL_TUNNEL_PSK_ID
#define ZREL_TUNNEL_PSK_ID "zrel-v1"
#endif
#endif /* ZREL_TUNNEL_TLS_PSK */
#endif /* !ZREL_ACTIVE_ROLE_DISABLED */

#if ZREL_ACTIVE_ROLE_CLIENT
#if (ZREL_CLIENT_RECONNECT_MS) < 500 || (ZREL_CLIENT_RECONNECT_MS) > 30000
#error "ZREL_CLIENT_RECONNECT_MS must be in range 500..30000"
#endif
#if (ZREL_CLIENT_RECONNECT_MAX_MS) < 1000 || (ZREL_CLIENT_RECONNECT_MAX_MS) > 120000
#error "ZREL_CLIENT_RECONNECT_MAX_MS must be in range 1000..120000"
#endif
#endif /* ZREL_ACTIVE_ROLE_CLIENT */

#if ZREL_ACTIVE_OTA_HTTP_ENABLED
#if (ZREL_ACTIVE_OTA_HTTP_PORT) < 80 || (ZREL_ACTIVE_OTA_HTTP_PORT) > 65535
#error "ZREL_ACTIVE_OTA_HTTP_PORT must be in range 80..65535"
#endif
#endif /* ZREL_ACTIVE_OTA_HTTP_ENABLED */

_Static_assert(sizeof(ZREL_ACTIVE_WIFI_SSID) > 1 && sizeof(ZREL_ACTIVE_WIFI_SSID) <= 33,
               "Active Wi-Fi SSID must contain 1-32 bytes");
_Static_assert(sizeof(ZREL_ACTIVE_WIFI_PASSWORD) >= 9 && sizeof(ZREL_ACTIVE_WIFI_PASSWORD) <= 64,
               "Active Wi-Fi passphrase must contain 8-63 bytes");
