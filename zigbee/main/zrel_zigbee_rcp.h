#pragma once

#include "driver/uart.h"
#include "esp_openthread_types.h"

#define ZREL_RCP_RADIO_CONFIG()                                 \
    {                                                           \
        .radio_mode = RADIO_MODE_NATIVE,                        \
    }

#define ZREL_RCP_HOST_CONFIG()                                  \
    {                                                           \
        .host_connection_mode = HOST_CONNECTION_MODE_RCP_UART,  \
        .host_uart_config = {                                   \
            .port = CONFIG_ZREL_RCP_UART_PORT,                  \
            .uart_config = {                                    \
                .baud_rate = CONFIG_ZREL_RCP_UART_BAUD_RATE,    \
                .data_bits = UART_DATA_8_BITS,                  \
                .parity = UART_PARITY_DISABLE,                  \
                .stop_bits = UART_STOP_BITS_1,                  \
                .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,          \
                .rx_flow_ctrl_thresh = 0,                       \
                .source_clk = UART_SCLK_DEFAULT,                \
            },                                                  \
            .rx_pin = CONFIG_ZREL_RCP_UART_RX_PIN,              \
            .tx_pin = CONFIG_ZREL_RCP_UART_TX_PIN,              \
        },                                                      \
    }

#define ZREL_RCP_PORT_CONFIG()                                  \
    {                                                           \
        .storage_partition_name = "nvs",                        \
        .netif_queue_size = 10,                                 \
        .task_queue_size = 10,                                  \
    }
