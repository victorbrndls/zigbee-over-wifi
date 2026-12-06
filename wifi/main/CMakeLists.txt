idf_component_register(SRCS "zrel_wifi.c" "status_led.c" "zigbee_router.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_wifi esp_event esp_netif nvs_flash esp_timer esp_driver_rmt
                                     esp_driver_uart vfs openthread espressif__esp-zigbee-lib espressif__esp-zboss-lib)
