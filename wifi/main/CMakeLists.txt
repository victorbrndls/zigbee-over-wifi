idf_component_register(SRCS "zrel_wifi.c" "status_led.c" "zigbee_router.c" "radio_hook.c" "tunnel.c" "ota.c" "ota_http.c" "diag.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_wifi esp_event esp_netif nvs_flash esp_timer esp_driver_rmt
                                     esp_driver_uart vfs lwip mbedtls ieee802154 openthread
                                     app_update esp_http_server
                                     espressif__esp-zigbee-lib espressif__esp-zboss-lib)

target_link_libraries(${COMPONENT_LIB} INTERFACE
    -Wl,-u,zrel_custom_app_desc
    -Wl,--wrap=esp_radio_spinel_set_callbacks
    -Wl,--wrap=esp_radio_spinel_set_panid
    -Wl,--wrap=esp_radio_spinel_set_short_address
    -Wl,--wrap=esp_radio_spinel_set_extended_address
    -Wl,--wrap=esp_radio_spinel_receive
    -Wl,--wrap=esp_radio_spinel_transmit
    -Wl,--wrap=esp_radio_spinel_radio_update
    -Wl,--wrap=esp_radio_spinel_radio_process
)

if(DEFINED ZREL_ROLE_OVERRIDE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE ZREL_ROLE_OVERRIDE=${ZREL_ROLE_OVERRIDE})
endif()
