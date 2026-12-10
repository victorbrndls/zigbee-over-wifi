idf_component_register(SRCS "zrel_zigbee_rcp.c" "status_led.c" "rcp_status.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_coex esp_driver_rmt esp_event esp_timer ieee802154 nvs_flash openthread)

target_link_libraries(${COMPONENT_LIB} INTERFACE
    -Wl,--wrap=otPlatRadioEnable
    -Wl,--wrap=otPlatRadioDisable
    -Wl,--wrap=otPlatRadioSetPanId
    -Wl,--wrap=otPlatRadioSetShortAddress
    -Wl,--wrap=otPlatRadioSetExtendedAddress
    -Wl,--wrap=otPlatRadioReceive
    -Wl,--wrap=otPlatRadioTransmit
    -Wl,--wrap=otPlatRadioEnergyScan
    -Wl,--wrap=otPlatRadioTxDone
    -Wl,--wrap=otPlatRadioReceiveDone
)
