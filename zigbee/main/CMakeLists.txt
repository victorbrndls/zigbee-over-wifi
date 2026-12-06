idf_component_register(SRCS "zrel_zigbee_rcp.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_coex esp_event nvs_flash openthread)
