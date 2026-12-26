idf_component_register(
    SRCS "main.c" "config.c" "ip_filter.c" "dns_proxy.c" "web_server.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES nvs_flash esp_netif esp_wifi lwip esp_timer esp_http_server json mbedtls
)
