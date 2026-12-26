#include <string.h>
#include "config.h"
#include "dns_proxy.h"
#include "ip_filter.h"
#include "web_server.h"
#include "dhcpserver/dhcpserver.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "nvs_flash.h"

#define CYD_AP_IP htonl(0xC0A80401)
#define CYD_AP_NETMASK htonl(0xFFFFFF00)

static const char *TAG = "cyd_adblock";
static esp_netif_t *s_ap_netif;
static esp_netif_t *s_sta_netif;
static bool s_upstream_ready;
static bool s_connecting;
static uint32_t s_upstream_ip;

static void update_network_state(void)
{
    bool setup = !cyd_config_is_configured();
    dns_proxy_set_setup(setup);
    web_server_set_network(setup, s_upstream_ready, s_upstream_ip);
}

static void enable_napt(void)
{
    if (s_ap_netif == NULL) {
        return;
    }
    esp_err_t err = esp_netif_napt_enable(s_ap_netif);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "NAPT is not ready yet: %s", esp_err_to_name(err));
    }
}

static void clear_upstream(void)
{
    s_upstream_ready = false;
    s_upstream_ip = 0;
    dns_proxy_set_upstream(false, 0, 0);
    update_network_state();
}

static void set_upstream(void)
{
    esp_netif_ip_info_t ip_info;
    if (esp_netif_get_ip_info(s_sta_netif, &ip_info) != ESP_OK) {
        return;
    }
    uint32_t dns_server = 0;
    esp_netif_dns_info_t dns_info;
    if (esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_MAIN, &dns_info) == ESP_OK) {
        dns_server = dns_info.ip.u_addr.ip4.addr;
    }
    if (dns_server == 0) {
        dns_server = ip_info.gw.addr;
    }
    if (dns_server == CYD_AP_IP || ip_info.gw.addr == CYD_AP_IP) {
        dns_server = ip_info.gw.addr;
    }
    if (dns_server == 0 || dns_server == CYD_AP_IP) {
        dns_server = htonl(0x01010101);
    }
    esp_netif_set_default_netif(s_sta_netif);
    s_upstream_ip = ip_info.ip.addr;
    s_upstream_ready = true;
    dns_proxy_set_upstream(true, dns_server, ip_info.gw.addr);
    enable_napt();
    update_network_state();
    ESP_LOGI(TAG, "Upstream Wi-Fi connected with IP " IPSTR, IP2STR(&ip_info.ip));
}

static void wifi_event_handler(void *argument, esp_event_base_t event_base, int32_t event_id, void *event_data)
{
    (void)argument;
    if (event_base == WIFI_EVENT) {
        if (event_id == WIFI_EVENT_STA_START) {
            s_connecting = false;
            if (cyd_config_is_configured() && esp_wifi_connect() == ESP_OK) {
                s_connecting = true;
            }
        } else if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
            s_connecting = false;
            clear_upstream();
            ESP_LOGW(TAG, "Upstream Wi-Fi disconnected");
        } else if (event_id == WIFI_EVENT_AP_STACONNECTED) {
            const wifi_event_ap_staconnected_t *event = event_data;
            ESP_LOGI(TAG, "Tablet " MACSTR " joined", MAC2STR(event->mac));
        } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED) {
            const wifi_event_ap_stadisconnected_t *event = event_data;
            ESP_LOGI(TAG, "Tablet " MACSTR " left", MAC2STR(event->mac));
        }
    } else if (event_base == IP_EVENT) {
        if (event_id == IP_EVENT_STA_GOT_IP) {
            s_connecting = false;
            set_upstream();
        } else if (event_id == IP_EVENT_STA_LOST_IP) {
            s_connecting = false;
            clear_upstream();
        }
    }
}

static void reconnect_task(void *argument)
{
    (void)argument;
    while (true) {
        if (cyd_config_is_configured() && !s_upstream_ready && !s_connecting) {
            if (esp_wifi_connect() == ESP_OK) {
                s_connecting = true;
            }
        }
        if (s_upstream_ready) {
            enable_napt();
        }
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}

static void configure_ap_network(void)
{
    esp_netif_ip_info_t ip_info = {
        .ip.addr = CYD_AP_IP,
        .netmask.addr = CYD_AP_NETMASK,
        .gw.addr = CYD_AP_IP,
    };
    ESP_ERROR_CHECK_WITHOUT_ABORT(esp_netif_dhcps_stop(s_ap_netif));
    ESP_ERROR_CHECK(esp_netif_set_ip_info(s_ap_netif, &ip_info));
    esp_netif_dns_info_t dns_info = {
        .ip.u_addr.ip4.addr = CYD_AP_IP,
        .ip.type = ESP_IPADDR_TYPE_V4,
    };
    ESP_ERROR_CHECK(esp_netif_set_dns_info(s_ap_netif, ESP_NETIF_DNS_MAIN, &dns_info));
    uint8_t offer_dns = OFFER_DNS;
    ESP_ERROR_CHECK(esp_netif_dhcps_option(s_ap_netif, ESP_NETIF_OP_SET,
                                           ESP_NETIF_DOMAIN_NAME_SERVER, &offer_dns, sizeof(offer_dns)));
}

static void configure_wifi(const cyd_wifi_settings_t *settings)
{
    wifi_config_t ap_config = {0};
    size_t ap_ssid_len = strlen(settings->ap_ssid);
    size_t ap_password_len = strlen(settings->ap_password);
    memcpy(ap_config.ap.ssid, settings->ap_ssid, ap_ssid_len);
    ap_config.ap.ssid_len = ap_ssid_len;
    memcpy(ap_config.ap.password, settings->ap_password, ap_password_len);
    ap_config.ap.max_connection = 4;
    ap_config.ap.authmode = ap_password_len == 0 ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA2_PSK;
    ap_config.ap.pmf_cfg.required = false;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_config));

    wifi_config_t sta_config = {0};
    memcpy(sta_config.sta.ssid, settings->sta_ssid, strlen(settings->sta_ssid));
    memcpy(sta_config.sta.password, settings->sta_password, strlen(settings->sta_password));
    sta_config.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    sta_config.sta.threshold.authmode = settings->sta_password[0] == '\0' ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA_PSK;
    sta_config.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_config));
}

void app_main(void)
{
    ESP_LOGI(TAG, "Starting CYD adblock");
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(cyd_config_init());

    wifi_init_config_t wifi_init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wifi_init));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));

    cyd_wifi_settings_t settings;
    ESP_ERROR_CHECK(cyd_config_get_wifi(&settings));
    s_ap_netif = esp_netif_create_default_wifi_ap();
    s_sta_netif = esp_netif_create_default_wifi_sta();
    if (s_ap_netif == NULL || s_sta_netif == NULL) {
        ESP_ERROR_CHECK(ESP_ERR_NO_MEM);
    }
    configure_ap_network();
    configure_wifi(&settings);

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                        &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_LOST_IP,
                                                        &wifi_event_handler, NULL, NULL));
    ip_filter_init(s_ap_netif, s_sta_netif);
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK_WITHOUT_ABORT(esp_netif_dhcps_start(s_ap_netif));
    ESP_ERROR_CHECK(dns_proxy_start(CYD_AP_IP));
    ESP_ERROR_CHECK(web_server_start(!settings.configured));
    update_network_state();
    BaseType_t task_result = xTaskCreate(reconnect_task, "reconnect", 4096, NULL, 5, NULL);
    if (task_result != pdPASS) {
        ESP_LOGW(TAG, "Could not start reconnect task");
    }
}
