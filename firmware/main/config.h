#ifndef CYD_CONFIG_H
#define CYD_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#define CYD_SSID_MAX 32
#define CYD_PASSWORD_MAX 64
#define CYD_DOMAIN_MAX 253
#define CYD_MAX_CUSTOM_DOMAINS 32
#define CYD_MAX_BLOCK_IPS 32
#define CYD_DOMAIN_BLOB_MAX 3500
#define CYD_DEFAULT_AP_SSID "CYD-Adblock"
#define CYD_DEFAULT_AP_PASSWORD "cyd-hotspot"
#define CYD_DEFAULT_ADMIN_PASSWORD "cyd-admin"

typedef struct {
    char sta_ssid[CYD_SSID_MAX + 1];
    char ap_ssid[CYD_SSID_MAX + 1];
    bool configured;
    size_t domain_count;
    size_t ip_count;
} cyd_status_t;

typedef struct {
    char sta_ssid[CYD_SSID_MAX + 1];
    char sta_password[CYD_PASSWORD_MAX + 1];
    char ap_ssid[CYD_SSID_MAX + 1];
    char ap_password[CYD_PASSWORD_MAX + 1];
    bool configured;
} cyd_wifi_settings_t;

esp_err_t cyd_config_init(void);
bool cyd_config_is_configured(void);
esp_err_t cyd_config_get_status(cyd_status_t *status);
esp_err_t cyd_config_get_wifi(cyd_wifi_settings_t *settings);
esp_err_t cyd_config_get_admin_password(char *out, size_t out_len);
esp_err_t cyd_config_save_wifi(const char *sta_ssid, const char *sta_password,
                               const char *ap_ssid, const char *ap_password,
                               const char *admin_password);
esp_err_t cyd_config_add_domain(const char *domain);
esp_err_t cyd_config_remove_domain(const char *domain);
esp_err_t cyd_config_add_ip(const char *ip);
esp_err_t cyd_config_remove_ip(const char *ip);
bool cyd_config_domain_blocked(const char *domain);
bool cyd_config_ip_blocked(uint32_t ip);
size_t cyd_config_custom_domain_count(void);
esp_err_t cyd_config_get_domain(size_t index, char *out, size_t out_len);
size_t cyd_config_blocked_ip_count(void);
esp_err_t cyd_config_get_ip(size_t index, char *out, size_t out_len);

#endif
