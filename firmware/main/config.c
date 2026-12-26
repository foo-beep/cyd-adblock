#include "config.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "default_blocklist.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "nvs.h"

typedef struct {
    char sta_ssid[CYD_SSID_MAX + 1];
    char sta_password[CYD_PASSWORD_MAX + 1];
    char ap_ssid[CYD_SSID_MAX + 1];
    char ap_password[CYD_PASSWORD_MAX + 1];
    char admin_password[CYD_PASSWORD_MAX + 1];
    bool configured;
    char *domains[CYD_MAX_CUSTOM_DOMAINS];
    size_t domain_count;
    uint32_t ips[CYD_MAX_BLOCK_IPS];
    size_t ip_count;
} cyd_config_t;

static const char *TAG = "config";
static cyd_config_t s_config;
static SemaphoreHandle_t s_lock;
static nvs_handle_t s_nvs;
static bool s_nvs_open;

static void lock_config(void)
{
    if (s_lock != NULL) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
    }
}

static void unlock_config(void)
{
    if (s_lock != NULL) {
        xSemaphoreGive(s_lock);
    }
}

static char *duplicate_string(const char *value)
{
    size_t len = strlen(value) + 1;
    char *copy = malloc(len);
    if (copy != NULL) {
        memcpy(copy, value, len);
    }
    return copy;
}

static bool domain_matches(const char *domain, const char *rule)
{
    size_t domain_len = strlen(domain);
    size_t rule_len = strlen(rule);
    if (domain_len < rule_len || strcmp(domain + domain_len - rule_len, rule) != 0) {
        return false;
    }
    return domain_len == rule_len || domain[domain_len - rule_len - 1] == '.';
}

static bool default_domain_blocked(const char *domain)
{
    for (size_t i = 0; i < CYD_DEFAULT_DOMAIN_COUNT; i++) {
        if (domain_matches(domain, cyd_default_domains[i])) {
            return true;
        }
    }
    return false;
}

static esp_err_t normalize_domain(const char *input, char *out, size_t out_len)
{
    if (input == NULL || out == NULL || out_len < 4) {
        return ESP_ERR_INVALID_ARG;
    }
    while (isspace((unsigned char)*input)) {
        input++;
    }
    size_t len = strlen(input);
    while (len > 0 && isspace((unsigned char)input[len - 1])) {
        len--;
    }
    if (len >= 2 && input[0] == '*' && input[1] == '.') {
        input += 2;
        len -= 2;
    }
    while (len > 0 && input[len - 1] == '.') {
        len--;
    }
    if (len < 3 || len >= out_len) {
        return ESP_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)input[i];
        if (c == '.') {
            if (i == 0 || i + 1 == len || input[i - 1] == '.') {
                return ESP_ERR_INVALID_ARG;
            }
        } else if (!isalnum(c) && c != '-') {
            return ESP_ERR_INVALID_ARG;
        } else if (c == '-' && (i == 0 || i + 1 == len || input[i - 1] == '.' || input[i + 1] == '.')) {
            return ESP_ERR_INVALID_ARG;
        }
        out[i] = (char)tolower(c);
    }
    out[len] = '\0';
    return ESP_OK;
}

static esp_err_t get_string(nvs_handle_t handle, const char *key, char *out, size_t out_len, const char *fallback)
{
    size_t required = out_len;
    esp_err_t err = nvs_get_str(handle, key, out, &required);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        snprintf(out, out_len, "%s", fallback);
        return ESP_OK;
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Could not read %s, using default", key);
        snprintf(out, out_len, "%s", fallback);
        return ESP_OK;
    }
    out[out_len - 1] = '\0';
    return ESP_OK;
}

static void clear_domains(void)
{
    for (size_t i = 0; i < s_config.domain_count; i++) {
        free(s_config.domains[i]);
        s_config.domains[i] = NULL;
    }
    s_config.domain_count = 0;
}

static esp_err_t load_domains(void)
{
    size_t size = 0;
    esp_err_t err = nvs_get_blob(s_nvs, "domains", NULL, &size);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err != ESP_OK) {
        return err;
    }
    if (size == 0 || size > CYD_DOMAIN_BLOB_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t *blob = malloc(size);
    if (blob == NULL) {
        return ESP_ERR_NO_MEM;
    }
    err = nvs_get_blob(s_nvs, "domains", blob, &size);
    if (err != ESP_OK) {
        free(blob);
        return err;
    }
    bool valid = size > 0 && blob[0] <= CYD_MAX_CUSTOM_DOMAINS;
    size_t pos = 1;
    uint8_t count = valid ? blob[0] : 0;
    for (size_t i = 0; valid && i < count; i++) {
        if (pos >= size) {
            valid = false;
            break;
        }
        uint8_t len = blob[pos++];
        if (len < 3 || len > CYD_DOMAIN_MAX || pos + len > size) {
            valid = false;
            break;
        }
        char *domain = malloc((size_t)len + 1);
        if (domain == NULL) {
            free(blob);
            clear_domains();
            return ESP_ERR_NO_MEM;
        }
        memcpy(domain, blob + pos, len);
        domain[len] = '\0';
        pos += len;
        if (s_config.domain_count < CYD_MAX_CUSTOM_DOMAINS) {
            s_config.domains[s_config.domain_count++] = domain;
        } else {
            free(domain);
        }
    }
    if (pos != size) {
        valid = false;
    }
    free(blob);
    if (!valid) {
        clear_domains();
        ESP_LOGW(TAG, "Ignoring invalid domain list");
    }
    return ESP_OK;
}

static esp_err_t load_ips(void)
{
    size_t size = 0;
    esp_err_t err = nvs_get_blob(s_nvs, "ips", NULL, &size);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err != ESP_OK) {
        return err;
    }
    if (size < 1 || size > 1 + CYD_MAX_BLOCK_IPS * sizeof(uint32_t)) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t *blob = malloc(size);
    if (blob == NULL) {
        return ESP_ERR_NO_MEM;
    }
    err = nvs_get_blob(s_nvs, "ips", blob, &size);
    if (err != ESP_OK) {
        free(blob);
        return err;
    }
    uint8_t count = blob[0];
    if (count > CYD_MAX_BLOCK_IPS || size != 1 + count * sizeof(uint32_t)) {
        free(blob);
        ESP_LOGW(TAG, "Ignoring invalid IP list");
        return ESP_OK;
    }
    memcpy(s_config.ips, blob + 1, count * sizeof(uint32_t));
    s_config.ip_count = count;
    free(blob);
    return ESP_OK;
}

static esp_err_t persist_domains_locked(void)
{
    size_t size = 1;
    for (size_t i = 0; i < s_config.domain_count; i++) {
        size += 1 + strlen(s_config.domains[i]);
    }
    if (size > CYD_DOMAIN_BLOB_MAX) {
        return ESP_ERR_NO_MEM;
    }
    uint8_t *blob = malloc(size);
    if (blob == NULL) {
        return ESP_ERR_NO_MEM;
    }
    size_t pos = 0;
    blob[pos++] = (uint8_t)s_config.domain_count;
    for (size_t i = 0; i < s_config.domain_count; i++) {
        size_t len = strlen(s_config.domains[i]);
        blob[pos++] = (uint8_t)len;
        memcpy(blob + pos, s_config.domains[i], len);
        pos += len;
    }
    esp_err_t err = nvs_set_blob(s_nvs, "domains", blob, size);
    free(blob);
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    return err;
}

static esp_err_t persist_ips_locked(void)
{
    size_t size = 1 + s_config.ip_count * sizeof(uint32_t);
    uint8_t *blob = malloc(size);
    if (blob == NULL) {
        return ESP_ERR_NO_MEM;
    }
    blob[0] = (uint8_t)s_config.ip_count;
    memcpy(blob + 1, s_config.ips, s_config.ip_count * sizeof(uint32_t));
    esp_err_t err = nvs_set_blob(s_nvs, "ips", blob, size);
    free(blob);
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    return err;
}

esp_err_t cyd_config_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (s_lock == NULL) {
        return ESP_ERR_NO_MEM;
    }
    memset(&s_config, 0, sizeof(s_config));
    esp_err_t err = nvs_open("cyd", NVS_READWRITE, &s_nvs);
    if (err != ESP_OK) {
        return err;
    }
    s_nvs_open = true;
    get_string(s_nvs, "sta_ssid", s_config.sta_ssid, sizeof(s_config.sta_ssid), "");
    get_string(s_nvs, "sta_pass", s_config.sta_password, sizeof(s_config.sta_password), "");
    get_string(s_nvs, "ap_ssid", s_config.ap_ssid, sizeof(s_config.ap_ssid), CYD_DEFAULT_AP_SSID);
    get_string(s_nvs, "ap_pass", s_config.ap_password, sizeof(s_config.ap_password), CYD_DEFAULT_AP_PASSWORD);
    get_string(s_nvs, "admin_pass", s_config.admin_password, sizeof(s_config.admin_password), CYD_DEFAULT_ADMIN_PASSWORD);
    s_config.configured = s_config.sta_ssid[0] != '\0';
    err = load_domains();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Could not load domain list: %s", esp_err_to_name(err));
    }
    err = load_ips();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Could not load IP list: %s", esp_err_to_name(err));
    }
    return ESP_OK;
}

bool cyd_config_is_configured(void)
{
    lock_config();
    bool configured = s_config.configured;
    unlock_config();
    return configured;
}

esp_err_t cyd_config_get_status(cyd_status_t *status)
{
    if (status == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    lock_config();
    snprintf(status->sta_ssid, sizeof(status->sta_ssid), "%s", s_config.sta_ssid);
    snprintf(status->ap_ssid, sizeof(status->ap_ssid), "%s", s_config.ap_ssid);
    status->configured = s_config.configured;
    status->domain_count = s_config.domain_count;
    status->ip_count = s_config.ip_count;
    unlock_config();
    return ESP_OK;
}

esp_err_t cyd_config_get_wifi(cyd_wifi_settings_t *settings)
{
    if (settings == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    lock_config();
    snprintf(settings->sta_ssid, sizeof(settings->sta_ssid), "%s", s_config.sta_ssid);
    snprintf(settings->sta_password, sizeof(settings->sta_password), "%s", s_config.sta_password);
    snprintf(settings->ap_ssid, sizeof(settings->ap_ssid), "%s", s_config.ap_ssid);
    snprintf(settings->ap_password, sizeof(settings->ap_password), "%s", s_config.ap_password);
    settings->configured = s_config.configured;
    unlock_config();
    return ESP_OK;
}

esp_err_t cyd_config_get_admin_password(char *out, size_t out_len)
{
    if (out == NULL || out_len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    lock_config();
    snprintf(out, out_len, "%s", s_config.admin_password);
    unlock_config();
    return ESP_OK;
}

esp_err_t cyd_config_save_wifi(const char *sta_ssid, const char *sta_password,
                               const char *ap_ssid, const char *ap_password,
                               const char *admin_password)
{
    if (sta_ssid == NULL || sta_password == NULL || ap_ssid == NULL || ap_password == NULL || admin_password == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t sta_ssid_len = strlen(sta_ssid);
    size_t sta_password_len = strlen(sta_password);
    size_t ap_ssid_len = strlen(ap_ssid);
    size_t ap_password_len = strlen(ap_password);
    size_t admin_password_len = strlen(admin_password);
    if (sta_ssid_len > CYD_SSID_MAX || ap_ssid_len == 0 || ap_ssid_len > CYD_SSID_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    if ((sta_password_len != 0 && sta_password_len < 8) || sta_password_len > CYD_PASSWORD_MAX ||
        (ap_password_len != 0 && ap_password_len < 8) || ap_password_len > CYD_PASSWORD_MAX ||
        admin_password_len < 8 || admin_password_len > CYD_PASSWORD_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_nvs_open) {
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t err = nvs_set_str(s_nvs, "sta_ssid", sta_ssid);
    if (err == ESP_OK) err = nvs_set_str(s_nvs, "sta_pass", sta_password);
    if (err == ESP_OK) err = nvs_set_str(s_nvs, "ap_ssid", ap_ssid);
    if (err == ESP_OK) err = nvs_set_str(s_nvs, "ap_pass", ap_password);
    if (err == ESP_OK) err = nvs_set_str(s_nvs, "admin_pass", admin_password);
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    if (err == ESP_OK) {
        lock_config();
        snprintf(s_config.sta_ssid, sizeof(s_config.sta_ssid), "%s", sta_ssid);
        snprintf(s_config.sta_password, sizeof(s_config.sta_password), "%s", sta_password);
        snprintf(s_config.ap_ssid, sizeof(s_config.ap_ssid), "%s", ap_ssid);
        snprintf(s_config.ap_password, sizeof(s_config.ap_password), "%s", ap_password);
        snprintf(s_config.admin_password, sizeof(s_config.admin_password), "%s", admin_password);
        s_config.configured = sta_ssid_len > 0;
        unlock_config();
    }
    return err;
}

esp_err_t cyd_config_add_domain(const char *domain)
{
    char normalized[CYD_DOMAIN_MAX + 1];
    esp_err_t err = normalize_domain(domain, normalized, sizeof(normalized));
    if (err != ESP_OK) {
        return err;
    }
    if (default_domain_blocked(normalized)) {
        return ESP_OK;
    }
    lock_config();
    for (size_t i = 0; i < s_config.domain_count; i++) {
        if (strcmp(s_config.domains[i], normalized) == 0) {
            unlock_config();
            return ESP_OK;
        }
    }
    if (s_config.domain_count >= CYD_MAX_CUSTOM_DOMAINS) {
        unlock_config();
        return ESP_ERR_NO_MEM;
    }
    char *copy = duplicate_string(normalized);
    if (copy == NULL) {
        unlock_config();
        return ESP_ERR_NO_MEM;
    }
    s_config.domains[s_config.domain_count++] = copy;
    err = persist_domains_locked();
    if (err != ESP_OK) {
        free(copy);
        s_config.domain_count--;
    }
    unlock_config();
    return err;
}

esp_err_t cyd_config_remove_domain(const char *domain)
{
    char normalized[CYD_DOMAIN_MAX + 1];
    esp_err_t err = normalize_domain(domain, normalized, sizeof(normalized));
    if (err != ESP_OK) {
        return err;
    }
    lock_config();
    size_t index = s_config.domain_count;
    for (size_t i = 0; i < s_config.domain_count; i++) {
        if (strcmp(s_config.domains[i], normalized) == 0) {
            index = i;
            break;
        }
    }
    if (index == s_config.domain_count) {
        unlock_config();
        return ESP_ERR_NOT_FOUND;
    }
    free(s_config.domains[index]);
    for (size_t i = index + 1; i < s_config.domain_count; i++) {
        s_config.domains[i - 1] = s_config.domains[i];
    }
    s_config.domain_count--;
    s_config.domains[s_config.domain_count] = NULL;
    err = persist_domains_locked();
    unlock_config();
    return err;
}

esp_err_t cyd_config_add_ip(const char *ip)
{
    uint32_t address;
    if (ip == NULL || inet_pton(AF_INET, ip, &address) != 1) {
        return ESP_ERR_INVALID_ARG;
    }
    if (address == htonl(INADDR_ANY) || address == htonl(INADDR_BROADCAST) || address == htonl(0xC0A80401)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_nvs_open) {
        return ESP_ERR_INVALID_STATE;
    }
    lock_config();
    for (size_t i = 0; i < s_config.ip_count; i++) {
        if (s_config.ips[i] == address) {
            unlock_config();
            return ESP_OK;
        }
    }
    if (s_config.ip_count >= CYD_MAX_BLOCK_IPS) {
        unlock_config();
        return ESP_ERR_NO_MEM;
    }
    s_config.ips[s_config.ip_count++] = address;
    esp_err_t err = persist_ips_locked();
    if (err != ESP_OK) {
        s_config.ip_count--;
    }
    unlock_config();
    return err;
}

esp_err_t cyd_config_remove_ip(const char *ip)
{
    uint32_t address;
    if (ip == NULL || inet_pton(AF_INET, ip, &address) != 1) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_nvs_open) {
        return ESP_ERR_INVALID_STATE;
    }
    lock_config();
    size_t index = s_config.ip_count;
    for (size_t i = 0; i < s_config.ip_count; i++) {
        if (s_config.ips[i] == address) {
            index = i;
            break;
        }
    }
    if (index == s_config.ip_count) {
        unlock_config();
        return ESP_ERR_NOT_FOUND;
    }
    for (size_t i = index + 1; i < s_config.ip_count; i++) {
        s_config.ips[i - 1] = s_config.ips[i];
    }
    s_config.ip_count--;
    esp_err_t err = persist_ips_locked();
    unlock_config();
    return err;
}

bool cyd_config_domain_blocked(const char *domain)
{
    char normalized[CYD_DOMAIN_MAX + 1];
    if (normalize_domain(domain, normalized, sizeof(normalized)) != ESP_OK) {
        return false;
    }
    if (default_domain_blocked(normalized)) {
        return true;
    }
    bool blocked = false;
    lock_config();
    for (size_t i = 0; i < s_config.domain_count; i++) {
        if (domain_matches(normalized, s_config.domains[i])) {
            blocked = true;
            break;
        }
    }
    unlock_config();
    return blocked;
}

bool cyd_config_ip_blocked(uint32_t ip)
{
    bool blocked = false;
    lock_config();
    for (size_t i = 0; i < s_config.ip_count; i++) {
        if (s_config.ips[i] == ip) {
            blocked = true;
            break;
        }
    }
    unlock_config();
    return blocked;
}

size_t cyd_config_custom_domain_count(void)
{
    lock_config();
    size_t count = s_config.domain_count;
    unlock_config();
    return count;
}

esp_err_t cyd_config_get_domain(size_t index, char *out, size_t out_len)
{
    if (out == NULL || out_len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    lock_config();
    if (index >= s_config.domain_count) {
        unlock_config();
        return ESP_ERR_NOT_FOUND;
    }
    snprintf(out, out_len, "%s", s_config.domains[index]);
    unlock_config();
    return ESP_OK;
}

size_t cyd_config_blocked_ip_count(void)
{
    lock_config();
    size_t count = s_config.ip_count;
    unlock_config();
    return count;
}

esp_err_t cyd_config_get_ip(size_t index, char *out, size_t out_len)
{
    if (out == NULL || out_len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    lock_config();
    if (index >= s_config.ip_count) {
        unlock_config();
        return ESP_ERR_NOT_FOUND;
    }
    if (inet_ntop(AF_INET, &s_config.ips[index], out, out_len) == NULL) {
        unlock_config();
        return ESP_ERR_INVALID_ARG;
    }
    unlock_config();
    return ESP_OK;
}
