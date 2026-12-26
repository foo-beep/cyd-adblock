#include "web_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "mbedtls/base64.h"

#include "index_html.h"

static const char *TAG = "web_server";
static httpd_handle_t s_server;
static volatile bool s_setup = true;
static volatile bool s_upstream_ready;
static uint32_t s_upstream_ip;

static esp_err_t json_error(httpd_req_t *req, const char *status, const char *message)
{
    char body[256];
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json");
    snprintf(body, sizeof(body), "{\"error\":\"%s\"}", message);
    return httpd_resp_sendstr(req, body);
}

static bool request_authorized(httpd_req_t *req)
{
    char header[192];
    if (httpd_req_get_hdr_value_str(req, "Authorization", header, sizeof(header)) != ESP_OK ||
        strncmp(header, "Basic ", 6) != 0) {
        return false;
    }
    unsigned char decoded[128];
    size_t decoded_len = 0;
    const char *encoded = header + 6;
    if (mbedtls_base64_decode(decoded, sizeof(decoded) - 1, &decoded_len,
                              (const unsigned char *)encoded, strlen(encoded)) != 0) {
        return false;
    }
    char credentials[129];
    memcpy(credentials, decoded, decoded_len);
    credentials[decoded_len] = '\0';
    char *colon = strchr(credentials, ':');
    if (colon == NULL) {
        return false;
    }
    *colon = '\0';
    if (strcmp(credentials, "admin") != 0) {
        return false;
    }
    char expected[CYD_PASSWORD_MAX + 1];
    if (cyd_config_get_admin_password(expected, sizeof(expected)) != ESP_OK) {
        return false;
    }
    return strcmp(colon + 1, expected) == 0;
}

static esp_err_t authentication_required(httpd_req_t *req)
{
    httpd_resp_set_status(req, "401 Unauthorized");
    httpd_resp_set_hdr(req, "WWW-Authenticate", "Basic realm=\"CYD Adblock\"");
    httpd_resp_set_type(req, "text/plain");
    return httpd_resp_sendstr(req, "Authentication required");
}

static esp_err_t open_handler(httpd_handle_t handle, int sockfd)
{
    (void)handle;
    struct sockaddr_storage address;
    socklen_t address_len = sizeof(address);
    if (getpeername(sockfd, (struct sockaddr *)&address, &address_len) < 0 || address.ss_family != AF_INET) {
        return ESP_FAIL;
    }
    const uint8_t *ip = (const uint8_t *)&((struct sockaddr_in *)&address)->sin_addr.s_addr;
    if (ip[0] != 192 || ip[1] != 168 || ip[2] != 4) {
        return ESP_FAIL;
    }
    return ESP_OK;
}

static cJSON *read_json(httpd_req_t *req)
{
    if (req->content_len == 0 || req->content_len > 4096) {
        return NULL;
    }
    char *body = malloc(req->content_len + 1);
    if (body == NULL) {
        return NULL;
    }
    size_t total = 0;
    while (total < req->content_len) {
        int received = httpd_req_recv(req, body + total, req->content_len - total);
        if (received <= 0) {
            free(body);
            return NULL;
        }
        total += (size_t)received;
    }
    body[total] = '\0';
    cJSON *json = cJSON_Parse(body);
    free(body);
    return json;
}

static const char *json_string(cJSON *json, const char *key)
{
    cJSON *item = cJSON_GetObjectItemCaseSensitive(json, key);
    return cJSON_IsString(item) ? item->valuestring : NULL;
}

static esp_err_t send_cjson(httpd_req_t *req, cJSON *root)
{
    char *body = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (body == NULL) {
        return ESP_ERR_NO_MEM;
    }
    httpd_resp_set_type(req, "application/json");
    esp_err_t err = httpd_resp_sendstr(req, body);
    free(body);
    return err;
}

static esp_err_t root_handler(httpd_req_t *req)
{
    if (!request_authorized(req)) {
        return authentication_required(req);
    }
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, (const char *)cyd_index_html, sizeof(cyd_index_html) - 1);
}

static esp_err_t status_handler(httpd_req_t *req)
{
    if (!request_authorized(req)) {
        return authentication_required(req);
    }
    cyd_status_t status;
    if (cyd_config_get_status(&status) != ESP_OK) {
        return json_error(req, "500 Internal Server Error", "Status unavailable");
    }
    cJSON *root = cJSON_CreateObject();
    if (root == NULL) {
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddBoolToObject(root, "configured", status.configured);
    cJSON_AddBoolToObject(root, "upstream", s_upstream_ready);
    cJSON_AddStringToObject(root, "ap_ssid", status.ap_ssid);
    cJSON_AddStringToObject(root, "sta_ssid", status.sta_ssid);
    cJSON_AddNumberToObject(root, "custom_domains", status.domain_count);
    cJSON_AddNumberToObject(root, "blocked_ips", status.ip_count);
    char ip[16];
    if (inet_ntop(AF_INET, &s_upstream_ip, ip, sizeof(ip)) != NULL) {
        cJSON_AddStringToObject(root, "upstream_ip", ip);
    }
    return send_cjson(req, root);
}

static esp_err_t lists_handler(httpd_req_t *req)
{
    if (!request_authorized(req)) {
        return authentication_required(req);
    }
    cJSON *root = cJSON_CreateObject();
    cJSON *domains = cJSON_CreateArray();
    cJSON *ips = cJSON_CreateArray();
    if (root == NULL || domains == NULL || ips == NULL) {
        cJSON_Delete(root);
        cJSON_Delete(domains);
        cJSON_Delete(ips);
        return ESP_ERR_NO_MEM;
    }
    size_t domain_count = cyd_config_custom_domain_count();
    for (size_t i = 0; i < domain_count; i++) {
        char domain[CYD_DOMAIN_MAX + 1];
        if (cyd_config_get_domain(i, domain, sizeof(domain)) == ESP_OK) {
            cJSON_AddItemToArray(domains, cJSON_CreateString(domain));
        }
    }
    size_t ip_count = cyd_config_blocked_ip_count();
    for (size_t i = 0; i < ip_count; i++) {
        char ip[16];
        if (cyd_config_get_ip(i, ip, sizeof(ip)) == ESP_OK) {
            cJSON_AddItemToArray(ips, cJSON_CreateString(ip));
        }
    }
    cJSON_AddItemToObject(root, "domains", domains);
    cJSON_AddItemToObject(root, "ips", ips);
    return send_cjson(req, root);
}

static void reboot_task(void *argument)
{
    (void)argument;
    vTaskDelay(pdMS_TO_TICKS(2000));
    esp_restart();
}

static esp_err_t wifi_handler(httpd_req_t *req)
{
    if (!request_authorized(req)) {
        return authentication_required(req);
    }
    cJSON *json = read_json(req);
    if (json == NULL) {
        return json_error(req, "400 Bad Request", "Invalid JSON");
    }
    const char *sta_ssid = json_string(json, "sta_ssid");
    const char *sta_password = json_string(json, "sta_password");
    const char *ap_ssid = json_string(json, "ap_ssid");
    const char *ap_password = json_string(json, "ap_password");
    const char *admin_password = json_string(json, "admin_password");
    if (sta_ssid == NULL || sta_password == NULL || ap_ssid == NULL || ap_password == NULL || admin_password == NULL) {
        cJSON_Delete(json);
        return json_error(req, "400 Bad Request", "Missing Wi-Fi settings");
    }
    esp_err_t err = cyd_config_save_wifi(sta_ssid, sta_password, ap_ssid, ap_password, admin_password);
    cJSON_Delete(json);
    if (err != ESP_OK) {
        return json_error(req, "400 Bad Request", "Invalid Wi-Fi settings");
    }
    httpd_resp_set_type(req, "application/json");
    esp_err_t response_err = httpd_resp_sendstr(req, "{\"ok\":true}");
    if (xTaskCreate(reboot_task, "reboot", 2048, NULL, 5, NULL) != pdPASS) {
        ESP_LOGW(TAG, "Could not schedule restart");
    }
    return response_err;
}

static esp_err_t block_handler(httpd_req_t *req)
{
    if (!request_authorized(req)) {
        return authentication_required(req);
    }
    cJSON *json = read_json(req);
    if (json == NULL) {
        return json_error(req, "400 Bad Request", "Invalid JSON");
    }
    const char *action = json_string(json, "action");
    const char *value = json_string(json, "value");
    if (action == NULL || value == NULL) {
        cJSON_Delete(json);
        return json_error(req, "400 Bad Request", "Missing rule");
    }
    esp_err_t err;
    if (strcmp(action, "add_domain") == 0) {
        err = cyd_config_add_domain(value);
    } else if (strcmp(action, "remove_domain") == 0) {
        err = cyd_config_remove_domain(value);
    } else if (strcmp(action, "add_ip") == 0) {
        err = cyd_config_add_ip(value);
    } else if (strcmp(action, "remove_ip") == 0) {
        err = cyd_config_remove_ip(value);
    } else {
        cJSON_Delete(json);
        return json_error(req, "400 Bad Request", "Unknown action");
    }
    cJSON_Delete(json);
    if (err == ESP_OK) {
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"ok\":true}");
    }
    if (err == ESP_ERR_INVALID_ARG) {
        return json_error(req, "400 Bad Request", "Invalid domain or IP address");
    }
    if (err == ESP_ERR_NO_MEM) {
        return json_error(req, "507 Insufficient Storage", "Rule list is full");
    }
    if (err == ESP_ERR_NOT_FOUND) {
        return json_error(req, "404 Not Found", "Rule not found");
    }
    return json_error(req, "500 Internal Server Error", "Could not save rule");
}

static esp_err_t not_found_handler(httpd_req_t *req, httpd_err_code_t error)
{
    (void)error;
    if (s_setup) {
        httpd_resp_set_status(req, "303 See Other");
        httpd_resp_set_hdr(req, "Location", "/");
        return httpd_resp_sendstr(req, "Redirecting to setup");
    }
    return httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "Not found");
}

static const httpd_uri_t root_uri = {
    .uri = "/",
    .method = HTTP_GET,
    .handler = root_handler,
};

static const httpd_uri_t status_uri = {
    .uri = "/api/status",
    .method = HTTP_GET,
    .handler = status_handler,
};

static const httpd_uri_t lists_uri = {
    .uri = "/api/lists",
    .method = HTTP_GET,
    .handler = lists_handler,
};

static const httpd_uri_t wifi_uri = {
    .uri = "/api/wifi",
    .method = HTTP_POST,
    .handler = wifi_handler,
};

static const httpd_uri_t block_uri = {
    .uri = "/api/block",
    .method = HTTP_POST,
    .handler = block_handler,
};

esp_err_t web_server_start(bool setup)
{
    s_setup = setup;
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.server_port = 80;
    config.max_open_sockets = 7;
    config.max_uri_handlers = 16;
    config.stack_size = 8192;
    config.lru_purge_enable = true;
    config.open_fn = open_handler;
    esp_err_t err = httpd_start(&s_server, &config);
    if (err != ESP_OK) {
        return err;
    }
    httpd_register_uri_handler(s_server, &root_uri);
    httpd_register_uri_handler(s_server, &status_uri);
    httpd_register_uri_handler(s_server, &lists_uri);
    httpd_register_uri_handler(s_server, &wifi_uri);
    httpd_register_uri_handler(s_server, &block_uri);
    httpd_register_err_handler(s_server, HTTPD_404_NOT_FOUND, not_found_handler);
    return ESP_OK;
}

void web_server_set_network(bool setup, bool upstream_ready, uint32_t upstream_ip)
{
    s_setup = setup;
    s_upstream_ready = upstream_ready;
    s_upstream_ip = upstream_ip;
}
