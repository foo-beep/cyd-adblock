#include "dns_proxy.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include "config.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

#define DNS_PACKET_MAX 512
#define DNS_PENDING_MAX 16
#define DNS_PENDING_TIMEOUT_MS 5000

typedef struct {
    bool used;
    uint16_t upstream_id;
    uint16_t original_id;
    struct sockaddr_in client;
    int64_t expires_ms;
} dns_pending_t;

typedef struct {
    char domain[CYD_DOMAIN_MAX + 1];
    uint16_t qtype;
    size_t question_end;
} dns_query_t;

static const char *TAG = "dns_proxy";
static uint32_t s_ap_ip;
static volatile bool s_setup = true;
static volatile bool s_upstream_ready;
static uint32_t s_dns_server;
static uint32_t s_gateway;
static TaskHandle_t s_task;
static uint16_t s_next_id = 1;

static void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

static int open_client_socket(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        return -1;
    }
    int enabled = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = s_ap_ip,
    };
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        close(fd);
        return -1;
    }
    set_nonblocking(fd);
    return fd;
}

static int open_upstream_socket(uint32_t server)
{
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = server,
    };
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        close(fd);
        return -1;
    }
    set_nonblocking(fd);
    return fd;
}

static bool parse_query(const uint8_t *packet, size_t len, dns_query_t *query)
{
    if (len < 17 || packet[4] != 0 || packet[5] != 1) {
        return false;
    }
    size_t pos = 12;
    size_t out = 0;
    while (true) {
        if (pos >= len) {
            return false;
        }
        uint8_t label_len = packet[pos++];
        if (label_len == 0) {
            break;
        }
        if ((label_len & 0xc0) != 0 || label_len > 63 || pos + label_len > len || out + label_len + 1 >= sizeof(query->domain)) {
            return false;
        }
        if (out > 0) {
            query->domain[out++] = '.';
        }
        for (size_t i = 0; i < label_len; i++) {
            query->domain[out++] = (char)tolower(packet[pos++]);
        }
    }
    if (pos + 4 > len || out == 0) {
        return false;
    }
    query->domain[out] = '\0';
    query->qtype = ((uint16_t)packet[pos] << 8) | packet[pos + 1];
    query->question_end = pos + 4;
    return true;
}

static size_t build_error_response(const uint8_t *packet, size_t question_end, uint8_t rcode,
                                   uint8_t *response, size_t response_cap)
{
    if (question_end > response_cap) {
        return 0;
    }
    memcpy(response, packet, question_end);
    response[2] = 0x80 | (packet[2] & 0x01);
    response[3] = 0x80 | rcode;
    response[4] = 0;
    response[5] = 1;
    response[6] = 0;
    response[7] = 0;
    response[8] = 0;
    response[9] = 0;
    response[10] = 0;
    response[11] = 0;
    return question_end;
}

static size_t build_captive_response(const uint8_t *packet, const dns_query_t *query,
                                     uint8_t *response, size_t response_cap)
{
    size_t len = build_error_response(packet, query->question_end, 0, response, response_cap);
    if (len == 0 || query->qtype != 1) {
        return len;
    }
    size_t pos = query->question_end;
    if (pos + 16 > response_cap) {
        return 0;
    }
    response[6] = 0;
    response[7] = 1;
    response[pos++] = 0xc0;
    response[pos++] = 0x0c;
    response[pos++] = 0;
    response[pos++] = 1;
    response[pos++] = 0;
    response[pos++] = 1;
    response[pos++] = 0;
    response[pos++] = 0;
    response[pos++] = 0;
    response[pos++] = 60;
    response[pos++] = 0;
    response[pos++] = 4;
    memcpy(response + pos, &s_ap_ip, sizeof(s_ap_ip));
    return pos + sizeof(s_ap_ip);
}

static void send_error(int client_fd, const struct sockaddr_in *client, const uint8_t *packet,
                       size_t question_end, uint8_t rcode)
{
    uint8_t response[DNS_PACKET_MAX];
    size_t len = build_error_response(packet, question_end, rcode, response, sizeof(response));
    if (len > 0) {
        sendto(client_fd, response, len, 0, (const struct sockaddr *)client, sizeof(*client));
    }
}

static void expire_pending(dns_pending_t *pending)
{
    int64_t now = esp_timer_get_time() / 1000;
    for (size_t i = 0; i < DNS_PENDING_MAX; i++) {
        if (pending[i].used && now >= pending[i].expires_ms) {
            pending[i].used = false;
        }
    }
}

static void clear_pending(dns_pending_t *pending)
{
    memset(pending, 0, DNS_PENDING_MAX * sizeof(*pending));
}

static void handle_client(int client_fd, int upstream_fd, dns_pending_t *pending)
{
    uint8_t packet[DNS_PACKET_MAX];
    struct sockaddr_in client;
    socklen_t client_len = sizeof(client);
    int received = recvfrom(client_fd, packet, sizeof(packet), 0, (struct sockaddr *)&client, &client_len);
    if (received < 12) {
        return;
    }
    size_t len = (size_t)received;
    if (s_setup) {
        dns_query_t query;
        if (!parse_query(packet, len, &query)) {
            return;
        }
        uint8_t response[DNS_PACKET_MAX];
        size_t response_len = build_captive_response(packet, &query, response, sizeof(response));
        if (response_len > 0) {
            sendto(client_fd, response, response_len, 0, (struct sockaddr *)&client, sizeof(client));
        }
        return;
    }
    dns_query_t query;
    if (!parse_query(packet, len, &query)) {
        return;
    }
    if (cyd_config_domain_blocked(query.domain)) {
        send_error(client_fd, &client, packet, query.question_end, 3);
        return;
    }
    if (upstream_fd < 0 || !s_upstream_ready) {
        send_error(client_fd, &client, packet, query.question_end, 2);
        return;
    }
    size_t slot = DNS_PENDING_MAX;
    for (size_t i = 0; i < DNS_PENDING_MAX; i++) {
        if (!pending[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == DNS_PENDING_MAX) {
        send_error(client_fd, &client, packet, query.question_end, 2);
        return;
    }
    uint16_t original_id = ((uint16_t)packet[0] << 8) | packet[1];
    uint16_t upstream_id = s_next_id++;
    if (s_next_id == 0) {
        s_next_id = 1;
    }
    pending[slot].used = true;
    pending[slot].upstream_id = upstream_id;
    pending[slot].original_id = original_id;
    pending[slot].client = client;
    pending[slot].expires_ms = esp_timer_get_time() / 1000 + DNS_PENDING_TIMEOUT_MS;
    packet[0] = (uint8_t)(upstream_id >> 8);
    packet[1] = (uint8_t)upstream_id;
    if (send(upstream_fd, packet, len, 0) < 0) {
        pending[slot].used = false;
        packet[0] = (uint8_t)(original_id >> 8);
        packet[1] = (uint8_t)original_id;
        send_error(client_fd, &client, packet, query.question_end, 2);
        return;
    }
}

static void handle_upstream(int client_fd, int upstream_fd, dns_pending_t *pending)
{
    uint8_t response[DNS_PACKET_MAX];
    int received = recv(upstream_fd, response, sizeof(response), 0);
    if (received < 12) {
        return;
    }
    uint16_t upstream_id = ((uint16_t)response[0] << 8) | response[1];
    for (size_t i = 0; i < DNS_PENDING_MAX; i++) {
        if (pending[i].used && pending[i].upstream_id == upstream_id) {
            response[0] = (uint8_t)(pending[i].original_id >> 8);
            response[1] = (uint8_t)pending[i].original_id;
            sendto(client_fd, response, (size_t)received, 0,
                   (struct sockaddr *)&pending[i].client, sizeof(pending[i].client));
            pending[i].used = false;
            return;
        }
    }
}

static void dns_task(void *argument)
{
    (void)argument;
    int client_fd = -1;
    int upstream_fd = -1;
    uint32_t upstream_ip = 0;
    dns_pending_t pending[DNS_PENDING_MAX] = {0};
    while (true) {
        if (client_fd < 0) {
            client_fd = open_client_socket();
            if (client_fd < 0) {
                ESP_LOGE(TAG, "Could not bind DNS socket");
                vTaskDelay(pdMS_TO_TICKS(1000));
                continue;
            }
            ESP_LOGI(TAG, "DNS proxy listening on port 53");
        }
        bool use_upstream = s_upstream_ready && !s_setup;
        uint32_t desired_ip = s_dns_server != 0 ? s_dns_server : s_gateway;
        if (desired_ip == 0) {
            desired_ip = htonl(0x01010101);
        }
        if (!use_upstream && upstream_fd >= 0) {
            close(upstream_fd);
            upstream_fd = -1;
            upstream_ip = 0;
            clear_pending(pending);
        }
        if (use_upstream && (upstream_fd < 0 || desired_ip != upstream_ip)) {
            if (upstream_fd >= 0) {
                close(upstream_fd);
            }
            upstream_fd = open_upstream_socket(desired_ip);
            upstream_ip = desired_ip;
            clear_pending(pending);
            if (upstream_fd < 0) {
                ESP_LOGW(TAG, "Could not connect upstream DNS socket");
            }
        }
        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(client_fd, &read_set);
        int max_fd = client_fd;
        if (upstream_fd >= 0) {
            FD_SET(upstream_fd, &read_set);
            if (upstream_fd > max_fd) {
                max_fd = upstream_fd;
            }
        }
        struct timeval timeout = {.tv_sec = 0, .tv_usec = 200000};
        int selected = select(max_fd + 1, &read_set, NULL, NULL, &timeout);
        if (selected < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(client_fd);
            client_fd = -1;
            continue;
        }
        if (FD_ISSET(client_fd, &read_set)) {
            handle_client(client_fd, upstream_fd, pending);
        }
        if (upstream_fd >= 0 && FD_ISSET(upstream_fd, &read_set)) {
            handle_upstream(client_fd, upstream_fd, pending);
        }
        expire_pending(pending);
    }
}

esp_err_t dns_proxy_start(uint32_t ap_ip)
{
    if (s_task != NULL) {
        return ESP_OK;
    }
    s_ap_ip = ap_ip;
    BaseType_t result = xTaskCreate(dns_task, "dns_proxy", 8192, NULL, 5, &s_task);
    return result == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}

void dns_proxy_set_setup(bool setup)
{
    s_setup = setup;
}

void dns_proxy_set_upstream(bool ready, uint32_t dns_server, uint32_t gateway)
{
    s_dns_server = dns_server;
    s_gateway = gateway;
    s_upstream_ready = ready;
}
