#include "ip_filter.h"

#include <string.h>
#include "config.h"
#include "esp_log.h"
#include "esp_netif_net_stack.h"
#include "lwip/err.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"

static const char *TAG = "ip_filter";
static netif_input_fn s_ap_input;
static netif_input_fn s_sta_input;

static bool packet_address(struct pbuf *p, bool destination, uint32_t *address)
{
    uint8_t header[34];
    if (p == NULL || p->tot_len < sizeof(header)) {
        return false;
    }
    if (pbuf_copy_partial(p, header, sizeof(header), 0) != sizeof(header)) {
        return false;
    }
    if (header[12] != 0x08 || header[13] != 0x00 || (header[14] >> 4) != 4) {
        return false;
    }
    size_t header_len = (header[14] & 0x0f) * 4;
    if (header_len < 20 || p->tot_len < 14 + header_len) {
        return false;
    }
    const uint8_t *source = destination ? header + 30 : header + 26;
    memcpy(address, source, sizeof(*address));
    return true;
}

static err_t ap_input_hook(struct pbuf *p, struct netif *netif)
{
    uint32_t address;
    if (packet_address(p, true, &address) && cyd_config_ip_blocked(address)) {
        pbuf_free(p);
        return ERR_OK;
    }
    return s_ap_input(p, netif);
}

static err_t sta_input_hook(struct pbuf *p, struct netif *netif)
{
    uint32_t address;
    if (packet_address(p, false, &address) && cyd_config_ip_blocked(address)) {
        pbuf_free(p);
        return ERR_OK;
    }
    return s_sta_input(p, netif);
}

void ip_filter_init(esp_netif_t *ap_netif, esp_netif_t *sta_netif)
{
    struct netif *ap = esp_netif_get_netif_impl(ap_netif);
    struct netif *sta = esp_netif_get_netif_impl(sta_netif);
    if (ap == NULL || sta == NULL || ap->input == NULL || sta->input == NULL) {
        ESP_LOGW(TAG, "Network interfaces are not ready for IP filtering");
        return;
    }
    s_ap_input = ap->input;
    s_sta_input = sta->input;
    ap->input = ap_input_hook;
    sta->input = sta_input_hook;
    ESP_LOGI(TAG, "IPv4 block rules enabled");
}
