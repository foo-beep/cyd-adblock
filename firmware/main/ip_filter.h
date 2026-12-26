#ifndef CYD_IP_FILTER_H
#define CYD_IP_FILTER_H

#include "esp_netif.h"

void ip_filter_init(esp_netif_t *ap_netif, esp_netif_t *sta_netif);

#endif
