#ifndef CYD_DNS_PROXY_H
#define CYD_DNS_PROXY_H

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t dns_proxy_start(uint32_t ap_ip);
void dns_proxy_set_setup(bool setup);
void dns_proxy_set_upstream(bool ready, uint32_t dns_server, uint32_t gateway);

#endif
