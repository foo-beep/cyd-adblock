#ifndef CYD_WEB_SERVER_H
#define CYD_WEB_SERVER_H

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t web_server_start(bool setup);
void web_server_set_network(bool setup, bool upstream_ready, uint32_t upstream_ip);

#endif
