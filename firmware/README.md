# Firmware guide

## Network layout

The CYD runs in AP+STA mode:

- **AP**: the hotspot the tablet joins. Its address is `192.168.4.1`.
- **STA**: the connection to the home Wi-Fi.
- **NAPT**: ESP-IDF forwards IPv4 traffic between the AP and STA.
- **DHCP**: the AP gives the tablet an address, gateway `192.168.4.1`, and DNS server `192.168.4.1`.
- **DNS proxy**: blocked domains receive NXDOMAIN; allowed queries are forwarded to the upstream resolver.
- **IPv4 filter**: optional exact-address rules drop matching traffic in both directions.

The display and touchscreen are not initialized.

## First-time setup

1. Flash the firmware for the CYD's controller.
2. Power the CYD. With no saved home Wi-Fi, it opens the default hotspot:
   - SSID: `CYD-Adblock`
   - Password: `cyd-hotspot`
3. Join that hotspot with the tablet or a phone.
4. Open `http://192.168.4.1`.
5. Sign in with:
   - Username: `admin`
   - Password: `cyd-admin`
6. Enter the home Wi-Fi SSID and password, choose the hotspot name and password, and choose a new console password. Save and restart.
7. Join the configured CYD hotspot with the tablet. No router DHCP or DNS changes are needed.

Perform this setup at the home location before delivery. Afterward, the elderly user only needs to power on the CYD and join its hotspot; no router access is required.

Change the default hotspot and console passwords before giving the device to someone else. The console is available again at `http://192.168.4.1` while the tablet is connected to the CYD hotspot.

If the home Wi-Fi is unavailable, the CYD hotspot and console remain available, but upstream internet and DNS forwarding will not work until the connection returns.

## Adding blocks

Use the console's **Block a domain or IP address** section:

- Domains can be exact names or parent domains; a parent rule also covers its subdomains.
- IPv4 rules are exact addresses, not CIDR ranges.
- Up to 32 custom domains and 32 custom IPv4 addresses are stored in NVS.
- The built-in list contains a small set of common advertising and tracking domains. It is not a complete ad list.

## Build

Install [PlatformIO](https://platformio.org/), then run from this directory:

```sh
pio run -e esp32
pio run -e esp32s3
```

The environments use ESP-IDF 5.5.x and produce 4 MB images. Select the environment matching the controller on the USB-C CYD:

- `esp32`: classic ESP32/ESP32-WROOM-32 boards.
- `esp32s3`: ESP32-S3 boards.

Flash with the appropriate port, for example:

```sh
pio run -e esp32 -t upload -p /dev/ttyUSB0
pio run -e esp32s3 -t upload -p /dev/ttyUSB0
```

USB-C CYD revisions have appeared with different controllers and display controllers. Since this firmware does not use the display, only the ESP32 controller matters for the build target.

## Console source

Edit `main/index.html`, then regenerate its checked-in byte array:

```sh
python3 tools/embed_index.py
```

## Verification

```sh
pio run -e esp32 -e esp32s3
```

Both targets should compile and link successfully. Hardware testing still requires a CYD, a home Wi-Fi network, and a tablet.

## Limitations and security

- Prime Video and other streamed ads may not be filterable with DNS.
- DNS filtering only sees ordinary DNS lookups. Private DNS, DNS-over-HTTPS, or a device that ignores the supplied DNS server can bypass it.
- Exact IPv4 blocking cannot identify all ads on shared CDNs and can occasionally break a service.
- The ESP32 has one radio; the hotspot channel follows the upstream Wi-Fi channel.
- Routing throughput is limited by the ESP32 and is intended for a small household device, not a full replacement router.
- The console uses HTTP Basic authentication on a local network. Change the default passwords and do not expose the hotspot to untrusted users.
- Wi-Fi and console credentials are stored in NVS without encryption. Physical flash access can reveal them.
- If the home network already uses `192.168.4.0/24`, change the AP address constants in `main/main.c`, `main/web_server.c`, and `main/config.c` before flashing.

The NAT approach follows Espressif's public-domain/CC0 `wifi/softap_sta` example. ESP-IDF components retain their own licenses.
