# CYD Adblock

ESP32 firmware for the USB-C Cheap Yellow Display (CYD). It turns the CYD into a small Wi-Fi router for a tablet, with saved upstream Wi-Fi settings, a captive setup console, DNS ad blocking, and optional IPv4 blocking.

## What it does

- Creates a hotspot for the tablet without changing the home router.
- Connects to the home Wi-Fi as a station and routes tablet traffic through ESP-IDF NAPT.
- Serves a password-protected web console on the CYD hotspot for first-time setup and later rule changes.
- Blocks a small built-in set of advertising/tracking domains plus custom domains and IPv4 addresses.
- Supports classic ESP32 and ESP32-S3 builds without using the display or touchscreen.

## Documentation

- [Setup, building, and operation](firmware/README.md)

## Important limitation

DNS filtering can reduce ordinary website advertising, but Prime Video and other streaming advertisements are not guaranteed to be removed. Streaming ads may be inserted into the same encrypted video stream as the program. The official Prime Video ad-free option is the reliable way to remove them.
