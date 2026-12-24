# Status screen

Optional: shows the gateway's state on a 0.96" 160x80 **ST7735** LCD connected
by SPI, as fitted to some small ESP32-S3 USB dongles. Off by default; while it
is off the firmware does not touch its GPIOs or an SPI host.

**Limited hardware check.** On one Pocket-Dongle-S3 0.96 the default pins, the
Home, Traffic, Tailnet and Health screens and BOOT paging work. Watched devices,
rotation, the timeout and other panels have not been checked on hardware.

## Screens

![The five screens: Home, Traffic, Tailnet devices, Health and Watched devices](images/status-display.png)

*Drawn by the firmware's own renderer with example values.*

![The Tailnet devices screen on a Pocket-Dongle-S3 0.96](images/status-display-dongle.jpg)

BOOT shows the next screen; the line at the bottom marks the current one.

1. **Home:** the local uplink (Wi-Fi with signal strength, or Ethernet) and its
   address; tailnet state and address; the advertised subnet routes, one every
   four seconds. The gateway cannot tell whether a route is approved in the
   admin console.
2. **Traffic:** uplink rates once per second, the last 160 seconds as a graph
   (download filled green, upload blue) and their peak. The graph scales itself
   to 1, 2, 5, 10... Mbit/s. All uplink traffic is counted: data forwarded
   between the tailnet and the LAN over one uplink appears in both directions.
3. **Tailnet devices:** how many are online, how many of those have a direct
   path, and the gateway's home relay (DERP region). *Not direct* includes idle
   devices, so it does not prove traffic is relayed.
4. **Health:** uptime, chip temperature, processor load and used internal RAM
   (PSRAM is not included).
5. **Watched devices:** the saved TCP checks from *Health & Resources*, up to
   four, with the time the last check took. Shown only while at least one is
   saved. A result older than three intervals (five minutes for a manual check)
   is shown by its age instead.

Anyone near the board can read the screen, including the names of watched
devices. It never shows a password or key.

## Set up

In **System → General → Status screen** (advanced settings), turn it on, check
the GPIOs, save and restart. *Turn off after* switches the panel and backlight
off after that many minutes; 0 keeps it on. BOOT or a tailnet state change
wakes it on the Home screen; that press does not switch screens.

| Board | Clock | Data | CS | DC | Reset | Backlight |
|---|---|---|---|---|---|---|
| Pocket-Dongle-S3 0.96 (default) | 10 | 11 | 12 | 13 | 14 | 21, on when high |

Reset and backlight can be `-1` when not connected. GPIOs used by flash, PSRAM,
USB, the console, strapping or the microSD log are refused. If a pin belongs to
an enabled Ethernet or mobile module, that module keeps it and the screen stays
off with the reason in its status.

## Limits

- One panel type and resolution. The panel cannot be read back, so *Screen is on*
  means the driver started, not that a screen was found.
- Text is English. The setting is not part of the portable JSON backup.

## API

`GET /api/status-display` returns the saved settings, `restart_required` and
`status`. `POST` takes `enabled`, `flip`, `backlight_low`, `timeout_min`
(0-1440) and `pins` (clock, data, CS, DC, reset, backlight). Both need an
authenticated session.
