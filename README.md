# Zigbee Mesh Extension over IP

**Status** · Design and bench test plan. The ESP32-S3 + ESP32-C6 radio setup is documented by Espressif. The Zigbee link between the two routers is the part this project must implement and validate.

## Goal

Extend an existing Zigbee2MQTT mesh from the main site to a remote site. Keep the Sonoff USB coordinator and Zigbee2MQTT instance at the main site. Move already-paired devices in stages and control them through their existing Home Assistant entities. At the remote site, an ESP32-S3 uses a phone hotspot for Internet access.

## Hardware and topology

| Location | ESP32-S3 | ESP32-C6 |
| --- | --- | --- |
| Main site | Runs the Zigbee router stack and tunnel endpoint. Connects to home Wi-Fi. | Runs the 802.15.4 radio coprocessor. Communicates with the Sonoff and the local mesh over Zigbee. |
| Remote site | Runs the Zigbee router stack and tunnel endpoint. Joins the phone hotspot as a Wi-Fi client. | Runs the 802.15.4 radio coprocessor. Communicates with nearby devices over Zigbee. |

Use one S3–C6 pair per site. On each pair, cross `TX` and `RX`, connect `GND` to `GND`, and use 3.3 V UART logic. Power each development board through its supported input. Pick UART GPIOs from the actual board pinouts and configure them in ESP-IDF. Keep each board's USB console available for flashing and logging. Use UART for the first version because Espressif's Zigbee gateway example already uses Spinel over UART. SPI can be evaluated later if measurements show a bottleneck.

Both routers need distinct Zigbee identities and should join the Sonoff's existing PAN on its existing channel. For initial testing, join both pairs within range of the Sonoff, then move the second pair out of radio range. That lets the first prototype focus on forwarding data between joined routers. Joining through the tunnel can be tested separately.

## Firmware approach

Start from Espressif's `zigbee_gateway` example for the S3 and `ot_rcp` for the C6. Use versions of ESP-IDF and ESP Zigbee SDK that are compatible with each other. Record the versions and board pin assignments once the stock examples build and boot. Configure the S3 as a Zigbee router using network steering to join the existing PAN.

**First technical question** · Can the Zigbee stack on the S3 exchange frames with a virtual peer through a maintainable hook? Inspect the Spinel host transport in the installed SDK, especially raw frame transmit, transmit completion, and receive indications. Prototype forwarding traffic addressed to the remote router and delivering tunneled frames to the peer's stack as received frames. Preserve the link metadata the stack expects. If the stock SDK exposes no suitable hook, document that result before choosing whether to adapt the radio transport or evaluate another stack.

The C6 radio at each site handles MAC acknowledgments and retries for its local over-the-air hop. The Wi-Fi round trip must stay outside that timing path. The link between the two routers also needs to carry the traffic that lets them discover and maintain their neighbor relationship. Start with one device and confirm the route in both directions. Forward only traffic needed by the remote link, and prevent reflected frames and broadcast loops before expanding coverage.

For bench testing, use a single persistent, bidirectional TCP connection on the LAN. Use explicit frame lengths and validate them on receipt. Track forwarded frames, dropped frames, and reconnects. Bound any queues and discard stale queued traffic on disconnect so commands cannot pile up and run after the link returns.

For the phone hotspot, have the remote S3 initiate the connection over an authenticated private route or relay. If neither site has an inbound-reachable address, both S3s can initiate outbound TLS connections to the same relay. If using Tailscale, use a host or router that routes traffic for the S3. Treat the phone hotspot as Internet access. Verify the TCP path independently before sending Zigbee traffic over it.

## Implementation milestones

1. **Bring up one pair.** Flash the stock examples and confirm the S3 detects the C6 over UART. Configure router mode, join from within the Sonoff's range, and verify the router appears in Zigbee2MQTT. The tunnel is unnecessary for this step.
2. **Verify the firmware hook.** With two working pairs on a bench LAN, trace transmit, completion, and receive events. Confirm each stack can receive a frame through the proposed virtual link and that the routers establish and maintain a neighbor relationship through it. Capture logs on both S3s.
3. **Prove one existing pairing works across the LAN.** Use a mains-powered Zigbee device already paired to the Sonoff. Put the remote pair and device outside radio range of the coordinator and its other routers while keeping IP connectivity. Check that the device loses contact with Zigbee2MQTT when the tunnel is down. Bring the tunnel up, send an on/off command through the existing entity, and verify a device-originated state report crosses back. Repeat with the tunnel disabled and re-enabled to rule out an accidental radio path.
4. **Test with the phone hotspot.** Repeat the bidirectional test at the remote site. Turn the hotspot off and back on, then verify fresh commands work and commands issued during the outage do not run later. Record round-trip command latency, reconnect time, and any route recovery issues.
5. **Expand device coverage.** Check a battery-powered sensor, then a blind motor. Verify whether previously paired battery devices discover the new parent on their own or need a wake-up or rejoin. Test commissioning a new device through the tunnel after already-paired devices work reliably.

The first usable milestone is one already-paired device responding at the remote site and reporting its state to the same Zigbee2MQTT entity after a hotspot reconnect, with devices at the main site still working.

## References

- [Espressif Zigbee gateway example](https://github.com/espressif/esp-zigbee-sdk/tree/main/examples/zigbee_gateway)
- [ESP-IDF radio coprocessor example](https://github.com/espressif/esp-idf/tree/master/examples/openthread/ot_rcp)
- [Spinel raw radio interface](https://software-dl.ti.com/simplelink/esd/simplelink_cc13xx_cc26xx_sdk/6.20.00.29/exports/docs/thread/doxygen/openthread/html/spinel_8h.html)
- [Silicon Labs Zigbee fundamentals and MAC acknowledgments](https://docs.silabs.com/zigbee/latest/zigbee-fundamentals/01-overview)
- [SMLIGHT ZREL topology](https://smlight.tech/products/zrel)
- [Tailscale site-to-site networking](https://tailscale.com/docs/features/site-to-site)
