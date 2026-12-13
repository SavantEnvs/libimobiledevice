/* Fake usbmuxd transport for the libimobiledevice fuzz harnesses.
 *
 * libimobiledevice reaches the device only through libusbmuxd (a dependency,
 * not part of this repo). fake_usbmuxd.c implements the libusbmuxd API the
 * library uses, serving every byte the "device" sends from the fuzz input and
 * discarding what the host sends. All calls into libimobiledevice itself stay
 * on its public API. */
#ifndef FAKE_USBMUXD_H
#define FAKE_USBMUXD_H
#include <stddef.h>
#include <stdint.h>

/* Install the device reply stream for the current input (not copied). */
void fake_usbmuxd_set_input(const uint8_t *data, size_t size);
/* Instead of the single fixed USB device, report the device list decoded from
 * these bytes (records of FAKE_DEV_RECORD bytes: 4-byte handle, 1-byte
 * connection type, 44-byte UDID, 200-byte connection data), as libusbmuxd
 * would after parsing the daemon's ListDevices reply. Reset by
 * fake_usbmuxd_set_input(). */
void fake_usbmuxd_set_device_list(const uint8_t *data, size_t size);
#define FAKE_DEV_RECORD (4 + 1 + 44 + 200)
/* UDID of the single fake USB device. */
#define FAKE_UDID "00008030-001A2D3E0C38802E"
#endif
