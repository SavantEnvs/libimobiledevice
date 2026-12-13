/* Streaming/raw services against a fake device whose replies are the fuzz
 * input. The first byte picks the service; the rest is the reply stream.
 * Only the synchronous receive functions are used (no capture threads).
 * Covers syslog_relay, bt_packet_logger, webinspector (partial-message
 * reassembly), heartbeat, preboard and notification_proxy. */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/syslog_relay.h>
#include <libimobiledevice/bt_packet_logger.h>
#include <libimobiledevice/webinspector.h>
#include <libimobiledevice/heartbeat.h>
#include <libimobiledevice/preboard.h>
#include <libimobiledevice/notification_proxy.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	plist_t p = NULL;
	char buf[512];
	uint32_t got = 0;
	int i;
	if (size < 1)
		return 0;
	fake_usbmuxd_set_input(data + 1, size - 1);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	switch (data[0] % 6) {
	case 0: {
		syslog_relay_client_t c = NULL;
		if (syslog_relay_client_new(dev, &desc, &c) != SYSLOG_RELAY_E_SUCCESS) break;
		for (i = 0; i < 4; i++)
			if (syslog_relay_receive_with_timeout(c, buf, sizeof(buf), &got, 10) != SYSLOG_RELAY_E_SUCCESS) break;
		syslog_relay_client_free(c);
		break;
	}
	case 1: {
		bt_packet_logger_client_t c = NULL;
		if (bt_packet_logger_client_new(dev, &desc, &c) != BT_PACKET_LOGGER_E_SUCCESS) break;
		for (i = 0; i < 4; i++)
			if (bt_packet_logger_receive_with_timeout(c, buf, sizeof(buf), &got, 10) != BT_PACKET_LOGGER_E_SUCCESS) break;
		bt_packet_logger_client_free(c);
		break;
	}
	case 2: {
		webinspector_client_t c = NULL;
		if (webinspector_client_new(dev, &desc, &c) != WEBINSPECTOR_E_SUCCESS) break;
		for (i = 0; i < 4; i++) {
			if (webinspector_receive_with_timeout(c, &p, 10) != WEBINSPECTOR_E_SUCCESS) break;
			plist_free(p); p = NULL;
		}
		webinspector_client_free(c);
		break;
	}
	case 3: {
		heartbeat_client_t c = NULL;
		if (heartbeat_client_new(dev, &desc, &c) != HEARTBEAT_E_SUCCESS) break;
		for (i = 0; i < 4; i++) {
			if (heartbeat_receive_with_timeout(c, &p, 10) != HEARTBEAT_E_SUCCESS) break;
			plist_free(p); p = NULL;
		}
		heartbeat_client_free(c);
		break;
	}
	case 4: {
		preboard_client_t c = NULL;
		if (preboard_client_new(dev, &desc, &c) != PREBOARD_E_SUCCESS) break;
		for (i = 0; i < 4; i++) {
			if (preboard_receive_with_timeout(c, &p, 10) != PREBOARD_E_SUCCESS) break;
			plist_free(p); p = NULL;
		}
		preboard_client_free(c);
		break;
	}
	case 5: {
		np_client_t c = NULL;
		const char *spec[] = { "com.apple.itunes-client.syncCancelRequest", "com.apple.AddressBook.PreferenceChanged", NULL };
		if (np_client_new(dev, &desc, &c) != NP_E_SUCCESS) break;
		np_observe_notifications(c, spec);
		np_post_notification(c, "com.apple.itunes-mobdev.syncWillStart");
		np_client_free(c);
		break;
	}
	}
	idevice_free(dev);
	return 0;
}
