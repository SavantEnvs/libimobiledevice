/* mobilebackup2 client against a fake device whose replies are the fuzz input:
 * DeviceLink version exchange, DLMessage parsing and raw receive
 * (src/mobilebackup2.c, src/device_link_service.c). */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/mobilebackup2.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	mobilebackup2_client_t client = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (mobilebackup2_client_new(dev, &desc, &client) == MOBILEBACKUP2_E_SUCCESS) {
		double local[2] = { 2.0, 2.1 };
		double remote = 0.0;
		plist_t msg = NULL;
		char *dlmsg = NULL;
		char buf[64];
		uint32_t got = 0;
		mobilebackup2_version_exchange(client, local, 2, &remote);
		if (mobilebackup2_receive_message(client, &msg, &dlmsg) == MOBILEBACKUP2_E_SUCCESS) {
			plist_free(msg);
			free(dlmsg);
		}
		mobilebackup2_receive_raw(client, buf, sizeof(buf), &got);
		mobilebackup2_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
