/* mobilesync client against a fake device whose replies are the fuzz input:
 * DeviceLink version exchange and DLMessage parsing
 * (src/mobilesync.c, src/device_link_service.c). */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/mobilesync.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	mobilesync_client_t client = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (mobilesync_client_new(dev, &desc, &client) == MOBILESYNC_E_SUCCESS) {
		mobilesync_anchors_t anchors = mobilesync_anchors_new(NULL, "2026-01-01 00:00:00 +0000");
		mobilesync_sync_type_t type = MOBILESYNC_SYNC_TYPE_FAST;
		uint64_t dev_ver = 0;
		char *err = NULL;
		if (mobilesync_start(client, "com.apple.Contacts", anchors, 106, &type, &dev_ver, &err) == MOBILESYNC_E_SUCCESS) {
			int i;
			mobilesync_get_all_records_from_device(client);
			for (i = 0; i < 4; i++) {
				plist_t entities = NULL, actions = NULL;
				uint8_t last = 0;
				if (mobilesync_receive_changes(client, &entities, &last, &actions) != MOBILESYNC_E_SUCCESS)
					break;
				plist_free(entities);
				plist_free(actions);
				mobilesync_acknowledge_changes_from_device(client);
				if (last) break;
			}
		}
		free(err);
		mobilesync_anchors_free(anchors);
		mobilesync_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
