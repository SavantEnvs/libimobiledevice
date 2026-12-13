/* restored client against a fake device whose replies are the fuzz input:
 * QueryType caching and GetValue/QueryValue reply handling (src/restore.c). */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/restore.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	restored_client_t client = NULL;
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (restored_client_new(dev, &client, "fuzz") == RESTORE_E_SUCCESS) {
		char *type = NULL;
		uint64_t version = 0;
		plist_t p = NULL;
		static const char *keys[] = { "SerialNumber", "HardwareModel", "ChipID", "BoardID", "UniqueChipID", "BuildVersion" };
		size_t i;

		if (restored_query_type(client, &type, &version) == RESTORE_E_SUCCESS) free(type);
		for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
			p = NULL;
			if (restored_get_value(client, keys[i], &p) == RESTORE_E_SUCCESS) plist_free(p);
		}
		p = NULL;
		if (restored_query_value(client, "SavedDebugInfo", &p) == RESTORE_E_SUCCESS) plist_free(p);
		p = NULL;
		if (restored_receive(client, &p) == RESTORE_E_SUCCESS) plist_free(p);
		restored_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
