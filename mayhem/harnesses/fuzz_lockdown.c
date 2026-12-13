/* lockdownd client against a fake device whose replies are the fuzz input:
 * QueryType/GetValue/StartService/pairing reply parsing (src/lockdown.c,
 * property_list_service.c, libplist bin/xml parsing). */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	lockdownd_client_t client = NULL;
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (lockdownd_client_new(dev, &client, "fuzz") == LOCKDOWN_E_SUCCESS) {
		char *s = NULL;
		plist_t p = NULL;
		lockdownd_service_descriptor_t svc = NULL;
		char **classes = NULL;
		int count = 0;

		if (lockdownd_query_type(client, &s) == LOCKDOWN_E_SUCCESS) free(s);
		s = NULL;
		if (lockdownd_get_value(client, NULL, NULL, &p) == LOCKDOWN_E_SUCCESS) plist_free(p);
		p = NULL;
		if (lockdownd_get_device_name(client, &s) == LOCKDOWN_E_SUCCESS) free(s);
		s = NULL;
		if (lockdownd_get_device_udid(client, &s) == LOCKDOWN_E_SUCCESS) free(s);
		s = NULL;
		if (lockdownd_start_service(client, "com.apple.afc", &svc) == LOCKDOWN_E_SUCCESS)
			lockdownd_service_descriptor_free(svc);
		if (lockdownd_get_sync_data_classes(client, &classes, &count) == LOCKDOWN_E_SUCCESS)
			lockdownd_data_classes_free(classes);
		if (lockdownd_get_value(client, "com.apple.disk_usage", "TotalDiskCapacity", &p) == LOCKDOWN_E_SUCCESS)
			plist_free(p);
		lockdownd_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
