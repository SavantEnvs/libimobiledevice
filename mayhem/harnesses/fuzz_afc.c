/* AFC client against a fake device whose replies are the fuzz input:
 * AFC packet header/length parsing and string-list decoding (src/afc.c). */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/afc.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	afc_client_t afc = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (afc_client_new(dev, &desc, &afc) == AFC_E_SUCCESS) {
		char **list = NULL;
		plist_t p = NULL;
		char *v = NULL;
		uint64_t h = 0, pos = 0;
		char buf[256];
		uint32_t got = 0;

		if (afc_get_device_info(afc, &list) == AFC_E_SUCCESS) afc_dictionary_free(list);
		list = NULL;
		if (afc_read_directory(afc, "/", &list) == AFC_E_SUCCESS) afc_dictionary_free(list);
		list = NULL;
		if (afc_get_file_info(afc, "/DCIM", &list) == AFC_E_SUCCESS) afc_dictionary_free(list);
		list = NULL;
		if (afc_get_file_info_plist(afc, "/Books", &p) == AFC_E_SUCCESS) plist_free(p);
		p = NULL;
		if (afc_get_device_info_key(afc, "FSFreeBytes", &v) == AFC_E_SUCCESS) free(v);
		if (afc_file_open(afc, "/f", AFC_FOPEN_RDONLY, &h) == AFC_E_SUCCESS) {
			afc_file_read(afc, h, buf, sizeof(buf), &got);
			afc_file_tell(afc, h, &pos);
			afc_file_close(afc, h);
		}
		afc_remove_path_and_contents(afc, "/tmpdir");
		afc_client_free(afc);
	}
	idevice_free(dev);
	return 0;
}
