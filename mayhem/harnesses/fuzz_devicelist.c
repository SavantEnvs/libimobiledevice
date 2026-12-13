/* Device enumeration: the device list libusbmuxd reports (decoded from the
 * fuzz input, see fake_usbmuxd_set_device_list) is converted by
 * idevice_get_device_list_extended / idevice_new_with_options, including the
 * network-address (sockaddr) handling of network devices (src/idevice.c).
 * No connection is opened: a network device would make a real socket
 * connection to the fuzz-chosen address. */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_info_t *devs = NULL;
	char **udids = NULL;
	int count = 0;
	idevice_t dev = NULL;

	fake_usbmuxd_set_input(NULL, 0);
	fake_usbmuxd_set_device_list(data, size);

	if (idevice_get_device_list_extended(&devs, &count) == IDEVICE_E_SUCCESS)
		idevice_device_list_extended_free(devs);
	if (idevice_get_device_list(&udids, &count) == IDEVICE_E_SUCCESS) {
		/* Look every reported device up again by its UDID, as the tools do for -u UDID,
		 * with each lookup mode (src/idevice.c idevice_new_with_options). */
		static const enum idevice_options modes[] = {
			0, IDEVICE_LOOKUP_USBMUX, IDEVICE_LOOKUP_NETWORK,
			IDEVICE_LOOKUP_USBMUX | IDEVICE_LOOKUP_NETWORK | IDEVICE_LOOKUP_PREFER_NETWORK,
		};
		for (int i = 0; i < count && udids[i]; i++) {
			for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
				idevice_t d = NULL;
				char *u = NULL;
				uint32_t h = 0;
				if (idevice_new_with_options(&d, udids[i], modes[m]) != IDEVICE_E_SUCCESS)
					continue;
				if (idevice_get_udid(d, &u) == IDEVICE_E_SUCCESS) free(u);
				idevice_get_handle(d, &h);
				idevice_free(d);
			}
		}
		idevice_device_list_free(udids);
	}
	if (idevice_new_with_options(&dev, NULL, IDEVICE_LOOKUP_USBMUX | IDEVICE_LOOKUP_NETWORK) == IDEVICE_E_SUCCESS) {
		char *udid = NULL;
		uint32_t handle = 0;
		if (idevice_get_udid(dev, &udid) == IDEVICE_E_SUCCESS) free(udid);
		idevice_get_handle(dev, &handle);
		idevice_free(dev);
	}
	return 0;
}
