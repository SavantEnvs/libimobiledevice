/* installation_proxy client against a fake device whose replies are the fuzz
 * input: synchronous browse/lookup status loops and result walking
 * (src/installation_proxy.c). No status callbacks, so no worker thread. */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/installation_proxy.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	instproxy_client_t client = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (instproxy_client_new(dev, &desc, &client) == INSTPROXY_E_SUCCESS) {
		plist_t opts = instproxy_client_options_new();
		plist_t res = NULL;
		char *path = NULL;
		const char *appids[] = { "com.apple.mobilesafari", NULL };
		instproxy_client_options_add(opts, "ApplicationType", "User", NULL);

		if (instproxy_browse(client, opts, &res) == INSTPROXY_E_SUCCESS) plist_free(res);
		res = NULL;
		if (instproxy_lookup(client, appids, NULL, &res) == INSTPROXY_E_SUCCESS) plist_free(res);
		res = NULL;
		if (instproxy_lookup_archives(client, NULL, &res) == INSTPROXY_E_SUCCESS) plist_free(res);
		if (instproxy_client_get_path_for_bundle_identifier(client, "com.example.app", &path) == INSTPROXY_E_SUCCESS)
			free(path);
		instproxy_client_options_free(opts);
		instproxy_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
