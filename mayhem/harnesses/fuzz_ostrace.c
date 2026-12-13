/* os_trace_relay client against a fake device whose replies are the fuzz
 * input: its own typed, length-prefixed framing (big- or little-endian
 * lengths), plist replies and the archive data stream (src/ostrace.c).
 * ostrace_start_activity is not used: it starts a worker thread. */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/ostrace.h>
#include "fake_usbmuxd.h"

static int archive_sink(const void *buf, size_t len, void *user_data)
{
	size_t *total = user_data;
	(void)buf;
	*total += len;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	ostrace_client_t client = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (ostrace_client_new(dev, &desc, &client) == OSTRACE_E_SUCCESS) {
		plist_t list = NULL;
		size_t total = 0;
		if (ostrace_get_pid_list(client, &list) == OSTRACE_E_SUCCESS)
			plist_free(list);
		ostrace_create_archive(client, NULL, archive_sink, &total);
		ostrace_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
