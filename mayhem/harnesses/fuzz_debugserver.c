/* debugserver client against a fake device whose replies are the fuzz input:
 * gdb-remote packet framing, checksum and ack handling, hex decoding
 * (src/debugserver.c). */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/debugserver.h>
#include "fake_usbmuxd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	debugserver_client_t client = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	fake_usbmuxd_set_input(data, size);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	if (debugserver_client_new(dev, &desc, &client) == DEBUGSERVER_E_SUCCESS) {
		debugserver_command_t cmd = NULL;
		char *resp = NULL;
		size_t resp_size = 0;
		char *decoded = NULL;

		if (debugserver_command_new("qLaunchSuccess", 0, NULL, &cmd) == DEBUGSERVER_E_SUCCESS) {
			if (debugserver_client_send_command(client, cmd, &resp, &resp_size) == DEBUGSERVER_E_SUCCESS && resp) {
				debugserver_decode_string(resp, resp_size, &decoded);
				free(decoded);
				decoded = NULL;
			}
			free(resp);
			resp = NULL;
			debugserver_command_free(cmd);
		}
		debugserver_client_set_ack_mode(client, 0);
		if (debugserver_client_receive_response(client, &resp, &resp_size) == DEBUGSERVER_E_SUCCESS && resp) {
			debugserver_decode_string(resp, resp_size, &decoded);
			free(decoded);
		}
		free(resp);
		debugserver_client_free(client);
	}
	idevice_free(dev);
	return 0;
}
