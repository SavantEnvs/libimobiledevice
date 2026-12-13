/* Request/response plist services against a fake device whose replies are the
 * fuzz input. The first byte picks the service; the rest is the reply stream.
 * Covers diagnostics_relay, misagent, sbservices, mobileactivation, house_arrest,
 * mobile_image_mounter, companion_proxy (src/<service>.c), each over
 * property_list_service, screenshotr (over device_link_service), and the
 * reverse_proxy control channel's own length-prefixed plist framing
 * (src/reverse_proxy.c reverse_proxy_receive_plist), file_relay (property_list_service,
 * then the raw relay stream) and mobilebackup v1 (src/mobilebackup.c, over
 * device_link_service). reverse_proxy_client_start_proxy
 * is not called: on success it starts a control thread that would read the
 * same input concurrently, so results would depend on thread timing. */
#include <stdlib.h>
#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/diagnostics_relay.h>
#include <libimobiledevice/misagent.h>
#include <libimobiledevice/sbservices.h>
#include <libimobiledevice/mobileactivation.h>
#include <libimobiledevice/house_arrest.h>
#include <libimobiledevice/mobile_image_mounter.h>
#include <libimobiledevice/companion_proxy.h>
#include <libimobiledevice/screenshotr.h>
#include <libimobiledevice/reverse_proxy.h>
#include <libimobiledevice/file_relay.h>
#include <libimobiledevice/mobilebackup.h>
#include "fake_usbmuxd.h"

/* Library-internal (src/reverse_proxy.h, not in the public header, linked from the static
 * library): the framing reader every reverse_proxy control and connection message goes
 * through. Its only public callers are reverse_proxy_client_start_proxy and the threads
 * that function starts, which would read the fake device concurrently. */
reverse_proxy_error_t reverse_proxy_receive_plist(reverse_proxy_client_t client, plist_t *plist);

#define FREE_PLIST(p) do { plist_free(p); (p) = NULL; } while (0)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	idevice_t dev = NULL;
	struct lockdownd_service_descriptor desc = { .port = 1, .ssl_enabled = 0, .identifier = NULL };
	plist_t p = NULL;
	if (size < 1)
		return 0;
	fake_usbmuxd_set_input(data + 1, size - 1);
	if (idevice_new(&dev, FAKE_UDID) != IDEVICE_E_SUCCESS)
		return 0;
	switch (data[0] % 11) {
	case 0: {
		diagnostics_relay_client_t c = NULL;
		if (diagnostics_relay_client_new(dev, &desc, &c) != DIAGNOSTICS_RELAY_E_SUCCESS) break;
		plist_t keys = plist_new_array();
		plist_array_append_item(keys, plist_new_string("SerialNumber"));
		diagnostics_relay_request_diagnostics(c, "All", &p); FREE_PLIST(p);
		diagnostics_relay_query_mobilegestalt(c, keys, &p); FREE_PLIST(p);
		diagnostics_relay_query_ioregistry_entry(c, "AppleARMPMUCharger", NULL, &p); FREE_PLIST(p);
		diagnostics_relay_query_ioregistry_plane(c, "IODeviceTree", &p); FREE_PLIST(p);
		diagnostics_relay_goodbye(c);
		plist_free(keys);
		diagnostics_relay_client_free(c);
		break;
	}
	case 1: {
		misagent_client_t c = NULL;
		if (misagent_client_new(dev, &desc, &c) != MISAGENT_E_SUCCESS) break;
		misagent_copy(c, &p); FREE_PLIST(p);
		misagent_copy_all(c, &p); FREE_PLIST(p);
		misagent_remove(c, "8F3C2A1E-6B4D-4C9A-9E2F-1A2B3C4D5E6F");
		misagent_get_status_code(c);
		misagent_client_free(c);
		break;
	}
	case 2: {
		sbservices_client_t c = NULL;
		char *png = NULL;
		uint64_t pngsize = 0;
		sbservices_interface_orientation_t o;
		if (sbservices_client_new(dev, &desc, &c) != SBSERVICES_E_SUCCESS) break;
		sbservices_get_icon_state(c, &p, "2"); FREE_PLIST(p);
		if (sbservices_get_icon_pngdata(c, "com.apple.Preferences", &png, &pngsize) == SBSERVICES_E_SUCCESS) free(png);
		png = NULL;
		sbservices_get_interface_orientation(c, &o);
		if (sbservices_get_home_screen_wallpaper_pngdata(c, &png, &pngsize) == SBSERVICES_E_SUCCESS) free(png);
		sbservices_client_free(c);
		break;
	}
	case 3: {
		mobileactivation_client_t c = NULL;
		if (mobileactivation_client_new(dev, &desc, &c) != MOBILEACTIVATION_E_SUCCESS) break;
		mobileactivation_get_activation_state(c, &p); FREE_PLIST(p);
		mobileactivation_create_activation_session_info(c, &p); FREE_PLIST(p);
		mobileactivation_create_activation_info(c, &p); FREE_PLIST(p);
		mobileactivation_client_free(c);
		break;
	}
	case 4: {
		house_arrest_client_t c = NULL;
		if (house_arrest_client_new(dev, &desc, &c) != HOUSE_ARREST_E_SUCCESS) break;
		house_arrest_send_command(c, "VendContainer", "com.example.app");
		house_arrest_get_result(c, &p); FREE_PLIST(p);
		house_arrest_client_free(c);
		break;
	}
	case 5: {
		mobile_image_mounter_client_t c = NULL;
		unsigned char *nonce = NULL;
		unsigned int nonce_size = 0;
		if (mobile_image_mounter_new(dev, &desc, &c) != MOBILE_IMAGE_MOUNTER_E_SUCCESS) break;
		mobile_image_mounter_lookup_image(c, "Developer", &p); FREE_PLIST(p);
		mobile_image_mounter_query_developer_mode_status(c, &p); FREE_PLIST(p);
		if (mobile_image_mounter_query_nonce(c, "DeveloperDiskImage", &nonce, &nonce_size) == MOBILE_IMAGE_MOUNTER_E_SUCCESS) free(nonce);
		mobile_image_mounter_query_personalization_identifiers(c, NULL, &p); FREE_PLIST(p);
		mobile_image_mounter_hangup(c);
		mobile_image_mounter_free(c);
		break;
	}
	case 6: {
		companion_proxy_client_t c = NULL;
		if (companion_proxy_client_new(dev, &desc, &c) != COMPANION_PROXY_E_SUCCESS) break;
		companion_proxy_get_device_registry(c, &p); FREE_PLIST(p);
		companion_proxy_get_value_from_registry(c, "00008006-0000000000000000", "ProductVersion", &p); FREE_PLIST(p);
		companion_proxy_receive(c, &p); FREE_PLIST(p);
		companion_proxy_client_free(c);
		break;
	}
	case 7: {
		screenshotr_client_t c = NULL;
		char *img = NULL;
		uint64_t imgsize = 0;
		if (screenshotr_client_new(dev, &desc, &c) != SCREENSHOTR_E_SUCCESS) break;
		if (screenshotr_take_screenshot(c, &img, &imgsize) == SCREENSHOTR_E_SUCCESS) free(img);
		screenshotr_client_free(c);
		break;
	}
	case 8: {
		reverse_proxy_client_t c = NULL;
		if (reverse_proxy_client_create_with_port(dev, &c, 1082) != REVERSE_PROXY_E_SUCCESS) break;
		/* Each successful receive consumes at least the 4-byte length, so this ends. */
		while (reverse_proxy_receive_plist(c, &p) == REVERSE_PROXY_E_SUCCESS) {
			reverse_proxy_get_type(c);
			FREE_PLIST(p);
		}
		FREE_PLIST(p);
		reverse_proxy_client_free(c);
		break;
	}
	case 9: {
		file_relay_client_t c = NULL;
		idevice_connection_t conn = NULL;
		const char *sources[] = { "AppleSupport", "Network", NULL };
		if (file_relay_client_new(dev, &desc, &c) != FILE_RELAY_E_SUCCESS) break;
		if (file_relay_request_sources(c, sources, &conn) == FILE_RELAY_E_SUCCESS && conn) {
			/* The relay stream (a cpio.gz) follows on the service's own connection; read it to
			 * the end like a client would. The connection belongs to the client, so it is
			 * closed by file_relay_client_free, not idevice_disconnect (that would free it twice). */
			char buf[4096];
			uint32_t got = 0;
			while (idevice_connection_receive(conn, buf, sizeof(buf), &got) == IDEVICE_E_SUCCESS && got > 0)
				got = 0;
		}
		file_relay_client_free(c);
		break;
	}
	case 10: {
		/* Same calls and arguments as tools/idevicebackup.c (client_new, request_backup,
		 * request_restore with a manifest dict, restore-file replies, restore_complete). */
		mobilebackup_client_t c = NULL;
		if (mobilebackup_client_new(dev, &desc, &c) != MOBILEBACKUP_E_SUCCESS) break;
		mobilebackup_request_backup(c, NULL, "/", "1.6");
		plist_t manifest = plist_new_dict();
		mobilebackup_request_restore(c, manifest, MB_RESTORE_NOTIFY_SPRINGBOARD, "1.6");
		plist_free(manifest);
		mobilebackup_receive_restore_file_received(c, &p); FREE_PLIST(p);
		mobilebackup_receive_restore_application_received(c, &p); FREE_PLIST(p);
		mobilebackup_send_restore_complete(c);
		mobilebackup_client_free(c);
		break;
	}
	}
	idevice_free(dev);
	return 0;
}
