/* See fake_usbmuxd.h. State is reset per input by fake_usbmuxd_set_input(). */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <usbmuxd.h>
#include "fake_usbmuxd.h"

static const uint8_t *g_data;
static size_t g_size, g_pos;

static const uint8_t *g_list;
static size_t g_list_count;

void fake_usbmuxd_set_device_list(const uint8_t *data, size_t size)
{
	g_list = data;
	g_list_count = size / FAKE_DEV_RECORD;
}

static void decode_device(size_t i, usbmuxd_device_info_t *dev)
{
	const uint8_t *r = g_list + i * FAKE_DEV_RECORD;
	memset(dev, 0, sizeof(*dev));
	dev->handle = (uint32_t)r[0] | (uint32_t)r[1] << 8 | (uint32_t)r[2] << 16 | (uint32_t)r[3] << 24;
	dev->product_id = 0x12a8;
	dev->conn_type = (r[4] & 1) ? CONNECTION_TYPE_NETWORK : CONNECTION_TYPE_USB;
	/* libusbmuxd always NUL-terminates the UDID it copies into udid[44]. */
	memcpy(dev->udid, r + 5, sizeof(dev->udid) - 1);
	memcpy(dev->conn_data, r + 5 + 44, sizeof(dev->conn_data));
}

void fake_usbmuxd_set_input(const uint8_t *data, size_t size)
{
	g_list = NULL;
	g_list_count = 0;
	g_data = data;
	g_size = size;
	g_pos = 0;
}

static void fill_device(usbmuxd_device_info_t *dev)
{
	memset(dev, 0, sizeof(*dev));
	dev->handle = 1;
	dev->product_id = 0x12a8;
	strncpy(dev->udid, FAKE_UDID, sizeof(dev->udid) - 1);
	dev->conn_type = CONNECTION_TYPE_USB;
}

int usbmuxd_events_subscribe(usbmuxd_subscription_context_t *context, usbmuxd_event_cb_t callback, void *user_data)
{
	(void)context; (void)callback; (void)user_data;
	return -ENOTSUP;
}
int usbmuxd_events_unsubscribe(usbmuxd_subscription_context_t context) { (void)context; return 0; }
int usbmuxd_subscribe(usbmuxd_event_cb_t callback, void *user_data) { (void)callback; (void)user_data; return -ENOTSUP; }
int usbmuxd_unsubscribe(void) { return 0; }

int usbmuxd_get_device_list(usbmuxd_device_info_t **device_list)
{
	size_t i, n = g_list ? g_list_count : 1;
	usbmuxd_device_info_t *l = calloc(n + 1, sizeof(*l));
	if (!l) return -ENOMEM;
	if (!g_list)
		fill_device(&l[0]);
	for (i = 0; g_list && i < n; i++)
		decode_device(i, &l[i]);
	*device_list = l;
	return (int)n;
}
int usbmuxd_device_list_free(usbmuxd_device_info_t **device_list)
{
	if (device_list) { free(*device_list); *device_list = NULL; }
	return 0;
}
int usbmuxd_get_device_by_udid(const char *udid, usbmuxd_device_info_t *device)
{
	(void)udid;
	fill_device(device);
	return 1;
}
int usbmuxd_get_device(const char *udid, usbmuxd_device_info_t *device, enum usbmux_lookup_options options)
{
	size_t i;
	if (!g_list)
		return usbmuxd_get_device_by_udid(udid, device);
	if (!options)
		options = DEVICE_LOOKUP_USBMUX;
	for (i = 0; i < g_list_count; i++) {
		decode_device(i, device);
		if (udid && strcmp(udid, device->udid) != 0)
			continue;
		if ((device->conn_type == CONNECTION_TYPE_USB && (options & DEVICE_LOOKUP_USBMUX)) ||
		    (device->conn_type == CONNECTION_TYPE_NETWORK && (options & DEVICE_LOOKUP_NETWORK)))
			return 1;
	}
	return 0;
}
int usbmuxd_connect(const uint32_t handle, const unsigned short tcp_port)
{
	(void)handle; (void)tcp_port;
	return 3; /* dummy descriptor, never used as a real fd */
}
int usbmuxd_disconnect(int sfd) { (void)sfd; return 0; }
int usbmuxd_send(int sfd, const char *data, uint32_t len, uint32_t *sent_bytes)
{
	(void)sfd; (void)data;
	*sent_bytes = len;
	return 0;
}
int usbmuxd_recv_timeout(int sfd, char *data, uint32_t len, uint32_t *recv_bytes, unsigned int timeout)
{
	(void)sfd; (void)timeout;
	*recv_bytes = 0;
	if (g_pos >= g_size)
		return -ECONNRESET; /* peer closed: ends every receive loop */
	size_t n = g_size - g_pos;
	if (n > len) n = len;
	memcpy(data, g_data + g_pos, n);
	g_pos += n;
	*recv_bytes = (uint32_t)n;
	return 0;
}
int usbmuxd_recv(int sfd, char *data, uint32_t len, uint32_t *recv_bytes)
{
	return usbmuxd_recv_timeout(sfd, data, len, recv_bytes, 0);
}
int usbmuxd_read_buid(char **buid) { (void)buid; return -ENOENT; }
int usbmuxd_read_pair_record(const char *record_id, char **record_data, uint32_t *record_size)
{
	(void)record_id; (void)record_data; (void)record_size;
	return -ENOENT;
}
int usbmuxd_save_pair_record(const char *record_id, const char *record_data, uint32_t record_size)
{
	(void)record_id; (void)record_data; (void)record_size;
	return -EPERM;
}
int usbmuxd_save_pair_record_with_device_id(const char *record_id, uint32_t device_id, const char *record_data, uint32_t record_size)
{
	(void)device_id;
	return usbmuxd_save_pair_record(record_id, record_data, record_size);
}
int usbmuxd_delete_pair_record(const char *record_id) { (void)record_id; return -ENOENT; }
void libusbmuxd_set_use_inotify(int set) { (void)set; }
void libusbmuxd_set_debug_level(int level) { (void)level; }
const char *libusbmuxd_version(void) { return "fake"; }
