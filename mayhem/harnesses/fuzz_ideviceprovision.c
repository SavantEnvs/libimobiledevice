/* `ideviceprovision dump FILE` and `ideviceprovision -x dump FILE` (tools/ideviceprovision.c):
 * reads a provisioning profile (PKCS#7 DER), walks it with the tool's own ASN.1 code
 * (profile_get_embedded_plist), parses the embedded plist and prints it. The tool's main()
 * is compiled in unchanged under another name and called with the fuzz input as FILE.
 * OP_DUMP returns before any device access. */
#define main ideviceprovision_main
#include "../../tools/ideviceprovision.c"
#undef main

#include <stdint.h>
#include <unistd.h>

static char input_path[4096];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc; (void)argv;
	/* The dump output is the tool's normal stdout; discard it. */
	if (!freopen("/dev/null", "w", stdout)) abort();
	/* Scratch file under $TMPDIR (default /tmp), unique per process; removed after each input. */
	const char *tmp = getenv("TMPDIR");
	if (!tmp || !*tmp) tmp = "/tmp";
	snprintf(input_path, sizeof(input_path), "%s/ideviceprovision-fuzz-%d.mobileprovision", tmp, (int)getpid());
	return 0;
}

static void run(int xml)
{
	char *args[5];
	int n = 0;
	args[n++] = (char *)"ideviceprovision";
	if (xml) args[n++] = (char *)"-x";
	args[n++] = (char *)"dump";
	args[n++] = input_path;
	args[n] = NULL;
	optind = 0; /* glibc: re-initialize getopt for each call */
	ideviceprovision_main(n, args);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	FILE *f;
	if (!input_path[0]) LLVMFuzzerInitialize(NULL, NULL);
	f = fopen(input_path, "wb");
	if (!f) abort();
	if (size && fwrite(data, 1, size, f) != size) abort();
	fclose(f);
	run(0);
	run(1);
	unlink(input_path);
	return 0;
}
