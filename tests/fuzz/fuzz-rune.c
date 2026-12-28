#include "config.h"
#include <assert.h>
#include <ccan/rune/rune.h>
#include <common/setup.h>
#include <common/utils.h>
#include <tests/fuzz/libfuzz.h>

/* rune_from_base64n() is called directly on fully attacker-controlled bytes
 * in plugins/commando.c (handle_custommsg -> try_command), on a "rune"
 * field received as a custom message from any connected Lightning peer.
 * It had no fuzzing coverage. */

void init(int *argc, char ***argv)
{
	if (!tmpctx)
		common_setup("fuzzer");
}

void run(const uint8_t *data, size_t size)
{
	struct rune *rune = rune_from_base64n(tmpctx, (const char *)data, size);

	if (rune) {
		/* Round-trip: a rune we just decoded must re-encode and
		 * re-decode to an equivalent rune, every time. */
		char *b64 = rune_to_base64(tmpctx, rune);
		struct rune *rune2 = rune_from_base64(tmpctx, b64);
		assert(rune2);
		assert(rune_eq(rune, rune2));
	}

	clean_tmpctx();
}
