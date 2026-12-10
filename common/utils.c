#include "config.h"
#include <assert.h>
#include <bitcoin/chainparams.h>
#include <ccan/err/err.h>
#include <ccan/list/list.h>
#include <ccan/mem/mem.h>
#include <ccan/str/hex/hex.h>
#include <ccan/tal/path/path.h>
#include <ccan/tal/str/str.h>
#include <ccan/utf8/utf8.h>
#include <common/unicode_category.h>
#include <common/utils.h>
#include <errno.h>
#include <locale.h>
#include <sodium.h>
#include <stdint.h>
#include <string.h>

const tal_t *wally_tal_ctx = NULL;
secp256k1_context *secp256k1_ctx;
const tal_t *tmpctx;

const struct chainparams *chainparams;

bool is_elements(const struct chainparams *chainparams)
{
	return chainparams->is_elements;
}

void tal_wally_start(void)
{
	if (wally_tal_ctx) {
		/* This makes valgrind show us backtraces! */
		*(u8 *)wally_tal_ctx = '\0';
		abort();
	}

	wally_tal_ctx = tal_arr(NULL, char, 0);
}

void tal_wally_discard(void)
{
	assert(wally_tal_ctx);
	assert(tal_first(wally_tal_ctx) == NULL);
	wally_tal_ctx = tal_free(wally_tal_ctx);
}

void tal_wally_end(const tal_t *parent)
{
	tal_t *p;
	if (!wally_tal_ctx) {
		/* This makes valgrind show us backtraces! */
		*(u8 *)wally_tal_ctx = '\0';
		abort();
	}
	while ((p = tal_first(wally_tal_ctx)) != NULL) {
		/* Refuse to make a loop!
		 * Did you mean to use tal_wally_end_onto? */
		assert(p != parent);
		/* Don't steal backtrace from wally_tal_ctx! */
		if (tal_name(p) && streq(tal_name(p), "backtrace")) {
			tal_free(p);
			continue;
		}
		tal_steal(parent, p);
	}
	assert(tal_check(wally_tal_ctx, "tal_wally_end ctx check"));
	wally_tal_ctx = tal_free(wally_tal_ctx);
}

void tal_wally_end_onto_(const tal_t *parent,
			 tal_t *from_wally,
			 const char *from_wally_name)
{
	if (from_wally)
		tal_set_name_(from_wally, from_wally_name, 1);
	tal_wally_end(tal_steal(parent, from_wally));
}

char *tal_hexstr(const tal_t *ctx, const void *data, size_t len)
{
	char *str = tal_arr(ctx, char, hex_str_size(len));
	hex_encode(data, len, str, hex_str_size(len));
	return str;
}

char *tal_hex(const tal_t *ctx, const tal_t *data)
{
	return tal_hexstr(ctx, data, tal_bytelen(data));
}

u8 *tal_hexdata(const tal_t *ctx, const void *str, size_t len)
{
	u8 *data = tal_arr(ctx, u8, hex_data_size(len));
	if (!hex_decode(str, len, data, hex_data_size(len)))
		return NULL;
	return data;
}

static void destroy_munlock(const tal_t *ptr)
{
	sodium_munlock((void *)ptr, tal_bytelen(ptr));
}

void mlock_tal_memory(const tal_t *ptr)
{
	if (sodium_mlock((void *)ptr, tal_bytelen(ptr)) != 0) {
		warnx("FATAL: could not lock %zu bytes of sensitive memory"
		      " into RAM: %s\n"
		      "Memory locking is required to keep secrets out of"
		      " swap.\n"
		      "If you are running in a container or jail, the"
		      " privilege must be granted:\n"
		      "  FreeBSD jail: set allow.mlock=1 for the jail\n"
		      "  Linux: raise RLIMIT_MEMLOCK (ulimit -l), or grant"
		      " the CAP_IPC_LOCK capability\n"
		      "  Docker/Podman: --ulimit memlock=-1:-1 or"
		      " --cap-add=IPC_LOCK",
		      tal_bytelen(ptr), strerror(errno));
		abort();
	}
	tal_add_destructor(ptr, destroy_munlock);
}

bool tal_arr_eq_(const void *a, const void *b, size_t unused)
{
	return memeq(a, tal_bytelen(a), b, tal_bytelen(b));
}

/* Use the POSIX C locale. */
void setup_locale(void)
{
	setlocale(LC_ALL, "C");
	putenv("LC_ALL=C"); /* For exec{l,lp,v,vp}(...) */
}

/* Initial creation of tmpctx. */
void setup_tmpctx(void)
{
	/* Don't call me twice! */
	assert(!tmpctx);
	tmpctx = tal_arr_label(NULL, char, 0, "tmpctx");
}

/* Free any children of tmpctx. */
void clean_tmpctx(void)
{
	const tal_t *p;

	/* Don't actually free tmpctx: we hand pointers to it around. */
	while ((p = tal_first(tmpctx)) != NULL)
		tal_free(p);
}

void tal_arr_remove_(void *p, size_t elemsize, size_t n)
{
    /* p is a pointer-to-pointer for tal_resize. */
    char *objp = *(char **)p;
    size_t len = tal_bytelen(objp);
    assert(len % elemsize == 0);
    assert((n + 1) * elemsize <= len);
    memmove(objp + elemsize * n, objp + elemsize * (n+1),
	    len - (elemsize * (n+1)));
    tal_resize((char **)p, len - elemsize);
}

void tal_arr_remove_range_(void *p, size_t position, size_t chunk_size)
{
	/* p is a pointer-to-pointer for tal_resize. */
	char *objp = *(char **)p;
	size_t len = tal_bytelen(objp);
	assert(chunk_size + position <= len);
	memmove(objp + position, objp + position + chunk_size,
		len - (chunk_size + position));
	tal_resize((char **)p, len - chunk_size);
}

static void tal_arr_append_bytes(void *p, const void *append, size_t bytes)
{
	void **pptr = p;
	size_t oldsize = tal_bytelen(*pptr);
	tal_resize(pptr, oldsize + bytes);
	/* Blah blah blah memcpy NULL blah blah */
	if (append || bytes)
		memcpy(*pptr + oldsize, memcheck(append, bytes), bytes);
	if (taken(append))
		tal_free(append);
}

void tal_arr_append_(void *p, const void *append TAKES)
{
	tal_arr_append_bytes(p, append, tal_bytelen(append));
}

void tal_arr_appendn_(void *p, const void *append TAKES, size_t bytes)
{
	tal_arr_append_bytes(p, append, bytes);
}

static bool utf8_check_(const void *vbuf, size_t buflen, bool reject_banned)
{
	const u8 *buf = vbuf;
	struct utf8_state utf8_state = UTF8_STATE_INIT;
	bool need_more = false;

	for (size_t i = 0; i < buflen; i++) {
		if (!utf8_decode(&utf8_state, buf[i])) {
			need_more = true;
			continue;
		}
		need_more = false;
		if (errno != 0)
			return false;
		if (reject_banned && unicode_is_banned_codepoint(utf8_state.c))
			return false;
	}
	return !need_more;
}

/* Check for valid UTF-8 */
bool utf8_check(const void *vbuf, size_t buflen)
{
	return utf8_check_(vbuf, buflen, false);
}

bool utf8_check_text(const void *vbuf, size_t buflen)
{
	return utf8_check_(vbuf, buflen, true);
}

static char *utf8_str_(const tal_t *ctx, const u8 *buf TAKES, size_t buflen,
			bool reject_banned)
{
	char *ret;

	if (!utf8_check_(buf, buflen, reject_banned)) {
		tal_free_if_taken(buf);
		return NULL;
	}

	/* Add one for nul term */
	ret = tal_dup_arr(ctx, char, (const char *)buf, buflen, 1);
	ret[buflen] = '\0';
	return ret;
}

char *utf8_str(const tal_t *ctx, const u8 *buf TAKES, size_t buflen)
{
	return utf8_str_(ctx, buf, buflen, false);
}

char *utf8_str_text(const tal_t *ctx, const u8 *buf TAKES, size_t buflen)
{
	return utf8_str_(ctx, buf, buflen, true);
}

static char *utf8_sanitize_(const tal_t *ctx, const u8 *buf TAKES,
			    size_t buflen, bool replace_banned)
{
	struct utf8_state utf8_state = UTF8_STATE_INIT;
	char *ret = tal_arr(ctx, char, 0);
	/* Start of the sequence we're currently decoding */
	size_t seq_start = 0;
	static const char replacement[] = "\xef\xbf\xbd"; /* U+FFFD */

	for (size_t i = 0; i < buflen; i++) {
		if (!utf8_decode(&utf8_state, buf[i]))
			continue;

		if (errno == 0
		    && (!replace_banned
			|| !unicode_is_banned_codepoint(utf8_state.c)))
			tal_arr_appendn_(&ret, buf + seq_start,
					 i + 1 - seq_start);
		else
			tal_arr_appendn_(&ret, replacement,
					 sizeof(replacement) - 1);
		seq_start = i + 1;
	}

	/* Sequence cut off by the end of buf: one replacement character. */
	if (utf8_state.used_len < utf8_state.total_len)
		tal_arr_appendn_(&ret, replacement, sizeof(replacement) - 1);

	tal_free_if_taken(buf);

	/* Add nul terminator */
	tal_resize(&ret, tal_bytelen(ret) + 1);
	ret[tal_bytelen(ret) - 1] = '\0';
	return ret;
}

char *utf8_sanitize_text(const tal_t *ctx, const u8 *buf TAKES, size_t buflen)
{
	return utf8_sanitize_(ctx, buf, buflen, true);
}

char *utf8_replace_invalid(const tal_t *ctx, const u8 *buf TAKES,
			   size_t buflen)
{
	return utf8_sanitize_(ctx, buf, buflen, false);
}

size_t utf8_complete_len(const void *vbuf, size_t buflen)
{
	const u8 *buf = vbuf;
	struct utf8_state utf8_state = UTF8_STATE_INIT;
	size_t seq_start = 0;

	for (size_t i = 0; i < buflen; i++) {
		if (!utf8_decode(&utf8_state, buf[i]))
			continue;
		/* Invalid sequence anywhere: no "incomplete at end" excuse. */
		if (errno != 0)
			return SIZE_MAX;
		seq_start = i + 1;
	}

	/* Don't count a sequence cut off by the end of buf. */
	if (utf8_state.used_len < utf8_state.total_len)
		return seq_start;
	return buflen;
}

bool utf8_check_alias(const void *valias, size_t len)
{
	const u8 *alias = valias;
	/* NUL-padded?  Check the part before the padding. */
	size_t n = strnlen((const char *)alias, len);

	/* Some implementations fill all bytes, cutting the last character
	 * short: ignore that cut-off tail. */
	if (n == len) {
		n = utf8_complete_len(alias, len);
		if (n == SIZE_MAX)
			return false;
	}

	/* utf8_check_text() allows these, for multi-line text */
	for (size_t i = 0; i < n; i++) {
		if (alias[i] == '\t' || alias[i] == '\n' || alias[i] == '\r')
			return false;
	}
	return utf8_check_text(alias, n);
}

char *tal_strdup_or_null(const tal_t *ctx, const char *str)
{
	if (!str) {
		/* You might have taken NULL; that's legal!  Release now. */
		taken(str);
		return NULL;
	}
	return tal_strdup(ctx, str);
}

int tmpdir_mkstemp(const tal_t *ctx, const char *template TAKES, char **created)
{
	char *tmpdir = getenv("TMPDIR");
	char *path = path_join(ctx, tmpdir ?: "/tmp", template);
	int fd = mkstemp(path);

	if (fd >= 0)
		*created = path;
	else
		tal_free(path);

	return fd;
}

char *str_lowering(const void *ctx, const char *string TAKES)
{
	char *ret;

	ret = tal_strdup(ctx, string);
	for (char *p = ret; *p; p++) *p = tolower(*p);
	return ret;
}

char *str_uppering(const void *ctx, const char *string TAKES)
{
	char *ret;

	ret = tal_strdup(ctx, string);
	for (char *p = ret; *p; p++) *p = toupper(*p);
	return ret;
}

/* Realloc helper for tal membufs */
void *membuf_tal_resize(struct membuf *mb, void *rawelems, size_t newsize)
{
	char *p = rawelems;

	tal_resize(&p, newsize);
	return p;
}

bool str_to_u64(const char *buf, size_t buflen, u64 *num)
{
	u64 val = 0;

	if (buflen == 0)
		return false;

	for (size_t i = 0; i < buflen; i++) {
		u64 digit;
		if (buf[i] < '0' || buf[i] > '9')
			return false;
		digit = buf[i] - '0';
		if (val > (UINT64_MAX - digit) / 10)
			return false;
		val = val * 10 + digit;
	}
	*num = val;
	return true;
}
