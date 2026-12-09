#include "config.h"
#include <assert.h>
#include <ccan/array_size/array_size.h>
#include <common/amount.h>
#include <common/pseudorand.h>
#include <common/setup.h>
#include <common/utils.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wire/wire.h>


bool amount_asset_is_main(struct amount_asset *asset UNNEEDED)
{ fprintf(stderr, "amount_asset_is_main called!\n"); abort(); }

struct amount_sat amount_asset_to_sat(struct amount_asset *asset UNNEEDED)
{ fprintf(stderr, "amount_asset_to_sat called!\n"); abort(); }

bool amount_feerate(u32 *feerate UNNEEDED, struct amount_sat fee UNNEEDED, size_t weight UNNEEDED)
{ fprintf(stderr, "amount_feerate called!\n"); abort(); }

struct amount_sat amount_sat(u64 satoshis UNNEEDED)
{ fprintf(stderr, "amount_sat called!\n"); abort(); }

bool amount_sat_add(struct amount_sat *val UNNEEDED,
				       struct amount_sat a UNNEEDED,
				       struct amount_sat b UNNEEDED)
{ fprintf(stderr, "amount_sat_add called!\n"); abort(); }

bool amount_sat_eq(struct amount_sat a UNNEEDED, struct amount_sat b UNNEEDED)
{ fprintf(stderr, "amount_sat_eq called!\n"); abort(); }

bool amount_sat_greater_eq(struct amount_sat a UNNEEDED, struct amount_sat b UNNEEDED)
{ fprintf(stderr, "amount_sat_greater_eq called!\n"); abort(); }

bool amount_sat_sub(struct amount_sat *val UNNEEDED,
				       struct amount_sat a UNNEEDED,
				       struct amount_sat b UNNEEDED)
{ fprintf(stderr, "amount_sat_sub called!\n"); abort(); }

struct amount_asset amount_sat_to_asset(struct amount_sat *sat UNNEEDED, const u8 *asset UNNEEDED)
{ fprintf(stderr, "amount_sat_to_asset called!\n"); abort(); }

struct amount_sat amount_tx_fee(u32 fee_per_kw UNNEEDED, size_t weight UNNEEDED)
{ fprintf(stderr, "amount_tx_fee called!\n"); abort(); }

const u8 *fromwire(const u8 **cursor UNNEEDED, size_t *max UNNEEDED, void *copy UNNEEDED, size_t n UNNEEDED)
{ fprintf(stderr, "fromwire called!\n"); abort(); }

bool fromwire_bool(const u8 **cursor UNNEEDED, size_t *max UNNEEDED)
{ fprintf(stderr, "fromwire_bool called!\n"); abort(); }

void *fromwire_fail(const u8 **cursor UNNEEDED, size_t *max UNNEEDED)
{ fprintf(stderr, "fromwire_fail called!\n"); abort(); }

void fromwire_secp256k1_ecdsa_signature(const u8 **cursor UNNEEDED, size_t *max UNNEEDED,
					secp256k1_ecdsa_signature *signature UNNEEDED)
{ fprintf(stderr, "fromwire_secp256k1_ecdsa_signature called!\n"); abort(); }

void fromwire_sha256(const u8 **cursor UNNEEDED, size_t *max UNNEEDED, struct sha256 *sha256 UNNEEDED)
{ fprintf(stderr, "fromwire_sha256 called!\n"); abort(); }

u8 *fromwire_tal_arrn(const tal_t *ctx UNNEEDED,
		       const u8 **cursor UNNEEDED, size_t *max UNNEEDED, size_t num UNNEEDED)
{ fprintf(stderr, "fromwire_tal_arrn called!\n"); abort(); }

u32 fromwire_u32(const u8 **cursor UNNEEDED, size_t *max UNNEEDED)
{ fprintf(stderr, "fromwire_u32 called!\n"); abort(); }

u64 fromwire_u64(const u8 **cursor UNNEEDED, size_t *max UNNEEDED)
{ fprintf(stderr, "fromwire_u64 called!\n"); abort(); }

u8 fromwire_u8(const u8 **cursor UNNEEDED, size_t *max UNNEEDED)
{ fprintf(stderr, "fromwire_u8 called!\n"); abort(); }

void fromwire_u8_array(const u8 **cursor UNNEEDED, size_t *max UNNEEDED, u8 *arr UNNEEDED, size_t num UNNEEDED)
{ fprintf(stderr, "fromwire_u8_array called!\n"); abort(); }

const struct siphash_seed *siphash_seed(void)
{ fprintf(stderr, "siphash_seed called!\n"); abort(); }

void towire(u8 **pptr UNNEEDED, const void *data UNNEEDED, size_t len UNNEEDED)
{ fprintf(stderr, "towire called!\n"); abort(); }

void towire_bool(u8 **pptr UNNEEDED, bool v UNNEEDED)
{ fprintf(stderr, "towire_bool called!\n"); abort(); }

void towire_secp256k1_ecdsa_signature(u8 **pptr UNNEEDED,
			      const secp256k1_ecdsa_signature *signature UNNEEDED)
{ fprintf(stderr, "towire_secp256k1_ecdsa_signature called!\n"); abort(); }

void towire_sha256(u8 **pptr UNNEEDED, const struct sha256 *sha256 UNNEEDED)
{ fprintf(stderr, "towire_sha256 called!\n"); abort(); }

void towire_u32(u8 **pptr UNNEEDED, u32 v UNNEEDED)
{ fprintf(stderr, "towire_u32 called!\n"); abort(); }

void towire_u64(u8 **pptr UNNEEDED, u64 v UNNEEDED)
{ fprintf(stderr, "towire_u64 called!\n"); abort(); }

void towire_u8(u8 **pptr UNNEEDED, u8 v UNNEEDED)
{ fprintf(stderr, "towire_u8 called!\n"); abort(); }

void towire_u8_array(u8 **pptr UNNEEDED, const u8 *arr UNNEEDED, size_t num UNNEEDED)
{ fprintf(stderr, "towire_u8_array called!\n"); abort(); }

static void test_valid(void)
{
	assert(utf8_check("hello world", strlen("hello world")));
	assert(utf8_check_text("hello world", strlen("hello world")));

	{
		static const u8 nansensu[] = {
			0xe3, 0x83, 0x8a, 0xe3, 0x83, 0xb3, 0xe3, 0x82,
			0xbb, 0xe3, 0x83, 0xb3, 0xe3, 0x82, 0xb9
		};
		assert(utf8_check(nansensu, sizeof(nansensu)));
		assert(utf8_check_text(nansensu, sizeof(nansensu)));
	}

	assert(utf8_check("", 0));
	assert(utf8_check_text("", 0));

	/* TAB, LF and CR are Cc, but are allowed in text fields */
	assert(utf8_check_text("a\tb\r\nc\n", strlen("a\tb\r\nc\n")));
}

/* NUL, surrogates and overlong encodings are rejected by ccan/utf8
 * itself (utf8_decode()), regardless of category filtering - even
 * plain utf8_check() rejects those */
static void test_encoding_banned(void)
{
	static const u8 embedded_nul[] = { 'a', 0x00, 'b' };
	assert(!utf8_check(embedded_nul, sizeof(embedded_nul)));
	assert(!utf8_check_text(embedded_nul, sizeof(embedded_nul)));
}

/* Codepoints in Unicode categories Cc/Cf/Co/Cn are valid UTF-8
 * encoding (plain utf8_check() accepts them - it's used for general
 * JSON-RPC input, datastore, which shouldn't be restricted this
 * way), but utf8_check_text() must reject them for protocol text
 * fields */
static void test_text_banned(void)
{
	static const u8 esc[] = { 'a', 0x1b, 'b' };
	static const u8 del[] = { 'a', 0x7f, 'b' };
	static const u8 c1_control[] = { 'a', 0xc2, 0x85, 'b' };
	static const u8 rtl_override[] = { 'a', 0xe2, 0x80, 0xae, 'b' };
	static const u8 private_use[] = { 'a', 0xee, 0x80, 0x80, 'b' };
	static const u8 unassigned[] = { 'a', 0xcd, 0xb8, 'b' };
	static const u8 *cases[] = {
		esc, del, c1_control, rtl_override, private_use, unassigned
	};
	static const size_t lens[] = {
		sizeof(esc), sizeof(del), sizeof(c1_control),
		sizeof(rtl_override), sizeof(private_use), sizeof(unassigned)
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		/* Plain utf8_check() stays permissive - valid encoding */
		assert(utf8_check(cases[i], lens[i]));
		/* utf8_check_text() rejects the banned category */
		assert(!utf8_check_text(cases[i], lens[i]));
	}
}

#define FFFD "\xef\xbf\xbd"

static void test_sanitize(void)
{
	/* Valid text is untouched, including TAB/LF/CR. */
	assert(streq(utf8_sanitize_text(tmpctx, (const u8 *)"a\tb\n", 4),
		     "a\tb\n"));
	assert(streq(utf8_sanitize_text(tmpctx, (const u8 *)"\xf0\x9f\x92\x96", 4),
		     "\xf0\x9f\x92\x96"));
	/* Invalid sequences and banned codepoints become U+FFFD. */
	assert(streq(utf8_sanitize_text(tmpctx, (const u8 *)"a\xff" "b", 3),
		     "a" FFFD "b"));
	assert(streq(utf8_sanitize_text(tmpctx, (const u8 *)"a\x07", 2),
		     "a" FFFD));
	assert(streq(utf8_sanitize_text(tmpctx, (const u8 *)"x\xe2\x80\xae" "y", 5),
		     "x" FFFD "y"));
	/* Cut off at the end. */
	assert(streq(utf8_sanitize_text(tmpctx, (const u8 *)"a\xf0\x9f", 3),
		     "a" FFFD));

	/* utf8_replace_invalid() leaves valid UTF-8 alone, banned or not. */
	assert(streq(utf8_replace_invalid(tmpctx, (const u8 *)"a\x07\xe2\x80\xae", 5),
		     "a\x07\xe2\x80\xae"));
	assert(streq(utf8_replace_invalid(tmpctx, (const u8 *)"a\xff" "b\xc0\xaf", 5),
		     "a" FFFD "b" FFFD));

	/* Every 1- and 2-byte input sanitizes to valid text. */
	for (size_t i = 0; i < 256; i++) {
		for (size_t j = 0; j < 256; j++) {
			u8 buf[2] = { i, j };
			char *s = utf8_sanitize_text(tmpctx, buf, 2);
			assert(utf8_check_text(s, tal_bytelen(s) - 1));
			s = utf8_replace_invalid(tmpctx, buf, 2);
			assert(utf8_check(s, tal_bytelen(s) - 1));
		}
	}
}

static void test_complete_len(void)
{
	assert(utf8_complete_len("abc", 3) == 3);
	assert(utf8_complete_len("a\xc3\xa4", 3) == 3);
	assert(utf8_complete_len("a\xc3", 2) == 1);
	assert(utf8_complete_len("a\xf0\x9f\x92", 4) == 1);
	assert(utf8_complete_len("a\xff", 2) == SIZE_MAX);
	assert(utf8_complete_len("", 0) == 0);
}

static void test_check_alias(void)
{
	u8 alias[32];

	memset(alias, 0, sizeof(alias));
	memcpy(alias, "My node", 7);
	assert(utf8_check_alias(alias, sizeof(alias)));

	/* No TAB, LF or CR, unlike utf8_check_text(). */
	memcpy(alias, "My\nnode", 7);
	assert(!utf8_check_alias(alias, sizeof(alias)));
	memcpy(alias, "My\x07node", 7);
	assert(!utf8_check_alias(alias, sizeof(alias)));
	memcpy(alias, "My\xffnode", 7);
	assert(!utf8_check_alias(alias, sizeof(alias)));

	/* Full 32 bytes, last character cut off: fine. */
	alias[0] = 'a';
	for (size_t i = 1; i < 32; i += 2) {
		alias[i] = 0xc3;
		if (i + 1 < 32)
			alias[i + 1] = 0xa4;
	}
	assert(utf8_check_alias(alias, sizeof(alias)));
	/* But not if anything before it is invalid. */
	alias[2] = 0xff;
	assert(!utf8_check_alias(alias, sizeof(alias)));
}

int main(int argc, char *argv[])
{
	common_setup(argv[0]);

	test_valid();
	test_encoding_banned();
	test_text_banned();
	test_sanitize();
	test_complete_len();
	test_check_alias();

	common_shutdown();
}
