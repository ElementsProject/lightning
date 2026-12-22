#include "config.h"
#include <assert.h>
#include <bitcoin/script.h>
#include <bitcoin/signature.h>
#include <bitcoin/taproot.h>
#include <bitcoin/varint.h>
#include <ccan/array_size/array_size.h>
#include <common/utils.h>

void simple_taproot_nums(struct pubkey *nums)
{
	static const u8 der[PUBKEY_CMPR_LEN] = {
		0x02,
		0xdc, 0xa0, 0x94, 0x75, 0x11, 0x09, 0xd0, 0xbd,
		0x05, 0x5d, 0x03, 0x56, 0x58, 0x74, 0xe8, 0x27,
		0x6d, 0xd5, 0x3e, 0x92, 0x6b, 0x44, 0xe3, 0xbd,
		0x1b, 0xb6, 0xbf, 0x4b, 0xc1, 0x30, 0xa2, 0x79,
	};

	if (!pubkey_from_der(der, sizeof(der), nums))
		abort();
}

static void xonly_ser(u8 ser[32], const struct pubkey *key)
{
	u8 der[PUBKEY_CMPR_LEN];

	pubkey_to_der(der, key);
	memcpy(ser, der + 1, 32);
}

void tapleaf_hash(struct sha256 *hash, const u8 *script)
{
	struct sha256_ctx sctx;
	u8 version = TAPSCRIPT_LEAF_VERSION;
	u8 varint[VARINT_MAX_LEN];
	size_t len = tal_bytelen(script);

	bip340_sighash_init(&sctx, "TapLeaf", "", "");
	sha256_update(&sctx, &version, 1);
	sha256_update(&sctx, varint, varint_put(varint, len));
	sha256_update(&sctx, script, len);
	sha256_done(&sctx, hash);
}

void tapbranch_hash(struct sha256 *hash,
		    const struct sha256 *a, const struct sha256 *b)
{
	struct sha256_ctx sctx;

	/* BIP 341 sorts the two nodes, so a proof need not say which
	 * side each of its hashes goes on. */
	if (memcmp(a, b, sizeof(*a)) > 0) {
		const struct sha256 *tmp = a;
		a = b;
		b = tmp;
	}

	bip340_sighash_init(&sctx, "TapBranch", "", "");
	sha256_update(&sctx, a, sizeof(*a));
	sha256_update(&sctx, b, sizeof(*b));
	sha256_done(&sctx, hash);
}

void taproot_output_key(struct pubkey *output_key,
			const struct pubkey *internal_key,
			const struct sha256 *root)
{
	secp256k1_xonly_pubkey xonly;
	u8 ser[32];
	struct sha256_ctx sctx;
	struct sha256 tweak;

	xonly_ser(ser, internal_key);
	bip340_sighash_init(&sctx, "TapTweak", "", "");
	sha256_update(&sctx, ser, sizeof(ser));
	if (root)
		sha256_update(&sctx, root, sizeof(*root));
	sha256_done(&sctx, &tweak);

	if (!secp256k1_xonly_pubkey_from_pubkey(secp256k1_ctx, &xonly, NULL,
						&internal_key->pubkey))
		abort();

	/* This fails if the hash is not a valid scalar, or tweaks the
	 * key to infinity: nobody can make a hash do either. */
	if (!secp256k1_xonly_pubkey_tweak_add(secp256k1_ctx,
					      &output_key->pubkey,
					      &xonly, tweak.u.u8))
		abort();
}

struct taproot_output *taproot_output_new(const tal_t *ctx,
					  const struct pubkey *internal_key,
					  const u8 *script0 TAKES,
					  const u8 *script1 TAKES)
{
	struct taproot_output *out = tal(ctx, struct taproot_output);

	out->internal_key = *internal_key;
	out->scripts[0] = tal_dup_talarr(out, u8, script0);
	tapleaf_hash(&out->leaf_hashes[0], out->scripts[0]);

	if (script1) {
		out->scripts[1] = tal_dup_talarr(out, u8, script1);
		tapleaf_hash(&out->leaf_hashes[1], out->scripts[1]);
		tapbranch_hash(&out->root,
			       &out->leaf_hashes[0], &out->leaf_hashes[1]);
	} else {
		out->scripts[1] = NULL;
		out->root = out->leaf_hashes[0];
	}

	taproot_output_key(&out->output_key, &out->internal_key, &out->root);
	return out;
}

u8 *taproot_output_scriptpubkey(const tal_t *ctx,
				const struct taproot_output *out)
{
	return scriptpubkey_raw_p2tr(ctx, &out->output_key);
}

u8 *taproot_control_block(const tal_t *ctx,
			  const struct taproot_output *out,
			  size_t leaf)
{
	u8 der[PUBKEY_CMPR_LEN], xonly[32], *cb;

	assert(leaf < ARRAY_SIZE(out->scripts));
	assert(out->scripts[leaf]);

	/* Compressed keys start with 02 if y is even, 03 if it is odd. */
	pubkey_to_der(der, &out->output_key);
	cb = tal_arr(ctx, u8, 1);
	cb[0] = TAPSCRIPT_LEAF_VERSION | (der[0] & 1);

	xonly_ser(xonly, &out->internal_key);
	tal_arr_appendn(&cb, xonly, sizeof(xonly));

	/* The inclusion proof: here, at most the leaf not taken. */
	if (out->scripts[!leaf])
		tal_arr_appendn(&cb, out->leaf_hashes[!leaf].u.u8,
				sizeof(out->leaf_hashes[!leaf].u.u8));
	return cb;
}

struct taproot_output *taproot_to_local(const tal_t *ctx,
					u16 to_self_delay,
					const struct pubkey *revocation_pubkey,
					const struct pubkey *local_delayedkey)
{
	struct pubkey nums;

	/* Simple Taproot Channels (bolt-simple-taproot.md):
	 *   * `to_delay_script_root = tapscript_root([to_delay_script, revoke_script])`
	 */
	simple_taproot_nums(&nums);
	return taproot_output_new(ctx, &nums,
				  take(bitcoin_tapscript_to_local_delay(NULL,
						to_self_delay,
						local_delayedkey)),
				  take(bitcoin_tapscript_to_local_revoke(NULL,
						local_delayedkey,
						revocation_pubkey)));
}

struct taproot_output *taproot_to_remote(const tal_t *ctx,
					 const struct pubkey *remote_key)
{
	struct pubkey nums;

	/* Simple Taproot Channels (bolt-simple-taproot.md):
	 *   * `to_remote_script_root = tapscript_root([to_remote_script])`
	 */
	simple_taproot_nums(&nums);
	return taproot_output_new(ctx, &nums,
				  take(bitcoin_tapscript_to_remote(NULL,
								   remote_key)),
				  NULL);
}

struct taproot_output *taproot_anchor(const tal_t *ctx,
				      const struct pubkey *key)
{
	/* Simple Taproot Channels (bolt-simple-taproot.md):
	 *   * `anchor_internal_key = remotepubkey/local_delayedpubkey`
	 *   * `anchor_script_root = tapscript_root([anchor_script])`
	 */
	return taproot_output_new(ctx, key,
				  take(bitcoin_tapscript_anchor(NULL)), NULL);
}

struct taproot_output *taproot_htlc_offer(const tal_t *ctx,
					  const struct pubkey *localhtlckey,
					  const struct pubkey *remotehtlckey,
					  const struct ripemd160 *payment_ripemd,
					  const struct pubkey *revocationkey)
{
	/* Simple Taproot Channels (bolt-simple-taproot.md):
	 *   * `htlc_script_root = tapscript_root([htlc_timeout, htlc_success])`
	 */
	return taproot_output_new(ctx, revocationkey,
				  take(bitcoin_tapscript_htlc_offer_timeout(NULL,
						localhtlckey,
						remotehtlckey)),
				  take(bitcoin_tapscript_htlc_offer_success(NULL,
						remotehtlckey,
						payment_ripemd)));
}

struct taproot_output *taproot_htlc_receive(const tal_t *ctx,
					    const struct abs_locktime *htlc_abstimeout,
					    const struct pubkey *localhtlckey,
					    const struct pubkey *remotehtlckey,
					    const struct ripemd160 *payment_ripemd,
					    const struct pubkey *revocationkey)
{
	/* Simple Taproot Channels (bolt-simple-taproot.md):
	 *   * `htlc_script_root = tapscript_root([htlc_timeout, htlc_success])`
	 */
	return taproot_output_new(ctx, revocationkey,
				  take(bitcoin_tapscript_htlc_receive_timeout(NULL,
						htlc_abstimeout,
						remotehtlckey)),
				  take(bitcoin_tapscript_htlc_receive_success(NULL,
						localhtlckey,
						remotehtlckey,
						payment_ripemd)));
}

struct taproot_output *taproot_htlc_tx(const tal_t *ctx,
				       u16 to_self_delay,
				       const struct pubkey *revocation_pubkey,
				       const struct pubkey *local_delayedkey)
{
	/* Simple Taproot Channels (bolt-simple-taproot.md):
	 *   * `htlc_script_root = tapscript_root([to_delay_script])`
	 */
	return taproot_output_new(ctx, revocation_pubkey,
				  take(bitcoin_tapscript_to_local_delay(NULL,
						to_self_delay,
						local_delayedkey)),
				  NULL);
}
