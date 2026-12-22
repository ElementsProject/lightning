/* Taproot (BIP 341) outputs for simple taproot channels. */
#ifndef LIGHTNING_BITCOIN_TAPROOT_H
#define LIGHTNING_BITCOIN_TAPROOT_H
#include "config.h"
#include <bitcoin/pubkey.h>
#include <ccan/crypto/sha256/sha256.h>
#include <ccan/short_types/short_types.h>
#include <ccan/tal/tal.h>

struct abs_locktime;
struct ripemd160;

/* BIP 342: the only tapscript leaf version. */
#define TAPSCRIPT_LEAF_VERSION 0xc0

/* A taproot output which commits to one or two tapscript leaves: all a
 * simple taproot channel needs. */
struct taproot_output {
	/* Only its x coordinate is committed to. */
	struct pubkey internal_key;
	/* A control block needs to know whether y is odd, so keep it all. */
	struct pubkey output_key;
	/* The script root: the leaf hash, if there is only one leaf. */
	struct sha256 root;
	/* scripts[1] is NULL if there is only one leaf. */
	const u8 *scripts[2];
	struct sha256 leaf_hashes[2];
};

/* Simple Taproot Channels (bolt-simple-taproot.md):
 *   simple_taproot_nums = 02dca094751109d0bd055d03565874e8276dd53e926b44e3bd1bb6bf4bc130a279
 *
 * Nobody knows its private key: as internal key, it forces a script
 * path spend. */
void simple_taproot_nums(struct pubkey *nums);

/* tagged_hash("TapLeaf", leaf_version || compact_size_of(script) || script) */
void tapleaf_hash(struct sha256 *hash, const u8 *script);

/* tagged_hash("TapBranch", sort(a, b)) */
void tapbranch_hash(struct sha256 *hash,
		    const struct sha256 *a, const struct sha256 *b);

/* internal_key + tagged_hash("TapTweak", x_only(internal_key) || root)*G.
 * A NULL @root commits to no script path at all (BIP 86). */
void taproot_output_key(struct pubkey *output_key,
			const struct pubkey *internal_key,
			const struct sha256 *root);

/* An output with @script0 and (unless NULL) @script1 as leaves. */
struct taproot_output *taproot_output_new(const tal_t *ctx,
					  const struct pubkey *internal_key,
					  const u8 *script0 TAKES,
					  const u8 *script1 TAKES);

/* OP_1 <x_only(output_key)> */
u8 *taproot_output_scriptpubkey(const tal_t *ctx,
				const struct taproot_output *out);

/* (output_key_y_parity | leaf_version) || x_only(internal_key), then
 * the hash of the other leaf if there is one.  This follows the leaf
 * script in the witness when spending via scripts[@leaf]. */
u8 *taproot_control_block(const tal_t *ctx,
			  const struct taproot_output *out,
			  size_t leaf);

/* Which leaf is which, for the outputs below. */
enum taproot_to_local_leaf {
	TAPROOT_TO_LOCAL_DELAY,
	TAPROOT_TO_LOCAL_REVOKE,
};

enum taproot_htlc_leaf {
	TAPROOT_HTLC_TIMEOUT,
	TAPROOT_HTLC_SUCCESS,
};

/* to_local: delay or revocation leaf, simple_taproot_nums internal key. */
struct taproot_output *taproot_to_local(const tal_t *ctx,
					u16 to_self_delay,
					const struct pubkey *revocation_pubkey,
					const struct pubkey *local_delayedkey);

/* to_remote: one leaf, simple_taproot_nums internal key. */
struct taproot_output *taproot_to_remote(const tal_t *ctx,
					 const struct pubkey *remote_key);

/* Anchor: @key is local_delayedpubkey or remotepubkey, which can spend
 * by key path.  The one leaf lets anyone spend after 16 blocks. */
struct taproot_output *taproot_anchor(const tal_t *ctx,
				      const struct pubkey *key);

/* Offered HTLC: timeout and success leaves.  The revocation key is the
 * internal key, so a penalty is a key path spend. */
struct taproot_output *taproot_htlc_offer(const tal_t *ctx,
					  const struct pubkey *localhtlckey,
					  const struct pubkey *remotehtlckey,
					  const struct ripemd160 *payment_ripemd,
					  const struct pubkey *revocationkey);

/* Accepted HTLC: as above. */
struct taproot_output *taproot_htlc_receive(const tal_t *ctx,
					    const struct abs_locktime *htlc_abstimeout,
					    const struct pubkey *localhtlckey,
					    const struct pubkey *remotehtlckey,
					    const struct ripemd160 *payment_ripemd,
					    const struct pubkey *revocationkey);

/* HTLC-success/HTLC-timeout output: the to_local delay leaf alone, with
 * the revocation key as internal key. */
struct taproot_output *taproot_htlc_tx(const tal_t *ctx,
				       u16 to_self_delay,
				       const struct pubkey *revocation_pubkey,
				       const struct pubkey *local_delayedkey);

#endif /* LIGHTNING_BITCOIN_TAPROOT_H */
