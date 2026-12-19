/* MuSig2 (BIP 327) for the funding output of simple taproot channels. */
#ifndef LIGHTNING_BITCOIN_MUSIG_H
#define LIGHTNING_BITCOIN_MUSIG_H
#include "config.h"
#include <bitcoin/pubkey.h>
#include <bitcoin/signature.h>
#include <secp256k1_musig.h>

struct privkey;
struct secret;
struct sha256;

/* A signer's public nonce: two points, 66 bytes on the wire. */
struct musig_pubnonce {
	secp256k1_musig_pubnonce pubnonce;
};

/* One signer's share of the signature: a scalar, 32 bytes on the wire. */
struct musig_partial_sig {
	secp256k1_musig_partial_sig sig;
};

/* Simple Taproot Channels (bolt-simple-taproot.md):
 *   * `funding_key = combined_funding_key + tagged_hash("TapTweak", x_only(combined_funding_key))*G`
 *   * `combined_funding_key = musig2.KeyAgg(musig2.KeySort(pubkey1, pubkey2))`
 *
 * @keyagg is what every later step needs.  @combined_key (the taproot
 * internal key) may be NULL.  @a and @b can be in either order.
 */
bool musig_funding_keyagg(secp256k1_musig_keyagg_cache *keyagg,
			  struct pubkey *funding_key,
			  struct pubkey *combined_key,
			  const struct pubkey *a,
			  const struct pubkey *b);

/* Make a nonce for one signature by @privkey: send @pubnonce to the
 * peer, and sign once with @secnonce, which must never be copied or saved.
 *
 * @session_rand MUST never repeat: using a nonce for two signatures
 * reveals @privkey.  It is zeroed here to make sure.  @msg is what will
 * be signed, if known already (or NULL).
 */
void musig_nonce_gen(secp256k1_musig_secnonce *secnonce,
		     struct musig_pubnonce *pubnonce,
		     struct secret *session_rand,
		     const struct privkey *privkey,
		     const struct pubkey *pubkey,
		     const struct sha256 *msg);

/**
 * musig_session_init - fix what is signed, and with which nonces.
 * @session: needed to sign, verify and combine.
 * @keyagg: from musig_funding_keyagg().
 * @nonce_a, @nonce_b: both signers' public nonces, in either order.
 * @msg: the sighash to sign.
 */
bool musig_session_init(secp256k1_musig_session *session,
			const secp256k1_musig_keyagg_cache *keyagg,
			const struct musig_pubnonce *nonce_a,
			const struct musig_pubnonce *nonce_b,
			const struct sha256 *msg);

/**
 * musig_partial_sign - produce our share of the signature.
 * @secnonce: from musig_nonce_gen(): zeroed here, so it cannot sign twice.
 *
 * Aborts if @secnonce was already used, or was made for another key:
 * libsecp256k1 treats both as illegal arguments.
 */
bool musig_partial_sign(struct musig_partial_sig *psig,
			secp256k1_musig_secnonce *secnonce,
			const struct privkey *privkey,
			const secp256k1_musig_keyagg_cache *keyagg,
			const secp256k1_musig_session *session);

/**
 * musig_partial_sig_verify - check one signer's share.
 * @psig: the share.
 * @pubnonce: the public nonce that signer used in this session.
 * @pubkey: that signer's funding pubkey.
 */
bool musig_partial_sig_verify(const struct musig_partial_sig *psig,
			      const struct musig_pubnonce *pubnonce,
			      const struct pubkey *pubkey,
			      const secp256k1_musig_keyagg_cache *keyagg,
			      const secp256k1_musig_session *session);

/**
 * musig_partial_sig_agg - combine both shares into a BIP 340 signature.
 *
 * The result is only valid if both shares are: verify the peer's first, or
 * check the result.
 */
void musig_partial_sig_agg(struct bip340sig *sig,
			   const secp256k1_musig_session *session,
			   const struct musig_partial_sig *a,
			   const struct musig_partial_sig *b);

/* Wire marshalling and unmarshalling */
void towire_musig_pubnonce(u8 **pptr, const struct musig_pubnonce *pubnonce);
void fromwire_musig_pubnonce(const u8 **cursor, size_t *max,
			     struct musig_pubnonce *pubnonce);
void towire_musig_partial_sig(u8 **pptr, const struct musig_partial_sig *psig);
void fromwire_musig_partial_sig(const u8 **cursor, size_t *max,
				struct musig_partial_sig *psig);

char *fmt_musig_pubnonce(const tal_t *ctx, const struct musig_pubnonce *pubnonce);
char *fmt_musig_partial_sig(const tal_t *ctx,
			    const struct musig_partial_sig *psig);
#endif /* LIGHTNING_BITCOIN_MUSIG_H */
