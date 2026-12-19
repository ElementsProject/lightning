#include "config.h"
#include <assert.h>
#include <bitcoin/musig.h>
#include <bitcoin/privkey.h>
#include <ccan/crypto/sha256/sha256.h>
#include <ccan/tal/str/str.h>
#include <common/utils.h>
#include <wire/wire.h>

#define MUSIG_PUBNONCE_LEN 66
#define MUSIG_PARTIAL_SIG_LEN 32

bool musig_funding_keyagg(secp256k1_musig_keyagg_cache *keyagg,
			  struct pubkey *funding_key,
			  struct pubkey *combined_key,
			  const struct pubkey *a,
			  const struct pubkey *b)
{
	const secp256k1_pubkey *keys[] = { &a->pubkey, &b->pubkey };
	secp256k1_xonly_pubkey combined;
	u8 combined_ser[32];
	struct sha256_ctx sctx;
	struct sha256 tweak;

	/* KeySort means neither side has to say which key is first. */
	if (!secp256k1_ec_pubkey_sort(secp256k1_ctx, keys, 2))
		return false;
	if (!secp256k1_musig_pubkey_agg(secp256k1_ctx, &combined, keyagg,
					keys, 2))
		return false;
	if (combined_key
	    && !secp256k1_musig_pubkey_get(secp256k1_ctx,
					   &combined_key->pubkey, keyagg))
		return false;

	/* BIP 86: commit to no script path at all. */
	secp256k1_xonly_pubkey_serialize(secp256k1_ctx, combined_ser,
					 &combined);
	bip340_sighash_init(&sctx, "TapTweak", "", "");
	sha256_update(&sctx, combined_ser, sizeof(combined_ser));
	sha256_done(&sctx, &tweak);

	/* The cache remembers the tweak, so we sign for the funding key. */
	return secp256k1_musig_pubkey_xonly_tweak_add(secp256k1_ctx,
						      &funding_key->pubkey,
						      keyagg, tweak.u.u8);
}

void musig_nonce_gen(secp256k1_musig_secnonce *secnonce,
		     struct musig_pubnonce *pubnonce,
		     struct secret *session_rand,
		     const struct privkey *privkey,
		     const struct pubkey *pubkey,
		     const struct sha256 *msg)
{
	/* This only fails if session_rand is all zeroes: we said never
	 * to reuse it, and it is zeroed on the way out. */
	if (!secp256k1_musig_nonce_gen(secp256k1_ctx, secnonce,
				       &pubnonce->pubnonce,
				       session_rand->data,
				       privkey->secret.data,
				       &pubkey->pubkey,
				       msg ? msg->u.u8 : NULL,
				       NULL, NULL))
		abort();
}

bool musig_session_init(secp256k1_musig_session *session,
			const secp256k1_musig_keyagg_cache *keyagg,
			const struct musig_pubnonce *nonce_a,
			const struct musig_pubnonce *nonce_b,
			const struct sha256 *msg)
{
	const secp256k1_musig_pubnonce *nonces[] = { &nonce_a->pubnonce,
						     &nonce_b->pubnonce };
	secp256k1_musig_aggnonce aggnonce;

	if (!secp256k1_musig_nonce_agg(secp256k1_ctx, &aggnonce, nonces, 2))
		return false;
	return secp256k1_musig_nonce_process(secp256k1_ctx, session, &aggnonce,
					     msg->u.u8, keyagg, NULL);
}

bool musig_partial_sign(struct musig_partial_sig *psig,
			secp256k1_musig_secnonce *secnonce,
			const struct privkey *privkey,
			const secp256k1_musig_keyagg_cache *keyagg,
			const secp256k1_musig_session *session)
{
	secp256k1_keypair keypair;
	bool ok;

	if (!secp256k1_keypair_create(secp256k1_ctx, &keypair,
				      privkey->secret.data))
		return false;
	ok = secp256k1_musig_partial_sign(secp256k1_ctx, &psig->sig, secnonce,
					  &keypair, keyagg, session);
	memset(&keypair, 0, sizeof(keypair));
	return ok;
}

bool musig_partial_sig_verify(const struct musig_partial_sig *psig,
			      const struct musig_pubnonce *pubnonce,
			      const struct pubkey *pubkey,
			      const secp256k1_musig_keyagg_cache *keyagg,
			      const secp256k1_musig_session *session)
{
	return secp256k1_musig_partial_sig_verify(secp256k1_ctx, &psig->sig,
						  &pubnonce->pubnonce,
						  &pubkey->pubkey,
						  keyagg, session);
}

void musig_partial_sig_agg(struct bip340sig *sig,
			   const secp256k1_musig_session *session,
			   const struct musig_partial_sig *a,
			   const struct musig_partial_sig *b)
{
	const secp256k1_musig_partial_sig *psigs[] = { &a->sig, &b->sig };

	/* Can only fail on arguments which were never initialized. */
	if (!secp256k1_musig_partial_sig_agg(secp256k1_ctx, sig->u8, session,
					     psigs, 2))
		abort();
}

void towire_musig_pubnonce(u8 **pptr, const struct musig_pubnonce *pubnonce)
{
	u8 ser[MUSIG_PUBNONCE_LEN];

	secp256k1_musig_pubnonce_serialize(secp256k1_ctx, ser,
					   &pubnonce->pubnonce);
	towire(pptr, ser, sizeof(ser));
}

void fromwire_musig_pubnonce(const u8 **cursor, size_t *max,
			     struct musig_pubnonce *pubnonce)
{
	u8 ser[MUSIG_PUBNONCE_LEN];

	if (!fromwire(cursor, max, ser, sizeof(ser)))
		return;

	/* Both halves must be valid points. */
	if (!secp256k1_musig_pubnonce_parse(secp256k1_ctx, &pubnonce->pubnonce,
					    ser))
		fromwire_fail(cursor, max);
}

void towire_musig_partial_sig(u8 **pptr, const struct musig_partial_sig *psig)
{
	u8 ser[MUSIG_PARTIAL_SIG_LEN];

	secp256k1_musig_partial_sig_serialize(secp256k1_ctx, ser, &psig->sig);
	towire(pptr, ser, sizeof(ser));
}

void fromwire_musig_partial_sig(const u8 **cursor, size_t *max,
				struct musig_partial_sig *psig)
{
	u8 ser[MUSIG_PARTIAL_SIG_LEN];

	if (!fromwire(cursor, max, ser, sizeof(ser)))
		return;

	/* It must be less than the group order. */
	if (!secp256k1_musig_partial_sig_parse(secp256k1_ctx, &psig->sig, ser))
		fromwire_fail(cursor, max);
}

char *fmt_musig_pubnonce(const tal_t *ctx, const struct musig_pubnonce *pubnonce)
{
	u8 ser[MUSIG_PUBNONCE_LEN];

	secp256k1_musig_pubnonce_serialize(secp256k1_ctx, ser,
					   &pubnonce->pubnonce);
	return tal_hexstr(ctx, ser, sizeof(ser));
}

char *fmt_musig_partial_sig(const tal_t *ctx,
			    const struct musig_partial_sig *psig)
{
	u8 ser[MUSIG_PARTIAL_SIG_LEN];

	secp256k1_musig_partial_sig_serialize(secp256k1_ctx, ser, &psig->sig);
	return tal_hexstr(ctx, ser, sizeof(ser));
}
