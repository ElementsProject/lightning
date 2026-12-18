#include "config.h"
#include <assert.h>
#include <common/blindedpath.h>
#include <common/ecdh.h>
#include <common/onion_decode.h>
#include <common/onion_encode.h>
#include <common/setup.h>
#include <common/sphinx.h>
#include <common/utils.h>
#include <secp256k1_ecdh.h>
#include <wire/onion_wiregen.h>

static const struct privkey *ecdh_key;

void ecdh(const struct pubkey *point, struct secret *ss)
{
	assert(ecdh_key != NULL);
	if (secp256k1_ecdh(secp256k1_ctx, ss->data, &point->pubkey,
			   ecdh_key->secret.data, NULL, NULL) != 1)
		abort();
}

static void test_final_total_msat(void)
{
	struct route_step rs;
	struct onion_payload *p;
	struct secret payment_secret;
	u64 failtlvtype = 0;
	size_t failtlvpos = 0;
	const char *explanation = NULL;

	memset(&payment_secret, 0xab, sizeof(payment_secret));

	/* Non-blinded final hop without payment_data must leave total_msat NULL. */
	rs.nextcase = ONION_END;
	rs.next = NULL;
	rs.raw_payload = onion_final_hop(tmpctx, AMOUNT_MSAT(10000), 100,
					 AMOUNT_MSAT(10000), NULL, NULL);
	p = onion_decode(tmpctx, &rs, NULL, NULL,
			 AMOUNT_MSAT(10000), 100,
			 &failtlvtype, &failtlvpos, &explanation);
	assert(p != NULL);
	assert(p->total_msat == NULL);
	assert(p->payment_secret == NULL);

	/* Non-blinded final hop with payment_data populates total_msat and payment_secret. */
	rs.raw_payload = onion_final_hop(tmpctx, AMOUNT_MSAT(10000), 100,
					 AMOUNT_MSAT(20000), &payment_secret, NULL);
	p = onion_decode(tmpctx, &rs, NULL, NULL,
			 AMOUNT_MSAT(10000), 100,
			 &failtlvtype, &failtlvpos, &explanation);
	assert(p != NULL);
	assert(p->total_msat != NULL);
	assert(amount_msat_eq(*p->total_msat, AMOUNT_MSAT(20000)));
	assert(p->payment_secret != NULL);
	assert(secret_eq_consttime(p->payment_secret, &payment_secret));
}

static struct onion_payload *decode_blinded_hop(const struct privkey *nodekey,
						const struct pubkey *nodeid,
						const struct privkey *path_key,
						const struct pubkey *override_key,
						bool final,
						struct pubkey *derived_next)
{
	struct pubkey path_key_pub, alias, next_node;
	struct privkey next_path_key, next_nodekey;
	struct tlv_encrypted_data_tlv *tlv;
	struct tlv_encrypted_data_tlv_payment_relay relay;
	struct tlv_encrypted_data_tlv_payment_constraints constraints;
	u8 *enctlv, *hop_payload;
	struct route_step rs;
	u64 failtlvtype;
	size_t failtlvpos;
	const char *explanation;

	pubkey_from_privkey(path_key, &path_key_pub);
	memset(&next_nodekey, 0x42, sizeof(next_nodekey));
	pubkey_from_privkey(&next_nodekey, &next_node);

	relay.cltv_expiry_delta = 12;
	relay.fee_proportional_millionths = 1000;
	relay.fee_base_msat = 1000;
	constraints.max_cltv_expiry = 100000;
	constraints.htlc_minimum_msat = 1000;

	tlv = tlv_encrypted_data_tlv_new(tmpctx);
	if (!final) {
		tlv->next_node_id = &next_node;
		tlv->payment_relay = &relay;
	}
	tlv->payment_constraints = &constraints;
	if (override_key)
		tlv->next_path_key_override = tal_dup(tlv, struct pubkey, override_key);

	enctlv = encrypt_tlv_encrypted_data(tmpctx, path_key, nodeid, tlv,
					    &next_path_key, &alias);
	pubkey_from_privkey(&next_path_key, derived_next);

	if (final) {
		struct amount_msat amt = AMOUNT_MSAT(100000);
		u32 cltv = 1000;
		hop_payload = onion_blinded_hop(tmpctx, &amt, &amt, &cltv, enctlv, NULL);
		rs.nextcase = ONION_END;
	} else {
		hop_payload = onion_blinded_hop(tmpctx, NULL, NULL, NULL, enctlv, NULL);
		rs.nextcase = ONION_FORWARD;
	}
	rs.raw_payload = hop_payload;
	rs.next = NULL;

	ecdh_key = nodekey;
	return onion_decode(tmpctx, &rs, &path_key_pub, NULL,
			    AMOUNT_MSAT(100000), 1000,
			    &failtlvtype, &failtlvpos, &explanation);
}

static void test_next_path_key_override(void)
{
	struct privkey nodekey, path_key, override_priv;
	struct pubkey nodeid, override_pub, derived_next;
	struct onion_payload *p;

	memset(&nodekey, 0x11, sizeof(nodekey));
	pubkey_from_privkey(&nodekey, &nodeid);
	memset(&path_key, 0x22, sizeof(path_key));
	memset(&override_priv, 0x33, sizeof(override_priv));
	pubkey_from_privkey(&override_priv, &override_pub);

	/* Without override: derived next_path_key is used. */
	p = decode_blinded_hop(&nodekey, &nodeid, &path_key, NULL, false, &derived_next);
	assert(p != NULL);
	assert(p->next_path_key != NULL);
	assert(pubkey_eq(p->next_path_key, &derived_next));

	/* With override: next_path_key_override is used instead of derived key. */
	p = decode_blinded_hop(&nodekey, &nodeid, &path_key, &override_pub, false, &derived_next);
	assert(p != NULL);
	assert(p->next_path_key != NULL);
	assert(!pubkey_eq(&override_pub, &derived_next));
	assert(pubkey_eq(p->next_path_key, &override_pub));

	/* Final blinded hop has no next_path_key. */
	p = decode_blinded_hop(&nodekey, &nodeid, &path_key, NULL, true, &derived_next);
	assert(p != NULL);
	assert(p->next_path_key == NULL);
}

int main(int argc, char *argv[])
{
	common_setup(argv[0]);
	test_final_total_msat();
	test_next_path_key_override();
	common_shutdown();
	return 0;
}
