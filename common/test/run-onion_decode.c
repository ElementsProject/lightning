#include "config.h"
#include <assert.h>
#include <common/ecdh.h>
#include <common/onion_decode.h>
#include <common/onion_encode.h>
#include <common/setup.h>
#include <common/sphinx.h>
#include <common/utils.h>
#include <wire/onion_wiregen.h>

void ecdh(const struct pubkey *point UNNEEDED, struct secret *ss UNNEEDED)
{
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

int main(int argc, char *argv[])
{
	common_setup(argv[0]);
	test_final_total_msat();
	common_shutdown();
	return 0;
}
