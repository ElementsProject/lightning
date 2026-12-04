#include "config.h"
#include <bitcoin/chainparams.h>
#include <ccan/tal/str/str.h>
#include <common/bech32_util.h>
#include <common/bolt12.h>
#include <common/bolt12_merkle.h>
#include <common/features.h>
#include <common/overflows.h>
#include <common/utils.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>

static char *check_recurrence_policy_fields(const tal_t *ctx,
					    const struct recurrence *recurr,
					    const struct recurrence_base *base,
					    const struct recurrence_paywindow *paywindow,
					    const u32 *limit)
{
	u64 max_period;

	/* No recurrence -> nothing to check (BOLT already rejects stray
	 * recurrence_* fields without a recurrence descriptor). */
	if (!recurr)
		return NULL;

	/* time_unit / period==0 are BOLT MUST checks; still reject here so
	 * create-path gets the same errors without going through decode. */
	if (recurr->time_unit != 0 && recurr->time_unit != 1 &&
	    recurr->time_unit != 2)
		return tal_fmt(ctx, "invalid recurrence time_unit %u",
			       recurr->time_unit);

	if (recurr->period == 0)
		return tal_fmt(ctx, "invalid recurrence period %u",
			       recurr->period);

	switch (recurr->time_unit) {
	case 0:
		max_period = OFFER_RECURRENCE_MAX_PERIOD_SECONDS;
		break;
	case 1:
		max_period = OFFER_RECURRENCE_MAX_PERIOD_DAYS;
		break;
	case 2:
		max_period = OFFER_RECURRENCE_MAX_PERIOD_MONTHS;
		break;
	default:
		/* Unreachable given the check above. */
		max_period = 0;
		break;
	}
	if (recurr->period > max_period)
		return tal_fmt(
		    ctx,
		    "recurrence period %u exceeds CLN maximum %" PRIu64
		    " for time_unit %u",
		    recurr->period, max_period, recurr->time_unit);

	if (base && base->basetime > OFFER_RECURRENCE_MAX_BASETIME)
		return tal_fmt(ctx,
			       "recurrence_base basetime %" PRIu64
			       " exceeds CLN maximum %" PRIu64,
			       base->basetime,
			       (u64)OFFER_RECURRENCE_MAX_BASETIME);

	if (limit) {
		if (*limit == 0)
			return tal_fmt(ctx, "invalid recurrence limit %u",
				       *limit);
		if (*limit > OFFER_RECURRENCE_MAX_LIMIT)
			return tal_fmt(
			    ctx,
			    "recurrence_limit %u exceeds CLN maximum %" PRIu64,
			    *limit, (u64)OFFER_RECURRENCE_MAX_LIMIT);
	}

	if (paywindow) {
		if (paywindow->seconds_before >
		    OFFER_RECURRENCE_MAX_PAYWINDOW_SECONDS)
			return tal_fmt(
			    ctx,
			    "recurrence_paywindow seconds_before %u exceeds "
			    "CLN maximum %" PRIu64,
			    paywindow->seconds_before,
			    (u64)OFFER_RECURRENCE_MAX_PAYWINDOW_SECONDS);
		if (paywindow->seconds_after >
		    OFFER_RECURRENCE_MAX_PAYWINDOW_SECONDS)
			return tal_fmt(
			    ctx,
			    "recurrence_paywindow seconds_after %u exceeds CLN "
			    "maximum %" PRIu64,
			    paywindow->seconds_after,
			    (u64)OFFER_RECURRENCE_MAX_PAYWINDOW_SECONDS);
	}

	return NULL;
}

char *offer_check_recurrence_policy(const tal_t *ctx,
				    const struct tlv_offer *offer)
{
	return check_recurrence_policy_fields(
	    ctx, offer_recurrence(offer), offer->offer_recurrence_base,
	    offer->offer_recurrence_paywindow, offer->offer_recurrence_limit);
}

char *invreq_check_recurrence_policy(const tal_t *ctx,
				     const struct tlv_invoice_request *invreq)
{
	char *err;
	u64 period_idx;

	err = check_recurrence_policy_fields(
	    ctx, invreq_recurrence(invreq), invreq->offer_recurrence_base,
	    invreq->offer_recurrence_paywindow, invreq->offer_recurrence_limit);
	if (err)
		return err;

	if (!invreq_recurrence(invreq))
		return NULL;

	/* Peer-controlled period index: counter [+ start]. */
	period_idx = 0;
	if (invreq->invreq_recurrence_counter) {
		if (*invreq->invreq_recurrence_counter >
		    OFFER_RECURRENCE_MAX_PERIOD_IDX)
			return tal_fmt(ctx,
				       "invreq_recurrence_counter %u exceeds "
				       "CLN maximum %" PRIu64,
				       *invreq->invreq_recurrence_counter,
				       (u64)OFFER_RECURRENCE_MAX_PERIOD_IDX);
		period_idx = *invreq->invreq_recurrence_counter;
	}
	if (invreq->invreq_recurrence_start) {
		if (*invreq->invreq_recurrence_start >
		    OFFER_RECURRENCE_MAX_PERIOD_IDX)
			return tal_fmt(ctx,
				       "invreq_recurrence_start %u exceeds CLN "
				       "maximum %" PRIu64,
				       *invreq->invreq_recurrence_start,
				       (u64)OFFER_RECURRENCE_MAX_PERIOD_IDX);
		if (add_overflows_u64(period_idx,
				      *invreq->invreq_recurrence_start))
			return tal_fmt(
			    ctx,
			    "invreq_recurrence_start (%u) + counter (%" PRIu64
			    ") overflows",
			    *invreq->invreq_recurrence_start, period_idx);
		period_idx += *invreq->invreq_recurrence_start;
	}
	if (period_idx > OFFER_RECURRENCE_MAX_PERIOD_IDX)
		return tal_fmt(
		    ctx,
		    "period index %" PRIu64 " exceeds CLN maximum %" PRIu64,
		    period_idx, (u64)OFFER_RECURRENCE_MAX_PERIOD_IDX);

	return NULL;
}


char *invoice_check_recurrence_policy(const tal_t *ctx,
				      const struct tlv_invoice *invoice)
{
	char *err;
	u64 period_idx;

	err = check_recurrence_policy_fields(
	    ctx, invoice_recurrence(invoice), invoice->offer_recurrence_base,
	    invoice->offer_recurrence_paywindow, invoice->offer_recurrence_limit);
	if (err)
		return err;

	if (!invoice_recurrence(invoice))
		return NULL;

	/* Copied from invreq (and matched on reply): counter [+ start]. */
	period_idx = 0;
	if (invoice->invreq_recurrence_counter) {
		if (*invoice->invreq_recurrence_counter >
		    OFFER_RECURRENCE_MAX_PERIOD_IDX)
			return tal_fmt(ctx,
				       "invreq_recurrence_counter %u exceeds "
				       "CLN maximum %" PRIu64,
				       *invoice->invreq_recurrence_counter,
				       (u64)OFFER_RECURRENCE_MAX_PERIOD_IDX);
		period_idx = *invoice->invreq_recurrence_counter;
	}
	if (invoice->invreq_recurrence_start) {
		if (*invoice->invreq_recurrence_start >
		    OFFER_RECURRENCE_MAX_PERIOD_IDX)
			return tal_fmt(ctx,
				       "invreq_recurrence_start %u exceeds CLN "
				       "maximum %" PRIu64,
				       *invoice->invreq_recurrence_start,
				       (u64)OFFER_RECURRENCE_MAX_PERIOD_IDX);
		if (add_overflows_u64(period_idx,
				      *invoice->invreq_recurrence_start))
			return tal_fmt(
			    ctx,
			    "invreq_recurrence_start (%u) + counter (%" PRIu64
			    ") overflows",
			    *invoice->invreq_recurrence_start, period_idx);
		period_idx += *invoice->invreq_recurrence_start;
	}
	if (period_idx > OFFER_RECURRENCE_MAX_PERIOD_IDX)
		return tal_fmt(
		    ctx,
		    "period index %" PRIu64 " exceeds CLN maximum %" PRIu64,
		    period_idx, (u64)OFFER_RECURRENCE_MAX_PERIOD_IDX);

	/* Issuer-chosen; outside invoice_matches_request ranges. */
	if (invoice->invoice_recurrence_basetime &&
	    *invoice->invoice_recurrence_basetime > OFFER_RECURRENCE_MAX_BASETIME)
		return tal_fmt(ctx,
			       "invoice_recurrence_basetime %" PRIu64
			       " exceeds CLN maximum %" PRIu64,
			       *invoice->invoice_recurrence_basetime,
			       (u64)OFFER_RECURRENCE_MAX_BASETIME);

	return NULL;
}

/* If chains is NULL, max_num_chains is ignored */
bool bolt12_chains_match(const struct bitcoin_blkid *chains,
			 size_t max_num_chains,
			 const struct chainparams *must_be_chain)
{
	/* BOLT #12:
	 *   - if the chain for the invoice is not solely bitcoin:
	 *     - MUST specify `offer_chains` the offer is valid for.
	 *   - otherwise:
	 *     - SHOULD omit `offer_chains`, implying that bitcoin is only chain.
	 */
	/* BOLT #12:
	 * A reader of an offer:
	 *...
	 *  - if `offer_chains` is not set:
	 *    - if the node does not accept bitcoin invoices:
	 *      - MUST NOT respond to the offer
	 *  - otherwise: (`offer_chains` is set):
	 *    - if the node does not accept invoices for at least one of the `chains`:
	 *      - MUST NOT respond to the offer
	 */
	if (!chains) {
		max_num_chains = 1;
		chains = &chainparams_for_network("bitcoin")->genesis_blockhash;
	}

	for (size_t i = 0; i < max_num_chains; i++) {
		if (bitcoin_blkid_eq(&chains[i],
				     &must_be_chain->genesis_blockhash))
			return true;
	}

	return false;
}

bool bolt12_chain_matches(const struct bitcoin_blkid *chain,
			  const struct chainparams *must_be_chain)
{
	return bolt12_chains_match(chain, 1, must_be_chain);
}

static char *check_features_and_chain(const tal_t *ctx,
				      const struct feature_set *our_features,
				      const struct chainparams *must_be_chain,
				      const u8 *features,
				      enum feature_place fplace,
				      const struct bitcoin_blkid *chains,
				      size_t num_chains)
{
	if (must_be_chain) {
		if (!bolt12_chains_match(chains, num_chains, must_be_chain))
			return tal_fmt(ctx, "wrong chain");
	} else {
		/* Chains is *empty*, that can never work. */
		if (chains && tal_count(chains) == 0)
			return tal_fmt(ctx, "offer_chains with zero entries");
	}

	if (our_features) {
		int badf = features_unsupported(our_features, features, fplace);
		if (badf != -1)
			return tal_fmt(ctx, "unknown feature bit %i", badf);
	}

	return NULL;
}

bool bolt12_check_signature(const struct tlv_field *fields,
			    const char *messagename,
			    const char *fieldname,
			    const struct pubkey *key,
			    const struct bip340sig *sig)
{
	struct sha256 m, shash;

	merkle_tlv(fields, &m);
	sighash_from_merkle(messagename, fieldname, &m, &shash);

	return check_schnorr_sig(&shash, &key->pubkey, sig);
}

static char *check_signature(const tal_t *ctx,
			     const struct tlv_field *fields,
			     const char *messagename,
			     const char *fieldname,
			     const struct pubkey *node_id,
			     const struct bip340sig *sig)
{
	if (!node_id)
		return tal_fmt(ctx, "Missing node_id");
	if (!sig)
		return tal_fmt(ctx, "Missing signature");

	if (!bolt12_check_signature(fields,
				    messagename, fieldname, node_id, sig))
		return tal_fmt(ctx, "Invalid signature");
	return NULL;
}

const u8 *b12_string_to_data(const tal_t *ctx,
			     const char *str,
			     size_t str_len,
			     const char *hrp_expected,
			     size_t *dlen,
			     const char **fail)
{
	char *hrp;
	u8 *data;
	char *bech32;
	size_t bech32_len;
	bool have_plus = false;

	/* First we collapse +\s*, except at start/end. */
	bech32 = tal_arr(tmpctx, char, str_len);
	bech32_len = 0;
	for (size_t i = 0; i < str_len; i++) {
		if (i != 0 && i+1 != str_len && !have_plus && str[i] == '+') {
			have_plus = true;
			continue;
		}
		if (have_plus && cisspace(str[i]))
			continue;
		have_plus = false;
		bech32[bech32_len++] = str[i];
	}

	if (have_plus) {
		*fail = tal_fmt(ctx, "unfinished string");
		return NULL;
	}

	if (!from_bech32_charset(ctx, bech32, bech32_len, &hrp, &data)) {
		*fail = tal_fmt(ctx, "invalid bech32 string");
		return NULL;
	}
	if (!streq(hrp, hrp_expected)) {
		*fail = tal_fmt(ctx, "unexpected prefix %s", hrp);
		data = tal_free(data);
	} else
		*dlen = tal_bytelen(data);

	tal_free(hrp);
	return data;
}

char *offer_encode(const tal_t *ctx, const struct tlv_offer *offer_tlv)
{
	u8 *wire;

	wire = tal_arr(tmpctx, u8, 0);
	towire_tlv_offer(&wire, offer_tlv);

	return to_bech32_charset(ctx, "lno", wire);
}

struct tlv_offer *offer_decode(const tal_t *ctx,
			       const char *b12, size_t b12len,
			       const struct feature_set *our_features,
			       const struct chainparams *must_be_chain,
			       const char **fail)
{
	struct tlv_offer *offer;
	const u8 *data;
	size_t dlen;
	const struct tlv_field *badf;
	const struct recurrence *recurr;

	data = b12_string_to_data(tmpctx, b12, b12len, "lno", &dlen, fail);
	if (!data) {
		tal_steal(ctx, *fail);
		return NULL;
	}

	offer = fromwire_tlv_offer(ctx, &data, &dlen);
	if (!offer) {
		*fail = tal_fmt(ctx, "invalid offer data");
		return NULL;
	}

	*fail = check_features_and_chain(ctx,
					 our_features, must_be_chain,
					 offer->offer_features,
					 BOLT12_OFFER_FEATURE,
					 offer->offer_chains,
					 tal_count(offer->offer_chains));
	if (*fail)
		return tal_free(offer);

	/* BOLT #12:
	 * A reader of an offer:
	 * - if the offer contains any TLV fields outside the inclusive ranges: 1 to 79 and 1000000000 to 1999999999:
	 *   - MUST NOT respond to the offer.
	 * - if `offer_features` contains unknown _odd_ bits that are non-zero:
	 *     - MUST ignore the bit.
	 * - if `offer_features` contains unknown _even_ bits that are non-zero:
	 *   - MUST NOT respond to the offer.
	 *   - SHOULD indicate the unknown bit to the user.
	 */
	badf = any_field_outside_range(offer->fields, false,
				       1, 79,
				       1000000000, 1999999999);
	if (badf) {
		*fail = tal_fmt(ctx,
				"Offer %"PRIu64" field outside offer range",
				badf->numtype);
		return tal_free(offer);
	}

	/* BOLT #12:
	 *
	 * - if `offer_amount` is set and `offer_description` is not set:
	 *    - MUST NOT respond to the offer.
	 */
	if (!offer->offer_description && offer->offer_amount) {
		*fail = tal_strdup(ctx, "Offer does not contain a description, but contains an amount");
		return tal_free(offer);
	}

	/* BOLT #12:
	 *...
	 *   - if `offer_amount` is set and is not greater than zero:
	 *     - MUST NOT respond to the offer.
	 */
	if (offer->offer_amount && *offer->offer_amount == 0) {
		*fail = tal_strdup(ctx, "Offer contains a zero amount");
		return tal_free(offer);
	}

	/* BOLT #12:
	 *...
	 *   - if `offer_currency` is set and `offer_amount` is not set:
	 *     - MUST NOT respond to the offer.
	 */
	if (offer->offer_currency && !offer->offer_amount) {
		*fail = tal_strdup(ctx, "Offer contains a currency with no amount");
		return tal_free(offer);
	}

	/* BOLT #12:
	 *...
	 *   - if neither `offer_issuer_id` nor `offer_paths` are set:
	 *     - MUST NOT respond to the offer.
	 */
	if (!offer->offer_issuer_id && !offer->offer_paths) {
		*fail = tal_strdup(ctx, "Offer does not contain an issuer_id or paths");
		return tal_free(offer);
	}

	/* An empty offer_paths has no path to use, but fetchinvoice assumes a
	 * non-NULL offer_paths has one.  Reject it, as we do empty offer_chains. */
	if (offer->offer_paths && tal_count(offer->offer_paths) == 0) {
		*fail = tal_strdup(ctx, "Offer contains an empty offer_paths");
		return tal_free(offer);
	}

	/* BOLT #12:
	 *...
	 *   - if `num_hops` is 0 in any `blinded_path` in `offer_paths`:
	 *     - MUST NOT respond to the offer.
	 */
	for (size_t i = 0; i < tal_count(offer->offer_paths); i++) {
		if (tal_count(offer->offer_paths[i]->path) == 0) {
			*fail = tal_strdup(ctx, "Offer contains an empty offer_path");
			return tal_free(offer);
		}
	}

	/* BOLT-recurrence #12
	 *   - if `offer_recurrence_optional` or `offer_recurrence_compulsory` are set:
	 *     - if `time_unit` is not one of 0, 1, or 2:
	 *        - MUST NOT respond to the offer.
	 *     - if `period` is 0:
	 *        - MUST NOT respond to the offer.
	 *     - if `offer_recurrence_limit` is set and `max_period_index` is 0:
	 *        - MUST NOT respond to the offer.
	 */
	recurr = offer_recurrence(offer);
	if (recurr) {
		if (recurr->time_unit != 0
		    && recurr->time_unit != 1
		    && recurr->time_unit != 2) {
			*fail = tal_fmt(ctx, "Offer contains invalid recurrence time_unit %u", recurr->time_unit);
			return tal_free(offer);
		}
		if (recurr->period == 0) {
			*fail = tal_fmt(ctx, "Offer contains invalid recurrence period %u", recurr->period);
			return tal_free(offer);
		}
		if (offer->offer_recurrence_limit && *offer->offer_recurrence_limit == 0) {
			*fail = tal_fmt(ctx, "Offer contains invalid recurrence limit %u",
					*offer->offer_recurrence_limit);
			return tal_free(offer);
		}
	} else {
		/* BOLT-recurrence #12
		 *   - otherwise: (no recurrence):
		 *     - if it `offer_recurrence_paywindow`, `offer_recurrence_limit` or `offer_recurrence_base` are set:
		 *        - MUST NOT respond to the offer.
		 */
		if (offer->offer_recurrence_paywindow
		    || offer->offer_recurrence_limit
		    || offer->offer_recurrence_base) {
			*fail = tal_strdup(ctx, "Offer contains recurrence fields but no recurrence");
			return tal_free(offer);
		}
	}

	return offer;
}

char *invrequest_encode(const tal_t *ctx, const struct tlv_invoice_request *invrequest_tlv)
{
	u8 *wire;

	wire = tal_arr(tmpctx, u8, 0);
	towire_tlv_invoice_request(&wire, invrequest_tlv);

	return to_bech32_charset(ctx, "lnr", wire);
}

struct tlv_invoice_request *invrequest_decode(const tal_t *ctx,
					      const char *b12, size_t b12len,
					      const struct feature_set *our_features,
					      const struct chainparams *must_be_chain,
					      const char **fail)
{
	struct tlv_invoice_request *invrequest;
	const u8 *data;
	size_t dlen;
	const struct tlv_field *badf;

	data = b12_string_to_data(tmpctx, b12, b12len, "lnr", &dlen, fail);
	if (!data) {
		tal_steal(ctx, *fail);
		return NULL;
	}

	invrequest = fromwire_tlv_invoice_request(ctx, &data, &dlen);
	if (!invrequest) {
		*fail = tal_fmt(ctx, "invalid invreq data");
		return NULL;
	}

	*fail = check_features_and_chain(ctx,
					 our_features, must_be_chain,
					 invrequest->invreq_features,
					 BOLT12_INVREQ_FEATURE,
					 invrequest->invreq_chain, 1);
	if (*fail)
		return tal_free(invrequest);

	/* BOLT #12:
	 * The reader:
	 *...
	 *  - MUST reject the invoice request if any non-signature TLV fields are outside the inclusive ranges: 0 to 159 and 1000000000 to 2999999999
	 */
	badf = any_field_outside_range(invrequest->fields, true,
				       0, 159,
				       1000000000, 2999999999);
	if (badf) {
		*fail = tal_fmt(ctx,
				"Invoice request %"PRIu64" field outside invoice request range",
				badf->numtype);
		return tal_free(invrequest);
	}

	/* Likewise, sendinvoice assumes a non-NULL invreq_paths has a path. */
	if (invrequest->invreq_paths && tal_count(invrequest->invreq_paths) == 0) {
		*fail = tal_strdup(ctx, "Invoice request contains an empty invreq_paths");
		return tal_free(invrequest);
	}

	/* BOLT #12:
	 *   - if `num_hops` is 0 in any `blinded_path` in `invreq_paths`:
	 *     - MUST reject the invoice request.
	 */
	for (size_t i = 0; i < tal_count(invrequest->invreq_paths); i++) {
		if (tal_count(invrequest->invreq_paths[i]->path) == 0) {
			*fail = tal_strdup(ctx, "Invoice request contains an empty invreq_path");
			return tal_free(invrequest);
		}
	}

	return invrequest;
}

char *invoice_encode(const tal_t *ctx, const struct tlv_invoice *invoice_tlv)
{
	u8 *wire;

	wire = tal_arr(tmpctx, u8, 0);
	towire_tlv_invoice(&wire, invoice_tlv);

	return to_bech32_charset(ctx, "lni", wire);
}

struct tlv_invoice *invoice_decode_minimal(const tal_t *ctx,
					   const char *b12, size_t b12len,
					   const struct feature_set *our_features,
					   const struct chainparams *must_be_chain,
					   const char **fail)
{
	struct tlv_invoice *invoice;
	const u8 *data;
	size_t dlen;

	data = b12_string_to_data(tmpctx, b12, b12len, "lni", &dlen, fail);
	if (!data) {
		tal_steal(ctx, *fail);
		return NULL;
	}

	invoice = fromwire_tlv_invoice(ctx, &data, &dlen);
	if (!invoice) {
		*fail = tal_fmt(ctx, "invalid invoice data");
		return NULL;
	}

	/* BOLT #12:
	 * - if `invreq_chain` is not present:
	 *   - MUST reject the invoice if bitcoin is not a supported chain.
	 * - otherwise:
	 *   - MUST reject the invoice if `invreq_chain`.`chain` is not a supported chain.
	 * - if `invoice_features` contains unknown _odd_ bits that are non-zero:
	 *  - MUST ignore the bit.
	 * - if `invoice_features` contains unknown _even_ bits that are non-zero:
	 *  - MUST reject the invoice.
	 */
	*fail = check_features_and_chain(ctx,
					 our_features, must_be_chain,
					 invoice->invoice_features,
					 BOLT12_INVOICE_FEATURE,
					 invoice->invreq_chain, 1);
	if (*fail)
		return tal_free(invoice);

	return invoice;
}

static bool add_days(struct tm *tm, u32 number)
{
	s64 x = number + (s64)tm->tm_mday;
	if (x > INT_MAX)
		return false;
	tm->tm_mday = (int)x;
	return true;
}

static bool add_months(struct tm *tm, u32 number)
{
	s64 x = number + (s64)tm->tm_mon;
	if (x > INT_MAX)
		return false;
	tm->tm_mon = (int)x;
	return true;
}

static bool time_change(u64 *new_start, u64 prevstart, u32 number,
			bool (*add_time)(struct tm *tm, u32 number),
			bool day_const)
{
	struct tm *tm_ptr;
	struct tm tm;
	time_t prev = prevstart, ret;

	tm_ptr = gmtime(&prev);
	/* Early exit, prev cannot be represented by struct tm. */
	if (!tm_ptr)
		return false;
	tm = *tm_ptr;

	for (;;) {
		struct tm new_tm = tm;

		/* The individual time components are int and can overflow. */
		if (!add_time(&new_tm, number))
			return false;

		ret = mktime(&new_tm);

		if (ret == (time_t)-1)
			return false;

		/* If we overflowed that month, try one less. */
		if (!day_const || new_tm.tm_mday == tm.tm_mday)
			break;
		tm.tm_mday--;
	}

	*new_start = ret;
	return true;
}

bool offer_period_start(u64 *start, u64 basetime, size_t n,
			const struct recurrence *recur)
{
	/* BOLT-recurrence #12:
	 * 1. A `time_unit` defining 0 (seconds), 1 (days), 2 (months).
	 */
	u64 n_periods;
	u32 n_periods_u32;
	if (mul_overflows_u64(recur->period, n))
		return false;
	n_periods = recur->period * (u64)n;

	switch (recur->time_unit) {
	case 0:
		if (add_overflows_u64(basetime, n_periods))
			return false;
		*start = basetime + n_periods;
		break;
	case 1:
		if (!assign_overflow_u32(&n_periods_u32, n_periods) ||
		    !time_change(start, basetime, n_periods_u32, add_days,
				 false))
			return false;
		break;
	case 2:
		if (!assign_overflow_u32(&n_periods_u32, n_periods) ||
		    !time_change(start, basetime, n_periods_u32, add_months,
				 true))
			return false;
		break;
	default:
		/* This is our offer, how did we get here? */
		return false;
	}
	return true;
}

bool offer_period_paywindow(const struct recurrence *recurrence,
			    const struct recurrence_paywindow *recurrence_paywindow,
			    const struct recurrence_base *recurrence_base,
			    u64 basetime, u64 period_idx,
			    u64 *start, u64 *end)
{
	u64 pstart;
	/* BOLT-recurrence #12:
	 * - if `offer_recurrence_paywindow` is present:
	 */
	if (recurrence_paywindow) {
		if (!offer_period_start(&pstart, basetime, period_idx,
					recurrence))
			return false;

		/* BOLT-recurrence #12:
		 * - if `recurrence_basetime` is present or
		 *    `recurrence_counter` is non-zero:
		 *   - SHOULD NOT send an `invoice_request` for a period prior to
		 *     `seconds_before` seconds before that period start.
		 *   - SHOULD NOT send an `invoice_request` for a period later
		 *     than `seconds_after` seconds past that period start.
		 */
		if (pstart < recurrence_paywindow->seconds_before)
			return false;
		*start = pstart - recurrence_paywindow->seconds_before;

		if (add_overflows_u64(pstart,
				      recurrence_paywindow->seconds_after))
			return false;
		*end = pstart + recurrence_paywindow->seconds_after;

		/* First payment without recurrence_base, we give
		 * ourselves 60 seconds, since period will start
		 * now */
		if (!recurrence_base && period_idx == 0 &&
		    recurrence_paywindow->seconds_after < 60) {
			if (add_overflows_u64(pstart, 60))
				return false;
			*end = pstart + 60;
		}
	} else {
		/* BOLT-recurrence #12:
		 * - otherwise:
		 *   - SHOULD NOT send an `invoice_request` with
		 *     non-zero `recurrence_counter` for a period
		 *     whose immediate predecessor has not yet begun.
		 */
		if (period_idx == 0)
			*start = 0;
		else {

			/* we use the return value 0 to indicate an error */
			if (!offer_period_start(start, basetime, period_idx - 1,
						recurrence))
				return false;
		}

		/* BOLT-recurrence #12:
		 *     - SHOULD NOT send an `invoice_request` for a period which
		 *       has already passed.
		 */

		/* we use the return value 0 to indicate an error */
		if (!offer_period_start(end, basetime, period_idx + 1,
					recurrence))
			return false;

		/* the end of the current is the start of the next minus 1 */
		*end -= 1;
	}
	return true;
}

struct tlv_invoice *invoice_decode(const tal_t *ctx,
				   const char *b12, size_t b12len,
				   const struct feature_set *our_features,
				   const struct chainparams *must_be_chain,
				   const char **fail)
{
	struct tlv_invoice *invoice;

	invoice = invoice_decode_minimal(ctx, b12, b12len, our_features,
					 must_be_chain, fail);
	if (!invoice)
		return NULL;

	*fail = check_signature(ctx, invoice->fields,
				"invoice", "signature",
				invoice->invoice_node_id,
				invoice->signature);
	if (*fail)
		return tal_free(invoice);

	/* BOLT #12:
	 * A reader of an invoice:
	 *   - MUST reject the invoice if `invoice_amount` is not present.
	 *   - MUST reject the invoice if `invoice_created_at` is not present.
	 *   - MUST reject the invoice if `invoice_payment_hash` is not present.
	 *   - MUST reject the invoice if `invoice_node_id` is not present.
	 */
	if (!invoice->invoice_amount) {
		*fail = tal_strdup(ctx, "missing invoice_amount");
		return tal_free(invoice);
	}
	if (!invoice->invoice_created_at) {
		*fail = tal_strdup(ctx, "missing invoice_created_at");
		return tal_free(invoice);
	}
	if (!invoice->invoice_payment_hash) {
		*fail = tal_strdup(ctx, "missing invoice_payment_hash");
		return tal_free(invoice);
	}
	if (!invoice->invoice_node_id) {
		*fail = tal_strdup(ctx, "missing invoicenode_id");
		return tal_free(invoice);
	}

	/* BOLT #12:
	 *    - if `offer_issuer_id` is present (invoice_request for an offer):
	 *      - MUST reject the invoice if `invoice_node_id` is not equal to `offer_issuer_id`
	 */
	if (invoice->offer_issuer_id
	    && !pubkey_eq(invoice->offer_issuer_id, invoice->invoice_node_id)) {
		*fail = tal_strdup(ctx, "invoice_node_id does not match offer_issuer_id");
		return tal_free(invoice);
	}

	/* BOLT #12:
	 * - MUST reject the invoice if `invoice_paths` is not present or is
	 *   empty. */
	if (tal_count(invoice->invoice_paths) == 0) {
		*fail = tal_strdup(ctx, "missing/empty invoice_paths");
		return tal_free(invoice);
	}

	/* BOLT #12:
	 * - MUST reject the invoice if `num_hops` is 0 in any
         *   `blinded_path` in `invoice_paths`.
	 */
	for (size_t i = 0; i < tal_count(invoice->invoice_paths); i++) {
		if (tal_count(invoice->invoice_paths[i]->path) != 0)
			continue;
		*fail = tal_fmt(ctx, "zero num_hops in path %zu/%zu",
				i, tal_count(invoice->invoice_paths));
		return tal_free(invoice);
	}

	/* BOLT #12:
	 * - MUST reject the invoice if `invoice_blindedpay` is not present.
	 * - MUST reject the invoice if `invoice_blindedpay` does not contain exactly one `blinded_payinfo` per `invoice_paths`.`blinded_path`.
	 */
	if (tal_count(invoice->invoice_blindedpay)
	    != tal_count(invoice->invoice_paths)) {
		*fail = tal_fmt(ctx, "expected %zu payinfo but found %zu",
				tal_count(invoice->invoice_paths),
				tal_count(invoice->invoice_blindedpay));
		return tal_free(invoice);
	}

	return invoice;
}

u64 invoice_expiry(const struct tlv_invoice *invoice)
{
	u64 expiry;

	/* BOLT #12:
	 * - if `invoice_relative_expiry` is present:
	 *   - MUST reject the invoice if the current time since 1970-01-01 UTC
	 *     is greater than `invoice_created_at` plus `seconds_from_creation`.
	 * - otherwise:
	 *   - MUST reject the invoice if the current time since 1970-01-01 UTC
	 *     is greater than `invoice_created_at` plus 7200.
	 */
	if (invoice->invoice_relative_expiry)
		expiry = *invoice->invoice_relative_expiry;
	else
		expiry = 7200;

	/* If it overflows, it's forever */
	if (add_overflows_u64(*invoice->invoice_created_at, expiry))
		return UINT64_MAX;

	return *invoice->invoice_created_at + expiry;
}

static bool bolt12_has_invoice_prefix(const char *str)
{
	return strstarts(str, "lni1") || strstarts(str, "LNI1");
}

static bool bolt12_has_request_prefix(const char *str)
{
	return strstarts(str, "lnr1") || strstarts(str, "LNR1");
}

bool bolt12_has_offer_prefix(const char *str)
{
	return strstarts(str, "lno1") || strstarts(str, "LNO1");
}

bool bolt12_has_prefix(const char *str)
{
	return bolt12_has_invoice_prefix(str) || bolt12_has_offer_prefix(str) ||
	       bolt12_has_request_prefix(str);
}

/* Byte length of the run of TLV records whose type is in [minfield, maxfield],
 * storing its offset into tlvstream in *startp.  TLV records are ordered by
 * type, so the wanted records are contiguous: we track two byte offsets into
 * the stream, `start` (the first record at or above minfield) and `end` (just
 * past the last record at or below maxfield), and return end - start.
 *
 * Offsets, not pointers: a pointer past the end of a range that was never
 * entered would underflow to a near-SIZE_MAX length, which callers hash. */
size_t tlv_span(const u8 *tlvstream, u64 minfield, u64 maxfield,
		size_t *startp)
{
	const u8 *cursor = tlvstream;
	size_t tlvlen = tal_bytelen(tlvstream);
	size_t start, end;
	/* Distinguishes "start is offset 0" from "no in-range field seen". */
	bool have_start = false;

	start = end = 0;
	while (tlvlen) {
		size_t before = cursor - tlvstream;
		bigsize_t type = fromwire_bigsize(&cursor, &tlvlen);
		bigsize_t len = fromwire_bigsize(&cursor, &tlvlen);
		/* Truncated header: stop, keeping the span so far. */
		if (!cursor)
			break;
		if (type >= minfield && !have_start) {
			start = before;
			have_start = true;
		}
		/* Past the range: later records are all higher, so we're done. */
		if (type > maxfield)
			break;
		fromwire_pad(&cursor, &tlvlen, len);
		/* Truncated value: this record does not count. */
		if (!cursor)
			break;
		end = cursor - tlvstream;
	}
	/* No in-range field, or the range opened only after the last record we
	 * accepted: collapse to an empty span at end rather than a bogus length. */
	if (!have_start || end < start)
		start = end;

	if (startp)
		*startp = start;
	return end - start;
}

static void calc_offer(const u8 *tlvstream, struct sha256 *id)
{
	size_t start1, len1, start2, len2;
	struct sha256_ctx ctx;

	/* BOLT #12:
	 * A writer of an offer:
	 * - MUST NOT set any TLV fields outside the inclusive ranges: 1 to 79 and 1000000000 to 1999999999.
	 */
	len1 = tlv_span(tlvstream, 1, 79, &start1);
	len2 = tlv_span(tlvstream, 1000000000, 1999999999, &start2);

	sha256_init(&ctx);
	sha256_update(&ctx, tlvstream + start1, len1);
	sha256_update(&ctx, tlvstream + start2, len2);
	sha256_done(&ctx, id);
}

void offer_offer_id(const struct tlv_offer *offer, struct sha256 *id)
{
	u8 *wire = tal_arr(tmpctx, u8, 0);

	towire_tlv_offer(&wire, offer);
	calc_offer(wire, id);
}

void invreq_offer_id(const struct tlv_invoice_request *invreq, struct sha256 *id)
{
	u8 *wire = tal_arr(tmpctx, u8, 0);

	towire_tlv_invoice_request(&wire, invreq);
	calc_offer(wire, id);
}

void invoice_offer_id(const struct tlv_invoice *invoice, struct sha256 *id)
{
	u8 *wire = tal_arr(tmpctx, u8, 0);

	towire_tlv_invoice(&wire, invoice);
	calc_offer(wire, id);
}

static void calc_invreq(const u8 *tlvstream, struct sha256 *id)
{
	size_t start1, len1, start2, len2;
	struct sha256_ctx ctx;

	/* BOLT #12:
	 * The writer:
	 *...
	 *   - MUST NOT set any non-signature TLV fields outside the inclusive ranges: 0 to 159 and 1000000000 to 2999999999
	 */
	len1 = tlv_span(tlvstream, 0, 159, &start1);
	len2 = tlv_span(tlvstream, 1000000000, 2999999999, &start2);

	sha256_init(&ctx);
	sha256_update(&ctx, tlvstream + start1, len1);
	sha256_update(&ctx, tlvstream + start2, len2);
	sha256_done(&ctx, id);
}

void invreq_invreq_id(const struct tlv_invoice_request *invreq, struct sha256 *id)
{
	u8 *wire = tal_arr(tmpctx, u8, 0);

	towire_tlv_invoice_request(&wire, invreq);
	calc_invreq(wire, id);
}

void invoice_invreq_id(const struct tlv_invoice *invoice, struct sha256 *id)
{
	u8 *wire = tal_arr(tmpctx, u8, 0);

	towire_tlv_invoice(&wire, invoice);
	calc_invreq(wire, id);
}


/* BOLT #12:
 * ## Requirements for Invoice Requests
 *
 * The writer:
 *   - if it is responding to an offer:
 *     - MUST copy all fields from the offer (including unknown fields).
 */
struct tlv_invoice_request *invoice_request_for_offer(const tal_t *ctx,
						      const struct tlv_offer *offer)
{
	const u8 *cursor;
	size_t max;
	u8 *wire = tal_arr(tmpctx, u8, 0);
	towire_tlv_offer(&wire, offer);

	cursor = wire;
	max = tal_bytelen(wire);
	return fromwire_tlv_invoice_request(ctx, &cursor, &max);
}

/**
 * Prepare a new invoice based on an invoice_request.
 */
struct tlv_invoice *invoice_for_invreq(const tal_t *ctx,
				       const struct tlv_invoice_request *invreq)
{
	const u8 *cursor;
	size_t start1, len1, start2, len2;
	u8 *wire = tal_arr(tmpctx, u8, 0);

	towire_tlv_invoice_request(&wire, invreq);

	/* BOLT #12:
	 * A writer of an invoice:
	 *...
	 * - if the invoice is in response to an `invoice_request`:
	 *   - MUST copy all non-signature fields from the invoice request (including
	 *     unknown fields).
	 */
	len1 = tlv_span(wire, 0, 159, &start1);
	len2 = tlv_span(wire, 1000000000, 2999999999, &start2);

	/* Move second span adjacent first span */
	memmove(wire + start1 + len1, wire + start2, len2);

	/* Unmarshal combined result */
	len1 = len1 + len2;
	cursor = wire + start1;
	return fromwire_tlv_invoice(ctx, &cursor, &len1);
}

bool is_bolt12_signature_field(u64 typenum)
{
	/* BOLT #12:
	 * Each form is signed using one or more *signature TLV elements*: TLV
	 * types 240 through 1000 (inclusive). */
	return typenum >= 240 && typenum <= 1000;
}

static bool in_ranges(u64 numtype,
		      u64 r1_start, u64 r1_end,
		      u64 r2_start, u64 r2_end)
{
	if (numtype >= r1_start && numtype <= r1_end)
		return true;
	if (numtype >= r2_start && numtype <= r2_end)
		return true;
	return false;
}

const struct tlv_field *any_field_outside_range(const struct tlv_field *fields,
						bool ignore_signature_fields,
						size_t r1_start, size_t r1_end,
						size_t r2_start, size_t r2_end)
{
	for (size_t i = 0; i < tal_count(fields); i++) {
		if (ignore_signature_fields
		    && is_bolt12_signature_field(fields[i].numtype))
			continue;
		if (!in_ranges(fields[i].numtype,
			       r1_start, r1_end,
			       r2_start, r2_end))
			return &fields[i];
	}
	return NULL;
}

bool bolt12_bip353_valid_string(const u8 *str, size_t len)
{
	/* BOLT #12:
	 * - if `invreq_bip_353_name` is present:
	 *   - MUST reject the invoice request if `name` or `domain`
	 *     contain any bytes which are not `0`-`9`, `a`-`z`,
	 *     `A`-`Z`, `-`, `_` or `.`.
	 */
	for (size_t i = 0; i < len; i++) {
		if (cisalnum(str[i]))
			continue;
		if (str[i] == '-' || str[i] == '_' || str[i] == '.')
			continue;
		return false;
	}
	return true;
}

const struct recurrence *offer_recurrence(const struct tlv_offer *offer)
{
	if (offer->offer_recurrence_compulsory)
		return offer->offer_recurrence_compulsory;
	return offer->offer_recurrence_optional;
}

const struct recurrence *invreq_recurrence(const struct tlv_invoice_request *invreq)
{
	if (invreq->offer_recurrence_compulsory)
		return invreq->offer_recurrence_compulsory;
	return invreq->offer_recurrence_optional;
}

const struct recurrence *invoice_recurrence(const struct tlv_invoice *inv)
{
	if (inv->offer_recurrence_compulsory)
		return inv->offer_recurrence_compulsory;
	return inv->offer_recurrence_optional;
}
