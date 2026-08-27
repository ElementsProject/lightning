/* Master-side control for the simpleclosed subdaemon (option_simple_close). */
#include "config.h"
#include <bitcoin/script.h>
#include <bitcoin/signature.h>
#include <ccan/mem/mem.h>
#include <ccan/tal/str/str.h>
#include <closingd/simpleclosed_wiregen.h>
#include <common/features.h>
#include <common/fee_states.h>
#include <common/memleak.h>
#include <common/shutdown_scriptpubkey.h>
#include <common/simple_close_weight.h>
#include <common/timeout.h>
#include <errno.h>
#include <hsmd/permissions.h>
#include <inttypes.h>
#include <lightningd/chaintopology.h>
#include <lightningd/channel.h>
#include <lightningd/channel_control.h>
#include <lightningd/closing_control.h>
#include <lightningd/connect_control.h>
#include <lightningd/feerate.h>
#include <lightningd/hsm_control.h>
#include <lightningd/lightningd.h>
#include <lightningd/peer_control.h>
#include <lightningd/peer_fd.h>
#include <lightningd/simple_close_control.h>
#include <lightningd/subd.h>
#include <wallet/wallet.h>
#include <wally_bip32.h>

/* How long the lower-fee closer delays broadcasting its own tx, giving the
 * peer's higher-fee tx a head-start to be mined first (see the delay
 * heuristic in handle_simpleclosed_complete). */
#define SIMPLE_CLOSE_BROADCAST_DELAY_SECS 3600 /* 1 hour */

/* By policy we don't trust our subdaemons (much): before we store a
 * closing transaction as the channel's last tx and broadcast it, check it
 * really is a well-formed close of this channel.  It must spend
 * exactly our funding outpoint, and every output must go to a known shutdown
 * script (or, with option_simple_close, the peer's zero-value OP_RETURN
 * closer_scriptpubkey).  Returns an error string, or NULL on success. */
const char *close_tx_check(const tal_t *ctx,
			   const struct channel *channel,
			   const struct bitcoin_tx *tx)
{
	bool local_matched = false, remote_matched = false;

	if (tx->wtx->num_inputs != 1)
		return tal_fmt(ctx, "expected 1 input, got %zu",
			tx->wtx->num_inputs);

	if (!wally_tx_input_spends(&tx->wtx->inputs[0], &channel->funding))
		return tal_fmt(ctx, "does not spend funding outpoint %s",
			fmt_bitcoin_outpoint(ctx, &channel->funding));

	/* A closing transaction has a standard nLockTime/nSequence (locktime
	 * 0 or the negotiated value, sequence 0xFFFFFFF[DF]).  Anything shaped
	 * like the commitment transactions we hand out - upper locktime byte
	 * 0x20 and upper sequence byte 0x80 - is not a close, no
	 * matter how its outputs happen to look. */
	if ((tx->wtx->locktime >> 24) == 0x20
	    && (tx->wtx->inputs[0].sequence >> 24) == 0x80)
		return tal_fmt(ctx, "is not shaped like a closing transaction");

	for (size_t i = 0; i < tx->wtx->num_outputs; i++) {
		const struct wally_tx_output *out = &tx->wtx->outputs[i];
		/* Elements has an explicit fee output with no script. */
		if (out->script_len == 0) {
			if (chainparams->is_elements)
				continue;
			return tal_fmt(ctx, "output %zu has no script", i);
		}
		const u8 *script = tal_dup_arr(ctx, u8,
					       out->script, out->script_len, 0);
		/* Only let each side's output match once. */
		if (scripteq(script, channel->shutdown_scriptpubkey[LOCAL])
		    && !local_matched) {
			local_matched = true;
			continue;
		}
		if (scripteq(script, channel->shutdown_scriptpubkey[REMOTE])
		    && !remote_matched) {
			remote_matched = true;
			continue;
		}
		/* Our own output is always paid to shutdown_scriptpubkey[LOCAL]
		 * (master passes it to closingd verbatim); we never substitute
		 * an OP_RETURN for it.  So an OP_RETURN output that matches
		 * neither stored script can only be the peer's closer_scriptpubkey.
		 * It is unspendable, so accepting it cannot redirect funds to a
		 * third party; but we still require a zero value so it burns
		 * nothing. */
		/* BOLT #2:
		 * 4. if (and only if) `option_simple_close` is negotiated:
		 *    * `OP_RETURN` followed by one of:
		 *      * `6` to `75` inclusive followed by exactly that many bytes
		 *      * `76` followed by `76` to `80` followed by exactly that many bytes
		 */
		/* BOLT #2:
		 *     - If it does, the output value MUST be set to zero so that all funds go to fees, as specified in [BOLT #3](03-transactions.md#closing-transaction).
		 */
		if (feature_negotiated(channel->peer->ld->our_features,
				       channel->peer->their_features,
				       OPT_SIMPLE_CLOSE)
		    && is_valid_op_return(script, tal_bytelen(script))
		    && amount_sat_eq(bitcoin_tx_output_get_amount_sat(tx, i),
				     AMOUNT_SAT(0)))
			continue;
		return tal_fmt(ctx,
			"output %zu goes to unknown script %s",
			i, tal_hex(ctx, script));
	}
	return NULL;
}

/* simpleclosed works out our output as our balance rounded down, minus the
 * whole fee if we are the closer.  It checks the tx it hands us, but we
 * check again rather than trust it: if we have a non-dust balance, an
 * output must pay it, less at most the fee at max_feerate_wepay.
 * Returns an error string, or NULL on success. */
static const char *close_tx_pays_us(const tal_t *ctx,
				    const struct channel *channel,
				    const struct bitcoin_tx *tx,
				    u32 max_feerate_wepay)
{
	struct amount_sat expected_amt_tous;
	bool our_output_exists = false;

	expected_amt_tous = amount_msat_to_sat_round_down(channel->our_msat);
	if (!amount_sat_sub(&expected_amt_tous,
			    expected_amt_tous,
			    amount_sat((u64)max_feerate_wepay * SIMPLE_CLOSE_WEIGHT / 1000)))
		expected_amt_tous = AMOUNT_SAT(0);

	/* A dust balance gets no output. */
	if (amount_sat_less(expected_amt_tous, channel->our_config.dust_limit))
		return NULL;

	/* close_tx_check already made sure at most one output pays to us. */
	for (size_t i = 0; i < tx->wtx->num_outputs; i++) {
		const struct wally_tx_output *out = &tx->wtx->outputs[i];
		if (!memeq(out->script, out->script_len,
			   channel->shutdown_scriptpubkey[LOCAL],
			   tal_bytelen(channel->shutdown_scriptpubkey[LOCAL])))
			continue;
		our_output_exists = true;
		if (amount_sat_greater_eq(bitcoin_tx_output_get_amount_sat(tx, i),
					  expected_amt_tous))
			return NULL;
	}

	if (!our_output_exists)
		return tal_fmt(ctx,
			       "No output pays to us, and we expect at least %s",
			       fmt_amount_sat(ctx, expected_amt_tous));
	return tal_fmt(ctx,
		       "Output to us doesn't pay enough (we expected at least %s)",
		       fmt_amount_sat(ctx, expected_amt_tous));
}

static u32 feerate_for_close(const struct channel *channel)
{
	struct lightningd *ld = channel->peer->ld;
	u32 feerate_perkw = mutual_close_feerate(ld->topology);
	if (!feerate_perkw) {
		feerate_perkw = get_feerate(channel->fee_states,
					    channel->opener, LOCAL) / 2;
		if (feerate_perkw < get_feerate_floor(ld->topology))
			feerate_perkw = get_feerate_floor(ld->topology);
	}
	return feerate_perkw;
}

/* Master receives simpleclosed_got_sig: validate remote sig, store mutual
 * close tx, and reply with txid.  drop_to_chain handles broadcast. */
static void handle_simpleclosed_our_closing_tx(struct channel *channel, const u8 *msg)
{
	struct lightningd *ld = channel->peer->ld;
	struct bitcoin_tx *tx;
	struct bitcoin_txid txid;
	struct bitcoin_signature sig;
	const u8 *funding_wscript;

	if (!fromwire_simpleclosed_our_closing_tx(tmpctx, msg, &tx, &sig)) {
		channel_internal_error(channel, "bad simpleclosed_got_sig: %s",
			tal_hex(msg, msg));
		return;
	}
	tx->chainparams = chainparams;

	/* Check it is well-formed, didn't spend too much on fees */
	const char *err = close_tx_check(tmpctx, channel, tx);
	if (!err)
		err = close_tx_pays_us(tmpctx, channel, tx,
				       channel->simple_close_feerate);
	if (err) {
		channel_internal_error(channel,
			"bad simpleclosed_got_sig: %s",
			err);
		return;
	}

	funding_wscript = bitcoin_redeem_2of2(tmpctx,
		&channel->local_funding_pubkey,
		&channel->channel_info.remote_fundingkey);
	if (!check_tx_sig(tx, 0, NULL, funding_wscript,
				&channel->channel_info.remote_fundingkey, &sig)) {
		channel_internal_error(channel,
			"bad simpleclosed_got_sig: invalid sig: %s",
			tal_hex(msg, msg));
		return;
	}

	channel_set_last_tx(channel, tx, &sig);
	wallet_channel_save(ld->wallet, channel);

	bitcoin_txid(tx, &txid);
	log_info(channel->log,
		"Simple close: stored our tx %s",
		fmt_bitcoin_txid(tmpctx, &txid));

	subd_send_msg(channel->owner,
		      take(towire_simpleclosed_our_closing_tx_reply(NULL, &txid)));
}

/* Master receives simpleclosed_their_closing_tx: validate remote sig and
 * store the mutual close tx.  drop_to_chain handles broadcast. */
static void handle_simpleclosed_their_closing_tx(struct channel *channel,
						 const u8 *msg)
{
	struct bitcoin_tx *tx;
	struct bitcoin_txid txid;
	struct bitcoin_signature sig;
	const u8 *funding_wscript;

	if (!fromwire_simpleclosed_their_closing_tx(tmpctx, msg, &tx, &sig)) {
		channel_internal_error(channel,
			"bad simpleclosed_their_closing_tx: %s",
			tal_hex(msg, msg));
		return;
	}
	tx->chainparams = chainparams;

	/* Their tx, we don't pay any fee */
	const char *err = close_tx_check(tmpctx, channel, tx);
	if (!err)
		err = close_tx_pays_us(tmpctx, channel, tx, 0);
	if (err) {
		channel_internal_error(channel,
			"bad simpleclosed_their_closing_tx: %s",
			err);
		return;
	}

	funding_wscript = bitcoin_redeem_2of2(tmpctx,
		&channel->local_funding_pubkey,
		&channel->channel_info.remote_fundingkey);
	if (!check_tx_sig(tx, 0, NULL, funding_wscript,
			&channel->channel_info.remote_fundingkey, &sig)) {
		channel_internal_error(channel,
			"bad simpleclosed_their_closing_tx: invalid sig: %s",
			tal_hex(msg, msg));
		return;
	}

	/* We don't save their tx, we just broadcast it. */
	sign_and_broadcast_their_closing(channel, tx, &sig);

	bitcoin_txid(tx, &txid);
	log_info(channel->log,
		"Simple close: broadcast their tx %s",
		fmt_bitcoin_txid(tmpctx, &txid));
}

static void delayed_drop_to_chain(struct channel *channel)
{
	log_info(channel->log, "Simple close: broadcast delay elapsed, broadcasting closing tx");
	drop_to_chain(channel->peer->ld, channel, true, NULL);
}

static void handle_simpleclosed_complete(struct channel *channel, const u8 *msg)
{
	struct lightningd *ld = channel->peer->ld;
	bool delay_broadcast;
	if (!fromwire_simpleclosed_complete(msg, &delay_broadcast)) {
		channel_internal_error(channel,
			"bad simpleclosed_complete: %s",
			tal_hex(msg, msg));
		return;
	}

	/* Don't report spurious failure when simpleclosed exits. */
	channel_set_owner(channel, NULL);
	channel_set_billboard(channel, false, NULL);

	/* Retransmission only, ignore. */
	if (channel->state != CLOSINGD_SIGEXCHANGE)
		return;

	channel_set_state(channel,
		CLOSINGD_SIGEXCHANGE,
		CLOSINGD_COMPLETE,
		REASON_UNKNOWN,
		"Simple close complete");

	if (delay_broadcast) {
		log_info(channel->log,
			"Simple close: delaying broadcast by 1 hour"
			" (peer has higher-fee tx)");
		/* Watch the funding outpoint now so onchaind starts when the
		 * peer's higher-fee tx confirms.  Also resolves any pending
		 * `close` RPC immediately rather than blocking for an hour. */
		channel_watch_funding_out(ld, channel);
		const struct bitcoin_tx **txs
			= tal_arr(tmpctx, const struct bitcoin_tx *, 1);
		txs[0] = channel->last_tx;
		resolve_close_command(ld, channel, true, txs);
		notleak(new_reltimer(ld->timers, channel,
			time_from_sec(SIMPLE_CLOSE_BROADCAST_DELAY_SECS),
			delayed_drop_to_chain, channel));
	} else {
		drop_to_chain(ld, channel, true, NULL);
	}
}

static unsigned int simpleclosed_msg(struct subd *sd, const u8 *msg,
				     const int *fds UNUSED)
{
	enum simpleclosed_wire t = fromwire_peektype(msg);

	switch (t) {
	case WIRE_SIMPLECLOSED_OUR_CLOSING_TX:
		handle_simpleclosed_our_closing_tx(sd->channel, msg);
		return 0;
	case WIRE_SIMPLECLOSED_THEIR_CLOSING_TX:
		handle_simpleclosed_their_closing_tx(sd->channel, msg);
		return 0;
	case WIRE_SIMPLECLOSED_COMPLETE:
		handle_simpleclosed_complete(sd->channel, msg);
		return 0;

	/* Inbound-only (master→daemon) — should not be received here. */
	case WIRE_SIMPLECLOSED_INIT:
	case WIRE_SIMPLECLOSED_OUR_CLOSING_TX_REPLY:
		break;
	}

	return 0;
}

void peer_start_simpleclosed(struct channel *channel, struct peer_fd *peer_fd)
{
	u8 *initmsg;
	struct amount_msat their_msat;
	int hsmfd;
	struct lightningd *ld = channel->peer->ld;
	u32 *local_wallet_index = NULL;
	struct ext_key *local_wallet_ext_key = NULL;
	u32 index_val;
	struct ext_key ext_key_val;

	if (!channel->shutdown_scriptpubkey[REMOTE]) {
		channel_internal_error(channel,
			"Can't start simpleclosed: no remote script");
		return;
	}

	hsmfd = hsm_get_client_fd(ld, &channel->peer->id, channel->dbid,
		HSM_PERM_SIGN_CLOSING_TX | HSM_PERM_COMMITMENT_POINT);
	if (hsmfd < 0) {
		log_broken(channel->log,
			"Could not get hsm fd for simpleclosed: %s",
			strerror(errno));
		force_peer_disconnect(ld, channel->peer,
			"Failed to get hsm fd for simpleclosed");
		return;
	}

	channel_set_owner(channel,
			  new_channel_subd(channel, ld, "lightning_simpleclosed", channel,
					&channel->peer->id, channel->log, true,
					simpleclosed_wire_name, simpleclosed_msg, channel_errmsg,
					channel_set_billboard, take(&peer_fd->fd), take(&hsmfd),
					NULL));

	if (!channel->owner) {
		log_broken(channel->log,
			"Could not subdaemon simpleclosed: %s",
			strerror(errno));
		force_peer_disconnect(ld, channel->peer,
			"Failed to create simpleclosed");
		return;
	}

	/* Compute their balance. */
	if (!amount_sat_sub_msat(&their_msat,
			channel->funding_sats, channel->our_msat)) {
		log_broken(channel->log,
			"our_msat overflow on simple close: %s minus %s",
			fmt_amount_sat(tmpctx, channel->funding_sats),
			fmt_amount_msat(tmpctx, channel->our_msat));
		channel_fail_permanent(channel, REASON_LOCAL,
			"our_msat overflow on simple close");
		return;
	}

	/* Wallet key for our output. */
	if (wallet_can_spend(ld->wallet,
			     channel->shutdown_scriptpubkey[LOCAL],
			     tal_bytelen(channel->shutdown_scriptpubkey[LOCAL]),
			     &index_val, NULL)) {
		if (bip32_key_from_parent(ld->bip32_base, index_val,
					  BIP32_FLAG_KEY_PUBLIC,
					  &ext_key_val) != WALLY_OK) {
			channel_internal_error(channel,
					       "Could not derive ext public key");
			return;
		}
		local_wallet_index = &index_val;
		local_wallet_ext_key = &ext_key_val;
	}

	channel->simple_close_feerate = feerate_for_close(channel);
	initmsg = towire_simpleclosed_init(tmpctx, chainparams, &channel->cid,
		&channel->funding, channel->funding_sats,
		&channel->local_funding_pubkey,
		&channel->channel_info.remote_fundingkey,
		amount_msat_to_sat_round_down(channel->our_msat),
		amount_msat_to_sat_round_down(their_msat),
		channel->our_config.dust_limit, channel->simple_close_feerate, local_wallet_index,
		local_wallet_ext_key, channel->shutdown_scriptpubkey[LOCAL],
		channel->shutdown_scriptpubkey[REMOTE], channel->opener);

	subd_send_msg(channel->owner, take(initmsg));
}
