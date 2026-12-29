#include "config.h"
#include <bitcoin/feerate.h>
#include <bitcoin/script.h>
#include <ccan/array_size/array_size.h>
#include <ccan/asort/asort.h>
#include <ccan/tal/str/str.h>
#include <channeld/channeld_wiregen.h>
#include <common/addr.h>
#include <common/channel_id.h>
#include <common/features.h>
#include <common/htlc_trim.h>
#include <common/initial_commit_tx.h>
#include <common/json_channel_type.h>
#include <common/json_command.h>
#include <common/memleak.h>
#include <common/psbt_open.h>
#include <common/timeout.h>
#include <common/version.h>
#include <common/wire_error.h>
#include <connectd/connectd_wiregen.h>
#include <errno.h>
#include <hsmd/hsmd_wiregen.h>
#include <lightningd/anchorspend.h>
#include <lightningd/channel.h>
#include <lightningd/channel_control.h>
#include <lightningd/channel_gossip.h>
#include <lightningd/closed_channel.h>
#include <lightningd/closing_control.h>
#include <lightningd/connect_control.h>
#include <lightningd/dual_open_control.h>
#include <lightningd/hsm_control.h>
#include <lightningd/memdump.h>
#include <lightningd/notification.h>
#include <lightningd/onchain_control.h>
#include <lightningd/opening_common.h>
#include <lightningd/opening_control.h>
#include <lightningd/peer_control.h>
#include <lightningd/peer_fd.h>
#include <lightningd/peer_htlcs.h>
#include <lightningd/plugin_hook.h>
#include <onchaind/onchaind_wiregen.h>
#include <openingd/dualopend_wiregen.h>
#include <openingd/openingd_wiregen.h>
#include <unistd.h>

/* Maximum simultaneous channel opens we'll negotiate with a single peer,
 * counting both single- (open_channel) and dual-funded (open_channel2)
 * attempts.  Each in-flight open holds an uncommitted/unsaved channel, HSM
 * state, descriptors and an openingd/dualopend subdaemon, so we bound how many
 * a peer may keep open at once.  A channel the peer opened keeps counting
 * until its funding tx confirms - until then, nothing proves it exists. */
#define MAX_INFLIGHT_OPENS 3

/* FIXME: Reorder! */
static void peer_disconnected(struct lightningd *ld,
			      const struct node_id *id,
			      u64 connectd_counter,
			      u64 connected_time_nsec,
			      bool fail_connect_attempts);

/* Common pattern: create a sockpair for this channel, return one as a peer_fd */
struct peer_fd *sockpair(const tal_t *ctx, struct channel *channel,
			 int *otherfd, const u8 **warning)
{
	int fds[2];

	if (socketpair(AF_LOCAL, SOCK_STREAM, 0, fds) != 0) {
		/* Note: preserves errno! */
		log_broken(channel->log,
			   "Failed to create socketpair: %s",
			   strerror(errno));
		if (warning)
			*warning = towire_warningfmt(ctx, &channel->cid,
						     "Trouble in paradise?");
		return NULL;
	}
	*otherfd = fds[1];
	return new_peer_fd(ctx, fds[0]);
}

static void destroy_peer(struct peer *peer)
{
	peer_node_id_map_del(peer->ld->peers, peer);
	if (peer->dbid)
		peer_dbid_map_del(peer->ld->peers_by_dbid, peer);
}

void peer_set_dbid(struct peer *peer, u64 dbid)
{
	assert(!peer->dbid);
	assert(dbid);
	peer->dbid = dbid;
	peer_dbid_map_add(peer->ld->peers_by_dbid, peer);
}

struct peer *new_peer(struct lightningd *ld, u64 dbid,
		      const struct node_id *id,
		      const struct wireaddr_internal *addr,
		      const struct wireaddr *last_known_addr,
		      const u8 *their_features,
		      bool connected_incoming)
{
	/* We are owned by our channels, and freed manually by destroy_channel */
	struct peer *peer = tal(NULL, struct peer);

	peer->ld = ld;
	peer->dbid = dbid;
	peer->id = *id;
	peer->uncommitted_channel = NULL;
	peer->addr = *addr;
	peer->last_known_addr = tal_dup_or_null(peer, struct wireaddr, last_known_addr);
	peer->connected_incoming = connected_incoming;
	peer->remote_addr = NULL;
	list_head_init(&peer->channels);
	peer->direction = node_id_idx(&peer->ld->our_nodeid, &peer->id);
	peer->connected = PEER_DISCONNECTED;
	peer->last_connect_attempt.ts.tv_sec
		= peer->last_connect_attempt.ts.tv_nsec = 0;
	if (their_features)
		peer->their_features = tal_dup_talarr(peer, u8, their_features);
	else
		peer->their_features = NULL;

	peer->unknown_channel_reestablishes = 0;
	peer->dev_ignore_htlcs = false;

	peer_node_id_map_add(ld->peers, peer);
	if (dbid)
		peer_dbid_map_add(ld->peers_by_dbid, peer);
	tal_add_destructor(peer, destroy_peer);
	return peer;
}

static void delete_peer(struct peer *peer)
{
	assert(list_empty(&peer->channels));
	assert(!peer->uncommitted_channel);
	/* If it only ever existed because of uncommitted channel, it won't
	 * be in the database */
	if (peer->dbid != 0)
		wallet_delete_peer_if_unused(peer->ld->wallet, peer->dbid);
	tal_free(peer);
}

/* Last one out deletes peer. */
void maybe_delete_peer(struct peer *peer)
{
	if (!list_empty(&peer->channels))
		return;
	if (peer->uncommitted_channel) {
		/* This isn't sufficient to keep it in db! */
		if (peer->dbid != 0) {
			wallet_delete_peer_if_unused(peer->ld->wallet, peer->dbid);
			peer_dbid_map_del(peer->ld->peers_by_dbid, peer);
			peer->dbid = 0;
		}
		return;
	}
	/* Maybe it's reconnected / reconnecting? */
	if (peer->connected != PEER_DISCONNECTED)
		return;
	delete_peer(peer);
}

void peer_channels_cleanup(struct peer *peer)
{
	struct channel *c, **channels;

	/* Freeing channels can free peer, so gather first. */
	channels = tal_arr(tmpctx, struct channel *, 0);
	list_for_each(&peer->channels, c, list)
		tal_arr_expand(&channels, c);

	if (peer->uncommitted_channel) {
		/* Frees peer if no channels */
		kill_uncommitted_channel(peer->uncommitted_channel,
					 "Disconnected");
	} else if (tal_count(channels) == 0)
		/* Was completely idle. */
		tal_free(peer);

	for (size_t i = 0; i < tal_count(channels); i++) {
		c = channels[i];
		if (channel_state_wants_peercomms(c->state)) {
			channel_cleanup_commands(c, "Disconnected");
			channel_fail_transient(c, true, "Disconnected");
		} else if (channel_state_uncommitted(c->state)) {
			channel_unsaved_close_conn(c, "Disconnected");
		}
	}
}

struct peer *find_peer_by_dbid(struct lightningd *ld, u64 dbid)
{
	return peer_dbid_map_get(ld->peers_by_dbid, dbid);
}

struct peer *peer_by_id(struct lightningd *ld, const struct node_id *id)
{
	return peer_node_id_map_get(ld->peers, id);
}

struct peer *peer_from_json(struct lightningd *ld,
			    const char *buffer,
			    const jsmntok_t *peeridtok)
{
	struct node_id peerid;

	if (!json_to_node_id(buffer, peeridtok, &peerid))
		return NULL;

	return peer_by_id(ld, &peerid);
}

u8 *p2wpkh_for_keyidx(const tal_t *ctx, struct lightningd *ld, u64 keyidx)
{
	struct pubkey shutdownkey;

	/* Use BIP86 derivation if wallet has BIP86 base, otherwise use BIP32 */
	if (ld->bip86_base) {
		bip86_pubkey(ld, &shutdownkey, keyidx);
	} else {
		bip32_pubkey(ld, &shutdownkey, keyidx);
	}
	return scriptpubkey_p2wpkh(ctx, &shutdownkey);
}

u8 *p2tr_for_keyidx(const tal_t *ctx, struct lightningd *ld, u64 keyidx)
{
	struct pubkey shutdownkey;

	/* Use BIP86 derivation if wallet has BIP86 base, otherwise use BIP32 */
	if (ld->bip86_base) {
		bip86_pubkey(ld, &shutdownkey, keyidx);
	} else {
		bip32_pubkey(ld, &shutdownkey, keyidx);
	}

	return scriptpubkey_p2tr(ctx, &shutdownkey);
}

/* BOLT #2:
 * A node:
 *   - MUST NOT broadcast old (revoked) commitment transactions,
 *     - Note: doing so will allow the other node to seize all channel funds.
 *   - SHOULD NOT sign commitment transactions, unless it's about to broadcast
 *   them (due to a failed connection),
 *     - Note: this is to reduce the above risk.
 */
static struct bitcoin_tx *sign_last_tx(const tal_t *ctx,
				       const struct channel *channel,
				       const struct bitcoin_tx *last_tx,
				       const struct bitcoin_signature *last_sig,
				       const struct pubkey *remote_fundingkey)
{
	struct lightningd *ld = channel->peer->ld;
	struct bitcoin_signature sig;
	const u8 *msg;
	u8 **witness;
	u64 commit_index = channel->next_index[LOCAL] - 1;
	struct bitcoin_tx *tx = clone_bitcoin_tx(ctx, last_tx);

	assert(!tx->wtx->inputs[0].witness);
	msg = towire_hsmd_sign_commitment_tx(NULL,
					     &channel->peer->id,
					     channel->dbid,
					     tx,
					     remote_fundingkey,
					     commit_index);

	msg = hsm_sync_req(tmpctx, ld, take(msg));
	if (!fromwire_hsmd_sign_commitment_tx_reply(msg, &sig))
		fatal("HSM gave bad sign_commitment_tx_reply %s",
		      tal_hex(tmpctx, msg));

	witness =
	    bitcoin_witness_2of2(tx, last_sig,
				 &sig, remote_fundingkey,
				 &channel->local_funding_pubkey);

	bitcoin_tx_input_set_witness(tx, 0, take(witness));
	return tx;
}

/* The peer may use a new funding key for a splice: that inflight's
 * commitment spends the splice output, not the current funding. */
static const struct pubkey *
inflight_remote_fundingkey(const struct channel_inflight *inflight)
{
	if (inflight->funding->splice_remote_funding)
		return inflight->funding->splice_remote_funding;
	return &inflight->channel->channel_info.remote_fundingkey;
}

bool invalid_last_tx(const struct bitcoin_tx *tx)
{
	/* This problem goes back further, but was discovered just before the
	 * 0.7.1 release. */
#ifdef COMPAT_V070
	/* Old bug had commitment txs with no outputs; bitcoin_txid asserts. */
	return !tx || !tx->wtx || tx->wtx->num_outputs == 0;
#else
	return false;
#endif
}

static bool commit_tx_send_finished(struct channel *channel,
				    const struct bitcoin_tx *tx,
				    bool success,
				    const char *err,
				    struct anchor_details *adet)
{
	struct bitcoin_txid txid;

	bitcoin_txid(tx, &txid);

	/* If it's already mined, stop retransmitting, stop boosting. */
	if (wallet_transaction_height(channel->peer->ld->wallet, &txid) != 0) {
		tal_free(adet);
		return true;
	}

	/* Boost (if possible), and keep trying! */
	commit_tx_boost(channel, adet, success);
	return false;
}

static struct bitcoin_tx *sign_and_send_last(const tal_t *ctx,
					     struct lightningd *ld,
					     struct channel *channel,
					     const char *cmd_id,
					     const struct bitcoin_tx *last_tx,
					     const struct bitcoin_signature *last_sig,
					     const struct pubkey *remote_fundingkey)
{
	struct bitcoin_txid txid;
	struct anchor_details *adet;
	struct bitcoin_tx *tx;

	tx = sign_last_tx(ctx, channel, last_tx, last_sig,
			  remote_fundingkey);
	bitcoin_txid(tx, &txid);
	wallet_transaction_add(ld->wallet, tx->wtx, 0, 0);
	wallet_extract_owned_outputs(ld->wallet, tx->wtx, false, NULL, NULL);

	/* Remember anchor information for commit_tx_boost */
	adet = create_anchor_details(NULL, channel, tx);

	/* Keep broadcasting until we say stop (can fail due to dup,
	 * if they beat us to the broadcast). */
	broadcast_tx(channel, ld->topology, channel, tx, cmd_id, false, 0,
		     commit_tx_send_finished, NULL, take(adet));

	return tx;
}

/* Normally we only sign and broadcast our last_tx, but in the case of
 * simple close, we want to broadcast theirs, but we don't bother
 * saving it.  We'll close the channel if/when we see it onchain. */
void sign_and_broadcast_their_closing(struct channel *channel,
				      struct bitcoin_tx *tx,
				      const struct bitcoin_signature *their_sig)
{
	struct lightningd *ld = channel->peer->ld;
	struct bitcoin_tx *signed_tx;

	/* We shouldn't get here, but in case we do. */
	if (channel->withheld) {
		log_broken(channel->log,
			 "Withheld channel: should not have mutual close!");
		return;
	}

	signed_tx = sign_last_tx(NULL, channel, tx, their_sig,
				 &channel->channel_info.remote_fundingkey);
	broadcast_tx(channel, ld->topology, channel, take(signed_tx),
		     cmd_id_from_close_command(tmpctx, ld, channel),
		     false, 0, NULL, NULL, NULL);
}

/* FIXME: reorder! */
static enum watch_result funding_spent(struct channel *channel,
				       const struct bitcoin_tx *tx,
				       size_t inputnum UNUSED,
				       const struct block *block);

/* We coop-closed channel: if another inflight confirms, force close */
static void closed_inflight_splice_found(struct lightningd *ld,
					 const struct bitcoin_tx *tx,
					 u32 outnum,
					 const struct txlocator *loc,
					 struct channel_inflight *inflight)
{
	/* This is now the main tx. */
	update_channel_from_inflight(ld, inflight->channel, inflight, false);
	channel_fail_saw_onchain(inflight->channel,
				 REASON_UNKNOWN,
				 tx,
				 "Inflight tx confirmed after mutual close");
}

void drop_to_chain(struct lightningd *ld, struct channel *channel,
		   bool cooperative,
		   const struct bitcoin_tx *unilateral_tx)
{
	struct channel_inflight *inflight;
	const char *cmd_id;

	/* If we withheld the funding tx, we simply close */
	if (channel->withheld) {
		struct htlc_out_map_iter outi;
		struct htlc_out *hout;

		log_info(channel->log,
			 "Withheld channel: not sending a close transaction");

		for (hout = htlc_out_map_first(ld->htlcs_out, &outi);
		     hout;
		     hout = htlc_out_map_next(ld->htlcs_out, &outi)) {
			if (hout->key.channel != channel)
				continue;
			/* Has already been settled or failed */
			if (!hout->in
			    || hout->in->badonion != 0
			    || hout->in->failonion
			    || hout->in->preimage)
				continue;
			local_fail_in_htlc(hout->in,
					   take(towire_permanent_channel_failure(NULL)));
		}

		/* Unreserve any UTXOs from the withheld funding PSBT */
		if (channel->funding_psbt) {
			for (size_t i = 0; i < channel->funding_psbt->num_inputs; i++) {
				struct bitcoin_outpoint outpoint;
				struct utxo *utxo;

				wally_psbt_input_get_outpoint(
					&channel->funding_psbt->inputs[i], &outpoint);
				utxo = wallet_utxo_get(tmpctx, ld->wallet, &outpoint);
				if (!utxo || utxo->status != OUTPUT_STATE_RESERVED)
					continue;

				wallet_unreserve_utxo(ld->wallet, utxo,
						      get_block_height(ld->topology),
						      utxo->reserved_til);
			}
		}

		resolve_close_command(ld, channel, cooperative,
				      tal_arr(tmpctx, const struct bitcoin_tx *, 0));
		free_htlcs(ld, channel);
		delete_channel(channel, false);
		return;
	}

	/* If we're not already (e.g. close before channel fully open),
	 * make sure we're watching for the funding spend */
	if (!channel->funding_spend_watch) {
		log_debug(channel->log, "Adding funding_spend_watch");
		channel->funding_spend_watch = watch_txo(channel,
							 ld->topology, channel,
							 &channel->funding,
							 funding_spent);
	}

	/* If this was triggered by a close command, get a copy of the cmd id */
	cmd_id = cmd_id_from_close_command(tmpctx, ld, channel);

	/* Set close attempt height (for anchor rexmission) */
	if (channel->close_attempt_height == 0) {
		channel->close_attempt_height = get_block_height(ld->topology);
		wallet_channel_save(channel->peer->ld->wallet, channel);
	}

	/* BOLT #2:
	 *
	 * - if `next_revocation_number` is greater than expected
	 *   above, AND `your_last_per_commitment_secret` is correct for that
	 *   `next_revocation_number` minus 1:
	 *      - MUST NOT broadcast its commitment transaction.
	 */
	if (channel->has_future_per_commitment_point && !cooperative) {
		log_broken(channel->log,
			   "Cannot broadcast our commitment tx:"
			   " they have a future one");
	} else if (channel_state_open_uncommitted(channel->state)) {
		/* There's no commitment transaction, we can
		 * safely forget this channel */
		log_info(channel->log,
			 "Initialized channel (v2) received error"
			 ", we're deleting the channel");
	} else if (invalid_last_tx(channel->last_tx)) {
		log_broken(channel->log,
			   "Cannot broadcast our commitment tx:"
			   " it's invalid! (ancient channel?)");
	} else if (unilateral_tx) {
		struct bitcoin_txid txid;
		const struct bitcoin_tx **txs = tal_arr(tmpctx, const struct bitcoin_tx *, 1);
		bitcoin_txid(unilateral_tx, &txid);

		log_unusual(channel->log,
			    "Not dropping our unilateral close onchain since "
			    "we already saw %s confirm.",
			    fmt_bitcoin_txid(tmpctx, &txid));

		/* If we were waiting for a close, this is it (expects array of txs!) */
		txs[0] = unilateral_tx;
		resolve_close_command(ld, channel, cooperative, txs);
	} else {
		const struct bitcoin_tx **txs = tal_arr(tmpctx, const struct bitcoin_tx*, 0);

		/* We need to drop *every* commitment transaction to chain:
		 * only one funding can end up confirmed, and until we know
		 * which, each candidate's commitment is the one that would
		 * close it.  Skipping channel->last_tx whenever an inflight
		 * existed left the live channel's commitment unpublished when
		 * the splice never confirmed, and let the peer settle that
		 * branch on its own terms. */
		if (!cooperative) {
			bool have_current = false;
			struct bitcoin_txid current_txid;

			bitcoin_txid(channel->last_tx, &current_txid);
			list_for_each(&channel->inflights, inflight, list) {
				struct bitcoin_txid txid;

				if (!inflight->last_tx)
					continue;
				/* Before a dual-funding candidate is promoted,
				 * channel->last_tx is the latest attempt's
				 * commitment: don't send it twice. */
				bitcoin_txid(inflight->last_tx, &txid);
				if (bitcoin_txid_eq(&txid, &current_txid))
					have_current = true;
				tal_arr_expand(&txs, sign_and_send_last(tmpctx,
									ld,
									channel,
									cmd_id,
									inflight->last_tx,
									&inflight->last_sig,
									inflight_remote_fundingkey(inflight)));
			}
			if (!have_current)
				tal_arr_expand(&txs, sign_and_send_last(tmpctx, ld,
									channel, cmd_id,
									channel->last_tx,
									&channel->last_sig,
									&channel->channel_info.remote_fundingkey));
		} else {
			tal_arr_expand(&txs, sign_and_send_last(tmpctx, ld,
								channel, cmd_id,
								channel->last_tx,
								&channel->last_sig,
								&channel->channel_info.remote_fundingkey));
		}

		resolve_close_command(ld, channel, cooperative, txs);
	}

	/* In cooperative mode, we're assuming that we closed the right one:
	 * this might not happen if we're splicing, or dual-funding still
	 * opening.  So, if we get any unexpected inflight confirming, we
	 * force close. */
	if (cooperative) {
		list_for_each(&channel->inflights, inflight, list) {
			const struct pubkey *remote_funding;
			const u8 *funding_wscript;

			if (bitcoin_outpoint_eq(&inflight->funding->outpoint,
						&channel->funding)) {
				continue;
			}
			remote_funding = inflight->funding->splice_remote_funding;
			if (!remote_funding)
				remote_funding = &channel->channel_info.remote_fundingkey;
			funding_wscript = bitcoin_redeem_2of2(tmpctx,
							      &channel->local_funding_pubkey,
							      remote_funding);
			watch_scriptpubkey(inflight, ld->topology,
					   take(scriptpubkey_p2wsh(NULL, funding_wscript)),
					   &inflight->funding->outpoint,
					   inflight->funding->total_funds,
					   closed_inflight_splice_found,
					   inflight);
		}
	}
}

void resend_closing_transactions(struct lightningd *ld)
{
	struct peer *peer;
	struct channel *channel;
	struct peer_node_id_map_iter it;

	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		list_for_each(&peer->channels, channel, list) {
			switch (channel->state) {
			case CHANNELD_AWAITING_LOCKIN:
			case CHANNELD_NORMAL:
			case DUALOPEND_OPEN_INIT:
			case DUALOPEND_OPEN_COMMIT_READY:
			case DUALOPEND_OPEN_COMMITTED:
			case DUALOPEND_AWAITING_LOCKIN:
			case CHANNELD_AWAITING_SPLICE:
			case CHANNELD_SHUTTING_DOWN:
			case CLOSINGD_SIGEXCHANGE:
			case FUNDING_SPEND_SEEN:
			case ONCHAIN:
			case CLOSED:
				continue;
			case CLOSINGD_COMPLETE:
				drop_to_chain(ld, channel, true, NULL);
				continue;
			case AWAITING_UNILATERAL:
				drop_to_chain(ld, channel, false, NULL);
				continue;
			}
			abort();
		}
	}
}

static void resend_funding_done(struct bitcoind *bitcoind,
				bool success,
				const char *msg,
				struct channel *channel)
{
	if (success)
		log_info(channel->log, "Successfully rexmitted funding tx");
	else
		log_unusual(channel->log, "Failed to re-transmit funding tx: %s", msg);
}

void resend_opening_transactions(struct lightningd *ld)
{
	struct peer *peer;
	struct channel *channel;
	struct peer_node_id_map_iter it;

	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		list_for_each(&peer->channels, channel, list) {
			struct wally_tx *wtx;
			/* Only states where the funding/splice tx might
			 * still be unconfirmed.  channel->depth can't be
			 * used here: it's reset to 0 on DB load and only
			 * repopulated once topology starts. */
			if (channel->state != CHANNELD_AWAITING_LOCKIN
			    && channel->state != DUALOPEND_AWAITING_LOCKIN
			    && channel->state != CHANNELD_AWAITING_SPLICE)
				continue;
			if (!channel->funding_psbt || channel->withheld)
				continue;
			wtx = psbt_final_tx(tmpctx, channel->funding_psbt);
			if (!wtx)
				continue;
			bitcoind_sendrawtx(channel,
					   ld->topology->bitcoind,
					   NULL,
					   tal_hex(tmpctx,
						   linearize_wtx(tmpctx, wtx)),
					   false, resend_funding_done, channel);
		}
	}
}

void channel_errmsg(struct channel *channel,
		    struct peer_fd *peer_fd,
		    const char *desc,
		    const u8 *err_for_them,
		    bool disconnect,
		    bool warning)
{
	/* Clean up any in-progress open attempts */
	channel_cleanup_commands(channel, desc);

	if (channel_state_uncommitted(channel->state)) {
		log_info(channel->log, "%s", "Unsaved peer failed."
			 " Deleting channel.");
		delete_channel(channel, false);
		return;
	}

	/* No peer_fd means a subd crash or disconnection. */
	if (!peer_fd) {
		/* If the channel is unsaved, we forget it */
		channel_fail_transient(channel, disconnect, "%s: %s",
				       channel->owner->name, desc);
		return;
	}

	/* Do we have an error to send? */
	if (err_for_them && !channel->error && !warning)
		channel->error = tal_dup_talarr(channel, u8, err_for_them);

	/* LND sends "internal error" and we close the channel.  But
	 * prior to 0.11 we would turn this into a warning, and they
	 * would recover after a reconnect.  So we downgrade, but snark
	 * about it in the logs. */
	if (!err_for_them && strends(desc, "internal error")) {
		channel_fail_transient(channel, disconnect, "%s: %s",
				       channel->owner->name,
				       "lnd sent 'internal error':"
				       " let's give it some space");
		return;
	}

	/* This is us, sending a warning.  */
	if (warning) {
		channel_fail_transient(channel, disconnect, "%s sent %s",
				       channel->owner->name,
				       desc);
		return;
	}

	/* BOLT #1:
	 *
	 * A sending node:
	 *...
	 *   - when sending `error`:
	 *     - MUST fail the channel(s) referred to by the error message.
	 *     - MAY set `channel_id` to all zero to indicate all channels.
	 */
	/* FIXME: Close if it's an all-channels error sent or rcvd */

	/* BOLT #1:
	 *
	 * A sending node:
	 *...
	 *  - when sending `error`:
	 *    - MUST fail the channel(s) referred to by the error message.
	 *    - MAY set `channel_id` to all zero to indicate all channels.
	 *...
	 * The receiving node:
	 *  - upon receiving `error`:
	 *    - if `channel_id` is all zero:
	 *       - MUST fail all channels with the sending node.
	 *    - otherwise:
	 *      - MUST fail the channel referred to by `channel_id`, if that channel is with the
	 *        sending node.
	 */

	/* FIXME: We don't close all channels */
	/* We should immediately forget the channel if we receive error during
	 * CHANNELD_AWAITING_LOCKIN if we are fundee. */
	if (!err_for_them && channel->opener == REMOTE
	    && channel->state == CHANNELD_AWAITING_LOCKIN)
		channel_fail_forget(channel, "%s: %s %s",
				    channel->owner->name,
				    err_for_them ? "sent" : "received", desc);
	else
		channel_fail_permanent(channel,
				       err_for_them ? REASON_LOCAL : REASON_PROTOCOL,
				       "%s: %s %s",
				       channel->owner->name,
				       err_for_them ? "sent" : "received", desc);
}

static void json_add_htlcs(struct lightningd *ld,
			   struct json_stream *response,
			   const struct channel *channel)
{
	/* FIXME: make per-channel htlc maps! */
	const struct htlc_in *hin;
	struct htlc_in_map_iter ini;
	const struct htlc_out *hout;
	struct htlc_out_map_iter outi;
	u32 local_feerate = get_feerate(channel->fee_states,
					channel->opener, LOCAL);

	/* FIXME: Add more fields. */
	json_array_start(response, "htlcs");
	for (hin = htlc_in_map_first(ld->htlcs_in, &ini);
	     hin;
	     hin = htlc_in_map_next(ld->htlcs_in, &ini)) {
		if (hin->key.channel != channel)
			continue;

		json_object_start(response, NULL);
		json_add_string(response, "direction", "in");
		json_add_u64(response, "id", hin->key.id);
		json_add_amount_msat(response, "amount_msat", hin->msat);
		json_add_u32(response, "expiry", hin->cltv_expiry);
		json_add_sha256(response, "payment_hash", &hin->payment_hash);
		json_add_string(response, "state",
				htlc_state_name(hin->hstate));
		if (htlc_is_trimmed(REMOTE, hin->msat, local_feerate,
				    channel->our_config.dust_limit, LOCAL,
				    channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED),
				    channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX)))
			json_add_bool(response, "local_trimmed", true);
		if (hin->status != NULL)
			json_add_string(response, "status", hin->status);
		json_object_end(response);
	}

	for (hout = htlc_out_map_first(ld->htlcs_out, &outi);
	     hout;
	     hout = htlc_out_map_next(ld->htlcs_out, &outi)) {
		if (hout->key.channel != channel)
			continue;

		json_object_start(response, NULL);
		json_add_string(response, "direction", "out");
		json_add_u64(response, "id", hout->key.id);
		json_add_amount_msat(response, "amount_msat", hout->msat);
		json_add_u64(response, "expiry", hout->cltv_expiry);
		json_add_sha256(response, "payment_hash", &hout->payment_hash);
		json_add_string(response, "state",
				htlc_state_name(hout->hstate));
		if (htlc_is_trimmed(LOCAL, hout->msat, local_feerate,
				    channel->our_config.dust_limit, LOCAL,
				    channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED),
				    channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX)))
			json_add_bool(response, "local_trimmed", true);
		json_object_end(response);
	}
	json_array_end(response);
}

/* Fee a commitment transaction would currently cost */
static struct amount_sat commit_txfee(const struct channel *channel,
				      struct amount_msat amount,
				      enum side side)
{
	/* FIXME: make per-channel htlc maps! */
	const struct htlc_in *hin;
	struct htlc_in_map_iter ini;
	const struct htlc_out *hout;
	struct htlc_out_map_iter outi;
	struct lightningd *ld = channel->peer->ld;
	size_t num_untrimmed_htlcs = 0;
	u32 feerate = get_feerate(channel->fee_states,
				  channel->opener, side);
	struct amount_sat dust_limit;
	struct amount_sat fee;
	bool option_anchor_outputs = channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED);
	bool option_anchors_zero_fee_htlc_tx = channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX);

	if (side == LOCAL)
		dust_limit = channel->our_config.dust_limit;
	if (side == REMOTE)
		dust_limit = channel->channel_info.their_config.dust_limit;

	/* Assume we tried to add "amount" */
	if (!htlc_is_trimmed(side, amount, feerate, dust_limit, side,
			     option_anchor_outputs, option_anchors_zero_fee_htlc_tx))
		num_untrimmed_htlcs++;

	for (hin = htlc_in_map_first(ld->htlcs_in, &ini);
	     hin;
	     hin = htlc_in_map_next(ld->htlcs_in, &ini)) {
		if (hin->key.channel != channel)
			continue;
		if (!htlc_is_trimmed(!side, hin->msat, feerate, dust_limit,
				     side, option_anchor_outputs, option_anchors_zero_fee_htlc_tx))
			num_untrimmed_htlcs++;
	}
	for (hout = htlc_out_map_first(ld->htlcs_out, &outi);
	     hout;
	     hout = htlc_out_map_next(ld->htlcs_out, &outi)) {
		if (hout->key.channel != channel)
			continue;
		if (!htlc_is_trimmed(side, hout->msat, feerate, dust_limit,
				     side, option_anchor_outputs, option_anchors_zero_fee_htlc_tx))
			num_untrimmed_htlcs++;
	}

	/*
	 * BOLT #2:
	 * A sending node:
	 *...
	 * - SHOULD NOT offer `amount_msat` if, after adding that HTLC to its
	 *   commitment transaction, its remaining balance doesn't allow it to
	 *   pay the commitment transaction fee when receiving or sending a
	 *   future additional non-dust HTLC while maintaining its channel
	 *   reserve. It is recommended that this "fee spike buffer" can
	 *   handle twice the current `feerate_per_kw` to ensure
	 *   predictability between implementations.
	 */
	fee = commit_tx_base_fee(marginal_feerate(feerate), num_untrimmed_htlcs + 1,
				 option_anchor_outputs, option_anchors_zero_fee_htlc_tx);

	if (option_anchor_outputs || option_anchors_zero_fee_htlc_tx) {
		/* BOLT #3:
		 * If `option_anchors` applies to the commitment
		 * transaction, also subtract two times the fixed anchor size
		 * of 330 sats from the funder (either `to_local` or
		 * `to_remote`).
		 */
		if (!amount_sat_add(&fee, fee, AMOUNT_SAT(660)))
			; /* fee is somehow astronomical already.... */
	}

	return fee;
}

static void subtract_offered_htlcs(const struct channel *channel,
				   struct amount_msat *amount)
{
	const struct htlc_out *hout;
	struct htlc_out_map_iter outi;
	struct lightningd *ld = channel->peer->ld;

	for (hout = htlc_out_map_first(ld->htlcs_out, &outi);
	     hout;
	     hout = htlc_out_map_next(ld->htlcs_out, &outi)) {
		if (hout->key.channel != channel)
			continue;
		if (!amount_msat_deduct(amount, hout->msat))
			*amount = AMOUNT_MSAT(0);
	}
}

static void subtract_received_htlcs(const struct channel *channel,
				    struct amount_msat *amount)
{
	const struct htlc_in *hin;
	struct htlc_in_map_iter ini;
	struct lightningd *ld = channel->peer->ld;

	for (hin = htlc_in_map_first(ld->htlcs_in, &ini);
	     hin;
	     hin = htlc_in_map_next(ld->htlcs_in, &ini)) {
		if (hin->key.channel != channel)
			continue;
		if (!amount_msat_deduct(amount, hin->msat))
			*amount = AMOUNT_MSAT(0);
	}
}

struct amount_msat channel_amount_spendable(const struct channel *channel)
{
	struct amount_msat spendable;
	bool wumbo;

	/* Compute how much we can send via this channel in one payment. */
	if (!amount_msat_sub_sat(&spendable,
				 channel->our_msat,
				 channel->channel_info.their_config.channel_reserve))
		return AMOUNT_MSAT(0);

	/* Take away any currently-offered HTLCs. */
	subtract_offered_htlcs(channel, &spendable);

	/* If we're opener, subtract txfees we'll need to spend this */
	if (channel->opener == LOCAL) {
		if (!amount_msat_deduct_sat(&spendable,
					    commit_txfee(channel, spendable,
							 LOCAL)))
			return AMOUNT_MSAT(0);
	}

	/* We can't offer an HTLC less than the other side will accept. */
	if (amount_msat_less(spendable,
			     channel->channel_info.their_config.htlc_minimum))
		return AMOUNT_MSAT(0);

	wumbo = feature_negotiated(channel->peer->ld->our_features,
				   channel->peer->their_features,
				   OPT_LARGE_CHANNELS);

	/* We can't offer an HTLC over the max payment threshold either. */
	if (amount_msat_greater(spendable, chainparams->max_payment)
	    && !wumbo) {
		spendable = chainparams->max_payment;
	}

	return spendable;
}

struct amount_msat channel_amount_receivable(const struct channel *channel)
{
	struct amount_msat their_msat, receivable;
	bool wumbo;

	/* Compute how much we can receive via this channel in one payment */
	if (!amount_sat_sub_msat(&their_msat,
				 channel->funding_sats, channel->our_msat))
		their_msat = AMOUNT_MSAT(0);

	if (!amount_msat_sub_sat(&receivable,
				 their_msat,
				 channel->our_config.channel_reserve))
		return AMOUNT_MSAT(0);

	/* Take away any currently-offered HTLCs. */
	subtract_received_htlcs(channel, &receivable);

	/* If they're opener, subtract txfees they'll need to spend this */
	if (channel->opener == REMOTE) {
		if (!amount_msat_deduct_sat(&receivable,
					    commit_txfee(channel,
							 receivable, REMOTE)))
			return AMOUNT_MSAT(0);
	}

	/* They can't offer an HTLC less than what we will accept. */
	if (amount_msat_less(receivable, channel->our_config.htlc_minimum))
		return AMOUNT_MSAT(0);

	wumbo = feature_negotiated(channel->peer->ld->our_features,
				   channel->peer->their_features,
				   OPT_LARGE_CHANNELS);

	/* They can't offer an HTLC over the max payment threshold either. */
	if (amount_msat_greater(receivable, chainparams->max_payment)
	    && !wumbo) {
		receivable = chainparams->max_payment;
	}

	return receivable;
}

static void NON_NULL_ARGS(1, 2, 4, 5) json_add_channel(struct command *cmd,
						       struct json_stream *response,
						       const char *key,
						       const struct channel *channel,
						       const struct peer *peer)
{
	struct lightningd *ld = cmd->ld;
	struct amount_msat funding_msat;
	struct amount_sat peer_funded_sats;
	const struct peer_update *peer_update;
	u32 feerate;
	bool has_valid_inflights;

	json_object_start(response, key);
	json_add_node_id(response, "peer_id", &peer->id);
	json_add_bool(response, "peer_connected", peer->connected == PEER_CONNECTED);
	if (peer->connected == PEER_CONNECTED) {
		json_add_bool(response, "reestablished", channel->reestablished);
	}
	json_add_channel_type(response, "channel_type", channel->type);
	if (channel->ignore_fee_limits) {
		json_add_bool(response, "ignore_fee_limits", channel->ignore_fee_limits);
	}
	/* This reflects current gossip */
	json_object_start(response, "updates");
	json_object_start(response, "local");
	json_add_amount_msat(response,
			     "htlc_minimum_msat",
			     channel->htlc_minimum_msat);
	json_add_amount_msat(response,
			     "htlc_maximum_msat",
			     channel->htlc_maximum_msat);
	json_add_u32(response, "cltv_expiry_delta", ld->config.cltv_expiry_delta);
	json_add_amount_msat(response, "fee_base_msat",
			     amount_msat(channel->feerate_base));
	json_add_u32(response, "fee_proportional_millionths",
		     channel->feerate_ppm);
	json_object_end(response);

	peer_update = channel_gossip_get_remote_update(channel);
	if (peer_update) {
		json_object_start(response, "remote");
		json_add_amount_msat(response,
				     "htlc_minimum_msat",
				     peer_update->htlc_minimum_msat);
		json_add_amount_msat(response,
				     "htlc_maximum_msat",
				     peer_update->htlc_maximum_msat);
		json_add_u32(response, "cltv_expiry_delta", peer_update->cltv_delta);
		json_add_amount_msat(response, "fee_base_msat",
				     amount_msat(peer_update->fee_base));
		json_add_u32(response, "fee_proportional_millionths",
			     peer_update->fee_ppm);
		json_object_end(response);
	}
	json_object_end(response);

	if (channel->last_stable_connection != 0) {
		json_add_u64(response, "last_stable_connection",
			     channel->last_stable_connection);
	}

	json_add_string(response, "state", channel_state_name(channel));
	if (channel->last_tx && !invalid_last_tx(channel->last_tx)) {
		struct bitcoin_txid txid;
		bitcoin_txid(channel->last_tx, &txid);

		json_add_txid(response, "scratch_txid", &txid);
		json_add_amount_sat_msat(response, "last_tx_fee_msat",
					 bitcoin_tx_compute_fee(channel->last_tx));
	}

	json_add_bool(response, "lost_state", channel->has_future_per_commitment_point);
	json_object_start(response, "feerate");
	feerate = get_feerate(channel->fee_states, channel->opener, LOCAL);
	json_add_u32(response, feerate_style_name(FEERATE_PER_KSIPA), feerate);
	json_add_u32(response, feerate_style_name(FEERATE_PER_KBYTE),
		     feerate_to_style(feerate, FEERATE_PER_KBYTE));
	json_object_end(response);

	if (channel->owner)
		json_add_string(response, "owner", channel->owner->name);

	if (channel->scid)
		json_add_short_channel_id(response, "short_channel_id",
					  *channel->scid);

	/* If there is any way we can use the channel we'd better have
	 * a direction attached. Technically we could always add it,
	 * as it's just the lexicographic order between node_ids, but
	 * why bother if we can't use it? */
	if (channel->scid || channel->alias[LOCAL] || channel->alias[REMOTE])
		json_add_num(response, "direction",
			     node_id_idx(&ld->our_nodeid, &channel->peer->id));

	json_add_string(response, "channel_id",
			fmt_channel_id(tmpctx, &channel->cid));
	json_add_txid(response, "funding_txid", &channel->funding.txid);
	json_add_num(response, "funding_outnum", channel->funding.n);

	has_valid_inflights = false;
	if (!list_empty(&channel->inflights)) {
		struct channel_inflight *inflight;
		list_for_each(&channel->inflights, inflight, list)
			if (!inflight->splice_locked_memonly)
				has_valid_inflights = true;
	}

	if (has_valid_inflights) {
		struct channel_inflight *initial, *inflight;
		u32 last_feerate, next_feerate;

		initial = list_top(&channel->inflights,
				   struct channel_inflight, list);
		json_add_string(response, "initial_feerate",
			        tal_fmt(tmpctx, "%u%s",
					initial->funding->feerate,
					feerate_style_name(FEERATE_PER_KSIPA)));

		last_feerate = channel_last_funding_feerate(channel);
		json_add_string(response, "last_feerate",
				tal_fmt(tmpctx, "%u%s", last_feerate,
					feerate_style_name(FEERATE_PER_KSIPA)));

		/* BOLT #2:
		 * - MUST set `feerate` greater than or equal to 25/24
		 * times the `feerate` of the previously constructed
		 * transaction, rounded down.
		 */
		/* The bounds and the migration together keep last_feerate in
		 * range, so this holds; we used to assert it.  But this is
		 * read-only introspection that plugins call at startup, and
		 * aborting here would turn one bad row into a crash-loop with
		 * no RPC left to repair it with. */
		if (next_funding_feerate(last_feerate, &next_feerate)) {
			json_add_string(response, "next_feerate",
					tal_fmt(tmpctx, "%u%s", next_feerate,
						feerate_style_name(FEERATE_PER_KSIPA)));
		} else {
			log_broken(channel->log,
				   "Funding feerate %u leaves no valid next"
				   " feerate: omitting next_feerate",
				   last_feerate);
		}

		/* List the inflights */
		json_array_start(response, "inflight");
		list_for_each(&channel->inflights, inflight, list) {
			struct bitcoin_txid txid;
			if (inflight->splice_locked_memonly)
				continue;

			json_object_start(response, NULL);
			json_add_txid(response, "funding_txid",
				      &inflight->funding->outpoint.txid);
			json_add_num(response, "funding_outnum",
				     inflight->funding->outpoint.n);
			json_add_string(response, "feerate",
					tal_fmt(tmpctx, "%u%s",
						inflight->funding->feerate,
						feerate_style_name(
							FEERATE_PER_KSIPA)));
			json_add_amount_sat_msat(response,
						 "total_funding_msat",
						 inflight->funding->total_funds);
			json_add_amount_sat_msat(response,
						 "our_funding_msat",
						 inflight->funding->our_funds);
			json_add_s64(response,
				     "splice_amount",
				     inflight->funding->splice_amnt);
			/* Add the expected commitment tx id also */
			if (inflight->last_tx) {
				bitcoin_txid(inflight->last_tx, &txid);
				json_add_txid(response, "scratch_txid", &txid);
			}
			json_object_end(response);
		}
		json_array_end(response);
	}

	if (channel->shutdown_scriptpubkey[LOCAL]) {
		char *addr = encode_scriptpubkey_to_addr(tmpctx,
					chainparams,
					channel->shutdown_scriptpubkey[LOCAL],
					tal_bytelen(channel->shutdown_scriptpubkey[LOCAL]));
		if (addr)
			json_add_string(response, "close_to_addr", addr);
		json_add_hex_talarr(response, "close_to",
				    channel->shutdown_scriptpubkey[LOCAL]);
	}

	json_add_bool(
	    response, "private",
	    !(channel->channel_flags & CHANNEL_FLAGS_ANNOUNCE_CHANNEL));

	/* opener and closer */
	assert(channel->opener != NUM_SIDES);
	json_add_string(response, "opener", channel->opener == LOCAL ?
					    "local" : "remote");
	if (channel->closer != NUM_SIDES)
		json_add_string(response, "closer", channel->closer == LOCAL ?
						    "local" : "remote");

	if (channel->alias[LOCAL] || channel->alias[REMOTE]) {
		json_object_start(response, "alias");
		if (channel->alias[LOCAL])
			json_add_short_channel_id(response, "local",
						  *channel->alias[LOCAL]);
		if (channel->alias[REMOTE])
			json_add_short_channel_id(response, "remote",
						  *channel->alias[REMOTE]);
		json_object_end(response);
	}

	json_array_start(response, "features");
	if (channel_has(channel, OPT_STATIC_REMOTEKEY))
		json_add_string(response, NULL, "option_static_remotekey");
	if (channel_has(channel, OPT_ANCHOR_OUTPUTS_DEPRECATED))
		json_add_string(response, NULL, "option_anchor_outputs");
	if (channel_has(channel, OPT_ANCHORS_ZERO_FEE_HTLC_TX))
		json_add_string(response, NULL, "option_anchors");
	if (channel_has(channel, OPT_ZEROCONF))
		json_add_string(response, NULL, "option_zeroconf");
	if (channel_has(channel, OPT_SCID_ALIAS))
		json_add_string(response, NULL, "option_scid_alias");
	json_array_end(response);

	if (!amount_sat_sub(&peer_funded_sats, channel->funding_sats,
			    channel->our_funds)) {
		log_broken(channel->log,
			   "Overflow subtracing funding %s, our funds %s",
			   fmt_amount_sat(tmpctx, channel->funding_sats),
			   fmt_amount_sat(tmpctx, channel->our_funds));
		peer_funded_sats = AMOUNT_SAT(0);
	}

	json_object_start(response, "funding");

	if (channel->lease_commit_sig) {
		struct amount_sat funds, total;
		if (!amount_msat_to_sat(&funds, channel->push)) {
			log_broken(channel->log,
				   "Can't convert channel->push %s to sats"
				   " (lease fees?)",
				   fmt_amount_msat(tmpctx, channel->push));
			funds = AMOUNT_SAT(0);
		}

		if (channel->opener == LOCAL) {
			if (!amount_sat_add(&total, funds, channel->our_funds)) {
				log_broken(channel->log,
					   "Overflow adding our_funds to push");
				total = channel->our_funds;
			}
			json_add_amount_sat_msat(response, "local_funds_msat", total);

			if (!amount_sat_sub(&total, peer_funded_sats, funds)) {
				log_broken(channel->log,
					   "Underflow sub'ing push from"
					   " peer's funds");
				total = peer_funded_sats;
			}
			json_add_amount_sat_msat(response, "remote_funds_msat", total);

			json_add_amount_msat(response, "fee_paid_msat",
					     channel->push);
		} else {
			if (!amount_sat_add(&total, peer_funded_sats, funds)) {
				log_broken(channel->log,
					   "Overflow adding peer funds to push");
				total = peer_funded_sats;
			}
			json_add_amount_sat_msat(response, "remote_funds_msat", total);

			if (!amount_sat_sub(&total, channel->our_funds, funds)) {
				log_broken(channel->log,
					   "Underflow sub'ing push from"
					   " our_funds");
				total = channel->our_funds;
			}
			json_add_amount_sat_msat(response, "local_funds_msat", total);
			json_add_amount_msat(response, "fee_rcvd_msat",
					     channel->push);
		}

	} else {
		json_add_amount_sat_msat(response, "local_funds_msat",
				  channel->our_funds);
		json_add_amount_sat_msat(response, "remote_funds_msat",
				  peer_funded_sats);
		json_add_amount_msat(response, "pushed_msat",
				     channel->push);
	}

	if (channel->funding_psbt)
		json_add_psbt(response, "psbt", channel->funding_psbt);
	json_add_bool(response, "withheld", channel->withheld);
	json_object_end(response);

	if (!amount_sat_to_msat(&funding_msat, channel->funding_sats)) {
		log_broken(channel->log,
			   "Overflow converting funding %s",
			   fmt_amount_sat(tmpctx, channel->funding_sats));
		funding_msat = AMOUNT_MSAT(0);
	}
	json_add_amount_msat(response, "to_us_msat", channel->our_msat);
	json_add_amount_msat(response,
			     "min_to_us_msat", channel->msat_to_us_min);
	json_add_amount_msat(response,
			     "max_to_us_msat", channel->msat_to_us_max);
	json_add_amount_msat(response, "total_msat", funding_msat);

	/* routing fees */
	json_add_amount_msat(response, "fee_base_msat",
			     amount_msat(channel->feerate_base));
	json_add_u32(response, "fee_proportional_millionths",
		     channel->feerate_ppm);

	/* channel config */
	json_add_amount_sat_msat(response, "dust_limit_msat",
				 channel->our_config.dust_limit);

	json_add_amount_msat(
	    response, "their_max_htlc_value_in_flight_msat",
	    channel->channel_info.their_config.max_htlc_value_in_flight);
	json_add_amount_msat(
	    response, "our_max_htlc_value_in_flight_msat",
	    channel->our_config.max_htlc_value_in_flight);

	/* The `channel_reserve_satoshis` is imposed on
	 * the *other* side (see `channel_reserve_msat`
	 * function in, it uses `!side` to flip sides).
	 * So our configuration `channel_reserve_satoshis`
	 * is imposed on their side, while their
	 * configuration `channel_reserve_satoshis` is
	 * imposed on ours. */
	json_add_amount_sat_msat(response,
				 "their_reserve_msat",
				 channel->our_config.channel_reserve);
	json_add_amount_sat_msat(response,
				 "our_reserve_msat",
				 channel->channel_info.their_config.channel_reserve);

	/* append spendable to JSON output */
	json_add_amount_msat(response,
			     "spendable_msat",
			     channel_amount_spendable(channel));

	/* append receivable to JSON output */
	json_add_amount_msat(response,
			     "receivable_msat",
			     channel_amount_receivable(channel));

	json_add_amount_msat(response,
			     "minimum_htlc_in_msat",
			     channel->our_config.htlc_minimum);
	json_add_amount_msat(response,
			     "minimum_htlc_out_msat",
			     channel->htlc_minimum_msat);
	json_add_amount_msat(response,
			     "maximum_htlc_out_msat",
			     channel->htlc_maximum_msat);

	/* The `to_self_delay` is imposed on the *other*
	 * side, so our configuration `to_self_delay` is
	 * imposed on their side, while their configuration
	 * `to_self_delay` is imposed on ours. */
	json_add_num(response, "their_to_self_delay",
		     channel->our_config.to_self_delay);
	json_add_num(response, "our_to_self_delay",
		     channel->channel_info.their_config.to_self_delay);
	json_add_num(response, "max_accepted_htlcs",
		     channel->our_config.max_accepted_htlcs);

	json_array_start(response, "state_changes");
	for (size_t i = 0; i < tal_count(channel->state_changes); i++) {
		const struct channel_state_change *change
			= channel->state_changes[i];
		json_object_start(response, NULL);
		json_add_timeiso(response, "timestamp", change->timestamp);
		json_add_string(response, "old_state",
				channel_state_str(change->old_state));
		json_add_string(response, "new_state",
				channel_state_str(change->new_state));
		json_add_string(response, "cause",
				channel_change_state_reason_str(change->cause));
		json_add_string(response, "message", change->message);
		json_object_end(response);
	}
	json_array_end(response);

	json_array_start(response, "status");
	for (size_t i = 0; i < ARRAY_SIZE(channel->billboard.permanent); i++) {
		if (!channel->billboard.permanent[i])
			continue;
		json_add_string(response, NULL,
				channel->billboard.permanent[i]);
	}
	if (channel->billboard.transient)
		json_add_string(response, NULL, channel->billboard.transient);
	json_array_end(response);

	/* Provide channel statistics */
	json_add_u64(response, "in_payments_offered",
		     channel->stats.in_payments_offered);
	json_add_amount_msat(response,
			     "in_offered_msat",
			     channel->stats.in_msatoshi_offered);
	json_add_u64(response, "in_payments_fulfilled",
		     channel->stats.in_payments_fulfilled);
	json_add_amount_msat(response,
			     "in_fulfilled_msat",
			     channel->stats.in_msatoshi_fulfilled);
	json_add_u64(response, "out_payments_offered",
		     channel->stats.out_payments_offered);
	json_add_amount_msat(response,
			     "out_offered_msat",
			     channel->stats.out_msatoshi_offered);
	json_add_u64(response, "out_payments_fulfilled",
		     channel->stats.out_payments_fulfilled);
	json_add_amount_msat(response,
			     "out_fulfilled_msat",
			     channel->stats.out_msatoshi_fulfilled);

	json_add_htlcs(ld, response, channel);
	json_object_end(response);
}

struct peer_connected_hook_payload {
	struct lightningd *ld;
	struct wireaddr_internal addr;
	struct wireaddr *remote_addr;
	u8 *their_features;
	bool incoming;
	/* We don't keep a pointer to peer: it might be freed! */
	struct node_id peer_id;
	u8 *error;
};

static void
peer_connected_serialize(struct peer_connected_hook_payload *payload,
			 struct json_stream *stream, struct plugin *plugin)
{
	json_object_start(stream, "peer");
	json_add_node_id(stream, "id", &payload->peer_id);
	json_add_string(stream, "direction", payload->incoming ? "in" : "out");
	json_add_string(stream, "addr",
			fmt_wireaddr_internal(tmpctx, &payload->addr));
	if (payload->remote_addr)
		json_add_string(stream, "remote_addr",
				fmt_wireaddr(tmpctx, payload->remote_addr));
	json_add_hex_talarr(stream, "features", payload->their_features);
	json_object_end(stream); /* .peer */
}

static bool ignore_idle_channel(const struct lightningd *ld,
				const struct channel *channel)
{
	return ld->state == LD_STATE_GRACE
		&& !channel_has_htlc_out(channel)
		&& !channel_has_htlc_in(channel);
}

/* Talk to connectd about an active channel */
static void connect_activate_subd(struct lightningd *ld, struct channel *channel)
{
	const u8 *error = NULL;
	struct peer_fd *pfd;
	int other_fd;

	/* If we have a canned error for this channel, send it now */
	if (channel->error) {
		error = channel->error;
		goto send_error;
	}

	switch (channel->state) {
	case ONCHAIN:
	case FUNDING_SPEND_SEEN:
	case CLOSINGD_COMPLETE:
	case CLOSED:
	case DUALOPEND_OPEN_INIT:
		/* Channel is active */
		abort();
	case AWAITING_UNILATERAL:
		/* channel->error is not saved in db, so this can
		 * happen if we restart. */
		error = towire_errorfmt(tmpctx, &channel->cid,
					"Awaiting unilateral close");
		goto send_error;

	case DUALOPEND_OPEN_COMMIT_READY:
	case DUALOPEND_OPEN_COMMITTED:
	case DUALOPEND_AWAITING_LOCKIN:
		assert(!channel->owner);
		pfd = sockpair(tmpctx, channel, &other_fd, &error);
		if (!pfd)
			goto send_error;

		if (peer_restart_dualopend(channel->peer,
					   pfd,
					   channel, false))
			goto tell_connectd;
		close(other_fd);
		return;

	case CHANNELD_AWAITING_LOCKIN:
	case CHANNELD_NORMAL:
	case CHANNELD_AWAITING_SPLICE:
	case CHANNELD_SHUTTING_DOWN:
	case CLOSINGD_SIGEXCHANGE:
		assert(!channel->owner);
		pfd = sockpair(tmpctx, channel, &other_fd, &error);
		if (!pfd)
			goto send_error;

		if (peer_start_channeld(channel,
					pfd,
					NULL, true)) {
			goto tell_connectd;
		}
		close(other_fd);
		return;
	}
	abort();

tell_connectd:
	connectd_connect_subd(channel->peer, &channel->cid, other_fd);
	return;

send_error:
	log_debug(channel->log, "Telling connectd to send error %s",
		       tal_hex(tmpctx, error));

	/* LND does not respond to errors with a unilateral close
	 * (https://github.com/lightningnetwork/lnd/blob/abb1e3463f3a83bbb843d5c399869dbe930ad94f/htlcswitch/link.go#L2119).
	 * We fix this by sending a `ChannelReestablish` msg with `0` commitment numbers and an
	 * invalid `your_last_per_commitment_secret`. */
	if (is_stub_scid(*channel->scid)) {
		struct secret your_last_per_commit_secret;
		memset(&your_last_per_commit_secret, 1,
			sizeof(your_last_per_commit_secret));

		const u8 *msg = towire_channel_reestablish(tmpctx, &channel->cid,
							   0,
							   0,
							   &your_last_per_commit_secret,
							   &channel->channel_info.remote_per_commit,
							   NULL);

		log_debug(channel->log, "Sending a bogus channel_reestablish message to make the peer "
					"unilaterally close the channel.");

		subd_send_msg(ld->connectd,
			      take(towire_connectd_peer_send_msg(NULL, &channel->peer->id,
								 channel->peer->connectd_counter,
								 msg)));
	}

	/* Get connectd to send error and close. */
	subd_send_msg(ld->connectd,
		      take(towire_connectd_peer_send_msg(NULL, &channel->peer->id,
							 channel->peer->connectd_counter,
							 error)));
	subd_send_msg(ld->connectd,
		      take(towire_connectd_disconnect_peer(NULL,
							&channel->peer->id,
							channel->peer->connectd_counter)));
}

static void peer_connected_hook_final(struct peer_connected_hook_payload *payload STEALS)
{
	struct lightningd *ld = payload->ld;
	struct channel *channel;
	struct wireaddr_internal addr = payload->addr;
	struct peer *peer;
	u8 *error;

	/* Whatever happens, we free payload (it's currently a child
	 * of the peer, which may be freed if we fail to start
	 * subd). */
	tal_steal(tmpctx, payload);

	/* Peer might have gone away while we were waiting for plugin! */
	peer = peer_by_id(ld, &payload->peer_id);
	if (!peer)
		return;

	/* If we disconnected in the meantime, forget about it.
	 * (disconnect will have failed any connect commands).
	 * And if it has reconnected, and we're the second time the
	 * hook has been called, it'll be PEER_CONNECTED. */
	if (peer->connected != PEER_CONNECTING)
		return;

	/* Check for specific errors of a hook */
	if (payload->error) {
		error = payload->error;
		goto send_error;
	}

	/* Now we finally consider ourselves connected! */
	assert(peer->connected == PEER_CONNECTING);
	peer->connected = PEER_CONNECTED;

	/* Succeed any connect() commands */
	connect_succeeded(ld, peer, payload->incoming, &payload->addr);

	/* Notify anyone who cares */
	notify_connect(ld, &peer->id, payload->incoming, &addr);

	/* Developer hack to fail all channels on permfail line. */
	if (dev_disconnect_permanent(ld)) {
		struct channel *c;
		list_for_each(&peer->channels, c, list) {
			subd_send_msg(ld->connectd,
				      take(towire_connectd_peer_send_msg(NULL, &peer->id,
									 peer->connectd_counter,
			/* cppcheck-suppress uninitvar - false positive on c */
									 c->error)));
			subd_send_msg(ld->connectd,
				      take(towire_connectd_disconnect_peer(NULL,
									&peer->id,
									peer->connectd_counter)));
			channel_fail_permanent(c, REASON_LOCAL,
					       "dev_disconnect permfail");
		}
		return;
	}

	/* connect appropriate subds for all (active) channels! */
	list_for_each(&peer->channels, channel, list) {
		/* FIXME: It can race by opening a channel before this! */
		if (channel_state_wants_peercomms(channel->state) && !channel->owner) {
			if (ignore_idle_channel(ld, channel)) {
				log_debug(channel->log,
					  "Peer has reconnected, but gracefully shutting down; "
					  "not connecting subd");
				continue;
			}
			log_debug(channel->log, "Peer has reconnected, state %s: connecting subd",
				  channel_state_name(channel));

			connect_activate_subd(ld, channel);
		}
	}

	return;

send_error:
	log_peer_debug(ld->log, &peer->id, "Telling connectd to send error %s",
		       tal_hex(tmpctx, error));
	/* Get connectd to send error and close. */
	subd_send_msg(ld->connectd,
		      take(towire_connectd_peer_send_msg(NULL, &peer->id,
							 peer->connectd_counter,
							 error)));
	subd_send_msg(ld->connectd,
		      take(towire_connectd_disconnect_peer(NULL,
							&peer->id,
							peer->connectd_counter)));
}

static bool
peer_connected_hook_deserialize(struct peer_connected_hook_payload *payload,
				const char *buffer,
				const jsmntok_t *toks)
{
	struct lightningd *ld = payload->ld;

	/* already rejected by prior plugin hook in the chain */
	if (payload->error != NULL)
		return true;

	if (!toks || !buffer)
		return true;

	/* If we had a hook, interpret result. */
	const jsmntok_t *t_res = json_get_member(buffer, toks, "result");
	const jsmntok_t *t_err = json_get_member(buffer, toks, "error_message");

	/* fail */
	if (!t_res)
		fatal("Plugin returned an invalid response to the "
		      "peer_connected hook: %s", buffer);

	/* reject */
	if (json_tok_streq(buffer, t_res, "disconnect")) {
		payload->error = (u8*)"";
		if (t_err) {
			payload->error = towire_warningfmt(tmpctx, NULL, "%.*s",
							   t_err->end - t_err->start,
							   buffer + t_err->start);
		}
		log_debug(ld->log, "peer_connected hook rejects and says '%s'",
			  payload->error);
		/* At this point we suppress other plugins in the chain and
		 * directly move to final */
		peer_connected_hook_final(payload);
		return false;
	} else if (!json_tok_streq(buffer, t_res, "continue"))
		fatal("Plugin returned an invalid response to the "
		      "peer_connected hook: %s", buffer);

	/* call next hook */
	return true;
}

/* Have they/we committed funds to the channel? */
static bool channel_state_relationship(enum channel_state state)
{
	switch (state) {
	case DUALOPEND_OPEN_INIT:
	case DUALOPEND_OPEN_COMMIT_READY:
	case DUALOPEND_OPEN_COMMITTED:
	case DUALOPEND_AWAITING_LOCKIN:
	case CHANNELD_AWAITING_LOCKIN:
		return false;
	case CLOSINGD_COMPLETE:
	case AWAITING_UNILATERAL:
	case FUNDING_SPEND_SEEN:
	case ONCHAIN:
	case CLOSED:
	case CHANNELD_NORMAL:
	case CHANNELD_AWAITING_SPLICE:
	case CLOSINGD_SIGEXCHANGE:
	case CHANNELD_SHUTTING_DOWN:
		return true;
	}

	abort();
}

/* We choose the most popular address we've given (if at least 2 give
 * it), prefering peers which have a channel with us */
struct discovered_addr {
	bool preferred;
	/* Port is uniformly set to our configured port in here. */
	struct wireaddr addr;
};

static int daddr_cmp(const struct discovered_addr *a,
		     const struct discovered_addr *b,
		     void *unused)
{
	return wireaddr_cmp_type(&a->addr, &b->addr, NULL);
}

static const struct wireaddr *best_remote_addr(const tal_t *ctx,
					       struct lightningd *ld,
					       enum wire_addr_type atype)
{
	struct peer *peer;
	struct peer_node_id_map_iter it;
	struct discovered_addr *daddrs;
	const struct wireaddr *best, *prev;
	size_t best_score, cur_score, preferred_bonus;

	daddrs = tal_arr(tmpctx, struct discovered_addr, 0);
	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		struct discovered_addr daddr;
		if (!peer->remote_addr)
			continue;
		if (peer->remote_addr->type != atype)
			continue;
		daddr.preferred = peer_any_channel_bystate(peer,
							   channel_state_relationship,
							   NULL);
		daddr.addr = *peer->remote_addr;
		daddr.addr.port = ld->config.ip_discovery_port;
		log_debug(ld->log, "best_remote_addr: peer %s gave addr %s (%s)",
			  fmt_node_id(tmpctx, &peer->id),
			  fmt_wireaddr(tmpctx, &daddr.addr),
			  daddr.preferred ? "preferred" : "no chan");
		tal_arr_expand(&daddrs, daddr);
	}

	/* Sort into matching addresses */
	asort(daddrs, tal_count(daddrs), daddr_cmp, NULL);

	/* All the non-preferred peers cannot outvote 1 preferred peer */
	preferred_bonus = tal_count(daddrs);
	best_score = cur_score = 0;
	best = prev = NULL;
	for (size_t i = 0; i < tal_count(daddrs); i++) {
		if (prev && !wireaddr_eq(prev, &daddrs[i].addr)) {
			if (cur_score > best_score) {
				best_score = cur_score;
				best = prev;
			}
			cur_score = 0;
		}
		cur_score += daddrs[i].preferred ? preferred_bonus : 1;
		prev = &daddrs[i].addr;
	}
	if (cur_score > best_score) {
		best_score = cur_score;
		best = prev;
	}

	if (!best) {
		log_debug(ld->log,
			  "node_address: no peers gave remote addresses");
		return NULL;
	}

	/* Does it agree with what we already know? */
	if (wireaddr_arr_contains(ld->announceable, best)) {
		log_debug(ld->log,
			  "node_address: best address already being announced");
		return NULL;
	}

	/* This means we got it from one preferred peer and at least one other */
	if (best_score > preferred_bonus) {
		log_debug(ld->log,
			  "node_address: %zu peers gave remote addresses,"
			  " best score %zu (preferred)",
			  tal_count(daddrs), best_score);
		return tal_dup(ctx, struct wireaddr, best);
	}

	/* No preferred peers gave us addresses?  Use > 1 untrusted */
	if (best_score < preferred_bonus && best_score > 1) {
		log_debug(ld->log,
			  "node_address: %zu peers gave remote addresses,"
			  " best score %zu (no preferred)",
			  tal_count(daddrs), best_score);
		return tal_dup(ctx, struct wireaddr, best);
	}

	log_debug(ld->log,
		  "node_address: %zu peers gave remote addresses,"
		  " best score %zu: not using",
		  tal_count(daddrs), best_score);
	return NULL;
}

/* Consider `remote_addr` from peer: if it could change things, reconsider
 * what our discoverd IP is.  Returns new address, or NULL. */
static const struct wireaddr *update_remote_addr(struct lightningd *ld,
						 const struct wireaddr *remote_addr)
{
	/* failsafe to prevent privacy leakage. */
	if (ld->always_use_proxy ||
	    ld->config.ip_discovery == OPT_AUTOBOOL_FALSE)
		return NULL;

	switch (remote_addr->type) {
	case ADDR_TYPE_IPV4:
		/* If it's telling us what we already know, don't reevaluate */
		if (!ld->discovered_ip_v4
		    || !wireaddr_eq(ld->discovered_ip_v4, remote_addr)) {
			ld->discovered_ip_v4 = tal_free(ld->discovered_ip_v4);
			ld->discovered_ip_v4 = best_remote_addr(ld, ld, ADDR_TYPE_IPV4);
			return ld->discovered_ip_v4;
		}
		return NULL;
	case ADDR_TYPE_IPV6:
		/* If it's telling us what we already know, don't reevaluate */
		if (!ld->discovered_ip_v6
		    || !wireaddr_eq(ld->discovered_ip_v6, remote_addr)) {
			ld->discovered_ip_v6 = tal_free(ld->discovered_ip_v6);
			ld->discovered_ip_v6 = best_remote_addr(ld, ld, ADDR_TYPE_IPV6);
			return ld->discovered_ip_v6;
		}
		return NULL;
	/* ignore all other cases */
	case ADDR_TYPE_TOR_V2_REMOVED:
	case ADDR_TYPE_TOR_V3:
	case ADDR_TYPE_DNS:
		return NULL;
	}
	abort();
}

REGISTER_PLUGIN_HOOK(peer_connected,
		     peer_connected_hook_deserialize,
		     peer_connected_hook_final,
		     peer_connected_serialize,
		     struct peer_connected_hook_payload *);

/* Connectd tells us a peer has connected/reconnected: it never hands us duplicates, since
 * it holds them until we say peer_disconnected. */
void handle_peer_connected(struct lightningd *ld, const u8 *msg)
{
	struct node_id id;
	struct peer *peer;
	struct peer_connected_hook_payload *hook_payload;
	u64 connectd_counter;
	const char *cmd_id;
	char *connect_reason;
	u64 connect_nsec;
	struct wireaddr *last_known_addr;

	hook_payload = tal(NULL, struct peer_connected_hook_payload);
	hook_payload->ld = ld;
	hook_payload->error = NULL;
	if (!fromwire_connectd_peer_connected(hook_payload, msg,
					      &id, &connectd_counter,
					      &hook_payload->addr,
					      &hook_payload->remote_addr,
					      &hook_payload->incoming,
					      &hook_payload->their_features,
					      &connect_reason,
					      &connect_nsec)) {
		u64 prev_connectd_counter, connected_time_nsec;
		if (!fromwire_connectd_peer_reconnected(hook_payload, msg,
							&id, &prev_connectd_counter,
							&connectd_counter,
							&hook_payload->addr,
							&hook_payload->remote_addr,
							&hook_payload->incoming,
							&hook_payload->their_features,
							&connected_time_nsec)) {
			fatal("Connectd gave bad CONNECT_PEER_(RE)CONNECTED message %s",
			      tal_hex(msg, msg));
		}
		/* Reconnect?  Mark the disconnect *first*, but don't
		 * fail any connect attempts: this is a race. */
		log_peer_debug(ld->log, &id, "peer reconnected");
		peer_disconnected(ld, &id, prev_connectd_counter, connected_time_nsec, false);
		connect_reason = tal_strdup(hook_payload, "");
		connect_nsec = 0;
	}

	wallet_save_network_event(ld, &id,
				  NETWORK_EVENT_CONNECT,
				  hook_payload->incoming ? NULL : connect_reason,
				  connect_nsec,
				  false);

	/* If we connected, and it's a normal address */
	if (!hook_payload->incoming
	    && hook_payload->addr.itype == ADDR_INTERNAL_WIREADDR
	    && !hook_payload->addr.u.wireaddr.is_websocket) {
		last_known_addr = &hook_payload->addr.u.wireaddr.wireaddr;
	} else {
		last_known_addr = NULL;
	}

	/* If we're already dealing with this peer, hand off to correct
	 * subdaemon.  Otherwise, we'll hand to openingd to wait there. */
	peer = peer_by_id(ld, &id);
	if (peer) {
		/* When a peer disconnects, we give subds time to clean themselves up
		 * (this lets connectd ensure they've seen the final messages).  But
		 * now it's reconnected, we've gotta force them out.  This might free
		 * the peer! */
		peer_channels_cleanup(peer);
		peer = peer_by_id(ld, &id);
	}

	if (!peer) {
		/* If we connected to them, we know this is a good address. */
		peer = new_peer(ld, 0, &id, &hook_payload->addr,
				last_known_addr,
				hook_payload->their_features,
				hook_payload->incoming);
	} else {
		tal_free(peer->their_features);
		peer->their_features = tal_dup_talarr(peer, u8,
						      hook_payload->their_features);

		/* Update known address. */
		tal_free(peer->last_known_addr);
		peer->last_known_addr = tal_dup_or_null(peer, struct wireaddr,
							last_known_addr);
	}

	/* We track this, because messages can race between connectd and us.
	 * For example, we could tell it to attach a subd, but it's actually
	 * already reconnected: we would tell it again when we read the
	 * "peer_connected" message, and it would get upset (plus, our first
	 * subd wouldn't die as expected.  So we echo this back to connectd
	 * on peer commands, and it knows to ignore if it's wrong. */
	peer->connectd_counter = connectd_counter;

	/* Fresh connection, fresh spam allowance. */
	peer->unknown_channel_reestablishes = 0;

	/* We mark peer in "connecting" state until hooks have passed. */
	assert(peer->connected == PEER_DISCONNECTED);
	peer->connected = PEER_CONNECTING;

	/* Update peer address and direction */
	peer->addr = hook_payload->addr;
	peer->connected_incoming = hook_payload->incoming;
	peer->remote_addr = tal_free(peer->remote_addr);
	hook_payload->peer_id = id;

	/* If there's a connect command, use its id as basis for hook id */
	cmd_id = connect_any_cmd_id(tmpctx, ld, peer);

	/* Log and update remote_addr for Nat/IP discovery. */
	if (hook_payload->remote_addr) {
		const struct wireaddr *best;
		log_peer_debug(ld->log, &id, "Peer says it sees our address as: %s",
			       fmt_wireaddr(tmpctx, hook_payload->remote_addr));
		peer->remote_addr = tal_dup(peer, struct wireaddr,
					    hook_payload->remote_addr);
		best = update_remote_addr(ld, peer->remote_addr);
		if (best) {
			log_debug(ld->log,
				  "Update our node_announcement for discovered address: %s",
				  fmt_wireaddr(tmpctx, best));
			channel_gossip_node_announce(ld);
		}
	}

	/* Free connection reason string to keep memleak detection happy. */
	tal_free(connect_reason);
	plugin_hook_call_peer_connected(ld, cmd_id, hook_payload);
}

static void send_reestablish(struct peer *peer,
			     const struct channel_id *cid,
			     const struct shachain *their_shachain,
			     u64 local_next_index)
{
	u8 *msg;
	struct secret last_remote_per_commit_secret;
	u64 num_revocations;

	/* BOLT #2:
	 *     - if `next_revocation_number` equals 0:
	 *       - MUST set `your_last_per_commitment_secret` to all zeroes
	 *     - otherwise:
	 *       - MUST set `your_last_per_commitment_secret` to the last
	 *         `per_commitment_secret` it received
	 */
	num_revocations = revocations_received(their_shachain);
	if (num_revocations == 0)
		memset(&last_remote_per_commit_secret, 0,
		       sizeof(last_remote_per_commit_secret));
	else if (!shachain_get_secret(their_shachain,
				      num_revocations-1,
				      &last_remote_per_commit_secret)) {
		log_peer_broken(peer->ld->log, &peer->id,
				"%s: cannot get shachain secret %"PRIu64" to send reestablish",
				fmt_channel_id(tmpctx, cid), num_revocations-1);
		return;
	}

	/* BOLT #2:
	 * The sending node:
	 *   - MUST set `next_commitment_number` to the commitment number of the
	 *   next `commitment_signed` it expects to receive.
	 *   - MUST set `next_revocation_number` to the commitment number of the
	 *   next `revoke_and_ack` message it expects to receive.
	 *   - MUST set `my_current_per_commitment_point` to a valid point.
	 *   - if `next_revocation_number` equals 0:
	 *     - MUST set `your_last_per_commitment_secret` to all zeroes
	 *   - otherwise:
	 *     - MUST set `your_last_per_commitment_secret` to the last `per_commitment_secret` it received
	 */
	msg = towire_channel_reestablish(tmpctx, cid,
					 local_next_index,
					 num_revocations,
					 &last_remote_per_commit_secret,
					 /* Any valid point works, since static_remotekey */
					 &peer->ld->our_pubkey,
					 /* No upgrade for you, since we're closed! */
					 NULL);
	subd_send_msg(peer->ld->connectd,
		      take(towire_connectd_peer_send_msg(NULL, &peer->id,
							 peer->connectd_counter,
							 msg)));
}

/* How many channel_reestablish for channels we don't know we answer without
 * hanging up.  An honest peer needs one per stale channel; past that it's
 * cheaper for us to make them reconnect (which connectd rate-limits). */
#define MAX_UNKNOWN_CHANNEL_REESTABLISHES 10

/* Is this a dual-funded open which has not reached the funding transaction
 * yet?  All of these still own a dualopend, and none of them have a funding
 * tx we could rely on to bound the peer's efforts. */
static bool channel_state_opening(enum channel_state state)
{
	switch (state) {
	case DUALOPEND_OPEN_INIT:
	case DUALOPEND_OPEN_COMMIT_READY:
	case DUALOPEND_OPEN_COMMITTED:
		return true;
	case CHANNELD_AWAITING_LOCKIN:
	case DUALOPEND_AWAITING_LOCKIN:
	case CHANNELD_NORMAL:
	case CHANNELD_AWAITING_SPLICE:
	case CLOSINGD_SIGEXCHANGE:
	case CHANNELD_SHUTTING_DOWN:
	case CLOSINGD_COMPLETE:
	case AWAITING_UNILATERAL:
	case FUNDING_SPEND_SEEN:
	case ONCHAIN:
	case CLOSED:
		return false;
	}
	abort();
}

static bool channel_unconfirmed_remote_open(const struct channel *channel)
{
	if (channel->opener != REMOTE || channel->scid)
		return false;

	/* Closing before it confirms still holds a subdaemon.  Not
	 * CHANNELD_NORMAL: a zeroconf channel is usable before it has an
	 * scid. */
	return channel->state == CHANNELD_AWAITING_LOCKIN
		|| channel->state == DUALOPEND_AWAITING_LOCKIN
		|| channel->state == CHANNELD_SHUTTING_DOWN
		|| channel->state == CLOSINGD_SIGEXCHANGE
		|| channel->state == CLOSINGD_COMPLETE;
}

/* Count in-flight channel opens for this peer: the single-funded opening
 * channel (if any), every dual-funded open which has not yet got a
 * funding transaction, and every channel they opened which hasn't
 * confirmed yet. */
static size_t num_inflight_opens(const struct peer *peer)
{
	struct channel *c;
	size_t n = 0;

	if (peer->uncommitted_channel)
		n++;

	list_for_each(&peer->channels, c, list) {
		if (channel_state_opening(c->state)
		    || channel_unconfirmed_remote_open(c))
			n++;
	}
	return n;
}

static const u8 *too_many_inflight_opens(const struct peer *peer,
					 const struct channel_id *channel_id,
					 u16 msgtype)
{
	size_t n = num_inflight_opens(peer);

	if (n < MAX_INFLIGHT_OPENS)
		return NULL;

	log_peer_debug(peer->ld->log, &peer->id,
		       "Rejecting %s %s: too many inflight opens (%zu)",
		       peer_wire_name(msgtype),
		       fmt_channel_id(tmpctx, channel_id), n);
	return towire_errorfmt(tmpctx, channel_id,
			       "Too many inflight channel opens (max %u)",
			       MAX_INFLIGHT_OPENS);
}

/* Does this peer have another channel which still wants peer comms,
 * other than the one we're rejecting? */
static bool peer_has_other_live_channel(const struct peer *peer,
					const struct channel_id *except)
{
	struct channel *c;

	list_for_each(&peer->channels, c, list) {
		if (channel_id_eq(&c->cid, except))
			continue;
		if (channel_state_wants_peercomms(c->state))
			return true;
	}
	return false;
}

/* A peer's channeld exits on our reestablish reply, dropping a following error. */
struct delayed_error {
	struct peer *peer;
	struct oneshot *timer;
	u64 connectd_counter;
	const u8 *error;
	bool disconnect;
};

static void send_delayed_error(struct delayed_error *de)
{
	/* Peer may have reconnected. */
	if (de->peer->connectd_counter != de->connectd_counter)
		goto out;

	log_peer_debug(de->peer->ld->log, &de->peer->id,
		       "Telling connectd to send error %s",
		       tal_hex(tmpctx, de->error));
	subd_send_msg(de->peer->ld->connectd,
		      take(towire_connectd_peer_send_msg(NULL, &de->peer->id,
							 de->connectd_counter,
							 de->error)));
	if (de->disconnect)
		subd_send_msg(de->peer->ld->connectd,
			      take(towire_connectd_disconnect_peer(NULL,
								&de->peer->id,
								 de->connectd_counter)));
out:
	tal_free(de);
}

/* connectd tells us a peer has a message and we've not already attached
 * a subd.  Normally this is a race, but it happens for real when opening
 * a new channel, or referring to a channel we no longer want to talk to
 * it about. */
void handle_peer_spoke(struct lightningd *ld, const u8 *msg)
{
	struct node_id id;
	u16 msgtype;
	u64 connectd_counter;
	struct channel *channel;
	struct closed_channel *closed_channel;
	struct closed_channel_map_iter cc_it;
	struct channel_id channel_id;
	struct peer *peer;
	bool dual_fund;
	const u8 *error = NULL;
	int other_fd;
	struct peer_fd *pfd;
	char *errmsg;
	bool sent_reestablish = false;
	/* Every error we send here hangs up, except the unknown-channel
	 * reestablish case below, and a reestablish for a channel whose
	 * siblings are still live. */
	bool hangup = true;

	if (!fromwire_connectd_peer_spoke(msg, msg, &id, &connectd_counter, &msgtype, &channel_id, &errmsg))
		fatal("Connectd gave bad CONNECTD_PEER_SPOKE message %s",
		      tal_hex(msg, msg));

	/* We must know it, and it must be the right connectd_id */
	peer = peer_by_id(ld, &id);
	assert(peer->connectd_counter == connectd_counter);

	/* Do we know what channel they're talking about? */
	channel = find_channel_by_id(peer, &channel_id);
	if (channel) {
		/* In this case, we'll send an error below, but send reestablish reply first
		 * in case they lost their state and need it */
		if (msgtype == WIRE_CHANNEL_REESTABLISH && channel_state_closed(channel->state)) {
			/* Maybe we know it's closed, but they don't?  Happy to negotiate again. */
			if (channel->state == CLOSINGD_COMPLETE) {
				pfd = sockpair(tmpctx, channel, &other_fd, &error);
				if (!pfd)
					goto send_error;

				/* Tell channeld to handle reestablish, then it will call closingd */
				if (peer_start_channeld(channel,
							pfd,
							NULL, true)) {
					goto tell_connectd;
				}
				error = towire_warningfmt(tmpctx, &channel_id,
							  "Trouble in paradise?");
				goto send_error;
			}
			send_reestablish(peer, &channel->cid,
					 &channel->their_shachain.chain,
					 channel->next_index[LOCAL]);
			sent_reestablish = true;
		}

		/* If we have a canned error for this channel, send it now */
		if (channel->error) {
			error = channel->error;
			goto send_error;
		}

		if (channel_state_wants_peercomms(channel->state)) {
			/* If they send an error, handle it immediately. */
			if (errmsg) {
				channel_fail_permanent(channel, REASON_REMOTE,
						       "They sent %s", errmsg);
				return;
			}

			/* If channel is active there are two possibilities:
			 * 1. We have started subd, but channeld hasn't processed
			 *    the connectd_peer_connect_subd message yet.
			 * 2. subd exited */
			if (channel->owner) {
				/* We raced... */
				return;
			}

			if (msgtype == WIRE_CHANNEL_REESTABLISH
			    && ignore_idle_channel(ld, channel)) {
				log_debug(channel->log,
					  "Peer sent channel_reestablish, but gracefully shutting down; "
					  "sending warning and ignoring");
				error = towire_warningfmt(tmpctx, &channel_id,
							  "Declining to reestablish idle channel "
							  "because this node will be halting soon.");
				/* Don't goto send_error; we don't want to disconnect. */
				subd_send_msg(ld->connectd,
					      take(towire_connectd_peer_send_msg(NULL, &peer->id,
										 peer->connectd_counter,
										 error)));
				return;
			}

			log_debug(channel->log, "channel already active");
			if (channel->state == DUALOPEND_AWAITING_LOCKIN) {
				pfd = sockpair(tmpctx, channel, &other_fd, &error);
				if (!pfd)
					goto send_error;
				if (peer_restart_dualopend(peer, pfd, channel, false))
					goto tell_connectd;
				/* FIXME: Send informative error? */
				close(other_fd);
			}
			return;
		}

		/* Send generic error. */
		error = towire_errorfmt(tmpctx, &channel_id,
					"channel in state %s",
					channel_state_name(channel));
		goto send_error;
	}

	dual_fund = feature_negotiated(ld->our_features,
				       peer->their_features,
				       OPT_DUAL_FUND);

	/* OK, it's an unknown channel.  Create a new one if they're trying. */
	switch (msgtype) {
	case WIRE_OPEN_CHANNEL:
		if (dual_fund) {
			error = towire_errorfmt(tmpctx, &channel_id,
						"OPT_DUAL_FUND: cannot use open_channel");
			goto send_error;
		}
		if (peer->uncommitted_channel) {
			error = towire_errorfmt(tmpctx, &channel_id,
						"Multiple simultaneous opens not supported");
			goto send_error;
		}
		error = too_many_inflight_opens(peer, &channel_id, msgtype);
		if (error)
			goto send_error;

		peer->uncommitted_channel = new_uncommitted_channel(peer);
		peer->uncommitted_channel->cid = channel_id;
		pfd = sockpair(tmpctx, channel, &other_fd, &error);
		if (!pfd)
			goto send_error;
		if (peer_start_openingd(peer, pfd))
			goto tell_connectd;
		/* FIXME: Send informative error? */
		close(other_fd);
		return;

	case WIRE_OPEN_CHANNEL2:
		if (!dual_fund) {
			error = towire_errorfmt(tmpctx, &channel_id,
						"Didn't negotiate OPT_DUAL_FUND: cannot use open_channel2");
			goto send_error;
		}

		error = too_many_inflight_opens(peer, &channel_id, msgtype);
		if (error)
			goto send_error;

		channel = new_unsaved_channel(peer,
					      peer->ld->config.fee_base,
					      peer->ld->config.fee_per_satoshi);
		channel->cid = channel_id;
		pfd = sockpair(tmpctx, channel, &other_fd, &error);
		if (!pfd)
			goto send_error;

		if (peer_start_dualopend(peer, pfd, channel))
			goto tell_connectd;
		/* FIXME: Send informative error? */
		close(other_fd);
		return;

	case WIRE_CHANNEL_REESTABLISH:
		/* Maybe a previously closed channel? */
		closed_channel = closed_channel_map_getfirst(peer->ld->closed_channels,
							     &channel_id, &cc_it);
		if (closed_channel && closed_channel->their_shachain) {
			send_reestablish(peer, &closed_channel->cid,
					 closed_channel->their_shachain,
					 closed_channel->next_index[LOCAL]);
			log_peer_info(ld->log, &peer->id, "Responded to reestablish for long-closed channel %s",
				      fmt_channel_id(tmpctx, &channel_id));
			error = towire_errorfmt(tmpctx, &channel_id,
						"Channel is closed and forgotten");
			goto send_error;
		}
		/* BOLT #1:
		 *
		 * A sending node:
		 *...
		 *  - when sending `error`:
		 *    - MUST fail the channel(s) referred to by the error message.
		 */
		/* We don't know the channel, so there's nothing for us to
		 * fail, and nothing tells us to drop the connection: `error`
		 * exists so that we don't have to.  Staying up matters here,
		 * because the peer needs this error to forget its own (saved,
		 * commitment-ready) channel: hanging up races with the error
		 * delivery, and then it retries on every reconnect (#8822).
		 *
		 * A hostile peer could use that to stream reestablishes for
		 * random channel_ids down a single connection, so we only
		 * tolerate a few before hanging up like we used to. */
		if (++peer->unknown_channel_reestablishes
		    <= MAX_UNKNOWN_CHANNEL_REESTABLISHES)
			hangup = false;
		break;

	/* BOLT #1:
	 *
	 *  - if no existing channel is referred to by `channel_id`:
	 *    - MUST ignore the message.
	 */
	case WIRE_ERROR:
	case WIRE_WARNING:
		log_peer_debug(ld->log, &peer->id,
			       "Ignoring %s for unknown channel %s",
			       peer_wire_name(msgtype),
			       fmt_channel_id(tmpctx, &channel_id));
		return;
	}

	/* Unknown channel, or a weird message?  Log and reply with error. */
	log_peer_unusual(ld->log, &peer->id,
			 "Unknown channel %s for %s",
			 fmt_channel_id(tmpctx,
					&channel_id),
			 peer_wire_name(msgtype));
	error = towire_errorfmt(tmpctx, &channel_id,
				"Unknown channel for %s", peer_wire_name(msgtype));

send_error:
	if (sent_reestablish) {
		struct delayed_error *de = notleak(tal(peer, struct delayed_error));

		de->peer = peer;
		de->connectd_counter = peer->connectd_counter;
		de->error = tal_dup_talarr(de, u8, error);
		de->disconnect = !peer_has_other_live_channel(peer, &channel_id);
		de->timer = notleak(new_reltimer(ld->timers, de, time_from_sec(1),
						 send_delayed_error, de));
		return;
	}

	log_peer_debug(ld->log, &peer->id, "Telling connectd to send error %s",
		       tal_hex(tmpctx, error));
	/* Get connectd to send error, and (usually) close. */
	subd_send_msg(ld->connectd,
		      take(towire_connectd_peer_send_msg(NULL, &peer->id,
							 peer->connectd_counter,
							 error)));

	/* An error is channel-scoped, so don't tear down the connection if
	 * the peer has other channels which still want to talk to us: we
	 * would discard their messages.  This matters when a node recovers
	 * from a static channel backup: it reestablishes every channel it
	 * recovered, including ones which closed since the backup, and the
	 * reestablish reply for the dead one must not stop us replying to
	 * its still-live siblings. */
	if (msgtype == WIRE_CHANNEL_REESTABLISH
	    && peer_has_other_live_channel(peer, &channel_id))
		return;

	if (hangup)
		subd_send_msg(ld->connectd,
			      take(towire_connectd_disconnect_peer(NULL,
								&peer->id,
								peer->connectd_counter)));
	return;

tell_connectd:
	connectd_connect_subd(peer, &channel_id, other_fd);
}

struct disconnect_command {
	struct list_node list;
	/* Command structure. This is the parent of the close command. */
	struct command *cmd;
	/* node being disconnected. */
	struct node_id id;
};

static void destroy_disconnect_command(struct disconnect_command *dc)
{
	list_del(&dc->list);
}

/* This is also called when we reconnect, but we don't fail connect attempts */
static void peer_disconnected(struct lightningd *ld,
			      const struct node_id *id,
			      u64 connectd_counter,
			      u64 connected_time_nsec,
			      bool fail_connect_attempts)
{
	struct disconnect_command *i, *next;
	struct peer *p;

	wallet_save_network_event(ld, id,
				  NETWORK_EVENT_DISCONNECT,
				  NULL, connected_time_nsec, false);

	/* If we still have peer, it's disconnected now */
	p = peer_by_id(ld, id);
	if (p) {
		struct channel *channel;
		assert(p->connectd_counter == connectd_counter);
		log_peer_debug(ld->log, id, "peer_disconnected");
		p->connected = PEER_DISCONNECTED;

		/* Note: we don't force subds to stop.  They should exit soon,
		 * but if we get a (re)connection we'll force them to stop */
		list_for_each(&p->channels, channel, list)
			channel_gossip_channel_disconnect(channel);
	}

	/* If you were trying to connect, it failed. */
	if (fail_connect_attempts)
		connect_failed_disconnect(ld, id,
					  p && !p->connected_incoming ? &p->addr : NULL);

	/* Fire off plugin notifications */
	notify_disconnect(ld, id);

	/* Wake any disconnect commands (removes self from list) */
	list_for_each_safe(&ld->disconnect_commands, i, next, list) {
		if (!node_id_eq(&i->id, id))
			continue;

		was_pending(command_success(i->cmd,
					    json_stream_success(i->cmd)));
	}

	/* If connection was only thing keeping it, this will delete it. */
	if (p)
		maybe_delete_peer(p);

	/* Maybe graceful wants to know? */
	check_graceful_shutdown(ld);
}

void handle_peer_disconnected(struct lightningd *ld, const u8 *msg)
{
	struct node_id id;
	u64 connectd_counter, connected_time_nsec;

	if (!fromwire_connectd_peer_disconnected(msg,
						 &id,
						 &connectd_counter,
						 &connected_time_nsec))
		fatal("Connectd gave bad PEER_DISCONNECTED message %s",
		      tal_hex(msg, msg));

	peer_disconnected(ld, &id, connectd_counter, connected_time_nsec, true);
}

void update_channel_from_inflight(struct lightningd *ld,
				  struct channel *channel,
				  const struct channel_inflight *inflight,
				  bool is_splice)
{
	channel->funding = inflight->funding->outpoint;
	channel->funding_tx_index = inflight->funding_tx_index;
	channel->funding_sats = inflight->funding->total_funds;

	channel->our_funds = inflight->funding->our_funds;

	/* At this point, our_msat *becomes* our_funds because the splice
	 * confirms. Any excess millisats stay in our_msats */
	if (is_splice)
		channel->our_funds = amount_msat_to_sat_round_down(channel->our_msat);

	if (!amount_sat_add_sat_s64(&channel->our_funds, channel->our_funds,
				    inflight->funding->splice_amnt)) {

		channel_fail_permanent(channel,
				       REASON_LOCAL,
				       "Updaing channel view for splice causes"
				       " an invalid satoshi amount wrapping,"
				       " channel: %s, initial funds: %s, splice"
				       " balance change: "PRIi64,
				       fmt_channel_id(tmpctx,
						      &channel->cid),
				       fmt_amount_sat(tmpctx, channel->our_funds),
				       inflight->funding->splice_amnt);
	}

	/* Lease infos ! */
	channel->lease_expiry = inflight->lease_expiry;
	channel->push = inflight->lease_fee;
	tal_free(channel->lease_commit_sig);
	channel->lease_commit_sig
		= tal_dup_or_null(channel, secp256k1_ecdsa_signature, inflight->lease_commit_sig);
	channel->lease_chan_max_msat = inflight->lease_chan_max_msat;
	channel->lease_chan_max_ppt = inflight->lease_chan_max_ppt;

	tal_free(channel->blockheight_states);
	channel->blockheight_states = new_height_states(channel,
							channel->opener,
							&inflight->lease_blockheight_start);

	channel_set_last_tx(channel,
			    bitcoin_tx_with_psbt(channel,
			    			 inflight->last_tx->psbt),
			    &inflight->last_sig);

	/* The peer's HTLC sigs go with that commitment: onchaind needs them
	 * to spend its HTLC outputs if it's the one we close with. */
	if (is_splice) {
		tal_free(channel->last_htlc_sigs);
		channel->last_htlc_sigs
			= wallet_htlcsigs_confirm_inflight(channel, ld->wallet,
							   channel,
							   &inflight->funding->outpoint);
	}

	/* If the remote side rotated their pubkey during splice, update now */
	if (inflight->funding->splice_remote_funding)
		channel->channel_info.remote_fundingkey = *inflight->funding->splice_remote_funding;

	/* Update the reserve */
	channel_update_reserve(channel,
			       &channel->channel_info.their_config,
			       inflight->funding->total_funds);

	wallet_channel_save(ld->wallet, channel);
}

/* All reorg callback must return DELETE_WATCH; we make this so it's clear that we
 * won't be called again. */
static enum watch_result funding_reorged_cb(struct lightningd *ld, struct channel *channel)
{
	log_unusual(channel->log, "Funding txid %s REORG from depth %u (state %s)",
		    fmt_bitcoin_txid(tmpctx, &channel->funding.txid),
		    channel->depth,
		    channel_state_name(channel));
	channel->depth = 0;

	/* That's not entirely unexpected in early states */
	switch (channel->state) {
	case DUALOPEND_AWAITING_LOCKIN:
	case DUALOPEND_OPEN_INIT:
	case DUALOPEND_OPEN_COMMIT_READY:
	case DUALOPEND_OPEN_COMMITTED:
		/* Shouldn't be here! */
		channel_internal_error(channel,
				       "Bad %s state: %s",
				       __func__,
				       channel_state_name(channel));
		return DELETE_WATCH;
	case CHANNELD_AWAITING_LOCKIN:
		/* That's not entirely unexpected in early states */
		log_debug(channel->log, "Funding tx %s reorganized out!",
			  fmt_bitcoin_txid(tmpctx, &channel->funding.txid));
		channel_set_scid(channel, NULL);
		return DELETE_WATCH;

		/* But it's often Bad News in later states */
	case CHANNELD_AWAITING_SPLICE:
	case CHANNELD_NORMAL:
		/* If we opened, or it's zero-conf, we trust them anyway. */
		if (channel->opener == LOCAL
		    || channel->minimum_depth == 0) {
			const char *str;

			str = tal_fmt(tmpctx,
				      "Funding tx %s reorganized out, but %s...",
				      fmt_bitcoin_txid(tmpctx, &channel->funding.txid),
				      channel->opener == LOCAL ? "we opened it" : "zeroconf anyway");

			/* Log even if not connected! */
			if (!channel->owner)
				log_info(channel->log, "%s", str);
			channel_fail_transient(channel, true, "%s", str);
			return DELETE_WATCH;
		}
		/* fall thru */
	case AWAITING_UNILATERAL:
	case CHANNELD_SHUTTING_DOWN:
	case CLOSINGD_SIGEXCHANGE:
	case CLOSINGD_COMPLETE:
	case FUNDING_SPEND_SEEN:
	case ONCHAIN:
	case CLOSED:
		break;
	}

	channel_internal_error(channel,
			       "Funding transaction has been reorged out in state %s!",
			       channel_state_name(channel));
	return DELETE_WATCH;
}

static enum watch_result funding_depth_cb(struct lightningd *ld,
					  unsigned int depth,
					  struct channel *channel)
{
	channel->depth = depth;

	log_debug(channel->log, "Funding tx %s depth %u of %u",
		  fmt_bitcoin_txid(tmpctx, &channel->funding.txid),
		  depth, channel->minimum_depth);

	switch (channel->state) {
	/* We should not be in the callback! */
	case DUALOPEND_AWAITING_LOCKIN:
	case DUALOPEND_OPEN_INIT:
	case DUALOPEND_OPEN_COMMIT_READY:
	case DUALOPEND_OPEN_COMMITTED:
		abort();

	case AWAITING_UNILATERAL:
	case CHANNELD_SHUTTING_DOWN:
	case CLOSINGD_SIGEXCHANGE:
	case CLOSINGD_COMPLETE:
	case FUNDING_SPEND_SEEN:
	case ONCHAIN:
	case CLOSED:
		/* If not awaiting lockin/announce, it doesn't care any more */
		log_debug(channel->log,
			  "Funding tx %s confirmed, but peer in state %s",
			  fmt_bitcoin_txid(tmpctx, &channel->funding.txid),
			  channel_state_name(channel));
		return DELETE_WATCH;

	case CHANNELD_AWAITING_LOCKIN:
		/* This may be redundant, and may be public later, but
		 * make sure we tell gossipd at least once */
		if (depth >= channel->minimum_depth
		    && channel->remote_channel_ready) {
			lockin_complete(channel, CHANNELD_AWAITING_LOCKIN);
		}
		/* Fall thru */
	case CHANNELD_NORMAL:
	case CHANNELD_AWAITING_SPLICE:
		channeld_tell_depth(channel, &channel->funding.txid, depth);

		if (depth < ANNOUNCE_MIN_DEPTH || depth < channel->minimum_depth)
			return KEEP_WATCHING;
		/* Normal state and past announce depth?  Stop bothering us! */
		return DELETE_WATCH;
	}
	abort();
}

void channel_watch_depth(struct lightningd *ld,
			 u32 blockheight,
			 struct channel *channel)
{
	watch_blockdepth(channel, ld->topology, blockheight,
			 funding_depth_cb,
			 funding_reorged_cb,
			 channel);
}

/* At startup the rescan finds a recent funding output again, which starts
 * the depth watch.  It never sees an older one, so start it from the scid. */
static void channel_rewatch_depth(struct lightningd *ld, struct channel *channel)
{
	u32 funding_height, tip_height;

	if (!channel->scid || is_stub_scid(*channel->scid))
		return;

	funding_height = short_channel_id_blocknum(*channel->scid);
	tip_height = get_block_height(ld->topology);
	if (funding_height > tip_height)
		return;

	/* The watch only fires on the next block, but the peer's channel_ready
	 * and first HTLC can arrive before that. */
	channel->depth = tip_height - funding_height + 1;
	channel_watch_depth(ld, funding_height, channel);
}

/* We see this tx output spend to the funding address. */
static void channel_funding_found(struct lightningd *ld,
				  const struct bitcoin_tx *tx,
				  u32 outnum,
				  const struct txlocator *loc,
				  struct channel *channel)
{
	/* Closes channel if it doesn't fit in an scid! */
	if (depthcb_update_scid(channel, &channel->funding, loc)) {
		/* We will almost immediately get called, which is what we want! */
		channel_watch_depth(ld, loc->blkheight, channel);
	}
}

/* A dual-funding candidate was mined and spent before lock-in. */
static void adopt_opening_candidate(struct channel *channel,
				    const struct channel_inflight *inflight)
{
	struct amount_msat our_msat;

	log_unusual(channel->log,
		    "Candidate funding %s spent before lock-in; adopting it",
		    fmt_bitcoin_outpoint(tmpctx, &inflight->funding->outpoint));
	update_channel_from_inflight(channel->peer->ld, channel, inflight,
				     false);
	if (amount_sat_to_msat(&our_msat, channel->our_funds)) {
		channel->our_msat = our_msat;
		channel->msat_to_us_min = our_msat;
		channel->msat_to_us_max = our_msat;
	}
}

/* A splice candidate was mined and spent before splice_locked, which
 * needs the peer: do what handle_peer_splice_locked() would have. */
static void adopt_splice_candidate(struct channel *channel,
				   const struct channel_inflight *inflight)
{
	s64 splice_amnt = inflight->funding->splice_amnt;

	log_unusual(channel->log,
		    "Splice candidate %s spent before splice_locked;"
		    " adopting it",
		    fmt_bitcoin_outpoint(tmpctx, &inflight->funding->outpoint));
	update_channel_from_inflight(channel->peer->ld, channel, inflight,
				     true);
	channel->our_msat.millisatoshis += splice_amnt * 1000; /* Raw: splicing */
	channel->msat_to_us_min.millisatoshis += splice_amnt * 1000; /* Raw: splicing */
	channel->msat_to_us_max.millisatoshis += splice_amnt * 1000; /* Raw: splicing */
	wallet_channel_save(channel->peer->ld->wallet, channel);
}

/* The block scanner is iterating this outpoint's watches right now, and
 * drop_to_chain() adds a funding_spend_watch if there is none: make the
 * candidate watch that fired the channel's own instead of adding a second
 * one on the same outpoint, which would fire funding_spent() again. */
static void take_over_inflight_spend_watch(struct channel *channel,
					   const struct bitcoin_outpoint *spent)
{
	size_t n = tal_count(channel->inflight_spend_watches);

	for (size_t i = 0; i < n; i++) {
		struct txowatch *w = channel->inflight_spend_watches[i];

		if (!txowatch_eq(w, spent))
			continue;
		tal_free(channel->funding_spend_watch);
		channel->funding_spend_watch = tal_steal(channel, w);
		memmove(channel->inflight_spend_watches + i,
			channel->inflight_spend_watches + i + 1,
			(n - i - 1) * sizeof(*channel->inflight_spend_watches));
		tal_resize(&channel->inflight_spend_watches, n - 1);
		return;
	}
}

static enum watch_result funding_spent(struct channel *channel,
				       const struct bitcoin_tx *tx,
				       size_t inputnum,
				       const struct block *block)
{
	struct bitcoin_txid txid;
	struct bitcoin_outpoint spent;
	struct channel_inflight *inflight;

	bitcoin_txid(tx, &txid);

	/* A candidate spent before it was locked in: whichever candidate
	 * was spent is the one that got mined, so make it the channel's
	 * funding (as opening_depth_cb or splice_locked would have) before
	 * onchaind sees it.  Otherwise onchaind is handed a commitment for
	 * the previous funding, or for an outpoint that may never exist.
	 * This also covers our own force close with an inflight, where
	 * drop_to_chain() publishes a commitment for every candidate. */
	bitcoin_tx_input_get_outpoint(tx, inputnum, &spent);
	take_over_inflight_spend_watch(channel, &spent);
	if (!bitcoin_outpoint_eq(&spent, &channel->funding)) {
		list_for_each(&channel->inflights, inflight, list) {
			if (!bitcoin_outpoint_eq(&spent,
						 &inflight->funding->outpoint))
				continue;
			/* No scid yet: this is a dual-funding candidate. */
			if (channel->scid)
				adopt_splice_candidate(channel, inflight);
			else
				adopt_opening_candidate(channel, inflight);
			break;
		}
	}

	/* If we're doing a splice, we expect the funding transaction to be
	 * spent, so don't freak out and just keep watching in that case */
	list_for_each(&channel->inflights, inflight, list) {
		if (bitcoin_txid_eq(&txid,
				    &inflight->funding->outpoint.txid)) {
			/* splice_locked is a special flag that indicates this
			 * is a memory-only inflight acting as a race condition
			 * safeguard. When we see this, it is our responsability
			 * to clean up this memory-only inflight. */
			if (inflight->splice_locked_memonly) {
				tal_free(inflight);
				return DELETE_WATCH;
			}
			return KEEP_WATCHING;
		}
	}

	wallet_insert_funding_spend(channel->peer->ld->wallet, channel,
				    &txid, 0, block->height);

	return onchaind_funding_spent(channel, tx, block->height);
}

void channel_watch_wrong_funding(struct lightningd *ld, struct channel *channel)
{
	/* Watch the "wrong" funding too, in case we spend it. */
	if (channel->shutdown_wrong_funding) {
		watch_txo(channel, ld->topology, channel,
			  channel->shutdown_wrong_funding,
			  funding_spent);
	}
}

void channel_watch_funding_out(struct lightningd *ld, struct channel *channel)
{
	tal_free(channel->funding_spend_watch);
	channel->funding_spend_watch = watch_txo(channel, ld->topology, channel,
						 &channel->funding,
						 funding_spent);
}

void channel_watch_inflight_outs(struct lightningd *ld, struct channel *channel)
{
	struct channel_inflight *inflight;

	tal_free(channel->inflight_spend_watches);
	channel->inflight_spend_watches = tal_arr(channel, struct txowatch*, 0);

	list_for_each(&channel->inflights, inflight, list)
		tal_arr_expand(&channel->inflight_spend_watches,
			       watch_txo(channel->inflight_spend_watches,
					 ld->topology, channel,
					 &inflight->funding->outpoint,
					 funding_spent));
}

void channel_watch_funding(struct lightningd *ld, struct channel *channel)
{
	log_debug(channel->log, "Watching for funding txid: %s",
		  fmt_bitcoin_txid(tmpctx, &channel->funding.txid));

	/* This is stub channel, we don't watch anything funding. */
	if (!channel->scid || !is_stub_scid(*channel->scid)) {
		const u8 *funding_wscript = bitcoin_redeem_2of2(tmpctx,
								&channel->local_funding_pubkey,
								&channel->channel_info.remote_fundingkey);

		watch_scriptpubkey(channel, ld->topology,
				   take(scriptpubkey_p2wsh(NULL, funding_wscript)),
				   &channel->funding,
				   channel->funding_sats,
				   channel_funding_found,
				   channel);
	}

	/* We watch for closing of course. */
	channel_watch_funding_out(ld, channel);
	channel_watch_wrong_funding(ld, channel);
}

void channel_unwatch_funding(struct lightningd *ld, struct channel *channel)
{
	const u8 *funding_wscript = bitcoin_redeem_2of2(tmpctx,
							&channel->local_funding_pubkey,
							&channel->channel_info.remote_fundingkey);

	/* This is stub channel, we don't watch anything! */
	if (channel->scid && is_stub_scid(*channel->scid))
		return;

	unwatch_scriptpubkey(channel, ld->topology,
			     scriptpubkey_p2wsh(tmpctx, funding_wscript),
			     &channel->funding,
			     channel->funding_sats,
			     channel_funding_found,
			     channel);
	/* FIXME: unwatch txo and depth too? */
}

static void json_add_peer(struct lightningd *ld,
			  struct json_stream *response,
			  struct peer *p,
			  const enum log_level *ll)
{
	struct channel *channel;
	u32 num_channels;

	json_object_start(response, NULL);
	json_add_node_id(response, "id", &p->id);

	json_add_bool(response, "connected", p->connected == PEER_CONNECTED);
	num_channels = 0;
	list_for_each(&p->channels, channel, list)
		num_channels++;
	json_add_num(response, "num_channels", num_channels);

	if (p->connected == PEER_CONNECTED) {
		json_array_start(response, "netaddr");
		json_add_string(response, NULL,
				fmt_wireaddr_internal(tmpctx, &p->addr));
		json_array_end(response);
		/* If peer reports our IP remote_addr, add that here */
		if (p->remote_addr)
			json_add_string(response, "remote_addr",
					fmt_wireaddr(tmpctx, p->remote_addr));
	}

	/* Note: If !PEER_CONNECTED, peer may use different features on reconnect */
	json_add_hex_talarr(response, "features", p->their_features);

	if (ll)
		json_add_log(response, ld->log_book, &p->id, *ll);
	json_object_end(response);
}

static struct command_result *json_listpeers(struct command *cmd,
					     const char *buffer,
					     const jsmntok_t *obj UNNEEDED,
					     const jsmntok_t *params)
{
	enum log_level *ll;
	struct node_id *specific_id;
	struct peer *peer;
	struct json_stream *response;

	if (!param(cmd, buffer, params,
		   p_opt("id", param_node_id, &specific_id),
		   p_opt("level", param_loglevel, &ll),
		   NULL))
		return command_param_failed();

	response = json_stream_success(cmd);
	json_array_start(response, "peers");
	if (specific_id) {
		peer = peer_by_id(cmd->ld, specific_id);
		if (peer)
			json_add_peer(cmd->ld, response, peer, ll);
	} else {
		struct peer_node_id_map_iter it;

		for (peer = peer_node_id_map_first(cmd->ld->peers, &it);
		     peer;
		     peer = peer_node_id_map_next(cmd->ld->peers, &it)) {
			json_add_peer(cmd->ld, response, peer, ll);
		}
	}
	json_array_end(response);

	return command_success(cmd, response);
}

static const struct json_command listpeers_command = {
	"listpeers",
	json_listpeers,
};
/* Comment added to satisfice AUTODATA */
AUTODATA(json_command, &listpeers_command);

static void json_add_scb(struct command *cmd,
			 const char *fieldname,
			 struct json_stream *response,
			 struct channel *c)
{
	u8 *scb_wire = tal_arr(cmd, u8, 0);
	struct modern_scb_chan *scb;

	/* Don't do scb for unix domain sockets. */
	if (c->peer->addr.itype != ADDR_INTERNAL_WIREADDR)
		return;

	scb = tal(tmpctx, struct modern_scb_chan);
	scb->id = c->dbid;
	/* More useful to have last_known_addr, if avail */
	if (c->peer->last_known_addr)
		scb->addr = *c->peer->last_known_addr;
	else
		scb->addr = c->peer->addr.u.wireaddr.wireaddr;
	scb->node_id = c->peer->id;
	scb->funding = c->funding;
	scb->cid = c->cid;
	scb->funding_sats = c->funding_sats;
	scb->type = channel_type_dup(scb, c->type);

	scb->tlvs = tlv_scb_tlvs_new(scb);
	scb->tlvs->shachain = &c->their_shachain.chain;
	scb->tlvs->basepoints = &c->channel_info.theirbase;
	scb->tlvs->opener = &c->opener;
	scb->tlvs->remote_to_self_delay = &c->channel_info.their_config.to_self_delay;

	towire_modern_scb_chan(&scb_wire, scb);

	json_add_hex_talarr(response, fieldname, scb_wire);
}

/* This will return a SCB for all the channels currently loaded
 * in the in-memory channel */
static struct command_result *json_staticbackup(struct command *cmd,
					     const char *buffer,
					     const jsmntok_t *obj UNNEEDED,
					     const jsmntok_t *params)
{
	struct json_stream *response;
	struct peer *peer;
	struct peer_node_id_map_iter it;

	if (!param(cmd, buffer, params, NULL))
		return command_param_failed();

	response = json_stream_success(cmd);

	json_array_start(response, "scb");
	for (peer = peer_node_id_map_first(cmd->ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(cmd->ld->peers, &it)) {
		struct channel *channel;
		list_for_each(&peer->channels, channel, list){
			if (channel_state_uncommitted(channel->state))
				continue;
			json_add_scb(cmd, NULL, response, channel);
		}
	}
	json_array_end(response);

	return command_success(cmd, response);
}

static const struct json_command staticbackup_command = {
	"staticbackup",
	json_staticbackup,
};
/* Comment added to satisfice AUTODATA */
AUTODATA(json_command, &staticbackup_command);

static void json_add_peerchannels(struct command *cmd,
				  struct json_stream *response,
				  const struct peer *peer)
{
	struct channel *channel;

	json_add_uncommitted_channel(cmd, response, peer->uncommitted_channel, peer);
	list_for_each(&peer->channels, channel, list) {
		if (channel_state_uncommitted(channel->state))
			json_add_unsaved_channel(cmd, response, channel, peer);
		else
			json_add_channel(cmd, response, NULL, channel, peer);
	}
}

static struct command_result *json_listpeerchannels(struct command *cmd,
						    const char *buffer,
						    const jsmntok_t *obj UNNEEDED,
						    const jsmntok_t *params)
{
	struct node_id *peer_id;
	struct peer *peer;
	struct json_stream *response;
	struct short_channel_id *scid;
	struct channel_id *cid;

	if (!param_check(cmd, buffer, params,
			 p_opt("id", param_node_id, &peer_id),
			 p_opt("short_channel_id", param_short_channel_id, &scid),
			 p_opt("channel_id", param_channel_id, &cid),
			 NULL))
		return command_param_failed();

	int count = (peer_id != NULL) + (scid != NULL) + (cid != NULL);
	if (count > 1) {
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Must not specify more than one of "
					 "short_channel_id, channel_id or id"
		);
	}

	response = json_stream_success(cmd);
	json_array_start(response, "channels");

	if (peer_id) {
		peer = peer_by_id(cmd->ld, peer_id);
		if (peer)
			json_add_peerchannels(cmd, response, peer);
	} else if (scid) {
		const struct channel *c = any_channel_by_scid(cmd->ld, *scid, true);
		if (c)
			json_add_channel(cmd, response, NULL, c, c->peer);
	} else if (cid) {
		const struct channel *c = channel_by_cid(cmd->ld, cid);
		if (c)
			json_add_channel(cmd, response, NULL, c, c->peer);
	} else {
		struct peer_node_id_map_iter it;

		for (peer = peer_node_id_map_first(cmd->ld->peers, &it);
		     peer;
		     peer = peer_node_id_map_next(cmd->ld->peers, &it)) {
			json_add_peerchannels(cmd, response, peer);
		}
	}

	json_array_end(response);

	return command_success(cmd, response);
}

static const struct json_command listpeerchannels_command = {
	"listpeerchannels",
	json_listpeerchannels,
};
AUTODATA(json_command, &listpeerchannels_command);

struct command_result *
command_find_channel(struct command *cmd,
		     const char *name,
		     const char *buffer, const jsmntok_t *tok,
		     struct channel **channel)
{
	struct lightningd *ld = cmd->ld;
	struct channel_id cid;
	struct short_channel_id scid;
	struct peer *peer;

	if (json_tok_channel_id(buffer, tok, &cid)) {
		struct peer_node_id_map_iter it;

		for (peer = peer_node_id_map_first(ld->peers, &it);
		     peer;
		     peer = peer_node_id_map_next(ld->peers, &it)) {
			list_for_each(&peer->channels, (*channel), list) {
				if (!channel_state_wants_peercomms((*channel)->state))
					continue;
				if (channel_id_eq(&(*channel)->cid, &cid))
					return NULL;
			}
		}
		return command_fail_badparam(cmd, name, buffer, tok,
					     "Channel id not found");
	} else if (json_to_short_channel_id(buffer, tok, &scid)) {
		*channel = any_channel_by_scid(ld, scid, true);
		if (!*channel)
			return command_fail_badparam(cmd, name, buffer, tok,
						     "Short channel id not found");
		return NULL;
	} else {
		return command_fail_badparam(cmd, name, buffer, tok,
					     "should be a channel ID or short channel ID");
	}
}

static void setup_peer(struct peer *peer)
{
	struct channel *channel;
	struct channel_inflight *inflight;
	struct lightningd *ld = peer->ld;
	bool connect = false, important = false;

	list_for_each(&peer->channels, channel, list) {
		switch (channel->state) {
		case DUALOPEND_OPEN_INIT:
		case DUALOPEND_OPEN_COMMIT_READY:
		case DUALOPEND_OPEN_COMMITTED:
			/* Nothing to watch */
			continue;

		/* Lockin still needs the funding depth. */
		case CHANNELD_AWAITING_LOCKIN:
			channel_watch_funding(ld, channel);
			channel_rewatch_depth(ld, channel);
			break;

		/* Normal cases where we watch funding */
		case CHANNELD_NORMAL:
		case CLOSINGD_SIGEXCHANGE:
		/* We still want to watch spend, to tell onchaind: */
		case CLOSINGD_COMPLETE:
		case AWAITING_UNILATERAL:
		case FUNDING_SPEND_SEEN:
		case ONCHAIN:
		case CLOSED:
			channel_watch_funding(ld, channel);
			break;

		/* We need to watch all inflights which may open channel */
		case DUALOPEND_AWAITING_LOCKIN:
			list_for_each(&channel->inflights, inflight, list)
				watch_opening_inflight(ld, inflight);
			break;

		/* We need to watch all inflights which may splice, and the
		 * current funding, which is live until one of them does. */
		case CHANNELD_AWAITING_SPLICE:
			channel_watch_funding(ld, channel);
			list_for_each(&channel->inflights, inflight, list)
				watch_splice_inflight(ld, inflight);
			break;

		/* A close may be waiting for a splice to lock (channeld
		 * holds back shutdown until then).  A dual-funded open
		 * being closed has inflights too, but they're not splices */
		case CHANNELD_SHUTTING_DOWN:
			channel_watch_funding(ld, channel);
			list_for_each(&channel->inflights, inflight, list) {
				if (inflight->funding->splice_remote_funding)
					watch_splice_inflight(ld, inflight);
			}
			break;
		}

		/* Don't reconnect for private channels if --dev-no-reconnect-private */
		if (!channel->peer->ld->reconnect_private
		    && !(channel->channel_flags & CHANNEL_FLAGS_ANNOUNCE_CHANNEL))
			continue;

		if (channel_state_wants_peercomms(channel->state)
		    && !ignore_idle_channel(ld, channel))
			connect = true;
		if (channel_important_filter(channel, NULL))
			important = true;

		channel_watch_inflight_outs(ld, channel);
	}

	/* Make sure connectd knows to try reconnecting (unless
	 * --dev-no-reconnect). */
	if (connect && ld->reconnect)
		connectd_connect_to_peer(ld, peer,
					 "started with channel",
					 important);
}

void setup_peers(struct lightningd *ld)
{
	struct peer *p;
	struct peer_node_id_map_iter it;

	for (p = peer_node_id_map_first(ld->peers, &it);
	     p;
	     p = peer_node_id_map_next(ld->peers, &it)) {
		setup_peer(p);
	}

	channel_gossip_startup_done(ld);
}

/* Pull peers, channels and HTLCs from db, and wire them up. */
struct htlc_in_map *load_channels_from_wallet(struct lightningd *ld,
					      size_t *num_channels)
{
	struct peer *peer;
	struct htlc_in_map *unconnected_htlcs_in = tal(ld, struct htlc_in_map);
	struct peer_node_id_map_iter it;

	/* Load channels from database */
	if (!wallet_init_channels(ld->wallet))
		fatal("Could not load channels from the database");

	*num_channels = 0;
	/* First we load the incoming htlcs */
	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		struct channel *channel;

		list_for_each(&peer->channels, channel, list) {
			if (!wallet_htlcs_load_in_for_channel(ld->wallet,
							      channel,
							      ld->htlcs_in)) {
				fatal("could not load htlcs for channel");
			}
			(*num_channels)++;
		}
	}

	/* Make a copy of the htlc_map: entries removed as they're matched */
	htlc_in_map_copy(unconnected_htlcs_in, ld->htlcs_in);

	/* Now we load the outgoing HTLCs, so we can connect them. */
	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		struct channel *channel;

		list_for_each(&peer->channels, channel, list) {
			if (!wallet_htlcs_load_out_for_channel(ld->wallet,
							       channel,
							       ld->htlcs_out,
							       unconnected_htlcs_in)) {
				fatal("could not load outgoing htlcs for channel");
			}
		}
	}

#ifdef COMPAT_V061
	fixup_htlcs_out(ld);
#endif /* COMPAT_V061 */

	return unconnected_htlcs_in;
}

static struct command_result *param_peer(struct command *cmd,
					 const char *name,
					 const char *buffer,
					 const jsmntok_t *tok,
					 struct peer **peer)
{
	struct node_id peerid;

	if (!json_to_node_id(buffer, tok, &peerid))
		return command_fail_badparam(cmd, name, buffer, tok,
					     "invalid peer id");
	*peer = peer_by_id(cmd->ld, &peerid);
	if (!*peer)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Unknown peer '%.*s'",
				    tok->end - tok->start,
				    buffer + tok->start);
	return NULL;
}

static void graceful_disconnect(struct peer *peer)
{
	force_peer_disconnect(peer->ld, peer, "graceful shutdown");
}

/* Returns number currently connected */
static size_t disconnect_idle_peers(struct lightningd *ld)
{
	struct peer *peer;
	struct peer_node_id_map_iter it;
	size_t num_connected = 0;

	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		bool all_idle = true;
		const struct channel *channel;

		if (peer->connected == PEER_DISCONNECTED)
			continue;

		num_connected++;
		list_for_each(&peer->channels, channel, list) {
			if (!ignore_idle_channel(ld, channel))
				all_idle = false;
		}
		/* We can't use force_peer_disconnect here, since we must not
		 * free the channel: make a timer do the dirty work! */
		if (all_idle) {
			new_reltimer(ld->timers, peer, time_from_sec(0),
				     graceful_disconnect, peer);
		}
	}
	return num_connected;
}

struct graceful_waiter {
	struct list_node list;
	struct command *cmd;
	const char *last_msg;
	struct oneshot *timeout;
};

static void destroy_graceful_waiter(struct graceful_waiter *gw)
{
	list_del(&gw->list);
}

static struct command_result *check_graceful_shutdown_progress(struct lightningd *ld, struct command *cmd)
{
	struct htlc_out_map_iter outi;
	const struct htlc_out *hout, *closest_hout = NULL;
	struct htlc_in_map_iter ini;
	const struct htlc_in *hin, *closest_hin = NULL;
	size_t num_connected;
	struct graceful_waiter *w;
	const char *msg;

	if (ld->state != LD_STATE_GRACE)
		return NULL;

	/* Try disconnecing anyone who no longer has htlcs */
	num_connected = disconnect_idle_peers(ld);

	/* Report on any remaining htlcs */
	for (hout = htlc_out_map_first(ld->htlcs_out, &outi);
	     hout;
	     hout = htlc_out_map_next(ld->htlcs_out, &outi)) {
		if (!closest_hout || hout->cltv_expiry < closest_hout->cltv_expiry)
			closest_hout = hout;
	}
	for (hin = htlc_in_map_first(ld->htlcs_in, &ini);
	     hin;
	     hin = htlc_in_map_next(ld->htlcs_in, &ini)) {
		if (!closest_hin || hin->cltv_expiry < closest_hin->cltv_expiry)
			closest_hin = hin;
	}

	/* Choose single closest one if both */
	if (closest_hin && closest_hout) {
		if (closest_hin->cltv_expiry < closest_hout->cltv_expiry)
			closest_hout = NULL;
		else
			closest_hin = NULL;
	}

	/* If given a cmd, only do that one */
	if (closest_hin || closest_hout) {
		u32 expiry = closest_hin ? closest_hin->cltv_expiry : closest_hout->cltv_expiry;
		const struct channel *c = closest_hin ? closest_hin->key.channel : closest_hout->key.channel;
		u32 blockheight = get_block_height(ld->topology);
		const char *state = htlc_state_name(closest_hin ? closest_hin->hstate : closest_hout->hstate);

		msg = tal_fmt(tmpctx,
			      "Next HTLC %s expires at block #%u (%u blocks %s) %s peer %s (%s)",
			      state, expiry,
			      expiry >= blockheight ? expiry - blockheight : blockheight - expiry,
			      expiry >= blockheight ? "from now" : "ago",
			      closest_hin ? "coming from" : "going to",
			      fmt_node_id(tmpctx, &c->peer->id),
			      c->peer->connected == PEER_CONNECTED ? "connected" : "disconnected");
	} else if (num_connected) {
		msg = tal_fmt(tmpctx, "%zu peers still connected", num_connected);
	} else {
		struct graceful_waiter *next;
		/* All finished! */
		if (cmd)
			return command_success(cmd, json_stream_success(cmd));
		/* destroy_graceful_waiter removes them from list. */
		list_for_each_safe(&ld->graceful_commands, w, next, list)
			was_pending(command_success(w->cmd, json_stream_success(w->cmd)));
		return NULL;
	}

	/* Otherwise, notify everyone (iff it has changed). */
	list_for_each(&ld->graceful_commands, w, list) {
		if (!w->last_msg || !streq(w->last_msg, msg)) {
			json_notify_fmt(w->cmd, LOG_INFORM, "%s", msg);
			tal_free(w->last_msg);
			w->last_msg = tal_strdup(w, msg);
		}
	}
	if (cmd)
		return command_still_pending(cmd);
	return NULL;
}

static int cmp_height(const u32 *a,
		      const u32 *b,
		      void *unused)
{
	if (*a > *b)
		return 1;
	if (*b < *a)
		return -1;
	return 0;
}

static void graceful_timeout(struct graceful_waiter *gw)
{
	struct htlc_out_map_iter outi;
	const struct htlc_out *hout;
	struct htlc_in_map_iter ini;
	const struct htlc_in *hin;
	struct peer *peer;
	struct peer_node_id_map_iter it;
	struct lightningd *ld = gw->cmd->ld;
	u32 *heights = tal_arr(tmpctx, u32, 0);
	struct node_id *peers = tal_arr(tmpctx, struct node_id, 0);
	struct json_stream *result;

	/* Report on any remaining htlcs */
	for (hout = htlc_out_map_first(ld->htlcs_out, &outi);
	     hout;
	     hout = htlc_out_map_next(ld->htlcs_out, &outi)) {
		tal_arr_expand(&heights, hout->cltv_expiry);
	}
	for (hin = htlc_in_map_first(ld->htlcs_in, &ini);
	     hin;
	     hin = htlc_in_map_next(ld->htlcs_in, &ini)) {
		tal_arr_expand(&heights, hin->cltv_expiry);
	}

	asort(heights, tal_count(heights), cmp_height, NULL);

	for (peer = peer_node_id_map_first(ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(ld->peers, &it)) {
		if (peer->connected != PEER_DISCONNECTED)
			tal_arr_expand(&peers, peer->id);
	}

	result = json_stream_success(gw->cmd);
	if (tal_count(heights)) {
		json_array_start(result, "pending_htlc_expiries");
		for (size_t i = 0; i < tal_count(heights); i++)
			json_add_u32(result, NULL, heights[i]);
		json_array_end(result);
	}
	if (tal_count(peers)) {
		json_array_start(result, "pending_peers");
		for (size_t i = 0; i < tal_count(peers); i++)
			json_add_node_id(result, NULL, &peers[i]);
		json_array_end(result);
	}
	was_pending(command_success(gw->cmd, result));
}

void check_graceful_shutdown(struct lightningd *ld)
{
	check_graceful_shutdown_progress(ld, NULL);
}

static struct command_result *json_graceful(struct command *cmd,
					    const char *buffer,
					    const jsmntok_t *obj UNNEEDED,
					    const jsmntok_t *params)
{
	struct graceful_waiter *gw = tal(cmd, struct graceful_waiter);
	u64 *timeout;

	if (!param(cmd, buffer, params,
		   p_opt("timeout", param_u64, &timeout),
		   NULL))
		return command_param_failed();

	log_unusual(cmd->ld->log, "JSON-RPC graceful: preventing more connections");
	cmd->ld->state = LD_STATE_GRACE;

	gw->cmd = cmd;
	gw->last_msg = NULL;
	if (timeout)
		gw->timeout = new_reltimer(cmd->ld->timers, gw,
					   time_from_sec(*timeout),
					   graceful_timeout, gw);
	list_add_tail(&cmd->ld->graceful_commands, &gw->list);
	tal_add_destructor(gw, destroy_graceful_waiter);
	return check_graceful_shutdown_progress(cmd->ld, cmd);
}

static const struct json_command graceful_command = {
	"graceful",
	json_graceful,
};
AUTODATA(json_command, &graceful_command);

static struct command_result *json_disconnect(struct command *cmd,
					      const char *buffer,
					      const jsmntok_t *obj UNNEEDED,
					      const jsmntok_t *params)
{
	struct disconnect_command *dc;
	struct peer *peer;
	struct channel *channel;
	bool *force;

	if (!param_check(cmd, buffer, params,
			 p_req("id", param_peer, &peer),
			 p_opt_def("force", param_bool, &force, false),
			 NULL))
		return command_param_failed();

	if (peer->connected == PEER_DISCONNECTED) {
		return command_fail(cmd, LIGHTNINGD, "Peer not connected");
	}

	channel = peer_any_channel_bystate(peer, channel_state_wants_peercomms,
					   NULL);
	if (channel && !*force) {
		return command_fail(cmd, LIGHTNINGD,
				    "Peer has (at least one) channel in state %s",
				    channel_state_name(channel));
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	force_peer_disconnect(cmd->ld, peer, "disconnect command");

	/* Connectd tells us when it's finally disconnected */
	dc = tal(cmd, struct disconnect_command);
	dc->cmd = cmd;
	dc->id = peer->id;
	list_add_tail(&cmd->ld->disconnect_commands, &dc->list);
	tal_add_destructor(dc, destroy_disconnect_command);

	return command_still_pending(cmd);
}

static const struct json_command disconnect_command = {
	"disconnect",
	json_disconnect,
};
AUTODATA(json_command, &disconnect_command);

static struct command_result *json_getinfo(struct command *cmd,
					   const char *buffer,
					   const jsmntok_t *obj UNNEEDED,
					   const jsmntok_t *params)
{
	struct json_stream *response;
	struct peer *peer;
	struct channel *channel;
	unsigned int pending_channels = 0, active_channels = 0,
		     inactive_channels = 0, num_peers = 0;
	size_t count_announceable;
	struct peer_node_id_map_iter it;

	if (!param(cmd, buffer, params, NULL))
		return command_param_failed();

	response = json_stream_success(cmd);
	json_add_node_id(response, "id", &cmd->ld->our_nodeid);
	json_add_string(response, "alias", (const char *)cmd->ld->alias);
	json_add_hex_talarr(response, "color", cmd->ld->rgb);

	/* Add some peer and channel stats */
	for (peer = peer_node_id_map_first(cmd->ld->peers, &it);
	     peer;
	     peer = peer_node_id_map_next(cmd->ld->peers, &it)) {
		num_peers++;

		list_for_each(&peer->channels, channel, list) {
			switch (channel->state) {
			case CHANNELD_AWAITING_LOCKIN:
			case DUALOPEND_OPEN_INIT:
			case DUALOPEND_OPEN_COMMIT_READY:
			case DUALOPEND_OPEN_COMMITTED:
			case DUALOPEND_AWAITING_LOCKIN:
				pending_channels++;
				continue;
			case CHANNELD_AWAITING_SPLICE:
			case CHANNELD_SHUTTING_DOWN:
			case CHANNELD_NORMAL:
			case CLOSINGD_SIGEXCHANGE:
				active_channels++;
				continue;
			case CLOSINGD_COMPLETE:
			case AWAITING_UNILATERAL:
			case FUNDING_SPEND_SEEN:
			case ONCHAIN:
			case CLOSED:
				inactive_channels++;
				continue;
			}
			abort();
		}
	}
	json_add_num(response, "num_peers", num_peers);
	json_add_num(response, "num_pending_channels", pending_channels);
	json_add_num(response, "num_active_channels", active_channels);
	json_add_num(response, "num_inactive_channels", inactive_channels);

	/* Add network info */
	json_array_start(response, "address");
	if (cmd->ld->listen) {
		/* These are the addresses we're announcing */
		count_announceable = tal_count(cmd->ld->announceable);
		for (size_t i = 0; i < count_announceable; i++)
			json_add_address(response, NULL, cmd->ld->announceable+i);

		/* Add discovered IPs if we announce them.
		 * Also see `create_node_announcement` in `gossip_generation.c`. */
		if ((cmd->ld->config.ip_discovery == OPT_AUTOBOOL_AUTO && count_announceable == 0) ||
		     cmd->ld->config.ip_discovery == OPT_AUTOBOOL_TRUE) {
			if (cmd->ld->discovered_ip_v4 != NULL &&
					!wireaddr_arr_contains(
						cmd->ld->announceable,
						cmd->ld->discovered_ip_v4))
				json_add_address(response, NULL,
						 cmd->ld->discovered_ip_v4);
			if (cmd->ld->discovered_ip_v6 != NULL &&
					!wireaddr_arr_contains(
						cmd->ld->announceable,
						cmd->ld->discovered_ip_v6))
				json_add_address(response, NULL,
						 cmd->ld->discovered_ip_v6);
		}
		json_array_end(response);

		/* This is what we're actually bound to. */
		json_array_start(response, "binding");
		for (size_t i = 0; i < tal_count(cmd->ld->binding); i++)
			json_add_address_internal(response, NULL,
					cmd->ld->binding+i);
	}
	json_array_end(response);

	json_add_string(response, "version", version());
	/* If we're still syncing, put the height we're up to here, so
	 * they can see progress!  Otherwise use the height gossipd knows
	 * about, so tests work properly. */
	if (!topology_synced(cmd->ld->topology)) {
		json_add_num(response, "blockheight",
			     get_block_height(cmd->ld->topology));
	} else {
		json_add_num(response, "blockheight",
			     cmd->ld->gossip_blockheight);
	}
	json_add_string(response, "network", chainparams->network_name);
	json_add_amount_msat(response,
			     "fees_collected_msat",
			     wallet_total_forward_fees(cmd->ld->wallet));
	json_add_string(response, "lightning-dir", cmd->ld->config_netdir);

	if (!cmd->ld->topology->bitcoind->synced)
		json_add_string(response, "warning_bitcoind_sync",
				"Bitcoind is not up-to-date with network.");
	else if (!topology_synced(cmd->ld->topology))
		json_add_string(response, "warning_lightningd_sync",
				"Still loading latest blocks from bitcoind.");

	u8 **bits = cmd->ld->our_features->bits;
	json_object_start(response, "our_features");
	json_add_hex_talarr(response, "init",
			featurebits_or(cmd,
				       bits[INIT_FEATURE],
				       bits[GLOBAL_INIT_FEATURE]));
	json_add_hex_talarr(response, "node", bits[NODE_ANNOUNCE_FEATURE]);
	json_add_hex_talarr(response, "channel", bits[CHANNEL_FEATURE]);
	json_add_hex_talarr(response, "invoice", bits[BOLT11_FEATURE]);
	json_object_end(response);

	return command_success(cmd, response);
}

static const struct json_command getinfo_command = {
    "getinfo",
    json_getinfo,
};
AUTODATA(json_command, &getinfo_command);

/* Wait for at least a specific blockheight, then return, or time out.  */
struct waitblockheight_waiter {
	/* struct lightningd::waitblockheight_commands.  */
	struct list_node list;
	/* Command structure. This is the parent of the close command. */
	struct command *cmd;
	/* The block height being waited for.  */
	u32 block_height;
	/* Whether we have been removed from the list.  */
	bool removed;
};
/* Completes a pending waitblockheight.  */
static struct command_result *
waitblockheight_complete(struct command *cmd,
			 u32 block_height)
{
	struct json_stream *response;

	response = json_stream_success(cmd);
	json_add_num(response, "blockheight", block_height);
	return command_success(cmd, response);
}
/* Called when command is destroyed without being resolved.  */
static void
destroy_waitblockheight_waiter(struct waitblockheight_waiter *w)
{
	if (!w->removed)
		list_del(&w->list);
}
/* Called on timeout.  */
static void
timeout_waitblockheight_waiter(struct waitblockheight_waiter *w)
{
	list_del(&w->list);
	w->removed = true;
	tal_steal(tmpctx, w);
	was_pending(command_fail(w->cmd, WAIT_TIMEOUT,
				 "Timed out."));
}
/* Called by lightningd at each new block.  */
void waitblockheight_notify_new_block(struct lightningd *ld)
{
	u32 block_height = get_block_height(ld->topology);
	struct waitblockheight_waiter *w, *n;
	char *to_delete = tal(NULL, char);

	/* Use safe since we could resolve commands and thus
	 * trigger removal of list elements.
	 */
	list_for_each_safe(&ld->waitblockheight_commands, w, n, list) {
		/* Skip commands that have not been reached yet.  */
		if (w->block_height > block_height)
			continue;

		list_del(&w->list);
		w->removed = true;
		tal_steal(to_delete, w);
		was_pending(waitblockheight_complete(w->cmd, block_height));
	}
	tal_free(to_delete);
}
static struct command_result *json_waitblockheight(struct command *cmd,
						   const char *buffer,
						   const jsmntok_t *obj,
						   const jsmntok_t *params)
{
	unsigned int *target_block_height;
	u32 block_height;
	unsigned int *timeout;
	struct waitblockheight_waiter *w;

	if (!param(cmd, buffer, params,
		   p_req("blockheight", param_number, &target_block_height),
		   p_opt_def("timeout", param_number, &timeout, 60),
		   NULL))
		return command_param_failed();

	/* Check if already reached anyway.  */
	block_height = get_block_height(cmd->ld->topology);
	if (*target_block_height <= block_height)
		return waitblockheight_complete(cmd, block_height);

	/* Create a new waitblockheight command. */
	w = tal(cmd, struct waitblockheight_waiter);
	tal_add_destructor(w, &destroy_waitblockheight_waiter);
	list_add(&cmd->ld->waitblockheight_commands, &w->list);
	w->cmd = cmd;
	w->block_height = *target_block_height;
	w->removed = false;
	/* Install the timeout.  */
	(void) new_reltimer(cmd->ld->timers, w, time_from_sec(*timeout),
			    &timeout_waitblockheight_waiter, w);

	return command_still_pending(cmd);
}

static const struct json_command waitblockheight_command = {
	"waitblockheight",
	&json_waitblockheight,
};
AUTODATA(json_command, &waitblockheight_command);

static bool channel_state_can_setchannel(enum channel_state state)
{
	switch (state) {
	case CHANNELD_NORMAL:
	case CHANNELD_AWAITING_SPLICE:
	case CHANNELD_AWAITING_LOCKIN:
	case DUALOPEND_AWAITING_LOCKIN:
		return true;
	case DUALOPEND_OPEN_INIT:
	case DUALOPEND_OPEN_COMMIT_READY:
	case DUALOPEND_OPEN_COMMITTED:
	case CLOSINGD_SIGEXCHANGE:
	case CHANNELD_SHUTTING_DOWN:
	case CLOSINGD_COMPLETE:
	case AWAITING_UNILATERAL:
	case FUNDING_SPEND_SEEN:
	case ONCHAIN:
	case CLOSED:
		return false;
	}
	abort();
}

static struct command_result *param_channel_or_all(struct command *cmd,
					     const char *name,
					     const char *buffer,
					     const jsmntok_t *tok,
					     struct channel ***channels)
{
	struct command_result *res;
	struct peer *peer;
	struct channel *channel;

	*channels = tal_arr(cmd, struct channel *, 0);

	/* early return the easy case */
	if (json_tok_streq(buffer, tok, "all")) {
		*channels = tal_free(*channels);
		return NULL;
	}

	/* Find channels by peer_id */
	peer = peer_from_json(cmd->ld, buffer, tok);
	if (peer) {
		list_for_each(&peer->channels, channel, list) {
			if (channel_state_can_setchannel(channel->state))
				tal_arr_expand(channels, channel);
		}
		if (tal_count(*channels) == 0)
			return command_fail(cmd, LIGHTNINGD,
					    "Could not find any active channels of peer with that id");
		return NULL;
	}

	/* Find channel by id or scid */
	res = command_find_channel(cmd, name, buffer, tok, &channel);
	if (res)
		return res;
	/* check channel is found and in valid state */
	if (!channel_state_can_setchannel(channel->state))
		return command_fail_badparam(cmd, name, buffer, tok,
					     tal_fmt(tmpctx, "Channel in state %s",
						     channel_state_name(channel)));
	tal_arr_expand(channels, channel);
	return NULL;
}

/* Fee base is a u32, but it's convenient to let them specify it using
 * msat etc. suffix. */
static struct command_result *param_msat_u32(struct command *cmd,
					     const char *name,
					     const char *buffer,
					     const jsmntok_t *tok,
					     u32 **num)
{
	struct amount_msat *msat;
	struct command_result *res;

	/* Parse just like an msat. */
	res = param_msat(cmd, name, buffer, tok, &msat);
	if (res)
		return res;

	*num = tal(cmd, u32);
	if (!amount_msat_to_u32(*msat, *num)) {
		return command_fail_badparam(cmd, name, buffer, tok,
					     "exceeds u32 max");
	}

	return NULL;
}

static void set_channel_config(struct command *cmd, struct channel *channel,
			       u32 *base,
			       u32 *ppm,
			       struct amount_msat *htlc_min,
			       struct amount_msat *htlc_max,
			       u32 delaysecs,
			       bool *ignore_fee_limits,
			       struct json_stream *response)
{
	bool warn_cannot_set_min = false, warn_cannot_set_max = false;

	/* We only need to defer values if we *increase* fees (or drop
	 * max, increase min); we always allow users to overpay fees. */
	if ((base && *base > channel->feerate_base)
	    || (ppm && *ppm > channel->feerate_ppm)
	    || (htlc_min
		&& amount_msat_greater(*htlc_min, channel->htlc_minimum_msat))
	    || (htlc_max
		&& amount_msat_less(*htlc_max, channel->htlc_maximum_msat))) {
		channel->old_feerate_timeout
			= timemono_add(time_mono(), time_from_sec(delaysecs));
		channel->old_feerate_base = channel->feerate_base;
		channel->old_feerate_ppm = channel->feerate_ppm;
		channel->old_htlc_minimum_msat = channel->htlc_minimum_msat;
		channel->old_htlc_maximum_msat = channel->htlc_maximum_msat;
	}

	/* set new values */
	if (base)
		channel->feerate_base = *base;
	if (ppm)
		channel->feerate_ppm = *ppm;
	if (htlc_min) {
		struct amount_msat actual_min;

		/* We can't send something they'll refuse: check that here. */
		actual_min = channel->channel_info.their_config.htlc_minimum;
		if (amount_msat_less(*htlc_min, actual_min)) {
			warn_cannot_set_min = true;
			channel->htlc_minimum_msat = actual_min;
		} else
			channel->htlc_minimum_msat = *htlc_min;
	}
	if (htlc_max) {
		struct amount_msat actual_max;

		/* Can't set it greater than actual capacity. */
		actual_max = htlc_max_possible_send(channel);
		if (amount_msat_greater(*htlc_max, actual_max)) {
			warn_cannot_set_max = true;
			channel->htlc_maximum_msat = actual_max;
		} else
			channel->htlc_maximum_msat = *htlc_max;
	}
	if (ignore_fee_limits)
		channel->ignore_fee_limits = *ignore_fee_limits;

	/* Tell channeld about the new acceptable feerates */
	if (channel->owner
	    && streq(channel->owner->name, "channeld")
	    && ignore_fee_limits) {
		channel_update_feerates(cmd->ld, channel);
	}

	/* save values to database */
	wallet_channel_save(cmd->ld->wallet, channel);

	/* write JSON response entry */
	json_object_start(response, NULL);
	json_add_node_id(response, "peer_id", &channel->peer->id);
	json_add_string(response, "channel_id",
			fmt_channel_id(tmpctx, &channel->cid));
	if (channel->scid)
		json_add_short_channel_id(response, "short_channel_id",
					  *channel->scid);

	json_add_amount_msat(response, "fee_base_msat",
			     amount_msat(channel->feerate_base));
	json_add_u32(response, "fee_proportional_millionths",
		     channel->feerate_ppm);
	json_add_amount_msat(response,
			     "minimum_htlc_out_msat",
			     channel->htlc_minimum_msat);
	if (warn_cannot_set_min)
		json_add_string(response, "warning_htlcmin_too_low",
				"Set minimum_htlc_out_msat to minimum allowed by peer");
	json_add_amount_msat(response,
			     "maximum_htlc_out_msat",
			     channel->htlc_maximum_msat);
	json_add_bool(response, "ignore_fee_limits", channel->ignore_fee_limits);
	if (warn_cannot_set_max)
		json_add_string(response, "warning_htlcmax_too_high",
				"Set maximum_htlc_out_msat to maximum possible in channel");
	json_object_end(response);
}

static struct command_result *json_setchannel(struct command *cmd,
					      const char *buffer,
					      const jsmntok_t *obj UNNEEDED,
					      const jsmntok_t *params)
{
	struct json_stream *response;
	struct peer *peer;
	struct channel **channels;
	u32 *base, *ppm, *delaysecs;
	struct amount_msat *htlc_min, *htlc_max;
	bool *ignore_fee_limits;

	/* Parse the JSON command */
	if (!param_check(cmd, buffer, params,
			 p_req("id", param_channel_or_all, &channels),
			 p_opt("feebase", param_msat_u32, &base),
			 p_opt("feeppm", param_number, &ppm),
			 p_opt("htlcmin", param_msat, &htlc_min),
			 p_opt("htlcmax", param_msat, &htlc_max),
			 p_opt_def("enforcedelay", param_number, &delaysecs, 600),
			 p_opt("ignorefeelimits", param_bool, &ignore_fee_limits),
			 NULL))
		return command_param_failed();

	/* Prevent obviously incorrect things! */
	if (htlc_min && htlc_max
	    && amount_msat_less(*htlc_max, *htlc_min)) {
		return command_fail(cmd, LIGHTNINGD,
				    "htlcmax cannot be less than htlcmin");
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	/* Open JSON response object for later iteration */
	response = json_stream_success(cmd);
	json_array_start(response, "channels");

	/* If the users requested 'all' channels we need to iterate */
	if (channels == NULL) {
		struct peer_node_id_map_iter it;

		for (peer = peer_node_id_map_first(cmd->ld->peers, &it);
		     peer;
		     peer = peer_node_id_map_next(cmd->ld->peers, &it)) {
			struct channel *channel;
			list_for_each(&peer->channels, channel, list) {
				/* cppcheck-suppress uninitvar - false positive on channel */
				if (!channel_state_can_setchannel(channel->state))
					continue;
				set_channel_config(cmd, channel, base, ppm,
						   htlc_min, htlc_max,
						   *delaysecs, ignore_fee_limits,
						   response);
			}
		}
	/* single peer should be updated */
	} else {
		for (size_t i = 0; i < tal_count(channels); i++) {
			set_channel_config(cmd, channels[i], base, ppm,
					   htlc_min, htlc_max,
					   *delaysecs, ignore_fee_limits,
					   response);
		}
	}

	/* Close and return response */
	json_array_end(response);
	return command_success(cmd, response);
}

static const struct json_command setchannel_command = {
	"setchannel",
	json_setchannel,
};
AUTODATA(json_command, &setchannel_command);

/* dev hack, don't use for real interfaces, which have to handle channel ids, or multiple channels */
static struct command_result *param_dev_channel(struct command *cmd,
						const char *name,
						const char *buffer,
						const jsmntok_t *tok,
						struct channel **channel)
{
	struct peer *peer COMPILER_WANTS_INIT(NULL, "gcc version 12.3.0 -O3");
	struct command_result *res;
	bool more_than_one;

	res = param_peer(cmd, name, buffer, tok, &peer);
	if (res)
		return res;

	*channel = peer_any_channel_bystate(peer, channel_state_wants_peercomms,
					    &more_than_one);
	if (!*channel)
		return command_fail_badparam(cmd, name, buffer, tok,
					     "No channel with that peer");

	if (more_than_one)
		return command_fail_badparam(cmd, name, buffer, tok,
					     "More than one channel with that peer");

	return NULL;
}

static struct command_result *json_sign_last_tx(struct command *cmd,
						const char *buffer,
						const jsmntok_t *obj UNNEEDED,
						const jsmntok_t *params)
{
	struct json_stream *response;
	struct channel *channel;
	struct bitcoin_tx *tx;

	if (!param(cmd, buffer, params,
		   p_req("id", param_dev_channel, &channel),
		   NULL))
		return command_param_failed();

	response = json_stream_success(cmd);
	log_debug(channel->log, "dev-sign-last-tx: signing tx with %zu outputs",
		  channel->last_tx->wtx->num_outputs);

	tx = sign_last_tx(cmd, channel, channel->last_tx, &channel->last_sig,
			  &channel->channel_info.remote_fundingkey);
	json_add_tx(response, "tx", tx);

	/* If we've got inflights, return them */
	if (!list_empty(&channel->inflights)) {
		struct channel_inflight *inflight;

		json_array_start(response, "inflights");
		list_for_each(&channel->inflights, inflight, list) {
			if (inflight->splice_locked_memonly)
				continue;
			tx = sign_last_tx(cmd, channel, inflight->last_tx,
					  &inflight->last_sig,
					  inflight_remote_fundingkey(inflight));
			json_object_start(response, NULL);
			json_add_txid(response, "funding_txid",
				      &inflight->funding->outpoint.txid);
			json_add_tx(response, "tx", tx);
			json_object_end(response);
		}
		json_array_end(response);
	}

	return command_success(cmd, response);
}

static const struct json_command dev_sign_last_tx = {
	"dev-sign-last-tx",
	json_sign_last_tx,
	.dev_only = true,
};
AUTODATA(json_command, &dev_sign_last_tx);

static struct command_result *json_dev_fail(struct command *cmd,
					    const char *buffer,
					    const jsmntok_t *obj UNNEEDED,
					    const jsmntok_t *params)
{
	struct channel *channel;

	if (!param(cmd, buffer, params,
		   p_req("id", param_dev_channel, &channel),
		   NULL))
		return command_param_failed();

	channel_fail_permanent(channel,
			       REASON_USER,
			       "Failing due to dev-fail command");
	return command_success(cmd, json_stream_success(cmd));
}

static const struct json_command dev_fail_command = {
	"dev-fail",
	json_dev_fail,
	.dev_only = true,
};
AUTODATA(json_command, &dev_fail_command);

static void dev_reenable_commit_finished(struct subd *channeld UNUSED,
					 const u8 *resp UNUSED,
					 const int *fds UNUSED,
					 struct command *cmd)
{
	was_pending(command_success(cmd, json_stream_success(cmd)));
}

static struct command_result *json_dev_reenable_commit(struct command *cmd,
						       const char *buffer,
						       const jsmntok_t *obj UNNEEDED,
						       const jsmntok_t *params)
{
	u8 *msg;
	struct channel *channel;

	if (!param_check(cmd, buffer, params,
			 p_req("id", param_dev_channel, &channel),
			 NULL))
		return command_param_failed();

	if (!channel->owner) {
		return command_fail(cmd, LIGHTNINGD,
				    "Peer has no owner");
	}

	if (!streq(channel->owner->name, "channeld")) {
		return command_fail(cmd, LIGHTNINGD,
				    "Peer owned by %s", channel->owner->name);
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	msg = towire_channeld_dev_reenable_commit(channel);
	subd_req(channel, channel->owner, take(msg), -1, 0,
		 dev_reenable_commit_finished, cmd);
	return command_still_pending(cmd);
}

static const struct json_command dev_reenable_commit = {
	"dev-reenable-commit",
	json_dev_reenable_commit,
	.dev_only = true,
};
AUTODATA(json_command, &dev_reenable_commit);

struct dev_forget_channel_cmd {
	struct short_channel_id scid;
	struct channel *channel;
	bool force;
	struct command *cmd;
};

static void process_dev_forget_channel(struct bitcoind *bitcoind UNUSED,
				       const struct bitcoin_tx_output *txout,
				       void *arg)
{
	struct json_stream *response;
	struct dev_forget_channel_cmd *forget = arg;
	if (txout != NULL && !forget->force) {
		was_pending(command_fail(forget->cmd, LIGHTNINGD,
			     "Cowardly refusing to forget channel with an "
			     "unspent funding output, if you know what "
			     "you're doing you can override with "
			     "`force=true`, otherwise consider `close` or "
			     "`dev-fail`! If you force and the channel "
			     "confirms we will not track the funds in the "
			     "channel"));
		return;
	}
	response = json_stream_success(forget->cmd);
	json_add_bool(response, "forced", forget->force);
	json_add_bool(response, "funding_unspent", txout != NULL);
	json_add_txid(response, "funding_txid", &forget->channel->funding.txid);

	/* Set error so we don't try to reconnect. */
	forget->channel->error = towire_errorfmt(forget->channel,
						 &forget->channel->cid,
						 "dev_forget_channel");
	delete_channel(forget->channel, false);

	was_pending(command_success(forget->cmd, response));
}

static struct command_result *json_dev_forget_channel(struct command *cmd,
						      const char *buffer,
						      const jsmntok_t *obj UNNEEDED,
						      const jsmntok_t *params)
{
	struct peer *peer;
	struct channel *channel;
	struct short_channel_id *scid;
	struct channel_id *find_cid;
	struct dev_forget_channel_cmd *forget;
	bool *force;

	if (!param_check(cmd, buffer, params,
			 p_req("id", param_peer, &peer),
			 p_opt("short_channel_id", param_short_channel_id, &scid),
			 p_opt("channel_id", param_channel_id, &find_cid),
			 p_opt_def("force", param_bool, &force, false),
			 NULL))
		return command_param_failed();

	forget = tal(cmd, struct dev_forget_channel_cmd);
	forget->cmd = cmd;
	forget->force = *force;

	forget->channel = NULL;
	list_for_each(&peer->channels, channel, list) {
		/* Check for channel id first */
		if (find_cid) {
			if (!channel_id_eq(find_cid, &channel->cid))
				continue;
		}
		if (scid) {
			if (!channel->scid)
				continue;
			if (!short_channel_id_eq(*channel->scid, *scid))
				continue;
		}
		if (forget->channel) {
			return command_fail(cmd, LIGHTNINGD,
					    "Multiple channels:"
					    " please specify short_channel_id");
		}
		forget->channel = channel;
	}
	if (!forget->channel) {
		return command_fail(cmd, LIGHTNINGD,
				    "No channels matching that peer_id%s",
					scid ? " and that short_channel_id" : "");
	}

	if (channel_has_htlc_out(forget->channel) ||
	    channel_has_htlc_in(forget->channel)) {
		return command_fail(cmd, LIGHTNINGD,
				    "This channel has HTLCs attached and it is "
				    "not safe to forget it. Please use `close` "
				    "or `dev-fail` instead.");
	}

	if (command_check_only(cmd))
		return command_check_done(cmd);

	if (!channel_state_uncommitted(forget->channel->state))
		bitcoind_getutxout(cmd, cmd->ld->topology->bitcoind,
				   &forget->channel->funding,
				   process_dev_forget_channel, forget);
	return command_still_pending(cmd);
}

static const struct json_command dev_forget_channel_command = {
	"dev-forget-channel",
	json_dev_forget_channel,
	.dev_only = true,
};
AUTODATA(json_command, &dev_forget_channel_command);

static void channeld_memleak_req_done(struct subd *channeld,
				      const u8 *msg, const int *fds UNUSED,
				      struct leak_detect *leaks)
{
	bool found_leak;

	if (!fromwire_channeld_dev_memleak_reply(msg, &found_leak))
		fatal("Bad channel_dev_memleak");

	if (found_leak)
		report_subd_memleak(leaks, channeld);
}

static void onchaind_memleak_req_done(struct subd *onchaind,
				      const u8 *msg, const int *fds UNUSED,
				      struct leak_detect *leaks)
{
	bool found_leak;

	if (!fromwire_onchaind_dev_memleak_reply(msg, &found_leak))
		fatal("Bad onchaind_dev_memleak");

	if (found_leak)
		report_subd_memleak(leaks, onchaind);
}

static void openingd_memleak_req_done(struct subd *open_daemon,
				     const u8 *msg, const int *fds UNUSED,
				     struct leak_detect *leaks)
{
	bool found_leak;

	if (!fromwire_openingd_dev_memleak_reply(msg, &found_leak))
		fatal("Bad opening_dev_memleak");

	if (found_leak)
		report_subd_memleak(leaks, open_daemon);
}

static void dualopend_memleak_req_done(struct subd *dualopend,
				     const u8 *msg, const int *fds UNUSED,
				     struct leak_detect *leaks)
{
	bool found_leak;

	if (!fromwire_dualopend_dev_memleak_reply(msg, &found_leak))
		fatal("Bad dualopend_dev_memleak");

	if (found_leak)
		report_subd_memleak(leaks, dualopend);
}

void peer_dev_memleak(struct lightningd *ld, struct leak_detect *leaks)
{
	struct peer *p;
	struct peer_node_id_map_iter it;

	for (p = peer_node_id_map_first(ld->peers, &it);
	     p;
	     p = peer_node_id_map_next(ld->peers, &it)) {
		struct channel *c;
		if (p->uncommitted_channel && p->uncommitted_channel->open_daemon) {
			struct subd *openingd = p->uncommitted_channel->open_daemon;
			start_leak_request(subd_req(openingd, openingd,
						    take(towire_openingd_dev_memleak(NULL)),
						    -1, 0, openingd_memleak_req_done, leaks),
					   leaks);
		}

		list_for_each(&p->channels, c, list) {
			if (!c->owner)
				continue;
			if (streq(c->owner->name, "channeld")) {
				start_leak_request(subd_req(c, c->owner,
					 take(towire_channeld_dev_memleak(NULL)),
					 -1, 0, channeld_memleak_req_done, leaks),
					leaks);
			} else if (streq(c->owner->name, "onchaind")) {
				start_leak_request(subd_req(c, c->owner,
					 take(towire_onchaind_dev_memleak(NULL)),
					 -1, 0, onchaind_memleak_req_done, leaks),
					leaks);
			} else if (streq(c->owner->name, "dualopend")) {
				start_leak_request(subd_req(c, c->owner,
					 take(towire_dualopend_dev_memleak(NULL)),
					 -1, 0, dualopend_memleak_req_done, leaks),
					leaks);
			}
		}
	}
}
