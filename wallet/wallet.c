#include "config.h"
#include <bitcoin/script.h>
#include <ccan/array_size/array_size.h>
#include <ccan/asort/asort.h>
#include <ccan/cast/cast.h>
#include <ccan/mem/mem.h>
#include <ccan/tal/str/str.h>
#include <channeld/channeld_wiregen.h>
#include <common/clock_time.h>
#include <common/memleak.h>
#include <common/mkdatastorekey.h>
#include <common/onionreply.h>
#include <common/randbytes.h>
#include <common/trace.h>
#include <db/bindings.h>
#include <db/common.h>
#include <db/exec.h>
#include <db/utils.h>
#include <lightningd/chaintopology.h>
#include <lightningd/channel.h>
#include <lightningd/channel_gossip.h>
#include <lightningd/closed_channel.h>
#include <lightningd/coin_mvts.h>
#include <lightningd/hsm_control.h>
#include <lightningd/invoice.h>
#include <lightningd/notification.h>
#include <lightningd/peer_htlcs.h>
#include <lightningd/runes.h>
#include <lightningd/watchman.h>
#include <onchaind/onchaind_wiregen.h>
#include <wallet/datastore.h>
#include <wallet/invoices.h>
#include <wallet/migrations.h>
#include <wallet/txfilter.h>
#include <wallet/wallet.h>
#include <wally_bip32.h>

#define SQLITE_MAX_UINT 0x7FFFFFFFFFFFFFFF
#define DIRECTION_INCOMING 0
#define DIRECTION_OUTGOING 1
/* How many blocks must a UTXO entry be buried under to be considered old enough
 * to prune? */
#define UTXO_PRUNE_DEPTH 144

/* 12 hours is usually enough reservation time */
#define RESERVATION_INC (6 * 12)

/* These go in db, so values cannot change (we can't put this into
 * lightningd/channel_state.h since it confuses cdump!) */
static enum state_change state_change_in_db(enum state_change s)
{
	switch (s) {
	case REASON_UNKNOWN:
		BUILD_ASSERT(REASON_UNKNOWN == 0);
		return s;
	case REASON_LOCAL:
		BUILD_ASSERT(REASON_LOCAL == 1);
		return s;
	case REASON_USER:
		BUILD_ASSERT(REASON_USER == 2);
		return s;
	case REASON_REMOTE:
		BUILD_ASSERT(REASON_REMOTE == 3);
		return s;
	case REASON_PROTOCOL:
		BUILD_ASSERT(REASON_PROTOCOL == 4);
		return s;
	case REASON_ONCHAIN:
		BUILD_ASSERT(REASON_ONCHAIN == 5);
		return s;
	}
	fatal("%s: %u is invalid", __func__, s);
}

/* We keep a hash of these, for fast lookup */
struct wallet_address {
	u32 index;
	enum addrtype addrtype;
	struct script_with_len swl;
};

static const struct script_with_len *wallet_address_keyof(const struct wallet_address *waddr)
{
	return &waddr->swl;
}

static bool wallet_address_eq_scriptpubkey(const struct wallet_address *waddr,
					   const struct script_with_len *swl)
{
	return script_with_len_eq(&waddr->swl, swl);
}

HTABLE_DEFINE_NODUPS_TYPE(struct wallet_address,
			  wallet_address_keyof,
			  script_with_len_hash,
			  wallet_address_eq_scriptpubkey,
			  wallet_address_htable);

static void our_addresses_add(struct wallet_address_htable *our_addresses,
			      u32 index,
			      const u8 *scriptpubkey TAKES,
			      size_t scriptpubkey_len,
			      enum addrtype addrtype)
{
	struct wallet_address *waddr = tal(our_addresses, struct wallet_address);

	waddr->index = index;
	waddr->addrtype = addrtype;
	waddr->swl.script = tal_dup_arr(waddr, u8, scriptpubkey, scriptpubkey_len, 0);
	waddr->swl.len = scriptpubkey_len;
	wallet_address_htable_add(our_addresses, waddr);
}

static void our_addresses_add_for_index(struct wallet *w, u32 i,
					enum addrtype addrtype)
{
	struct pubkey pubkey;
	const u8 *scriptpubkey;
	bool legacy = (w->ld->bip86_base == NULL);

	/* Choose derivation method based on wallet type */
	if (w->ld->bip86_base) {
		bip86_pubkey(w->ld, &pubkey, i);
	} else {
		bip32_pubkey(w->ld, &pubkey, i);
	}

	/* Generate scripts based on address type */
	if (addrtype == ADDR_P2SH_SEGWIT) {
		/* This doesn't happen */
		abort();
	}

	if (addrtype & ADDR_BECH32) {
		scriptpubkey = scriptpubkey_p2wpkh(NULL, &pubkey);

		/* Add P2SH-wrapped version for legacy compatibility */
		if (addrtype == ADDR_ALL && legacy) {
			const u8 *addr = scriptpubkey_p2sh(NULL, scriptpubkey);
			our_addresses_add(w->our_addresses, i, take(addr),
					  tal_bytelen(addr), ADDR_P2SH_SEGWIT);
		}

		/* Add native BECH32 */
		our_addresses_add(w->our_addresses, i, take(scriptpubkey),
				  tal_bytelen(scriptpubkey), ADDR_BECH32);
	}

	if (addrtype & ADDR_P2TR) {
		scriptpubkey = scriptpubkey_p2tr(NULL, &pubkey);
		our_addresses_add(w->our_addresses, i, take(scriptpubkey),
				  tal_bytelen(scriptpubkey), ADDR_P2TR);
	}
}

static void our_addresses_add_range(struct wallet *w, u64 start, u64 end)
{
	struct db_stmt *stmt;
	struct issued_address_type *rows;
	size_t row_idx = 0;

	if (start > end)
		return;

	assert(end <= UINT32_MAX);

	rows = tal_arr(tmpctx, struct issued_address_type, 0);
	stmt = db_prepare_v2(w->db,
			     SQL("SELECT keyidx, addrtype"
				 " FROM addresses"
				 " WHERE keyidx >= ? AND keyidx <= ?"
				 " ORDER BY keyidx"));
	db_bind_u64(stmt, start);
	db_bind_u64(stmt, end);
	db_query_prepared(stmt);
	while (db_step(stmt)) {
		struct issued_address_type a;
		a.keyidx = db_col_u64(stmt, "keyidx");
		a.addrtype = wallet_addrtype_in_db(db_col_int(stmt, "addrtype"));
		tal_arr_expand(&rows, a);
	}
	tal_free(stmt);

	for (u64 i = start; i <= end; i++) {
		enum addrtype addrtype;

		while (row_idx < tal_count(rows) && rows[row_idx].keyidx < i)
			row_idx++;

		if (row_idx < tal_count(rows) && rows[row_idx].keyidx == i) {
			addrtype = rows[row_idx].addrtype;
			/* Use the first row if duplicate keyidx rows exist. */
			while (row_idx < tal_count(rows)
			       && rows[row_idx].keyidx == i)
				row_idx++;
		} else {
			/* Unknown (prior to 24.11): add all possibilities */
			addrtype = ADDR_ALL;
		}

		our_addresses_add_for_index(w, (u32)i, addrtype);
	}
	tal_free(rows);
}

static void our_addresses_init(struct wallet *w)
{
	w->our_addresses_maxindex = 0;
	w->our_addresses = new_htable(w, wallet_address_htable);

	/* Prefill the address table up to keyscan_gap so rescans immediately
	 * include scripts without needing prior address allocations. */
	our_addresses_add_range(w, 0, w->keyscan_gap);
	w->our_addresses_maxindex = (u32)w->keyscan_gap;
}

/* Idempotent: outpointfilter_add is a noop if it already exists. */
static void refill_outpointfilters(struct wallet *w)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(
	    w->db,
	    SQL("SELECT txid, outnum FROM utxoset WHERE spendheight is NULL"));
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct bitcoin_outpoint outpoint;
		db_col_txid(stmt, "txid", &outpoint.txid);
		outpoint.n = db_col_int(stmt, "outnum");
		outpointfilter_add(w->utxoset_outpoints, &outpoint);
	}
	tal_free(stmt);
}

static void outpointfilters_init(struct wallet *w)
{
	struct utxo **utxos = wallet_get_all_utxos(NULL, w);

	w->owned_outpoints = outpointfilter_new(w);
	for (size_t i = 0; i < tal_count(utxos); i++)
		outpointfilter_add(w->owned_outpoints, &utxos[i]->outpoint);

	tal_free(utxos);

	w->utxoset_outpoints = outpointfilter_new(w);
	refill_outpointfilters(w);
}

struct wallet *wallet_new(struct lightningd *ld, struct timers *timers)
{
	struct wallet *wallet = tal(ld, struct wallet);
	wallet->ld = ld;
	wallet->log = new_logger(wallet, ld->log_book, NULL, "wallet");
	wallet->keyscan_gap = 50;
	trace_span_start("db_setup", wallet);
	wallet->db = db_setup(wallet, ld, ld->bip32_base);
	trace_span_end(wallet);

	db_begin_transaction(wallet->db);

	trace_span_start("load_indexes", wallet);
	load_indexes(wallet->db, ld->indexes);
	trace_span_end(wallet);

	trace_span_start("invoices_new", wallet);
	wallet->invoices = invoices_new(wallet, wallet, timers);
	trace_span_end(wallet);

	trace_span_start("outpointfilters_init", wallet);
	outpointfilters_init(wallet);
	trace_span_end(wallet);

	trace_span_start("our_addresses_init", wallet);
	our_addresses_init(wallet);
	trace_span_end(wallet);

	wallet->bip32_max_index = db_get_intvar(wallet->db, "bip32_max_index", 0);
	wallet->bip86_max_index = db_get_intvar(wallet->db, "bip86_max_index", 0);

	db_commit_transaction(wallet->db);
	return wallet;
}

/* Get id for move_accounts; create if necessary */
static u64 move_accounts_id(struct db *db, const char *name, bool create)
{
	struct db_stmt *stmt;
	u64 ret;

	/* FIXME: Postgres can do this in one step with CONFLICT(name)
	 * DO NOTHING RETURNING id, and RETURNING is supported in
	 * SQLite 3.35+ (released 2021), but not with INSERT OR
	 * IGNORE.  So we do this in two steps (it likely exists) */
	stmt = db_prepare_v2(
		db,
		SQL("SELECT id FROM move_accounts WHERE name = ?"));
	db_bind_text(stmt, name);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		ret = db_col_u64(stmt, "id");
		tal_free(stmt);
		return ret;
	}
	tal_free(stmt);

	if (!create)
		return 0;

	/* Does not exist, so create */
	stmt = db_prepare_v2(db,
			     SQL("INSERT INTO move_accounts (name) VALUES (?)"));
	db_bind_text(stmt, name);
	db_exec_prepared_v2(stmt);

	return db_last_insert_id_v2(take(stmt));
}

/* Defined below, but the our_outputs readers above need it. */
static struct utxo **gather_our_outputs(const tal_t *ctx,
					struct db_stmt *stmt);

/* The wallet reads only our_outputs, but every writer also mirrors the
 * change into the legacy `outputs` table so a downgraded binary (which
 * reads only `outputs`) finds it up to date.  The mirroring goes away
 * when chaintopology is removed and the legacy tables freeze wholesale. */
static void legacy_outputs_mark_spent(struct wallet *w,
				      const struct bitcoin_outpoint *outpoint,
				      u32 blockheight)
{
	/* spend_height references blocks(height), which only chaintopology
	 * populates, and bwatch can be ahead of it.  If the block isn't
	 * known yet, record NULL: the status column already excludes the
	 * row from coin selection, and chaintopology's own spend pass
	 * (wallet_outpoint_spend) re-runs this once it processes that
	 * block, filling in the height.  Same race guard as
	 * confirmation_height in wallet_add_our_output. */
	struct db_stmt *stmt = db_prepare_v2(w->db,
		SQL("UPDATE outputs SET "
		    "spend_height = (SELECT height FROM blocks WHERE height = ?), "
		    "status = ? "
		    "WHERE prev_out_tx = ? AND prev_out_index = ?"));
	db_bind_int(stmt, blockheight);
	db_bind_int(stmt, output_status_in_db(OUTPUT_STATE_SPENT));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_exec_prepared_v2(take(stmt));
}

/* Mirror of the reorg case: the spend was reverted, so the output is
 * unspent again. */
static void legacy_outputs_mark_unspent(struct wallet *w,
					const struct bitcoin_outpoint *outpoint)
{
	struct db_stmt *stmt = db_prepare_v2(w->db,
		SQL("UPDATE outputs SET spend_height = NULL, status = ? "
		    "WHERE prev_out_tx = ? AND prev_out_index = ?"));
	db_bind_int(stmt, output_status_in_db(OUTPUT_STATE_AVAILABLE));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_exec_prepared_v2(take(stmt));
}

/* Mirror a reservation change (status + reserved_til). */
static void legacy_outputs_set_reservation(struct wallet *w,
					   const struct utxo *utxo)
{
	struct db_stmt *stmt = db_prepare_v2(w->db,
		SQL("UPDATE outputs SET status = ?, reserved_til = ? "
		    "WHERE prev_out_tx = ? AND prev_out_index = ?"));
	db_bind_int(stmt, output_status_in_db(utxo->status));
	db_bind_int(stmt, utxo->reserved_til);
	db_bind_txid(stmt, &utxo->outpoint.txid);
	db_bind_int(stmt, utxo->outpoint.n);
	db_exec_prepared_v2(take(stmt));
}

bool wallet_update_output_status(struct wallet *w,
				 const struct bitcoin_outpoint *outpoint,
				 enum output_status oldstatus,
				 enum output_status newstatus)
{
	struct db_stmt *stmt;
	size_t changes;
	if (oldstatus != OUTPUT_STATE_ANY) {
		stmt = db_prepare_v2(
		    w->db, SQL("UPDATE outputs SET status=? WHERE status=? AND "
			       "prev_out_tx=? AND prev_out_index=?"));
		db_bind_int(stmt, output_status_in_db(newstatus));
		db_bind_int(stmt, output_status_in_db(oldstatus));
		db_bind_txid(stmt, &outpoint->txid);
		db_bind_int(stmt, outpoint->n);
	} else {
		stmt = db_prepare_v2(w->db,
				     SQL("UPDATE outputs SET status=? WHERE "
					 "prev_out_tx=? AND prev_out_index=?"));
		db_bind_int(stmt, output_status_in_db(newstatus));
		db_bind_txid(stmt, &outpoint->txid);
		db_bind_int(stmt, outpoint->n);
	}
	db_exec_prepared_v2(stmt);
	changes = db_count_changes(stmt);
	tal_free(stmt);
	return changes > 0;
}

struct utxo **wallet_get_all_utxos(const tal_t *ctx, struct wallet *w)
{
	struct db_stmt *stmt;

	/* ORDER BY keeps listfunds (and tests with fixed entropy)
	 * deterministic now the rows come straight from the table. */
	stmt = db_prepare_v2(w->db,
		SQL("SELECT txid, outnum, blockheight, txindex, scriptpubkey,"
		    "       satoshis, spendheight, reserved_til, keyindex,"
		    "       channel_dbid, peer_id, commitment_point,"
		    "       option_anchors, csv"
		    " FROM our_outputs"
		    " ORDER BY txid, outnum;"));
	return gather_our_outputs(ctx, stmt);
}

/* Convert one full our_outputs row into a struct utxo.  The channel_dbid
 * column discriminates the two kinds of coins we own: NULL means an HD
 * wallet output (spend key rederived from keyindex), non-NULL means a
 * channel-close output swept by onchaind (spend key derived from the
 * channel columns via close_info).  Returns NULL if the scriptpubkey
 * isn't a form we know how to spend. */
static struct utxo *our_output_row_to_utxo(const tal_t *ctx,
					   struct db_stmt *stmt)
{
	struct utxo *utxo = tal(ctx, struct utxo);
	size_t scriptpubkey_len;
	u32 blockheight, transaction_index;

	db_col_txid(stmt, "txid", &utxo->outpoint.txid);
	utxo->outpoint.n = db_col_int(stmt, "outnum");
	utxo->amount = db_col_amount_sat(stmt, "satoshis");
	utxo->scriptPubkey = db_col_arr(utxo, stmt, "scriptpubkey", u8);
	scriptpubkey_len = tal_bytelen(utxo->scriptPubkey);

	/* The table stores 0 as the "unconfirmed" sentinel, but struct utxo
	 * (and everything downstream: listfunds status, deep_enough coin
	 * selection...) expects NULL for unconfirmed. */
	blockheight = db_col_int(stmt, "blockheight");
	if (blockheight == 0)
		utxo->blockheight = NULL;
	else
		utxo->blockheight = tal_dup(utxo, u32, &blockheight);

	/* A coinbase is by definition the first tx in its block;
	 * txindex 0 on an unconfirmed row just means "unknown". */
	transaction_index = db_col_int(stmt, "txindex");
	utxo->is_in_coinbase = utxo->blockheight != NULL
		&& transaction_index == 0;

	utxo->reserved_til = db_col_int(stmt, "reserved_til");
	if (!db_col_is_null(stmt, "spendheight")) {
		u32 spendheight = db_col_int(stmt, "spendheight");

		utxo->spendheight = tal_dup(utxo, u32, &spendheight);
		utxo->status = OUTPUT_STATE_SPENT;
		utxo->reserved_til = 0;
	} else {
		utxo->spendheight = NULL;
		if (utxo->reserved_til != 0)
			utxo->status = OUTPUT_STATE_RESERVED;
		else
			utxo->status = OUTPUT_STATE_AVAILABLE;
	}

	if (db_col_is_null(stmt, "channel_dbid")) {
		/* HD wallet output. */
		db_col_ignore(stmt, "peer_id");
		db_col_ignore(stmt, "commitment_point");
		db_col_ignore(stmt, "option_anchors");
		db_col_ignore(stmt, "csv");

		utxo->keyindex = db_col_int(stmt, "keyindex");
		utxo->close_info = NULL;

		if (is_p2wpkh(utxo->scriptPubkey, scriptpubkey_len, NULL))
			utxo->utxotype = UTXO_P2WPKH;
		else if (is_p2tr(utxo->scriptPubkey, scriptpubkey_len, NULL))
			utxo->utxotype = UTXO_P2TR;
		else if (is_p2sh(utxo->scriptPubkey, scriptpubkey_len, NULL))
			/* The only p2sh form the wallet ever issued. */
			utxo->utxotype = UTXO_P2SH_P2WPKH;
		else
			return tal_free(utxo);
	} else {
		/* Channel-close output. */
		struct unilateral_close_info *close_info
			= tal(utxo, struct unilateral_close_info);

		db_col_ignore(stmt, "keyindex");

		close_info->channel_id = db_col_u64(stmt, "channel_dbid");
		db_col_node_id(stmt, "peer_id", &close_info->peer_id);
		close_info->commitment_point
			= db_col_optional(close_info, stmt,
					  "commitment_point", pubkey);
		close_info->csv = db_col_int(stmt, "csv");
		close_info->option_anchors
			= db_col_int(stmt, "option_anchors") != 0;

		utxo->keyindex = 0;
		utxo->close_info = close_info;
		/* Anchor channels wrap to_remote in p2wsh (1-block CSV);
		 * pre-anchor channels paid plain p2wpkh. */
		utxo->utxotype = close_info->option_anchors
			? UTXO_P2WSH_FROM_CLOSE : UTXO_P2WPKH;
	}

	return utxo;
}

static int cmp_utxo(struct utxo *const *a,
		    struct utxo *const *b,
		    void *unused)
{
	int ret = memcmp(&(*a)->outpoint.txid, &(*b)->outpoint.txid,
			 sizeof((*a)->outpoint.txid));
	if (ret)
		return ret;
	if ((*a)->outpoint.n < (*b)->outpoint.n)
		return -1;
	else if ((*a)->outpoint.n > (*b)->outpoint.n)
		return 1;
	return 0;
}

/* Run a prepared our_outputs query, converting rows; frees @stmt. */
static struct utxo **gather_our_outputs(const tal_t *ctx,
					struct db_stmt *stmt)
{
	struct utxo **results = tal_arr(ctx, struct utxo *, 0);

	db_query_prepared(stmt);
	while (db_step(stmt)) {
		struct utxo *utxo = our_output_row_to_utxo(results, stmt);

		if (utxo)
			tal_arr_expand(&results, utxo);
	}
	tal_free(stmt);

	/* Make sure these are in order if we're trying to remove entropy */
	if (randbytes_overridden())
		asort(results, tal_count(results), cmp_utxo, NULL);

	return results;
}

/**
 * wallet_get_unspent_utxos - Return reserved and unreserved UTXOs.
 *
 * Returns a `tal_arr` of `utxo` structs. Double indirection in order
 * to be able to steal individual elements onto something else.
 *
 * Use utxo_is_reserved() to test if it's reserved.
 */
struct utxo **wallet_get_unspent_utxos(const tal_t *ctx, struct wallet *w)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db,
		SQL("SELECT txid, outnum, blockheight, txindex, scriptpubkey,"
		    "       satoshis, spendheight, reserved_til, keyindex,"
		    "       channel_dbid, peer_id, commitment_point,"
		    "       option_anchors, csv"
		    " FROM our_outputs"
		    " WHERE spendheight IS NULL;"));
	return gather_our_outputs(ctx, stmt);
}

struct utxo **wallet_get_unconfirmed_closeinfo_utxos(const tal_t *ctx,
						     struct wallet *w)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db,
		SQL("SELECT txid, outnum, blockheight, txindex, scriptpubkey,"
		    "       satoshis, spendheight, reserved_til, keyindex,"
		    "       channel_dbid, peer_id, commitment_point,"
		    "       option_anchors, csv"
		    " FROM our_outputs"
		    " WHERE channel_dbid IS NOT NULL AND blockheight = 0;"));

	return gather_our_outputs(ctx, stmt);
}

struct utxo *wallet_utxo_get(const tal_t *ctx, struct wallet *w,
			     const struct bitcoin_outpoint *outpoint)
{
	struct db_stmt *stmt;
	struct utxo *utxo;

	stmt = db_prepare_v2(w->db,
		SQL("SELECT txid, outnum, blockheight, txindex, scriptpubkey,"
		    "       satoshis, spendheight, reserved_til, keyindex,"
		    "       channel_dbid, peer_id, commitment_point,"
		    "       option_anchors, csv"
		    " FROM our_outputs"
		    " WHERE txid = ? AND outnum = ?;"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_query_prepared(stmt);
	utxo = db_step(stmt) ? our_output_row_to_utxo(ctx, stmt) : NULL;
	tal_free(stmt);
	return utxo;
}

static u32 calc_feerate(struct amount_sat excess_sats,
			struct amount_sat output_sats_required,
			size_t weight)
{
	struct amount_sat fee;
	u32 feerate;

	if (!amount_sat_sub(&fee, excess_sats, output_sats_required))
		return 0;
	/* A legal wallet amount can imply more than UINT32_MAX sat/kw on a
	 * small tx.  That is above every representable feerate_target. */
	if (!amount_feerate(&feerate, fee, weight))
		return UINT32_MAX;
	return feerate;
}

/* Gather enough utxos to meet feerate, otherwise all we can. */
struct utxo **wallet_utxo_boost(const tal_t *ctx,
				struct wallet *w,
				u32 blockheight,
				struct amount_sat excess_sats,
				struct amount_sat output_sats_required,
				u32 feerate_target,
				size_t *weight,
				bool *insufficient)
{
	struct utxo **all_utxos = wallet_get_unspent_utxos(tmpctx, w);
	struct utxo **utxos = tal_arr(ctx, struct utxo *, 0);
	u32 feerate;

	/* Select in random order */
	tal_arr_randomize(all_utxos, struct utxo *);

	feerate = calc_feerate(excess_sats, output_sats_required, *weight);

	for (size_t i = 0; i < tal_count(all_utxos); i++) {
		u32 new_feerate;
		size_t new_weight;
		struct amount_sat new_excess_sats;
		/* Convenience var */
		struct utxo *utxo = all_utxos[i];

		/* Are we already happy? */
		if (feerate >= feerate_target)
			goto target_reached;

		/* Don't add reserved ones */
		if (utxo_is_reserved(utxo, blockheight))
			continue;

		/* Don't add csv-locked ones */
		if (utxo_is_csv_locked(utxo, blockheight))
			continue;

		/* Don't add immature coinbase outputs: spending them is
		 * consensus-invalid. */
		if (utxo_is_immature(utxo, blockheight))
			continue;

		/* UTXOs must be sane amounts */
		if (!amount_sat_add(&new_excess_sats,
				    excess_sats, utxo->amount))
			abort();

		new_weight = *weight + utxo_spend_weight(utxo, 0);
		new_feerate = calc_feerate(new_excess_sats, output_sats_required,
					   new_weight);

		/* Don't add uneconomic ones! */
		if (new_feerate < feerate)
			continue;

		feerate = new_feerate;
		*weight = new_weight;
		excess_sats = new_excess_sats;
		tal_arr_expand(&utxos, tal_steal(utxos, utxo));
	}

	/* Are we already happy? */
	if (feerate >= feerate_target)
		goto target_reached;

	log_debug(w->log, "wallet_utxo_boost: fell short, returning %zu UTXOs",
		  tal_count(utxos));
	if (insufficient)
		*insufficient = true;
	return utxos;

target_reached:
	log_debug(w->log,
		  "wallet_utxo_boost: got %zu UTXOs, excess %s (needed %s), "
		  "weight %zu, feerate %u >= %u",
		  tal_count(utxos), fmt_amount_sat(tmpctx, excess_sats),
		  fmt_amount_sat(tmpctx, output_sats_required), *weight,
		  feerate, feerate_target);
	if (insufficient)
		*insufficient = false;
	return utxos;
}

bool wallet_reserve_utxo(struct wallet *w, struct utxo *utxo,
			 u32 current_height,
			 u32 reserve)
{
	struct db_stmt *stmt;

	switch (utxo->status) {
	case OUTPUT_STATE_SPENT:
		return false;
	case OUTPUT_STATE_AVAILABLE:
	case OUTPUT_STATE_RESERVED:
		break;
	case OUTPUT_STATE_ANY:
		abort();
	}

	/* We simple increase existing reservations, which DTRT if we unreserve */
	if (utxo->reserved_til >= current_height)
		utxo->reserved_til += reserve;
	else
		utxo->reserved_til = current_height + reserve;

	utxo->status = OUTPUT_STATE_RESERVED;

	stmt = db_prepare_v2(w->db,
		SQL("UPDATE our_outputs SET reserved_til = ? "
		    "WHERE txid = ? AND outnum = ?;"));
	db_bind_int(stmt, utxo->reserved_til);
	db_bind_txid(stmt, &utxo->outpoint.txid);
	db_bind_int(stmt, utxo->outpoint.n);
	db_exec_prepared_v2(take(stmt));

	legacy_outputs_set_reservation(w, utxo);

	return true;
}

void wallet_unreserve_utxo(struct wallet *w, struct utxo *utxo,
			   u32 current_height,
			   u32 unreserve)
{
	struct db_stmt *stmt;

	if (utxo->status != OUTPUT_STATE_RESERVED)
		fatal("UTXO %s is not reserved",
		      fmt_bitcoin_outpoint(tmpctx,
				     &utxo->outpoint));

	if (utxo->reserved_til <= current_height + unreserve) {
		utxo->status = OUTPUT_STATE_AVAILABLE;
		utxo->reserved_til = 0;
	} else
		utxo->reserved_til -= unreserve;

	stmt = db_prepare_v2(w->db,
		SQL("UPDATE our_outputs SET reserved_til = ? "
		    "WHERE txid = ? AND outnum = ?;"));
	db_bind_int(stmt, utxo->reserved_til);
	db_bind_txid(stmt, &utxo->outpoint.txid);
	db_bind_int(stmt, utxo->outpoint.n);
	db_exec_prepared_v2(take(stmt));

	legacy_outputs_set_reservation(w, utxo);
}

static bool excluded(const struct utxo **excludes,
		     const struct utxo *utxo)
{
	for (size_t i = 0; i < tal_count(excludes); i++) {
		if (bitcoin_outpoint_eq(&excludes[i]->outpoint, &utxo->outpoint))
			return true;
	}
	return false;
}

static bool deep_enough(u32 maxheight, const struct utxo *utxo,
			u32 current_blockheight)
{
	if (utxo->close_info
	    && utxo->close_info->option_anchors) {
		/* BOLT #3:
		 * If `option_anchors` applies to the commitment transaction, the
		 * `to_remote` output is encumbered by a one block csv lock.
		 */
		if (!utxo->blockheight)
			return false;

		u32 csv_free = *utxo->blockheight + utxo->close_info->csv - 1;
		assert(csv_free >= *utxo->blockheight);

		if (csv_free > current_blockheight)
			return false;
	}

	bool immature = utxo_is_immature(utxo, current_blockheight);
	if (immature)
		return false;

	/* If we require confirmations check that we have a
	 * confirmation height and that it is below the required
	 * maxheight (current_height - minconf) */
	if (maxheight == 0)
		return true;
	if (!utxo->blockheight)
		return false;
	return *utxo->blockheight <= maxheight;
}

/* UTXOs we could spend right now: unspent, and not reserved (reserved_til
 * is 0 when free, so one comparison covers "never reserved" and
 * "reservation expired").  Random order avoids leaking wallet structure
 * through input selection; deterministic order is for reproducible tests
 * (CLN_DEV_ENTROPY_SEED). */
static struct utxo **wallet_get_spendable_utxos(const tal_t *ctx,
						struct wallet *w,
						u32 current_blockheight,
						bool random_order)
{
	struct db_stmt *stmt;

	if (random_order)
		stmt = db_prepare_v2(w->db,
			SQL("SELECT txid, outnum, blockheight, txindex, scriptpubkey,"
			    "       satoshis, spendheight, reserved_til, keyindex,"
			    "       channel_dbid, peer_id, commitment_point,"
			    "       option_anchors, csv"
			    " FROM our_outputs"
			    " WHERE spendheight IS NULL AND reserved_til <= ?"
			    " ORDER BY RANDOM();"));
	else
		stmt = db_prepare_v2(w->db,
			SQL("SELECT txid, outnum, blockheight, txindex, scriptpubkey,"
			    "       satoshis, spendheight, reserved_til, keyindex,"
			    "       channel_dbid, peer_id, commitment_point,"
			    "       option_anchors, csv"
			    " FROM our_outputs"
			    " WHERE spendheight IS NULL AND reserved_til <= ?"
			    " ORDER BY txid, outnum;"));
	db_bind_u64(stmt, current_blockheight);
	return gather_our_outputs(ctx, stmt);
}

/* FIXME: Make this wallet_find_utxos, and branch and bound and I've
 * left that to @niftynei to do, who actually read the paper! */
struct utxo *wallet_find_utxo(const tal_t *ctx, struct wallet *w,
			      unsigned current_blockheight,
			      struct amount_sat *amount_hint,
			      unsigned feerate_per_kw,
			      u32 maxheight,
			      bool nonwrapped,
			      const struct utxo **excludes)
{
	bool deterministic = w->ld->developer && getenv("CLN_DEV_ENTROPY_SEED");
	struct utxo **utxos = wallet_get_spendable_utxos(tmpctx, w,
							 current_blockheight,
							 !deterministic);

	/* FIXME: Use feerate + estimate of input cost to establish
	 * range for amount_hint */

	for (size_t i = 0; i < tal_count(utxos); i++) {
		struct utxo *u = utxos[i];

		if (excluded(excludes, u)
		    || (nonwrapped && u->utxotype == UTXO_P2SH_P2WPKH)
		    || !deep_enough(maxheight, u, current_blockheight))
			continue;
		return tal_steal(ctx, u);
	}
	return NULL;
}

bool wallet_has_funds(struct wallet *w,
		      const struct utxo **excludes,
		      u32 current_blockheight,
		      struct amount_sat *needed)
{
	struct utxo **utxos = wallet_get_spendable_utxos(tmpctx, w,
							 current_blockheight,
							 false);

	for (size_t i = 0; i < tal_count(utxos); i++) {
		const struct utxo *utxo = utxos[i];

		if (excluded(excludes, utxo)
		    || !deep_enough(-1U, utxo, current_blockheight))
			continue;

		/* If we've found enough, answer is yes. */
		if (!amount_sat_sub(needed, *needed, utxo->amount)) {
			*needed = AMOUNT_SAT(0);
			return true;
		}
	}

	/* Insufficient funds! */
	return false;
}

bool wallet_add_onchaind_utxo(struct wallet *w,
			      const struct bitcoin_outpoint *outpoint,
			      const u8 *scriptpubkey,
			      u32 blockheight,
			      struct amount_sat amount,
			      const struct channel *channel,
			      /* NULL if option_static_remotekey */
			      const struct pubkey *commitment_point,
			      u32 csv_lock)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db,
		SQL("SELECT 1 FROM our_outputs"
		    " WHERE txid = ? AND outnum = ?;"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_query_prepared(stmt);

	/* If we get a result, that means a clash. */
	if (db_step(stmt)) {
		db_col_ignore(stmt, "1");
		tal_free(stmt);
		return false;
	}
	tal_free(stmt);

	stmt = db_prepare_v2(w->db,
		SQL("INSERT INTO our_outputs ("
		    "  txid"
		    ", outnum"
		    ", blockheight"
		    ", txindex"
		    ", scriptpubkey"
		    ", satoshis"
		    ", channel_dbid"
		    ", peer_id"
		    ", commitment_point"
		    ", option_anchors"
		    ", csv"
		    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_bind_int(stmt, blockheight);
	db_bind_int(stmt, blockheight ? 1 : 0);
	db_bind_blob(stmt, scriptpubkey, tal_bytelen(scriptpubkey));
	db_bind_amount_sat(stmt, amount);
	db_bind_u64(stmt, channel->dbid);
	db_bind_node_id(stmt, &channel->peer->id);
	if (commitment_point)
		db_bind_pubkey(stmt, commitment_point);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, channel_type_has_anchors(channel->type));
	db_bind_int(stmt, csv_lock);

	db_exec_prepared_v2(take(stmt));

	/* Mirror into legacy `outputs` for downgrade (see
	 * legacy_outputs_mark_spent). */
	stmt = db_prepare_v2(
	    w->db, SQL("INSERT INTO outputs ("
		       "  prev_out_tx"
		       ", prev_out_index"
		       ", value"
		       ", type"
		       ", status"
		       ", keyindex"
		       ", channel_id"
		       ", peer_id"
		       ", commitment_point"
		       ", option_anchor_outputs"
		       ", confirmation_height"
		       ", spend_height"
		       ", scriptpubkey"
		       ", csv_lock"
		       ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
		       " ON CONFLICT(prev_out_tx,prev_out_index) DO NOTHING;"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_bind_amount_sat(stmt, amount);
	db_bind_int(stmt, wallet_output_type_in_db(WALLET_OUTPUT_P2WPKH));
	db_bind_int(stmt, output_status_in_db(OUTPUT_STATE_AVAILABLE));
	db_bind_int(stmt, 0);
	db_bind_u64(stmt, channel->dbid);
	db_bind_node_id(stmt, &channel->peer->id);
	if (commitment_point)
		db_bind_pubkey(stmt, commitment_point);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, channel_type_has_anchors(channel->type));
	if (blockheight)
		db_bind_int(stmt, blockheight);
	else
		db_bind_null(stmt);
	db_bind_null(stmt);
	db_bind_blob(stmt, scriptpubkey, tal_bytelen(scriptpubkey));
	db_bind_int(stmt, csv_lock);
	db_exec_prepared_v2(take(stmt));

	return true;
}

/* ADDR_P2TR counts in the bip86 index, everything else in the bip32 one. */
static u64 wallet_max_addr_index(struct wallet *w, enum addrtype addrtype)
{
	if (addrtype == ADDR_P2TR)
		return w->bip86_max_index;
	return w->bip32_max_index;
}

/* The max index is cached in struct wallet, and the db intvar is only
 * read back at startup, so all updates must go through here. */
static void wallet_set_max_addr_index(struct wallet *w, enum addrtype addrtype,
				      u64 index)
{
	if (addrtype == ADDR_P2TR) {
		w->bip86_max_index = index;
		db_set_intvar(w->db, "bip86_max_index", index);
	} else {
		w->bip32_max_index = index;
		db_set_intvar(w->db, "bip32_max_index", index);
	}
}

bool wallet_can_spend(struct wallet *w, const u8 *script, size_t script_len,
		      u32 *index, enum addrtype *addrtype)
{
	const struct wallet_address *waddr;
	struct script_with_len scriptwl = {script, script_len};
	/* BIP86-based wallets derive all addresses via BIP86, legacy
	 * wallets via BIP32, regardless of the individual addrtype. */
	enum addrtype index_type = w->ld->bip86_base ? ADDR_P2TR : ADDR_BECH32;

	/* Scan both BIP32 and BIP86 addresses */
	u64 max_index = (w->bip32_max_index > w->bip86_max_index)
		? w->bip32_max_index : w->bip86_max_index;
	if (w->our_addresses_maxindex < max_index + w->keyscan_gap) {
		our_addresses_add_range(w, (u64)w->our_addresses_maxindex + 1,
					max_index + w->keyscan_gap);
		w->our_addresses_maxindex = (u32)(max_index + w->keyscan_gap);
	}

	waddr = wallet_address_htable_get(w->our_addresses, &scriptwl);
	if (!waddr)
		return false;

	/* If we found a used key in the keyscan_gap we should
	 * remember that. */
	if (waddr->index > wallet_max_addr_index(w, index_type))
		wallet_set_max_addr_index(w, index_type, waddr->index);

	*index = waddr->index;
	if (addrtype)
		*addrtype = waddr->addrtype;
	return true;
}

static void watch_newindex_scripts(struct lightningd *ld,
				   u64 keyidx,
				   enum addrtype addrtype)
{
	struct pubkey pubkey;
	const u8 *scriptpubkey;
	bool legacy = (ld->bip86_base == NULL);
	u32 start_block = UINT32_MAX;

	if (ld->bip86_base)
		bip86_pubkey(ld, &pubkey, keyidx);
	else
		bip32_pubkey(ld, &pubkey, keyidx);

	if (addrtype & ADDR_BECH32) {
		scriptpubkey = scriptpubkey_p2wpkh(tmpctx, &pubkey);
		wallet_add_bwatch_scriptpubkey(ld, keyidx, start_block,
					       scriptpubkey,
					       tal_bytelen(scriptpubkey));

		/* Pre-24.11 ADDR_ALL can include legacy wrapped form. */
		if (addrtype == ADDR_ALL && legacy) {
			const u8 *p2sh = scriptpubkey_p2sh(tmpctx, scriptpubkey);
			wallet_add_bwatch_scriptpubkey(ld, keyidx, start_block,
						       p2sh,
						       tal_bytelen(p2sh));
		}
	}

	if (addrtype & ADDR_P2TR) {
		scriptpubkey = scriptpubkey_p2tr(tmpctx, &pubkey);
		wallet_add_bwatch_scriptpubkey(ld, keyidx, start_block,
					       scriptpubkey,
					       tal_bytelen(scriptpubkey));
	}
}

s64 wallet_get_newindex(struct lightningd *ld, enum addrtype addrtype)
{
	struct db_stmt *stmt;
	u64 newidx;
	/* Choose index based on wallet type, not on the addrtype being
	 * issued: there is a single index space per wallet. */
	enum addrtype index_type = ld->bip86_base ? ADDR_P2TR : ADDR_BECH32;

	newidx = wallet_max_addr_index(ld->wallet, index_type) + 1;

	if (newidx == BIP32_INITIAL_HARDENED_CHILD)
		return -1;

	wallet_set_max_addr_index(ld->wallet, index_type, newidx);
	stmt = db_prepare_v2(ld->wallet->db,
			     SQL("INSERT INTO addresses ("
				 "  keyidx"
				 ", addrtype"
				 ") VALUES (?, ?);"));
	db_bind_u64(stmt, newidx);
	db_bind_int(stmt, wallet_addrtype_in_db(addrtype));
	db_exec_prepared_v2(take(stmt));

	watch_newindex_scripts(ld, newidx, addrtype);

	return newidx;
}

static void wallet_shachain_init(struct wallet *wallet,
				 struct wallet_shachain *chain)
{
	struct db_stmt *stmt;

	assert(chain->id == 0);

	/* Create shachain */
	shachain_init(&chain->chain);
	stmt = db_prepare_v2(
	    wallet->db,
	    SQL("INSERT INTO shachains (min_index, num_valid) VALUES (?, 0);"));
	db_bind_u64(stmt, chain->chain.min_index);
	db_exec_prepared_v2(stmt);

	chain->id = db_last_insert_id_v2(stmt);
	tal_free(stmt);
}

/* TODO(cdecker) Stolen from shachain, move to some appropriate location */
static unsigned int count_trailing_zeroes(uint64_t index)
{
#if HAVE_BUILTIN_CTZLL
	return index ? (unsigned int)__builtin_ctzll(index) : SHACHAIN_BITS;
#else
	unsigned int i;

	for (i = 0; i < SHACHAIN_BITS; i++) {
		if (index & (1ULL << i))
			break;
	}
	return i;
#endif
}

static void wallet_stub_shachain_init(struct wallet *wallet,
				      struct wallet_shachain *chain)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(
		wallet->db,
		SQL("INSERT into shachains (min_index, num_valid) VALUES (?, ?);"));
	db_bind_u64(stmt, chain->chain.min_index);
	db_bind_u64(stmt, chain->chain.num_valid);
	db_exec_prepared_v2(stmt);

	chain->id = db_last_insert_id_v2(stmt);
	tal_free(stmt);

	for (u32 pos = 0; pos < chain->chain.num_valid; pos++) {
		struct secret s;
		CROSS_TYPE_ASSIGNMENT(&s, &chain->chain.known[pos].hash);

		stmt = db_prepare_v2(
			wallet->db,
			SQL("INSERT INTO shachain_known (shachain_id, "
				"pos, idx, hash) VALUES (?, ?, ?, ?);"));

		db_bind_u64(stmt, chain->id);
		db_bind_int(stmt, pos);
		db_bind_u64(stmt, chain->chain.known[pos].index);
		db_bind_secret(stmt, &s);

		db_exec_prepared_v2(take(stmt));
	}
}

bool wallet_shachain_add_hash(struct wallet *wallet,
			      struct wallet_shachain *chain,
			      uint64_t index,
			      const struct secret *hash)
{
	struct db_stmt *stmt;
	u32 pos = count_trailing_zeroes(index);
	struct sha256 s;
	bool updated;

	BUILD_ASSERT(sizeof(s) == sizeof(*hash));
	memcpy(&s, hash, sizeof(s));

	assert(index < SQLITE_MAX_UINT);
	if (!shachain_add_hash(&chain->chain, index, &s)) {
		return false;
	}

	stmt = db_prepare_v2(
	    wallet->db,
	    SQL("UPDATE shachains SET num_valid=?, min_index=? WHERE id=?"));
	db_bind_int(stmt, chain->chain.num_valid);
	db_bind_u64(stmt, index);
	db_bind_u64(stmt, chain->id);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(wallet->db,
			     SQL("UPDATE shachain_known SET idx=?, hash=? "
				 "WHERE shachain_id=? AND pos=?"));
	db_bind_u64(stmt, index);
	db_bind_secret(stmt, hash);
	db_bind_u64(stmt, chain->id);
	db_bind_int(stmt, pos);
	db_exec_prepared_v2(stmt);
	updated = db_count_changes(stmt) == 1;
	tal_free(stmt);

	if (!updated) {
		stmt = db_prepare_v2(
		    wallet->db, SQL("INSERT INTO shachain_known (shachain_id, "
				    "pos, idx, hash) VALUES (?, ?, ?, ?);"));
		db_bind_u64(stmt, chain->id);
		db_bind_int(stmt, pos);
		db_bind_u64(stmt, index);
		db_bind_secret(stmt, hash);
		db_exec_prepared_v2(take(stmt));
	}

	return true;
}

static bool wallet_shachain_load(struct wallet *wallet, u64 id,
				 struct wallet_shachain *chain)
{
	struct db_stmt *stmt;
	chain->id = id;
	shachain_init(&chain->chain);

	/* Load shachain metadata */
	stmt = db_prepare_v2(
	    wallet->db,
	    SQL("SELECT min_index, num_valid FROM shachains WHERE id=?"));
	db_bind_u64(stmt, id);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return false;
	}

	chain->chain.min_index = db_col_u64(stmt, "min_index");
	chain->chain.num_valid = db_col_u64(stmt, "num_valid");
	tal_free(stmt);

	/* Load shachain known entries */
	stmt = db_prepare_v2(wallet->db,
			     SQL("SELECT idx, hash, pos FROM shachain_known "
				 "WHERE shachain_id=?"));
	db_bind_u64(stmt, id);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		int pos = db_col_int(stmt, "pos");
		if (pos < 0 || pos >= ARRAY_SIZE(chain->chain.known))
			db_fatal(wallet->db,
				 "shachain_known pos %i out of range", pos);
		chain->chain.known[pos].index = db_col_u64(stmt, "idx");
		db_col_sha256(stmt, "hash", &chain->chain.known[pos].hash);
	}
	tal_free(stmt);
	return true;
}

static struct peer *wallet_peer_load(struct wallet *w, const u64 dbid)
{
	const char *addrstr, *err;
	struct peer *peer = NULL;
	struct node_id id;
	struct wireaddr_internal addr;
	struct wireaddr *last_known_addr;
	struct db_stmt *stmt;

	stmt = db_prepare_v2(
	    w->db, SQL("SELECT id, node_id, address, feature_bits, last_known_address FROM peers WHERE id=?;"));
	db_bind_u64(stmt, dbid);
	db_query_prepared(stmt);

	if (!db_step(stmt))
		goto done;

	if (db_col_is_null(stmt, "node_id")) {
		db_col_ignore(stmt, "address");
		db_col_ignore(stmt, "id");
		db_col_ignore(stmt, "feature_bits");
		db_col_ignore(stmt, "last_known_address");
		goto done;
	}

	db_col_node_id(stmt, "node_id", &id);

	/* This can happen for peers last seen on Torv2! */
	addrstr = db_col_strdup(tmpctx, stmt, "address");
	err = parse_wireaddr_internal(tmpctx, addrstr, chainparams_get_ln_port(chainparams), true, &addr);
	if (err) {
		log_unusual(w->log, "Unparsable peer address %s (%s): replacing",
			    addrstr, err);
		err = parse_wireaddr_internal(tmpctx, "127.0.0.1:1", chainparams_get_ln_port(chainparams),
					      false, &addr);
		assert(!err);
	}

	if (db_col_is_null(stmt, "last_known_address")) {
		last_known_addr = NULL;
	} else {
		last_known_addr = db_col_wireaddr(tmpctx, stmt, "last_known_address");
		if (!last_known_addr) {
			log_broken(w->log, "Unparsable lastknown address %s: ignoring",
				   tal_hex(tmpctx, db_col_arr(tmpctx, stmt, "last_known_address", u8)));
		}
	}

	peer = new_peer(w->ld, db_col_u64(stmt, "id"), &id, &addr, last_known_addr,
			db_col_arr(stmt, stmt, "feature_bits", u8), false);

done:
	tal_free(stmt);
	return peer;
}

static struct bitcoin_signature *
wallet_htlc_sigs_load(const tal_t *ctx, struct wallet *w, u64 channelid,
		      bool option_anchors)
{
	struct db_stmt *stmt;
	struct bitcoin_signature *htlc_sigs = tal_arr(ctx, struct bitcoin_signature, 0);

	stmt = db_prepare_v2(
	    w->db, SQL("SELECT signature FROM htlc_sigs WHERE channelid = ?"
	    	       " AND inflight_tx_id is NULL"));
	db_bind_u64(stmt, channelid);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct bitcoin_signature sig;
		db_col_signature(stmt, "signature", &sig.s);
		/* BOLT #3:
		 * ## HTLC-Timeout and HTLC-Success Transactions
		 *...
		 * * if `option_anchors` applies to this commitment
		 *   transaction, `SIGHASH_SINGLE|SIGHASH_ANYONECANPAY` is
		 *   used as described in [BOLT #5]
		 */
		if (option_anchors)
			sig.sighash_type = SIGHASH_SINGLE|SIGHASH_ANYONECANPAY;
		else
			sig.sighash_type = SIGHASH_ALL;
		tal_arr_expand(&htlc_sigs, sig);
	}
	tal_free(stmt);

	log_debug(w->log, "Loaded %zu HTLC signatures from DB",
		  tal_count(htlc_sigs));
	return htlc_sigs;
}

bool wallet_remote_ann_sigs_load(struct wallet *w,
				 const struct channel *chan,
				 secp256k1_ecdsa_signature *remote_ann_node_sig,
				 secp256k1_ecdsa_signature *remote_ann_bitcoin_sig)
{
	struct db_stmt *stmt;
	bool res;
	stmt = db_prepare_v2(
	    w->db, SQL("SELECT remote_ann_node_sig, remote_ann_bitcoin_sig"
		       " FROM channels WHERE id = ?"));
	db_bind_u64(stmt, chan->dbid);
	db_query_prepared(stmt);

	res = db_step(stmt);

	/* This must succeed, since we know the channel exists */
	assert(res);

	/* if only one sig exists, forget the sig and hope peer send new ones*/
	if (db_col_is_null(stmt, "remote_ann_node_sig")
	    || db_col_is_null(stmt, "remote_ann_bitcoin_sig")) {
		db_col_ignore(stmt, "remote_ann_bitcoin_sig");
		tal_free(stmt);
		return false;
	}

	if (!db_col_signature(stmt, "remote_ann_node_sig", remote_ann_node_sig))
		db_fatal(w->db, "Failed to decode remote_ann_node_sig for id %"PRIu64, chan->dbid);

	if (!db_col_signature(stmt, "remote_ann_bitcoin_sig", remote_ann_bitcoin_sig))
		db_fatal(w->db, "Failed to decode remote_ann_bitcoin_sig for id %"PRIu64, chan->dbid);

	tal_free(stmt);
	return true;
}

void wallet_remote_ann_sigs_clear(struct wallet *w, const struct channel *chan)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db,
			     SQL("UPDATE channels"
				 " SET remote_ann_node_sig=?, remote_ann_bitcoin_sig=?"
				 " WHERE id = ?"));
	db_bind_null(stmt);
	db_bind_null(stmt);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));
}

static struct fee_states *wallet_channel_fee_states_load(struct wallet *w,
							 const u64 id,
							 enum side opener)
{
	struct fee_states *fee_states;
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT hstate, feerate_per_kw FROM channel_feerates WHERE channel_id = ?"));
	db_bind_u64(stmt, id);
	db_query_prepared(stmt);

	/* Start with blank slate. */
	fee_states = new_fee_states(w, opener, NULL);
	while (db_step(stmt)) {
		enum htlc_state hstate = htlc_state_in_db(db_col_int(stmt, "hstate"));
		u32 feerate = db_col_int(stmt, "feerate_per_kw");

		if (fee_states->feerate[hstate] != NULL) {
			log_broken(w->log,
				   "duplicate channel_feerates for %s id %"PRIu64,
				   htlc_state_name(hstate), id);
			fee_states = tal_free(fee_states);
			break;
		}
		fee_states->feerate[hstate] = tal_dup(fee_states, u32, &feerate);
	}
	tal_free(stmt);

	if (fee_states && !fee_states_valid(fee_states, opener)) {
		log_broken(w->log,
			   "invalid channel_feerates for id %"PRIu64, id);
		fee_states = tal_free(fee_states);
	}
	return fee_states;
}

static struct height_states *wallet_channel_height_states_load(struct wallet *w,
							       const u64 id,
							       enum side opener)
{
	struct height_states *states;
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT hstate, blockheight FROM channel_blockheights WHERE channel_id = ?"));
	db_bind_u64(stmt, id);
	db_query_prepared(stmt);

	/* Start with blank slate. */
	states = new_height_states(w, opener, NULL);
	while (db_step(stmt)) {
		enum htlc_state hstate = htlc_state_in_db(db_col_int(stmt, "hstate"));
		u32 blockheight = db_col_int(stmt, "blockheight");

		if (states->height[hstate] != NULL) {
			log_broken(w->log,
				   "duplicate channel_blockheights for %s id %"PRIu64,
				   htlc_state_name(hstate), id);
			states = tal_free(states);
			break;
		}
		states->height[hstate] = tal_dup(states, u32, &blockheight);
	}
	tal_free(stmt);

	if (states && !height_states_valid(states, opener)) {
		log_broken(w->log,
			   "invalid channel_blockheight for id %"PRIu64, id);
		states = tal_free(states);
	}
	return states;
}

void wallet_inflight_add(struct wallet *w, struct channel_inflight *inflight)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO channel_funding_inflights ("
				 "  channel_id"
				 ", funding_tx_id"
				 ", funding_tx_outnum"
				 ", funding_tx_index"
				 ", funding_feerate"
				 ", funding_satoshi"
				 ", our_funding_satoshi"
				 ", funding_psbt"
				 ", funding_tx_remote_sigs_received"
				 ", last_tx"
				 ", last_sig"
				 ", lease_commit_sig"
				 ", lease_chan_max_msat"
				 ", lease_chan_max_ppt"
				 ", lease_expiry"
				 ", lease_blockheight_start"
				 ", lease_fee"
				 ", lease_satoshi"
				 ", splice_amnt"
				 ", i_am_initiator"
				 ", force_sign_first"
				 ", remote_funding"
				 ", locked_scid"
				 ", i_sent_sigs"
				 ") VALUES ("
				 "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));

	db_bind_u64(stmt, inflight->channel->dbid);
	db_bind_txid(stmt, &inflight->funding->outpoint.txid);
	db_bind_int(stmt, inflight->funding->outpoint.n);
	db_bind_int(stmt, inflight->funding_tx_index);
	db_bind_int(stmt, inflight->funding->feerate);
	db_bind_amount_sat(stmt, inflight->funding->total_funds);
	db_bind_amount_sat(stmt, inflight->funding->our_funds);
	db_bind_psbt(stmt, inflight->funding_psbt);
	db_bind_int(stmt, inflight->remote_tx_sigs ? 1 : 0);
	if (inflight->last_tx) {
		db_bind_psbt(stmt, inflight->last_tx->psbt);
		db_bind_signature(stmt, &inflight->last_sig.s);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}

	if (inflight->lease_expiry != 0) {
		db_bind_signature(stmt, inflight->lease_commit_sig);
		db_bind_int(stmt, inflight->lease_chan_max_msat);
		db_bind_int(stmt, inflight->lease_chan_max_ppt);
		db_bind_int(stmt, inflight->lease_expiry);
		db_bind_int(stmt, inflight->lease_blockheight_start);
		db_bind_amount_msat(stmt, inflight->lease_fee);
		db_bind_amount_sat(stmt, inflight->lease_amt);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_int(stmt, 0);
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_int(stmt, 0);
	}

	db_bind_s64(stmt, inflight->funding->splice_amnt);
	db_bind_int(stmt, inflight->i_am_initiator);
	db_bind_int(stmt, inflight->force_sign_first);
	if (inflight->funding->splice_remote_funding)
		db_bind_pubkey(stmt, inflight->funding->splice_remote_funding);
	else
		db_bind_null(stmt);
	if (inflight->locked_scid)
		db_bind_short_channel_id(stmt, *inflight->locked_scid);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, inflight->i_sent_sigs);

	db_exec_prepared_v2(stmt);
	assert(!stmt->error);
	tal_free(stmt);
}

void wallet_inflight_del(struct wallet *w, const struct channel *chan,
			 const struct channel_inflight *inflight)
{
	struct db_stmt *stmt;

	/* Remove inflight from the channel */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_funding_inflights"
					" WHERE channel_id = ?"
					"   AND funding_tx_id = ?"
					"   AND funding_tx_outnum = ?"));
	db_bind_u64(stmt, chan->dbid);
	db_bind_txid(stmt, &inflight->funding->outpoint.txid);
	db_bind_int(stmt, inflight->funding->outpoint.n);
	db_exec_prepared_v2(take(stmt));
}

void wallet_inflight_save(struct wallet *w,
			  struct channel_inflight *inflight)
{
	struct db_stmt *stmt;
	/* Update inflight PSBT (to add sigs), last_tx/last_sig,
	 * locked_scid, and i_sent_sigs. */
	stmt = db_prepare_v2(w->db,
			     SQL("UPDATE channel_funding_inflights SET"
				 "  funding_psbt=?"
				 ", funding_tx_remote_sigs_received=?"
				 ", last_tx=?"
				 ", last_sig=?"
				 ", locked_scid=?"
				 ", i_sent_sigs=?"
				 " WHERE"
				 "  channel_id=?"
				 " AND funding_tx_id=?"
				 " AND funding_tx_outnum=?"));
	db_bind_psbt(stmt, inflight->funding_psbt);
	db_bind_int(stmt, inflight->remote_tx_sigs);
	if (inflight->last_tx) {
		db_bind_psbt(stmt, inflight->last_tx->psbt);
		db_bind_signature(stmt, &inflight->last_sig.s);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}
	if (inflight->locked_scid)
		db_bind_short_channel_id(stmt, *inflight->locked_scid);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, inflight->i_sent_sigs);
	db_bind_u64(stmt, inflight->channel->dbid);
	db_bind_txid(stmt, &inflight->funding->outpoint.txid);
	db_bind_int(stmt, inflight->funding->outpoint.n);

	db_exec_prepared_v2(take(stmt));
}

static struct short_channel_id *db_col_optional_scid(const tal_t *ctx,
						     struct db_stmt *stmt,
						     const char *colname)
{
	struct short_channel_id *scid;

	if (db_col_is_null(stmt, colname))
		return NULL;

	scid = tal(ctx, struct short_channel_id);
	*scid = db_col_short_channel_id(stmt, colname);
	return scid;
}

void wallet_channel_clear_inflights(struct wallet *w,
				    struct channel *chan)
{
	struct db_stmt *stmt;
	struct channel_inflight *inflight;

	/* Remove all the inflights for the channel */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_funding_inflights"
					" WHERE channel_id = ?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Empty out the list too */
	while ((inflight = list_tail(&chan->inflights,
				     struct channel_inflight, list)))
		tal_free(inflight);
}

static struct channel_inflight *
wallet_stmt2inflight(struct wallet *w, struct db_stmt *stmt,
		     struct channel *chan)
{
	struct pubkey *remote_funding = NULL;
	struct amount_sat funding_sat, our_funding_sat;
	struct amount_msat lease_fee;
	struct bitcoin_outpoint funding;
	struct bitcoin_signature last_sig;
	struct bitcoin_tx *last_tx;
	struct channel_inflight *inflight;
	s64 splice_amnt;
	bool i_am_initiator, force_sign_first, i_sent_sigs;

	secp256k1_ecdsa_signature *lease_commit_sig;
	u32 lease_blockheight_start;
	u64 lease_chan_max_msat;
	u16 lease_chan_max_ppt;
	struct amount_sat lease_amt;

	db_col_txid(stmt, "funding_tx_id", &funding.txid);
	funding.n = db_col_int(stmt, "funding_tx_outnum"),
	funding_sat = db_col_amount_sat(stmt, "funding_satoshi");
	our_funding_sat = db_col_amount_sat(stmt, "our_funding_satoshi");

	if (!db_col_is_null(stmt, "lease_commit_sig")) {
		lease_commit_sig = tal(tmpctx, secp256k1_ecdsa_signature);
		db_col_signature(stmt, "lease_commit_sig", lease_commit_sig);
		lease_chan_max_msat = db_col_u64(stmt, "lease_chan_max_msat");
		lease_chan_max_ppt = db_col_int(stmt, "lease_chan_max_ppt");
		lease_blockheight_start = db_col_int(stmt, "lease_blockheight_start");
		lease_fee = db_col_amount_msat(stmt, "lease_fee");
		lease_amt = db_col_amount_sat(stmt, "lease_satoshi");
	} else {
		lease_commit_sig = NULL;
		lease_chan_max_msat = 0;
		lease_chan_max_ppt = 0;
		lease_blockheight_start = 0;
		lease_fee = AMOUNT_MSAT(0);
		lease_amt = AMOUNT_SAT(0);

		db_col_ignore(stmt, "lease_chan_max_msat");
		db_col_ignore(stmt, "lease_chan_max_ppt");
		db_col_ignore(stmt, "lease_blockheight_start");
		db_col_ignore(stmt, "lease_fee");
		db_col_ignore(stmt, "lease_satoshi");
	}

	if (!db_col_is_null(stmt, "remote_funding")) {
		remote_funding = tal(tmpctx, struct pubkey);
		db_col_pubkey(stmt, "remote_funding", remote_funding);
	}

	splice_amnt = db_col_s64(stmt, "splice_amnt");
	i_am_initiator = db_col_int(stmt, "i_am_initiator");
	force_sign_first = db_col_int(stmt, "force_sign_first");
	i_sent_sigs = db_col_int(stmt, "i_sent_sigs");

	inflight = new_inflight(chan, remote_funding, &funding,
				db_col_int(stmt, "funding_tx_index"),
				db_col_int(stmt, "funding_feerate"),
				funding_sat,
				our_funding_sat,
				db_col_psbt(tmpctx, stmt, "funding_psbt"),
				db_col_int(stmt, "lease_expiry"),
				lease_commit_sig,
				lease_chan_max_msat,
				lease_chan_max_ppt,
				lease_blockheight_start,
				lease_fee,
				lease_amt,
				splice_amnt,
				i_am_initiator,
				force_sign_first,
				i_sent_sigs);

	inflight->locked_scid = db_col_optional_scid(inflight, stmt, "locked_scid");

	/* last_tx is null for not yet committed
	 * channels + static channel backup recoveries */
	if (!db_col_is_null(stmt, "last_tx")) {
		last_tx = db_col_psbt_to_tx(tmpctx, stmt, "last_tx");
		if (!last_tx)
			db_fatal(w->db, "Failed to decode inflight psbt %s",
				 tal_hex(tmpctx, db_col_arr(tmpctx, stmt,
							    "last_tx", u8)));

		if (!db_col_signature(stmt, "last_sig", &last_sig.s))
			db_fatal(w->db, "Failed to decode inflight signature %s",
				 tal_hex(tmpctx, db_col_arr(tmpctx, stmt,
							    "last_sig", u8)));

		last_sig.sighash_type = SIGHASH_ALL;
		inflight_set_last_tx(inflight, last_tx, last_sig);
	} else
		db_col_ignore(stmt, "last_sig");

	/* Pull out the serialized tx-sigs-received-ness */
	inflight->remote_tx_sigs = db_col_int(stmt, "funding_tx_remote_sigs_received");
	return inflight;
}

static bool wallet_channel_load_inflights(struct wallet *w,
					  struct channel *chan)
{
	bool ok = true;
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT"
					"  funding_tx_id"
					", funding_tx_outnum"
					", funding_tx_index"
					", funding_feerate"
					", funding_satoshi"
					", our_funding_satoshi"
					", funding_psbt"
					", last_tx"
					", last_sig"
					", funding_tx_remote_sigs_received"
					", lease_expiry"
					", lease_commit_sig"
					", lease_chan_max_msat"
					", lease_chan_max_ppt"
					", lease_blockheight_start"
					", lease_fee"
					", lease_satoshi"
					", splice_amnt"
					", i_am_initiator"
					", force_sign_first"
					", remote_funding"
					", locked_scid"
					", i_sent_sigs"
					" FROM channel_funding_inflights"
					" WHERE channel_id = ?"
					" ORDER BY funding_feerate"));

	db_bind_u64(stmt, chan->dbid);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct channel_inflight *inflight;
		inflight = wallet_stmt2inflight(w, stmt, chan);
		if (!inflight) {
			ok = false;
			break;
		}

	}
	tal_free(stmt);
	return ok;
}

static bool wallet_channel_config_load(struct wallet *w, const u64 id,
				       struct channel_config *cc)
{
	bool ok = true;
	const char *query = SQL(
	    "SELECT dust_limit_satoshis, max_htlc_value_in_flight_msat, "
	    "channel_reserve_satoshis, htlc_minimum_msat, to_self_delay, "
	    "max_accepted_htlcs, max_dust_htlc_exposure_msat"
	    " FROM channel_configs WHERE id= ? ;");
	struct db_stmt *stmt = db_prepare_v2(w->db, query);
	db_bind_u64(stmt, id);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return false;
	}

	cc->id = id;
	cc->dust_limit = db_col_amount_sat(stmt, "dust_limit_satoshis");
	cc->max_htlc_value_in_flight = db_col_amount_msat(stmt, "max_htlc_value_in_flight_msat");
	cc->channel_reserve = db_col_amount_sat(stmt, "channel_reserve_satoshis");
	cc->htlc_minimum = db_col_amount_msat(stmt, "htlc_minimum_msat");
	cc->to_self_delay = db_col_int(stmt, "to_self_delay");
	cc->max_accepted_htlcs = db_col_int(stmt, "max_accepted_htlcs");
	cc->max_dust_htlc_exposure_msat = db_col_amount_msat(stmt, "max_dust_htlc_exposure_msat");
	tal_free(stmt);
	return ok;
}

static struct channel_state_change **wallet_state_change_get(const tal_t *ctx,
							     struct wallet *w,
							     u64 channel_id)
{
	struct db_stmt *stmt;
	struct channel_state_change **res = tal_arr(ctx,
						    struct channel_state_change *, 0);
	stmt = db_prepare_v2(
	    w->db, SQL("SELECT"
		       " timestamp,"
		       " old_state,"
		       " new_state,"
		       " cause,"
		       " message "
		       "FROM channel_state_changes "
		       "WHERE channel_id = ? "
		       "ORDER BY timestamp ASC;"));
	db_bind_int(stmt, channel_id);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct channel_state_change *c;

		c = new_channel_state_change(res,
					     db_col_timeabs(stmt, "timestamp"),
					     db_col_int(stmt, "old_state"),
					     db_col_int(stmt, "new_state"),
					     state_change_in_db(db_col_int(stmt, "cause")),
					     take(db_col_strdup(NULL, stmt, "message")));
		tal_arr_expand(&res, c);
	}
	tal_free(stmt);
	return res;
}

/**
 * wallet_stmt2channel - Helper to populate a wallet_channel from a `db_stmt`
 */
static struct channel *wallet_stmt2channel(struct wallet *w, struct db_stmt *stmt)
{
	bool ok = true;
	struct channel_info channel_info;
	struct fee_states *fee_states;
	struct height_states *height_states;
	struct short_channel_id *scid, alias_local, *alias_remote, *old_scids;
	struct channel_id cid;
	struct channel *chan;
	u64 peer_dbid;
	struct peer *peer;
	struct wallet_shachain wshachain;
	struct channel_config our_config;
	struct bitcoin_outpoint funding;
	struct bitcoin_outpoint *shutdown_wrong_funding;
	struct bitcoin_signature *last_sig;
	struct bitcoin_tx *last_tx;
	u8 *remote_shutdown_scriptpubkey;
	u8 *local_shutdown_scriptpubkey;
	struct changed_htlc *last_sent_commit;
	s64 final_key_idx, channel_config_id;
	struct basepoints local_basepoints;
	struct pubkey local_funding_pubkey;
	bool has_future_per_commitment_point;
	struct amount_sat funding_sat, our_funding_sat;
	struct amount_msat push_msat, our_msat, msat_to_us_min, msat_to_us_max, htlc_minimum_msat, htlc_maximum_msat;
	struct channel_type *type;
	secp256k1_ecdsa_signature *lease_commit_sig;
	u32 lease_chan_max_msat;
	u16 lease_chan_max_ppt;
	bool ignore_fee_limits;
	struct peer_update *remote_update;
	struct channel_stats stats;
	struct channel_state_change **state_changes;
	struct wally_psbt *funding_psbt;

	peer_dbid = db_col_u64(stmt, "peer_id");
	peer = find_peer_by_dbid(w->ld, peer_dbid);
	if (!peer) {
		peer = wallet_peer_load(w, peer_dbid);
		if (!peer) {
			return NULL;
		}
	}

	scid = db_col_optional_scid(tmpctx, stmt, "scid");
	old_scids = db_col_short_channel_id_arr(tmpctx, stmt, "old_scids");
	alias_local = db_col_short_channel_id(stmt, "alias_local");
	alias_remote = db_col_optional_scid(tmpctx, stmt, "alias_remote");

 	ok &= wallet_shachain_load(w, db_col_u64(stmt, "shachain_remote_id"),
				   &wshachain);

	remote_shutdown_scriptpubkey = db_col_arr(tmpctx, stmt,
						  "shutdown_scriptpubkey_remote", u8);
	local_shutdown_scriptpubkey = db_col_arr(tmpctx, stmt,
						 "shutdown_scriptpubkey_local", u8);

	/* Do we have a last_sent_commit, if yes, populate */
	if (!db_col_is_null(stmt, "last_sent_commit")) {
		const u8 *cursor = db_col_blob(stmt, "last_sent_commit");
		size_t len = db_col_bytes(stmt, "last_sent_commit");
		size_t n = 0;
		last_sent_commit = tal_arr(tmpctx, struct changed_htlc, n);
		while (len) {
			tal_resize(&last_sent_commit, n+1);
			fromwire_changed_htlc(&cursor, &len,
					      &last_sent_commit[n++]);
		}
	} else
		last_sent_commit = NULL;

#ifdef COMPAT_V060
	if (!last_sent_commit && !db_col_is_null(stmt, "last_sent_commit_state")) {
		last_sent_commit = tal(tmpctx, struct changed_htlc);
		last_sent_commit->newstate = db_col_u64(stmt, "last_sent_commit_state");
		last_sent_commit->id = db_col_u64(stmt, "last_sent_commit_id");
	}
#endif
	db_col_ignore(stmt, "last_sent_commit_state");
	db_col_ignore(stmt, "last_sent_commit_id");

	has_future_per_commitment_point = !db_col_is_null(stmt,
							  "future_per_commitment_point");

	db_col_channel_id(stmt, "full_channel_id", &cid);
	channel_config_id = db_col_u64(stmt, "channel_config_local");
	ok &= wallet_channel_config_load(w, channel_config_id, &our_config);
	db_col_sha256d(stmt, "funding_tx_id", &funding.txid.shad);
	funding.n = db_col_int(stmt, "funding_tx_outnum"),

	/* Populate channel_info */
	db_col_pubkey(stmt, "fundingkey_remote", &channel_info.remote_fundingkey);
	db_col_pubkey(stmt, "revocation_basepoint_remote", &channel_info.theirbase.revocation);
	db_col_pubkey(stmt, "payment_basepoint_remote", &channel_info.theirbase.payment);
	db_col_pubkey(stmt, "htlc_basepoint_remote", &channel_info.theirbase.htlc);
	db_col_pubkey(stmt, "delayed_payment_basepoint_remote", &channel_info.theirbase.delayed_payment);
	db_col_pubkey(stmt, "per_commit_remote", &channel_info.remote_per_commit);
	db_col_pubkey(stmt, "old_per_commit_remote", &channel_info.old_remote_per_commit);

	wallet_channel_config_load(w, db_col_u64(stmt, "channel_config_remote"),
				   &channel_info.their_config);

	fee_states
		= wallet_channel_fee_states_load(w,
						 db_col_u64(stmt, "id"),
						 db_col_int(stmt, "funder"));
	if (!fee_states)
		ok = false;

	if (!ok) {
		tal_free(fee_states);
		return NULL;
	}

	/* Blockheight states for the channel! */
	height_states
		= wallet_channel_height_states_load(w,
						    db_col_u64(stmt, "id"),
						    db_col_int(stmt, "funder"));
	if (!height_states)
		ok = false;

	if (!ok) {
		tal_free(fee_states);
		tal_free(height_states);
		return NULL;
	}

	final_key_idx = db_col_u64(stmt, "shutdown_keyidx_local");
	if (final_key_idx < 0) {
		tal_free(fee_states);
		tal_free(height_states);
		log_broken(w->log, "%s: Final key < 0", __func__);
		return NULL;
	}

	db_col_pubkey(stmt, "revocation_basepoint_local",
		      &local_basepoints.revocation);
	db_col_pubkey(stmt, "payment_basepoint_local",
		      &local_basepoints.payment);
	db_col_pubkey(stmt, "htlc_basepoint_local",
		      &local_basepoints.htlc);
	db_col_pubkey(stmt, "delayed_payment_basepoint_local",
		      &local_basepoints.delayed_payment);
	db_col_pubkey(stmt, "funding_pubkey_local", &local_funding_pubkey);
	if (db_col_is_null(stmt, "shutdown_wrong_txid")) {
		db_col_ignore(stmt, "shutdown_wrong_outnum");
		shutdown_wrong_funding = NULL;
	} else {
		shutdown_wrong_funding = tal(tmpctx, struct bitcoin_outpoint);
		db_col_txid(stmt, "shutdown_wrong_txid",
			    &shutdown_wrong_funding->txid);
		shutdown_wrong_funding->n
			= db_col_int(stmt, "shutdown_wrong_outnum");
	}

	funding_sat = db_col_amount_sat(stmt, "funding_satoshi");
	our_funding_sat = db_col_amount_sat(stmt, "our_funding_satoshi");
	push_msat = db_col_amount_msat(stmt, "push_msatoshi");
	our_msat = db_col_amount_msat(stmt, "msatoshi_local");
	msat_to_us_min = db_col_amount_msat(stmt, "msatoshi_to_us_min");
	msat_to_us_max = db_col_amount_msat(stmt, "msatoshi_to_us_max");
	htlc_minimum_msat = db_col_amount_msat(stmt, "htlc_minimum_msat");
	htlc_maximum_msat = db_col_amount_msat(stmt, "htlc_maximum_msat");
	ignore_fee_limits = db_col_int(stmt, "ignore_fee_limits");

	if (!db_col_is_null(stmt, "lease_commit_sig")) {
		lease_commit_sig = tal(w, secp256k1_ecdsa_signature);
		db_col_signature(stmt, "lease_commit_sig", lease_commit_sig);
		lease_chan_max_msat = db_col_int(stmt, "lease_chan_max_msat");
		lease_chan_max_ppt = db_col_int(stmt, "lease_chan_max_ppt");
	} else {
		db_col_ignore(stmt, "lease_chan_max_msat");
		db_col_ignore(stmt, "lease_chan_max_ppt");
		lease_commit_sig = NULL;
		lease_chan_max_msat = 0;
		lease_chan_max_ppt = 0;
	}

	type = db_col_channel_type(NULL, stmt, "channel_type");

	/* last_tx is null for stub channels used for recovering funds through
	 * Static channel backups. */
	if (!db_col_is_null(stmt, "last_tx")) {
		last_tx = db_col_psbt_to_tx(tmpctx, stmt, "last_tx");
		if (!last_tx)
			db_fatal(w->db, "Failed to decode channel %s psbt %s",
				 fmt_channel_id(tmpctx, &cid),
				 tal_hex(tmpctx, db_col_arr(tmpctx, stmt,
							    "last_tx", u8)));
		last_sig = tal(tmpctx, struct bitcoin_signature);
		db_col_signature(stmt, "last_sig", &last_sig->s);
		last_sig->sighash_type = SIGHASH_ALL;
	} else {
		db_col_ignore(stmt, "last_sig");
		last_tx = NULL;
		last_sig = NULL;
	}

	if (!db_col_is_null(stmt, "remote_cltv_expiry_delta")) {
		remote_update = tal(NULL, struct peer_update);
		if (scid)
			remote_update->scid = *scid;
		else
			remote_update->scid = alias_local;
		remote_update->fee_base = db_col_int(stmt, "remote_feerate_base");
		remote_update->fee_ppm = db_col_int(stmt, "remote_feerate_ppm");
		remote_update->cltv_delta = db_col_int(stmt, "remote_cltv_expiry_delta");
		remote_update->htlc_minimum_msat = db_col_amount_msat(stmt, "remote_htlc_minimum_msat");
		remote_update->htlc_maximum_msat = db_col_amount_msat(stmt, "remote_htlc_maximum_msat");
	} else {
		remote_update = NULL;
		db_col_ignore(stmt, "remote_feerate_base");
		db_col_ignore(stmt, "remote_feerate_ppm");
		db_col_ignore(stmt, "remote_cltv_expiry_delta");
		db_col_ignore(stmt, "remote_htlc_minimum_msat");
		db_col_ignore(stmt, "remote_htlc_maximum_msat");
	}

	stats.in_payments_offered
		= db_col_int_or_default(stmt, "in_payments_offered", 0);
	stats.in_payments_fulfilled
		= db_col_int_or_default(stmt, "in_payments_fulfilled", 0);
	db_col_amount_msat_or_default(stmt, "in_msatoshi_offered",
				      &stats.in_msatoshi_offered,
				      AMOUNT_MSAT(0));
	db_col_amount_msat_or_default(stmt, "in_msatoshi_fulfilled",
				      &stats.in_msatoshi_fulfilled,
				      AMOUNT_MSAT(0));
	stats.out_payments_offered
		= db_col_int_or_default(stmt, "out_payments_offered", 0);
	stats.out_payments_fulfilled
		= db_col_int_or_default(stmt, "out_payments_fulfilled", 0);
	db_col_amount_msat_or_default(stmt, "out_msatoshi_offered",
				      &stats.out_msatoshi_offered,
				      AMOUNT_MSAT(0));
	db_col_amount_msat_or_default(stmt, "out_msatoshi_fulfilled",
				      &stats.out_msatoshi_fulfilled,
				      AMOUNT_MSAT(0));

	if (!db_col_is_null(stmt, "funding_psbt"))
		funding_psbt = db_col_psbt(tmpctx, stmt, "funding_psbt");
	else
		funding_psbt = NULL;

	/* Stolen by new_channel */
	state_changes = wallet_state_change_get(NULL, w, db_col_u64(stmt, "id"));
	chan = new_channel(peer, db_col_u64(stmt, "id"),
			   &wshachain,
			   channel_state_in_db(db_col_int(stmt, "state")),
			   db_col_int(stmt, "funder"),
			   NULL, /* Set up fresh log */
			   "Loaded from database",
			   db_col_int(stmt, "channel_flags"),
			   db_col_int(stmt, "require_confirm_inputs_local") != 0,
			   db_col_int(stmt, "require_confirm_inputs_remote") != 0,
			   &our_config,
			   db_col_int(stmt, "minimum_depth"),
			   db_col_u64(stmt, "next_index_local"),
			   db_col_u64(stmt, "next_index_remote"),
			   db_col_u64(stmt, "next_htlc_id"),
			   &funding,
			   db_col_int(stmt, "funding_tx_index"),
			   funding_sat,
			   push_msat,
			   our_funding_sat,
			   db_col_int(stmt, "funding_locked_remote") != 0,
			   take(scid),
			   old_scids,
			   alias_local,
			   alias_remote,
			   &cid,
			   our_msat,
			   msat_to_us_min, /* msatoshi_to_us_min */
			   msat_to_us_max, /* msatoshi_to_us_max */
			   last_tx,
			   last_sig,
			   wallet_htlc_sigs_load(tmpctx, w,
						 db_col_u64(stmt, "id"),
						 channel_type_has_anchors(type)),
			   &channel_info,
			   take(fee_states),
			   remote_shutdown_scriptpubkey,
			   local_shutdown_scriptpubkey,
			   final_key_idx,
			   db_col_int(stmt, "last_was_revoke") != 0,
			   last_sent_commit,
			   db_col_u64(stmt, "first_blocknum"),
			   db_col_int(stmt, "min_possible_feerate"),
			   db_col_int(stmt, "max_possible_feerate"),
			   &local_basepoints, &local_funding_pubkey,
			   has_future_per_commitment_point,
			   db_col_int(stmt, "feerate_base"),
			   db_col_int(stmt, "feerate_ppm"),
			   db_col_arr(tmpctx, stmt, "remote_upfront_shutdown_script", u8),
			   db_col_u64(stmt, "local_static_remotekey_start"),
			   db_col_u64(stmt, "remote_static_remotekey_start"),
			   type,
			   db_col_int(stmt, "closer"),
			   db_col_int(stmt, "close_attempt_height"),
			   state_change_in_db(db_col_int(stmt, "state_change_reason")),
			   shutdown_wrong_funding,
			   take(height_states),
			   db_col_int(stmt, "lease_expiry"),
			   lease_commit_sig,
			   lease_chan_max_msat,
			   lease_chan_max_ppt,
			   htlc_minimum_msat,
			   htlc_maximum_msat,
			   ignore_fee_limits,
			   remote_update,
			   db_col_u64(stmt, "last_stable_connection"),
			   &stats,
			   state_changes,
			   funding_psbt,
			   db_col_int(stmt, "withheld"));

	if (!wallet_channel_load_inflights(w, chan)) {
		tal_free(chan);
		return NULL;
	}

	return chan;
}

static struct closed_channel *wallet_stmt2closed_channel(const tal_t *ctx,
							 struct wallet *w,
							 struct db_stmt *stmt)
{
	struct closed_channel *cc = tal(ctx, struct closed_channel);
	struct wallet_shachain wshachain;

	/* Can be missing in older dbs! */
	cc->peer_id = db_col_optional(cc, stmt, "p.node_id", node_id);
	db_col_channel_id(stmt, "full_channel_id", &cc->cid);
	cc->scid = db_col_optional_scid(cc, stmt, "scid");
	cc->alias[LOCAL] = tal(cc, struct short_channel_id);
	*cc->alias[LOCAL] = db_col_short_channel_id(stmt, "alias_local");
	cc->alias[REMOTE] = db_col_optional_scid(cc, stmt, "alias_remote");
	cc->opener = db_col_int(stmt, "funder");
	cc->closer = db_col_int(stmt, "closer");
	cc->channel_flags = db_col_int(stmt, "channel_flags");
	cc->next_index[LOCAL] = db_col_u64(stmt, "next_index_local");
	cc->next_index[REMOTE] = db_col_u64(stmt, "next_index_remote");
	cc->next_htlc_id = db_col_u64(stmt, "next_htlc_id");
	db_col_sha256d(stmt, "funding_tx_id", &cc->funding.txid.shad);
	cc->funding.n = db_col_int(stmt, "funding_tx_outnum");
	cc->funding_sats = db_col_amount_sat(stmt, "funding_satoshi");
	cc->push = db_col_amount_msat(stmt, "push_msatoshi");
	cc->our_msat = db_col_amount_msat(stmt, "msatoshi_local");
	cc->msat_to_us_min = db_col_amount_msat(stmt, "msatoshi_to_us_min");
	cc->msat_to_us_max = db_col_amount_msat(stmt, "msatoshi_to_us_max");
	cc->last_stable_connection = db_col_u64(stmt, "last_stable_connection");
	/* last_tx is null for stub channels used for recovering funds through
	 * Static channel backups. */
	if (!db_col_is_null(stmt, "last_tx"))
		cc->last_tx = db_col_psbt_to_tx(cc, stmt, "last_tx");
	else
		cc->last_tx = NULL;

	cc->type = db_col_channel_type(cc, stmt, "channel_type");
	cc->state_change_cause
		= state_change_in_db(db_col_int(stmt, "state_change_reason"));
	cc->leased = !db_col_is_null(stmt, "lease_commit_sig");
	/* This was deleted on channel closure for older dbs! */
	if (wallet_shachain_load(w, db_col_u64(stmt, "shachain_remote_id"), &wshachain))
		cc->their_shachain = tal_dup(cc, struct shachain, &wshachain.chain);
	else
		cc->their_shachain = NULL;
	if (!db_col_is_null(stmt, "funding_psbt"))
		cc->funding_psbt = db_col_psbt(cc, stmt, "funding_psbt");
	else
		cc->funding_psbt = NULL;
	cc->withheld = db_col_int(stmt, "withheld");

	return cc;
}

void wallet_load_closed_channels(struct wallet *w,
				 struct closed_channel_map *cc_map)
{
	struct db_stmt *stmt;

	/* We load all channels */
	stmt = db_prepare_v2(w->db, SQL("SELECT "
					" p.node_id"
					", full_channel_id"
					", scid"
					", alias_local"
					", alias_remote"
					", funder"
					", closer"
					", channel_flags"
					", next_index_local"
					", next_index_remote"
					", next_htlc_id"
					", funding_tx_id"
					", funding_tx_outnum"
					", funding_satoshi"
					", push_msatoshi"
					", msatoshi_local"
					", msatoshi_to_us_min"
					", msatoshi_to_us_max"
					", last_tx"
					", channel_type"
					", state_change_reason"
					", lease_commit_sig"
					", last_stable_connection"
					", shachain_remote_id"
					", funding_psbt"
					", withheld"
					" FROM channels"
					" LEFT JOIN peers p ON p.id = peer_id"
                                        " WHERE state = ?;"));
	db_bind_int(stmt, CLOSED);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct closed_channel *cc = wallet_stmt2closed_channel(cc_map,
								       w, stmt);
		closed_channel_map_add(cc_map, cc);
	}
	tal_free(stmt);
}

void wallet_load_one_closed_channel(struct wallet *w,
				    struct closed_channel_map *cc_map,
				    u64 wallet_id)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT "
					" p.node_id"
					", full_channel_id"
					", scid"
					", alias_local"
					", alias_remote"
					", funder"
					", closer"
					", channel_flags"
					", next_index_local"
					", next_index_remote"
					", next_htlc_id"
					", funding_tx_id"
					", funding_tx_outnum"
					", funding_satoshi"
					", push_msatoshi"
					", msatoshi_local"
					", msatoshi_to_us_min"
					", msatoshi_to_us_max"
					", last_tx"
					", channel_type"
					", state_change_reason"
					", lease_commit_sig"
					", last_stable_connection"
					", shachain_remote_id"
					", funding_psbt"
					", withheld"
					" FROM channels"
					" LEFT JOIN peers p ON p.id = peer_id"
                                        " WHERE channels.id = ?;"));
	db_bind_u64(stmt, wallet_id);
	db_query_prepared(stmt);

	db_step(stmt);
	closed_channel_map_add(cc_map,
			       wallet_stmt2closed_channel(cc_map, w, stmt));
	tal_free(stmt);
}

static void set_max_channel_dbid(struct wallet *w)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT id FROM channels ORDER BY id DESC LIMIT 1;"));
	db_query_prepared(stmt);
	w->max_channel_dbid = 0;

	if (db_step(stmt))
		w->max_channel_dbid = db_col_u64(stmt, "id");

	tal_free(stmt);
}

static bool wallet_channels_load_active(struct wallet *w)
{
	bool ok = true;
	struct db_stmt *stmt;
	int count = 0;

	/* We load all channels */
	stmt = db_prepare_v2(w->db, SQL("SELECT"
					"  id"
					", peer_id"
					", scid"
					", old_scids"
					", full_channel_id"
					", channel_config_local"
					", channel_config_remote"
					", state"
					", funder"
					", channel_flags"
					", require_confirm_inputs_local"
					", require_confirm_inputs_remote"
					", minimum_depth"
					", next_index_local"
					", next_index_remote"
					", next_htlc_id"
					", funding_tx_id"
					", funding_tx_outnum"
					", funding_tx_index"
					", funding_satoshi"
					", our_funding_satoshi"
					", funding_locked_remote"
					", push_msatoshi"
					", msatoshi_local"
					", fundingkey_remote"
					", revocation_basepoint_remote"
					", payment_basepoint_remote"
					", htlc_basepoint_remote"
					", delayed_payment_basepoint_remote"
					", per_commit_remote"
					", old_per_commit_remote"
					", shachain_remote_id"
					", shutdown_scriptpubkey_remote"
					", shutdown_keyidx_local"
					", last_sent_commit_state"
					", last_sent_commit_id"
					", last_tx"
					", last_sig"
					", last_was_revoke"
					", first_blocknum"
					", min_possible_feerate"
					", max_possible_feerate"
					", msatoshi_to_us_min"
					", msatoshi_to_us_max"
					", future_per_commitment_point"
					", last_sent_commit"
					", feerate_base"
					", feerate_ppm"
					", remote_upfront_shutdown_script"
					", local_static_remotekey_start"
					", remote_static_remotekey_start"
					", channel_type"
					", shutdown_scriptpubkey_local"
					", closer"
					", state_change_reason"
					", revocation_basepoint_local"
					", payment_basepoint_local"
					", htlc_basepoint_local"
					", delayed_payment_basepoint_local"
					", funding_pubkey_local"
					", shutdown_wrong_txid"
					", shutdown_wrong_outnum"
					", lease_expiry"
					", lease_commit_sig"
					", lease_chan_max_msat"
					", lease_chan_max_ppt"
					", htlc_minimum_msat"
					", htlc_maximum_msat"
					", alias_local"
					", alias_remote"
					", ignore_fee_limits"
					", remote_feerate_base"
					", remote_feerate_ppm"
					", remote_cltv_expiry_delta"
					", remote_htlc_minimum_msat"
					", remote_htlc_maximum_msat"
					", last_stable_connection"
					", in_payments_offered"
					", in_payments_fulfilled"
					", in_msatoshi_offered"
					", in_msatoshi_fulfilled"
					", out_payments_offered"
					", out_payments_fulfilled"
					", out_msatoshi_offered"
					", out_msatoshi_fulfilled"
					", close_attempt_height"
					", funding_psbt"
					", withheld"
					" FROM channels"
                                        " WHERE state != ?;")); //? 0
	db_bind_int(stmt, CLOSED);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct channel *c = wallet_stmt2channel(w, stmt);
		if (!c) {
			ok = false;
			break;
		}
		count++;
	}
	log_debug(w->log, "Loaded %d channels from DB", count);
	tal_free(stmt);
	return ok;
}

bool wallet_init_channels(struct wallet *w)
{
	/* We set the max channel database id separately */
	set_max_channel_dbid(w);
	wallet_load_closed_channels(w, w->ld->closed_channels);
	return wallet_channels_load_active(w);
}

static void wallet_channel_stats_incr_x(struct wallet *w,
					u64 cdbid,
					struct amount_msat msat,
					const char *query)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, query);
	db_bind_amount_msat(stmt, msat);
	db_bind_u64(stmt, cdbid);

	db_exec_prepared_v2(take(stmt));
}

/* I would use macros for these, but gettext needs string literals :( */
void wallet_channel_stats_incr_in_offered(struct wallet *w, u64 id,
					  struct amount_msat m)
{
	const char query[] = SQL("UPDATE channels"
				 "   SET in_payments_offered = COALESCE(in_payments_offered, 0) + 1"
				 "     , in_msatoshi_offered = COALESCE(in_msatoshi_offered, 0) + ?"
				 " WHERE id = ?;");
	wallet_channel_stats_incr_x(w, id, m, query);
}
void wallet_channel_stats_incr_in_fulfilled(struct wallet *w, u64 id,
					    struct amount_msat m)
{
	const char query[] = SQL("UPDATE channels"
				 "   SET in_payments_fulfilled = COALESCE(in_payments_fulfilled, 0) + 1"
				 "     , in_msatoshi_fulfilled = COALESCE(in_msatoshi_fulfilled, 0) + ?"
				 " WHERE id = ?;");
	wallet_channel_stats_incr_x(w, id, m, query);
}
void wallet_channel_stats_incr_out_offered(struct wallet *w, u64 id,
					    struct amount_msat m)
{
	const char query[] = SQL("UPDATE channels"
				 "   SET out_payments_offered = COALESCE(out_payments_offered, 0) + 1"
				 "     , out_msatoshi_offered = COALESCE(out_msatoshi_offered, 0) + ?"
				 " WHERE id = ?;");
	wallet_channel_stats_incr_x(w, id, m, query);
}
void wallet_channel_stats_incr_out_fulfilled(struct wallet *w, u64 id,
					    struct amount_msat m)
{
	const char query[] = SQL("UPDATE channels"
				 "   SET out_payments_fulfilled = COALESCE(out_payments_fulfilled, 0) + 1"
				 "     , out_msatoshi_fulfilled = COALESCE(out_msatoshi_fulfilled, 0) + ?"
				 " WHERE id = ?;");
	wallet_channel_stats_incr_x(w, id, m, query);
}

u32 wallet_blocks_maxheight(struct wallet *w)
{
	u32 max = 0;
	struct db_stmt *stmt = db_prepare_v2(w->db, SQL("SELECT MAX(height) FROM blocks;"));
	db_query_prepared(stmt);

	/* If we ever processed a block we'll get the latest block in the chain */
	if (db_step(stmt)) {
		if (!db_col_is_null(stmt, "MAX(height)")) {
			max = db_col_int(stmt, "MAX(height)");
		} else {
			db_col_ignore(stmt, "MAX(height)");
		}
	}
	tal_free(stmt);
	return max;
}

u32 wallet_blocks_contig_minheight(struct wallet *w)
{
	u32 min = 0;
	struct db_stmt *stmt = db_prepare_v2(w->db, SQL("SELECT MAX(b.height)"
							"  FROM blocks b"
							"  WHERE NOT EXISTS ("
							"    SELECT 1"
							"    FROM blocks b2"
							"    WHERE b2.height = b.height - 1)"));
	db_query_prepared(stmt);

	/* If we ever processed a block we'll get the first block in
	 * the last run of blocks */
	if (db_step(stmt)) {
		if (!db_col_is_null(stmt, "MAX(b.height)")) {
			min = db_col_int(stmt, "MAX(b.height)");
		}
	}
	tal_free(stmt);
	return min;
}

static void wallet_channel_config_insert(struct wallet *w,
					 struct channel_config *cc)
{
	struct db_stmt *stmt;

	assert(cc->id == 0);

	stmt = db_prepare_v2(w->db, SQL("INSERT INTO channel_configs DEFAULT VALUES;"));
	db_exec_prepared_v2(stmt);
	cc->id = db_last_insert_id_v2(stmt);
	tal_free(stmt);
}

static void wallet_channel_config_save(struct wallet *w,
				       const struct channel_config *cc)
{
	struct db_stmt *stmt;

	assert(cc->id != 0);
	stmt = db_prepare_v2(w->db, SQL("UPDATE channel_configs SET"
					"  dust_limit_satoshis=?,"
					"  max_htlc_value_in_flight_msat=?,"
					"  channel_reserve_satoshis=?,"
					"  htlc_minimum_msat=?,"
					"  to_self_delay=?,"
					"  max_accepted_htlcs=?,"
					"  max_dust_htlc_exposure_msat=?"
					" WHERE id=?;"));
	db_bind_amount_sat(stmt, cc->dust_limit);
	db_bind_amount_msat(stmt, cc->max_htlc_value_in_flight);
	db_bind_amount_sat(stmt, cc->channel_reserve);
	db_bind_amount_msat(stmt, cc->htlc_minimum);
	db_bind_int(stmt, cc->to_self_delay);
	db_bind_int(stmt, cc->max_accepted_htlcs);
	db_bind_amount_msat(stmt, cc->max_dust_htlc_exposure_msat);
	db_bind_u64(stmt, cc->id);
	db_exec_prepared_v2(take(stmt));
}

u64 wallet_get_channel_dbid(struct wallet *wallet)
{
	return ++wallet->max_channel_dbid;
}

/* When we receive the remote announcement message, we will also call this function */
void wallet_announcement_save(struct wallet *w, u64 id,
			      secp256k1_ecdsa_signature *remote_ann_node_sig,
			      secp256k1_ecdsa_signature *remote_ann_bitcoin_sig)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("UPDATE channels SET"
					"  remote_ann_node_sig=?,"
					"  remote_ann_bitcoin_sig=?"
					" WHERE id=?"));

	db_bind_signature(stmt, remote_ann_node_sig);
	db_bind_signature(stmt, remote_ann_bitcoin_sig);
	db_bind_u64(stmt, id);
	db_exec_prepared_v2(take(stmt));
}


struct bitcoin_signature *
wallet_htlcsigs_confirm_inflight(const tal_t *ctx,
				 struct wallet *w, struct channel *chan,
				 const struct bitcoin_outpoint *confirmed_outpoint)
{
	struct db_stmt *stmt;

	/* A NULL inflight_tx_id means these htlc_sigs apply to the currently
	 * active channel */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM htlc_sigs"
					" WHERE channelid=?"
					" AND (inflight_tx_id is NULL"
					     " OR ("
						 " inflight_tx_id!=?"
						 " OR "
						 " inflight_tx_outnum!=?"
						 ")"
					     ")"));
	db_bind_u64(stmt, chan->dbid);
	db_bind_txid(stmt, &confirmed_outpoint->txid);
	db_bind_int(stmt, confirmed_outpoint->n);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(w->db, SQL("UPDATE htlc_sigs"
					" SET inflight_tx_id=NULL"
					" WHERE channelid=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	return wallet_htlc_sigs_load(ctx, w, chan->dbid,
				     channel_type_has_anchors(chan->type));
}

void wallet_channel_save(struct wallet *w, struct channel *chan)
{
	struct db_stmt *stmt;
	u8 *last_sent_commit;
	const struct peer_update *peer_update;
	assert(chan->first_blocknum);

	wallet_channel_config_save(w, &chan->our_config);

	stmt = db_prepare_v2(w->db, SQL("UPDATE channels SET"
					"  shachain_remote_id=?,"
					"  scid=?,"
					"  old_scids=?,"
					"  full_channel_id=?,"
					"  state=?,"
					"  funder=?,"
					"  channel_flags=?,"
					"  minimum_depth=?,"
					"  next_index_local=?,"
					"  next_index_remote=?,"
					"  next_htlc_id=?,"
					"  funding_tx_id=?,"
					"  funding_tx_outnum=?,"
					"  funding_tx_index=?,"
					"  funding_satoshi=?,"
					"  our_funding_satoshi=?,"
					"  funding_locked_remote=?,"
					"  push_msatoshi=?,"
					"  msatoshi_local=?,"
					"  shutdown_scriptpubkey_remote=?,"
					"  shutdown_keyidx_local=?,"
					"  channel_config_local=?,"
					"  last_tx=?, last_sig=?,"
					"  last_was_revoke=?,"
					"  min_possible_feerate=?,"
					"  max_possible_feerate=?,"
					"  msatoshi_to_us_min=?,"
					"  msatoshi_to_us_max=?,"
					"  feerate_base=?,"
					"  feerate_ppm=?,"
					"  remote_upfront_shutdown_script=?,"
					"  local_static_remotekey_start=?,"
					"  remote_static_remotekey_start=?,"
					"  channel_type=?,"
					"  shutdown_scriptpubkey_local=?,"
					"  closer=?,"
					"  state_change_reason=?,"
					"  shutdown_wrong_txid=?,"
					"  shutdown_wrong_outnum=?,"
					"  lease_expiry=?,"
					"  lease_commit_sig=?,"
					"  lease_chan_max_msat=?,"
					"  lease_chan_max_ppt=?,"
					"  htlc_minimum_msat=?,"
					"  htlc_maximum_msat=?,"
					"  alias_local=?,"
					"  alias_remote=?,"
					"  ignore_fee_limits=?,"
					"  remote_feerate_base=?,"
					"  remote_feerate_ppm=?,"
					"  remote_cltv_expiry_delta=?,"
					"  remote_htlc_minimum_msat=?,"
					"  remote_htlc_maximum_msat=?,"
					"  last_stable_connection=?,"
					"  require_confirm_inputs_remote=?,"
					"  close_attempt_height=?,"
					"  funding_psbt=?,"
					"  withheld=?"
					" WHERE id=?"));
	db_bind_u64(stmt, chan->their_shachain.id);
	if (chan->scid)
		db_bind_short_channel_id(stmt, *chan->scid);
	else
		db_bind_null(stmt);

	db_bind_short_channel_id_arr(stmt, chan->old_scids);
	db_bind_channel_id(stmt, &chan->cid);
	db_bind_int(stmt, channel_state_in_db(chan->state));
	db_bind_int(stmt, chan->opener);
	db_bind_int(stmt, chan->channel_flags);
	db_bind_int(stmt, chan->minimum_depth);

	db_bind_u64(stmt, chan->next_index[LOCAL]);
	db_bind_u64(stmt, chan->next_index[REMOTE]);
	db_bind_u64(stmt, chan->next_htlc_id);

	db_bind_sha256d(stmt, &chan->funding.txid.shad);

	db_bind_int(stmt, chan->funding.n);
	db_bind_int(stmt, chan->funding_tx_index);
	db_bind_amount_sat(stmt, chan->funding_sats);
	db_bind_amount_sat(stmt, chan->our_funds);
	db_bind_int(stmt, chan->remote_channel_ready);
	db_bind_amount_msat(stmt, chan->push);
	db_bind_amount_msat(stmt, chan->our_msat);

	db_bind_talarr(stmt, chan->shutdown_scriptpubkey[REMOTE]);
	db_bind_u64(stmt, chan->final_key_idx);
	db_bind_u64(stmt, chan->our_config.id);
	if (chan->last_tx) {
		db_bind_psbt(stmt, chan->last_tx->psbt);
		db_bind_signature(stmt, &chan->last_sig.s);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}
	db_bind_int(stmt, chan->last_was_revoke);
	db_bind_int(stmt, chan->min_possible_feerate);
	db_bind_int(stmt, chan->max_possible_feerate);
	db_bind_amount_msat(stmt, chan->msat_to_us_min);
	db_bind_amount_msat(stmt, chan->msat_to_us_max);
	db_bind_int(stmt, chan->feerate_base);
	db_bind_int(stmt, chan->feerate_ppm);
	db_bind_talarr(stmt, chan->remote_upfront_shutdown_script);
	db_bind_u64(stmt, chan->static_remotekey_start[LOCAL]);
	db_bind_u64(stmt, chan->static_remotekey_start[REMOTE]);
	db_bind_channel_type(stmt, chan->type);
	db_bind_talarr(stmt, chan->shutdown_scriptpubkey[LOCAL]);
	db_bind_int(stmt, chan->closer);
	db_bind_int(stmt, state_change_in_db(chan->state_change_cause));
	if (chan->shutdown_wrong_funding) {
		db_bind_txid(stmt, &chan->shutdown_wrong_funding->txid);
		db_bind_int(stmt, chan->shutdown_wrong_funding->n);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}

	db_bind_int(stmt, chan->lease_expiry);
	if (chan->lease_commit_sig) {
		db_bind_signature(stmt, chan->lease_commit_sig);
		db_bind_int(stmt, chan->lease_chan_max_msat);
		db_bind_int(stmt, chan->lease_chan_max_ppt);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_null(stmt);
	}
	db_bind_amount_msat(stmt, chan->htlc_minimum_msat);
	db_bind_amount_msat(stmt, chan->htlc_maximum_msat);

	db_bind_short_channel_id(stmt, *chan->alias[LOCAL]);
	if (chan->alias[REMOTE] != NULL)
		db_bind_short_channel_id(stmt, *chan->alias[REMOTE]);
	else
		db_bind_null(stmt);

	db_bind_int(stmt, chan->ignore_fee_limits);
	peer_update = channel_gossip_get_remote_update(chan);
	if (peer_update) {
		db_bind_int(stmt, peer_update->fee_base);
		db_bind_int(stmt, peer_update->fee_ppm);
		db_bind_int(stmt, peer_update->cltv_delta);
		db_bind_amount_msat(stmt, peer_update->htlc_minimum_msat);
		db_bind_amount_msat(stmt, peer_update->htlc_maximum_msat);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_null(stmt);
		db_bind_null(stmt);
	}
	db_bind_u64(stmt, chan->last_stable_connection);

	db_bind_int(stmt, chan->req_confirmed_ins[REMOTE]);
	db_bind_int(stmt, chan->close_attempt_height);
	if (chan->funding_psbt)
		db_bind_psbt(stmt, chan->funding_psbt);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, chan->withheld);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	wallet_channel_config_save(w, &chan->channel_info.their_config);
	stmt = db_prepare_v2(w->db, SQL("UPDATE channels SET"
					"  fundingkey_remote=?,"
					"  revocation_basepoint_remote=?,"
					"  payment_basepoint_remote=?,"
					"  htlc_basepoint_remote=?,"
					"  delayed_payment_basepoint_remote=?,"
					"  per_commit_remote=?,"
					"  old_per_commit_remote=?,"
					"  channel_config_remote=?,"
					"  future_per_commitment_point=?"
					" WHERE id=?"));
	db_bind_pubkey(stmt,  &chan->channel_info.remote_fundingkey);
	db_bind_pubkey(stmt,  &chan->channel_info.theirbase.revocation);
	db_bind_pubkey(stmt,  &chan->channel_info.theirbase.payment);
	db_bind_pubkey(stmt,  &chan->channel_info.theirbase.htlc);
	db_bind_pubkey(stmt,  &chan->channel_info.theirbase.delayed_payment);
	db_bind_pubkey(stmt,  &chan->channel_info.remote_per_commit);
	db_bind_pubkey(stmt,  &chan->channel_info.old_remote_per_commit);
	db_bind_u64(stmt, chan->channel_info.their_config.id);
	/* Any pubkey works here: use our own node id */
	if (chan->has_future_per_commitment_point)
		db_bind_node_id(stmt, &chan->peer->ld->our_nodeid);
	else
		db_bind_null(stmt);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* FIXME: Updates channel_feerates by discarding and rewriting. */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_feerates "
					"WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	for (enum htlc_state i = 0;
	     i < ARRAY_SIZE(chan->fee_states->feerate);
	     i++) {
		if (!chan->fee_states->feerate[i])
			continue;
		stmt = db_prepare_v2(w->db, SQL("INSERT INTO channel_feerates "
						" VALUES(?, ?, ?)"));
		db_bind_u64(stmt, chan->dbid);
		db_bind_int(stmt, htlc_state_in_db(i));
		db_bind_int(stmt, *chan->fee_states->feerate[i]);
		db_exec_prepared_v2(take(stmt));
	}

	/* FIXME: Updates channel_blockheights by discarding and rewriting. */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_blockheights "
					"WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	for (enum htlc_state i = 0;
	     i < ARRAY_SIZE(chan->blockheight_states->height);
	     i++) {
		if (!chan->blockheight_states->height[i])
			continue;
		stmt = db_prepare_v2(w->db, SQL("INSERT INTO channel_blockheights "
						" VALUES(?, ?, ?)"));
		db_bind_u64(stmt, chan->dbid);
		db_bind_int(stmt, htlc_state_in_db(i));
		db_bind_int(stmt, *chan->blockheight_states->height[i]);
		db_exec_prepared_v2(take(stmt));
	}

	/* If we have a last_sent_commit, store it */
	last_sent_commit = tal_arr(tmpctx, u8, 0);
	for (size_t i = 0; i < tal_count(chan->last_sent_commit); i++)
		towire_changed_htlc(&last_sent_commit,
				    &chan->last_sent_commit[i]);
	/* Make it null in db if it's empty */
	if (tal_count(last_sent_commit) == 0)
		last_sent_commit = tal_free(last_sent_commit);

	stmt = db_prepare_v2(w->db, SQL("UPDATE channels SET"
					"  last_sent_commit=?"
					" WHERE id=?"));
	/* Update the inflights also */
	struct channel_inflight *inflight;
	list_for_each(&chan->inflights, inflight, list)
		if (!inflight->splice_locked_memonly)
			wallet_inflight_save(w, inflight);

	db_bind_talarr(stmt, last_sent_commit);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	channel_gossip_update(chan);
}

void wallet_state_change_add(struct wallet *w,
			     const u64 channel_id,
			     struct timeabs timestamp,
			     enum channel_state old_state,
			     enum channel_state new_state,
			     enum state_change cause,
			     const char *message)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO channel_state_changes ("
				 "  channel_id"
				 ", timestamp"
				 ", old_state"
				 ", new_state"
				 ", cause"
				 ", message"
				 ") VALUES (?, ?, ?, ?, ?, ?);"));

	db_bind_u64(stmt, channel_id);
	db_bind_timeabs(stmt, timestamp);
	db_bind_int(stmt, channel_state_in_db(old_state));
	db_bind_int(stmt, channel_state_in_db(new_state));
	db_bind_int(stmt, state_change_in_db(cause));
	db_bind_text(stmt, message);

	db_exec_prepared_v2(take(stmt));
}

static void wallet_peer_save(struct wallet *w, struct peer *peer)
{
	const char *addr =
	    fmt_wireaddr_internal(tmpctx, &peer->addr);
	struct db_stmt *stmt =
	    db_prepare_v2(w->db, SQL("SELECT id FROM peers WHERE node_id = ?"));

	db_bind_node_id(stmt, &peer->id);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		/* So we already knew this peer, just return its dbid */
		peer_set_dbid(peer, db_col_u64(stmt, "id"));
		tal_free(stmt);

		/* Since we're at it update the wireaddr, feature bits */
		stmt = db_prepare_v2(
		    w->db, SQL("UPDATE peers SET address = ?, feature_bits = ? WHERE id = ?"));
		db_bind_text(stmt, addr);
		db_bind_talarr(stmt, peer->their_features);
		db_bind_u64(stmt, peer->dbid);
		db_exec_prepared_v2(take(stmt));

	} else {
		/* Unknown peer, create it from scratch */
		tal_free(stmt);
		stmt = db_prepare_v2(w->db,
				     SQL("INSERT INTO peers (node_id, address, feature_bits) VALUES (?, ?, ?);")
			);
		db_bind_node_id(stmt, &peer->id);
		db_bind_text(stmt, addr);
		db_bind_talarr(stmt, peer->their_features);
		db_exec_prepared_v2(stmt);
		peer_set_dbid(peer, db_last_insert_id_v2(take(stmt)));
	}

	if (peer->last_known_addr) {
		u8 *wire = tal_arr(tmpctx, u8, 0);
		towire_wireaddr(&wire, peer->last_known_addr);
		stmt = db_prepare_v2(w->db,
				     SQL("UPDATE peers SET last_known_address = ? WHERE id = ?;"));
		db_bind_talarr(stmt, wire);
		db_bind_u64(stmt, peer->dbid);
		db_exec_prepared_v2(take(stmt));
	}
}

bool channel_exists_by_id(struct wallet *w, u64 dbid) {
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db, SQL("SELECT *"
					" FROM channels"
					" WHERE id = ?"));

	db_bind_u64(stmt, dbid);
	db_query_prepared(stmt);

	/* If we found a result it means channel exists at that place. */
	if (db_step(stmt)) {
		db_col_ignore(stmt, "*");
		tal_free(stmt);
		return true;
	}

	tal_free(stmt);
	return false;
}

void wallet_channel_insert(struct wallet *w, struct channel *chan)
{
	struct db_stmt *stmt;

	assert(chan->dbid != 0);
	assert(chan->unsaved_dbid == 0);

	if (chan->peer->dbid == 0)
		wallet_peer_save(w, chan->peer);

	/* Insert a stub, that we update, unifies INSERT and UPDATE paths */
	stmt = db_prepare_v2(
	    w->db, SQL("INSERT INTO channels ("
		       "  peer_id"
		       ", first_blocknum"
		       ", id"
		       ", revocation_basepoint_local"
		       ", payment_basepoint_local"
		       ", htlc_basepoint_local"
		       ", delayed_payment_basepoint_local"
		       ", funding_pubkey_local"
		       ", require_confirm_inputs_remote"
		       ", require_confirm_inputs_local"
		       ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));
	db_bind_u64(stmt, chan->peer->dbid);
	db_bind_int(stmt, chan->first_blocknum);
	db_bind_int(stmt, chan->dbid);

	db_bind_pubkey(stmt, &chan->local_basepoints.revocation);
	db_bind_pubkey(stmt, &chan->local_basepoints.payment);
	db_bind_pubkey(stmt, &chan->local_basepoints.htlc);
	db_bind_pubkey(stmt, &chan->local_basepoints.delayed_payment);
	db_bind_pubkey(stmt, &chan->local_funding_pubkey);
	db_bind_int(stmt, chan->req_confirmed_ins[REMOTE]);
	db_bind_int(stmt, chan->req_confirmed_ins[LOCAL]);

	db_exec_prepared_v2(take(stmt));

	wallet_channel_config_insert(w, &chan->our_config);
	wallet_channel_config_insert(w, &chan->channel_info.their_config);
	if (chan->scid && is_stub_scid(*chan->scid)) {
		wallet_stub_shachain_init(w, &chan->their_shachain);
	} else {
		wallet_shachain_init(w, &chan->their_shachain);
	}

	/* Now save path as normal */
	wallet_channel_save(w, chan);
}

void wallet_delete_old_htlcs(struct wallet *w)
{
	struct db_stmt *stmt;

	/* Delete htlcs for closed channels */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_htlcs"
					" WHERE id IN ("
					"  SELECT ch.id"
					"  FROM channel_htlcs AS ch"
					"  JOIN channels AS c ON c.id = ch.channel_id"
					"  WHERE c.state = ?);"));
	db_bind_int(stmt, channel_state_in_db(CLOSED));
	db_exec_prepared_v2(take(stmt));
}

void wallet_channel_close(struct wallet *w,
			  const struct channel *chan)
{
	/* We keep the entry in the channel_configs table, since that might
	 * help us debug some issues, and it is rather limited in size.  We
	 * also keep shachains: it's limited and we can use it for sending
	 * reestablish messages with enough information for nodes with lost
	 * dbs to recover. */
	struct db_stmt *stmt;
	u64 new_move_id;
	u64 htlcs;

	/* The channel_htlcs table is quite large, and deleting it can take a
	 * while.  So we do that on next restart by calling
	 * wallet_delete_old_htlcs.  But update delete count in case anyone
	 * is watching. */
	stmt = db_prepare_v2(w->db, SQL("SELECT COUNT(*) FROM channel_htlcs "
					"WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_query_prepared(stmt);
	db_step(stmt);

	htlcs = db_col_u64(stmt, "COUNT(*)");
	if (htlcs != 0)
		htlcs_index_deleted(w->ld, chan, htlcs);
	tal_free(stmt);

	/* Delete entries from `htlc_sigs` */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM htlc_sigs "
					"WHERE channelid=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Delete entries from `htlc_sigs` */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channeltxs "
					"WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Delete any entries from 'inflights' */
	stmt = db_prepare_v2(w->db,
			     SQL("DELETE FROM channel_funding_inflights "
				 " WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Delete transaction annotations */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM transaction_annotations "
					"WHERE channel=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Delete feerates */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_feerates "
					"WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Delete anchor information */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM local_anchors "
					"WHERE channel_id=?"));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Set the channel to closed */
	stmt = db_prepare_v2(w->db, SQL("UPDATE channels "
					"SET state=? "
					"WHERE channels.id=?"));
	db_bind_u64(stmt, channel_state_in_db(CLOSED));
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	/* Update all accouting records to use channel_id string, instead of
	 * referring to dbid.  This is robust if we delete in future, and saves
	 * a lookup in the load path. */
	new_move_id = move_accounts_id(w->db, fmt_channel_id(tmpctx, &chan->cid), true);
	stmt = db_prepare_v2(w->db, SQL("UPDATE chain_moves "
					"SET account_channel_id=?,"
					" account_nonchannel_id=? "
					"WHERE account_channel_id=?"));
	db_bind_null(stmt);
	db_bind_u64(stmt, new_move_id);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(w->db, SQL("UPDATE channel_moves "
					"SET account_channel_id=?,"
					" account_nonchannel_id=? "
					"WHERE account_channel_id=?"));
	db_bind_null(stmt);
	db_bind_u64(stmt, new_move_id);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(w->db, SQL("UPDATE chain_moves "
					"SET originating_channel_id=?,"
					" originating_nonchannel_id=? "
					"WHERE originating_channel_id=?"));
	db_bind_null(stmt);
	db_bind_u64(stmt, new_move_id);
	db_bind_u64(stmt, chan->dbid);
	db_exec_prepared_v2(take(stmt));
}

/* Completely unused channels get wiped entirely (we've already closed it above) */
void wallet_channel_delete(struct wallet *w, const struct channel *channel)
{
	struct db_stmt *stmt;

	/* Delete channel configuration for both sides */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channel_configs"
					" WHERE id=? OR id=?"));
	db_bind_u64(stmt, channel->channel_info.their_config.id);
	db_bind_u64(stmt, channel->our_config.id);
	db_exec_prepared_v2(stmt);

	assert(db_count_changes(stmt) == 2);
	tal_free(stmt);

	/* Delete shachains */
	stmt = db_prepare_v2(w->db, SQL("DELETE FROM shachains "
					"WHERE id IN ("
					"  SELECT shachain_remote_id "
					"  FROM channels "
					"  WHERE channels.id=?"
					")"));
	db_bind_u64(stmt, channel->dbid);
	db_exec_prepared_v2(stmt);

	assert(db_count_changes(stmt) == 1);
	tal_free(stmt);

	stmt = db_prepare_v2(w->db, SQL("DELETE FROM channels"
					" WHERE state = ?"
					" AND id=?"));
	db_bind_u64(stmt, channel_state_in_db(CLOSED));
	db_bind_u64(stmt, channel->dbid);
	db_exec_prepared_v2(stmt);

	assert(db_count_changes(stmt) == 1);
	tal_free(stmt);
}

void wallet_channel_inflight_cleanup_incomplete(struct wallet *w, u64 wallet_id)
{
	struct db_stmt *stmt;

	/* Delete any incomplete entries from 'inflights' */
	stmt = db_prepare_v2(w->db,
			     SQL("DELETE FROM channel_funding_inflights "
				 " WHERE channel_id=? AND last_tx IS NULL"));
	db_bind_u64(stmt, wallet_id);
	db_exec_prepared_v2(take(stmt));
}

void wallet_delete_peer_if_unused(struct wallet *w, u64 peer_dbid)
{
	struct db_stmt *stmt;

	/* Must not have any channels still using this peer */
	stmt = db_prepare_v2(w->db, SQL("SELECT * FROM channels WHERE peer_id = ?;"));
	db_bind_u64(stmt, peer_dbid);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		db_col_ignore(stmt, "*");
		tal_free(stmt);
		return;
	}
	tal_free(stmt);

	stmt = db_prepare_v2(w->db, SQL("DELETE FROM peers WHERE id=?"));
	db_bind_u64(stmt, peer_dbid);
	db_exec_prepared_v2(take(stmt));
}

void wallet_confirm_tx(struct wallet *w,
		       const struct bitcoin_txid *txid,
		       const u32 confirmation_height)
{
	struct db_stmt *stmt;
	assert(confirmation_height > 0);
	/* A reorg/restart demotion zeroed txindex along with blockheight,
	 * and txindex 0 on a confirmed row means coinbase (see
	 * our_output_row_to_utxo).  We only ever confirm channel-close txs
	 * here, which are never coinbase, so restore got_utxo()'s
	 * "confirmed, not coinbase" marker. */
	stmt = db_prepare_v2(w->db, SQL("UPDATE our_outputs "
					"SET blockheight = ?, txindex = 1 "
					"WHERE txid = ?"));
	db_bind_int(stmt, confirmation_height);
	db_bind_txid(stmt, txid);

	db_exec_prepared_v2(take(stmt));

	/* Mirror into legacy `outputs` for downgrade. */
	stmt = db_prepare_v2(w->db, SQL("UPDATE outputs "
					"SET confirmation_height = ? "
					"WHERE prev_out_tx = ?"));
	db_bind_int(stmt, confirmation_height);
	db_bind_sha256d(stmt, &txid->shad);

	db_exec_prepared_v2(take(stmt));
}

static const char *spk_owner_form(enum addrtype addrtype);

/* Legacy chaintopology counterpart to bwatch_got_utxo: a block scan found a
 * wallet-owned output.  Records it into our_outputs (the live source of
 * truth; wallet_add_our_output mirrors it into the legacy `outputs` table
 * for downgrade) and emits the deposit movement.  Removed once the
 * chaintopology path goes away. */
static void got_utxo(struct wallet *w,
		     u64 keyindex,
		     enum addrtype addrtype,
		     const struct wally_tx *wtx,
		     size_t outnum,
		     bool is_coinbase,
		     u32 blockheight,
		     struct bitcoin_outpoint *outpoint)
{
	const struct wally_tx_output *txout = &wtx->outputs[outnum];
	struct amount_asset asset = wally_tx_output_get_amount(txout);
	struct amount_sat amount = amount_asset_to_sat(&asset);
	struct bitcoin_outpoint op;

	wally_txid(wtx, &op.txid);
	op.n = outnum;

	log_debug(w->log, "Owning output %zu %s (%s) txid %s%s%s",
		  outnum, fmt_amount_sat(tmpctx, amount),
		  spk_owner_form(addrtype),
		  fmt_bitcoin_txid(tmpctx, &op.txid),
		  blockheight ? " CONFIRMED" : "",
		  is_coinbase ? " COINBASE" : "");

	/* We only record final ledger movements */
	if (blockheight)
		wallet_save_chain_mvt(w->ld,
			new_coin_wallet_deposit(tmpctx, &op, blockheight, amount,
						mk_mvt_tags(MVT_DEPOSIT)));

	/* Idempotent, so re-seeing an output (e.g. one we created ourselves)
	 * just promotes its blockheight.  txindex is only consulted for
	 * coinbase detection (confirmed && txindex == 0); we don't know the
	 * real position here, so 1 is a "confirmed, not coinbase" marker. */
	wallet_add_our_output(w, &op, blockheight, is_coinbase ? 0 : 1,
			      txout->script, txout->script_len,
			      amount, keyindex);

	outpointfilter_add(w->owned_outpoints, &op);
	wallet_annotate_txout(w, &op, TX_WALLET_DEPOSIT, 0);
	if (outpoint)
		*outpoint = op;
}

bool wallet_extract_owned_outputs(struct wallet *w,
				  const struct wally_tx *wtx,
				  bool is_coinbase,
				  const u32 *blockheight,
				  size_t **outputs)
{
	bool matched = false;

	for (size_t i = 0; i < wtx->num_outputs; i++) {
		const struct wally_tx_output *txout = &wtx->outputs[i];
		u32 keyindex;
		struct amount_asset asset = wally_tx_output_get_amount(txout);
		enum addrtype addrtype;

		if (!amount_asset_is_main(&asset))
			continue;

		if (!wallet_can_spend(w, txout->script, txout->script_len, &keyindex, &addrtype))
			continue;

		got_utxo(w, keyindex, addrtype, wtx, i, is_coinbase,
			 blockheight ? *blockheight : 0, NULL);
		matched = true;
		if (outputs)
			tal_arr_expand(outputs, i);
	}
	return matched;
}

void wallet_htlc_save_in(struct wallet *wallet,
			 const struct channel *chan, struct htlc_in *in)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(wallet->db,
			     SQL("INSERT INTO channel_htlcs ("
				 " id,"
				 " channel_id,"
				 " channel_htlc_id, "
				 " direction,"
				 " msatoshi,"
				 " cltv_expiry,"
				 " payment_hash, "
				 " payment_key,"
				 " hstate,"
				 " shared_secret,"
				 " routing_onion,"
				 " received_time,"
				 " min_commit_num, "
				 " fail_immediate) VALUES "
				 "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));

	in->dbid = htlcs_index_created(wallet->ld,
				       in->key.id,
				       chan,
				       &in->payment_hash,
				       REMOTE,
				       in->cltv_expiry,
				       in->msat,
				       in->hstate);
	db_bind_u64(stmt, in->dbid);
	db_bind_u64(stmt, chan->dbid);
	db_bind_u64(stmt, in->key.id);
	db_bind_int(stmt, DIRECTION_INCOMING);
	db_bind_amount_msat(stmt, in->msat);
	db_bind_int(stmt, in->cltv_expiry);
	db_bind_sha256(stmt, &in->payment_hash);

	if (in->preimage)
		db_bind_preimage(stmt, in->preimage);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, in->hstate);

	if (!in->shared_secret)
		db_bind_null(stmt);
	else
		db_bind_secret(stmt, in->shared_secret);

	db_bind_blob(stmt, in->onion_routing_packet,
		     sizeof(in->onion_routing_packet));

	db_bind_timeabs(stmt, in->received_time);
	db_bind_u64(stmt, min_unsigned(chan->next_index[LOCAL]-1,
					   chan->next_index[REMOTE]-1));

	db_bind_int(stmt, in->fail_immediate);

	db_exec_prepared_v2(take(stmt));
}

void wallet_htlc_save_out(struct wallet *wallet,
			  const struct channel *chan,
			  struct htlc_out *out)
{
	struct db_stmt *stmt;

	/* We absolutely need the incoming HTLC to be persisted before
	 * we can persist it's dependent */
	assert(out->in == NULL || out->in->dbid != 0);

	stmt = db_prepare_v2(
	    wallet->db,
	    SQL("INSERT INTO channel_htlcs ("
		" id,"
		" channel_id,"
		" channel_htlc_id,"
		" direction,"
		" origin_htlc,"
		" msatoshi,"
		" cltv_expiry,"
		" payment_hash,"
		" payment_key,"
		" hstate,"
		" routing_onion,"
		" malformed_onion,"
		" partid,"
		" groupid,"
		" fees_msat,"
		" min_commit_num"
		") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?);"));

	out->dbid = htlcs_index_created(wallet->ld,
					out->key.id,
					chan,
					&out->payment_hash,
					LOCAL,
					out->cltv_expiry,
					out->msat,
					out->hstate);
	db_bind_u64(stmt, out->dbid);
	db_bind_u64(stmt, chan->dbid);
	db_bind_u64(stmt, out->key.id);
	db_bind_int(stmt, DIRECTION_OUTGOING);
	if (out->in)
		db_bind_u64(stmt, out->in->dbid);
	else
		db_bind_null(stmt);
	db_bind_amount_msat(stmt, out->msat);
	db_bind_int(stmt, out->cltv_expiry);
	db_bind_sha256(stmt, &out->payment_hash);

	if (out->preimage)
		db_bind_preimage(stmt, out->preimage);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, out->hstate);

	db_bind_blob(stmt, out->onion_routing_packet,
		     sizeof(out->onion_routing_packet));

	/* groupid and partid are only relevant when we are the origin */
	if (!out->am_origin) {
		db_bind_null(stmt);
		db_bind_null(stmt);
	} else {
		db_bind_u64(stmt, out->partid);
		db_bind_u64(stmt, out->groupid);
	}

	db_bind_amount_msat(stmt, out->fees);
	db_bind_u64(stmt, min_u64(chan->next_index[LOCAL]-1,
					     chan->next_index[REMOTE]-1));

	db_exec_prepared_v2(take(stmt));
}

/* input htlcs use failcode & failonion & we_filled, output htlcs use failmsg & failonion */
void wallet_htlc_update(struct wallet *wallet, const u64 htlc_dbid,
			const enum htlc_state new_state,
			const struct preimage *payment_key,
			u64 max_commit_num,
			enum onion_wire badonion,
			const struct onionreply *failonion,
			const u8 *failmsg,
			const bool *we_filled,
			u64 htlc_id,
			const struct channel *channel,
			enum side owner,
			const struct sha256 *payment_hash,
			u32 expiry,
			struct amount_msat amount)
{
	struct db_stmt *stmt;
	bool terminal = (new_state == RCVD_REMOVE_ACK_REVOCATION
			 || new_state == SENT_REMOVE_ACK_REVOCATION);

	/* We should only use this for badonion codes */
	assert(!badonion || (badonion & BADONION));

	/* The database ID must be set by a previous call to
	 * `wallet_htlc_save_*` */
	assert(htlc_dbid);
	stmt = db_prepare_v2(
	    wallet->db, SQL("UPDATE channel_htlcs SET hstate=?, payment_key=?, "
			    "malformed_onion=?, failuremsg=?, localfailmsg=?, "
			    "we_filled=?, max_commit_num=?, updated_index=? "
			    " WHERE id=?"));

	db_bind_int(stmt, htlc_state_in_db(new_state));

	if (payment_key)
		db_bind_preimage(stmt, payment_key);
	else
		db_bind_null(stmt);

	db_bind_int(stmt, badonion);

	if (failonion)
		db_bind_onionreply(stmt, failonion);
	else
		db_bind_null(stmt);

	db_bind_talarr(stmt, failmsg);

	if (we_filled)
		db_bind_int(stmt, *we_filled);
	else
		db_bind_null(stmt);

	/* Set max_commit_num iff we're in final state. */
	if (terminal)
		db_bind_u64(stmt, max_commit_num);
	else
		db_bind_null(stmt);
	db_bind_u64(stmt, htlcs_index_update_status(wallet->ld,
						    htlc_id,
						    channel,
						    payment_hash,
						    owner,
						    expiry,
						    amount,
						    new_state));
	db_bind_u64(stmt, htlc_dbid);

	db_exec_prepared_v2(stmt);
	assert(db_count_changes(stmt) == 1);
	tal_free(stmt);

	if (terminal) {
		/* If it's terminal, remove the data we needed for re-xmission. */
		stmt = db_prepare_v2(
			wallet->db,
			SQL("UPDATE channel_htlcs SET payment_key=NULL, routing_onion=NULL, failuremsg=NULL, shared_secret=NULL, localfailmsg=NULL "
			    " WHERE id=?"));
		db_bind_u64(stmt, htlc_dbid);
		db_exec_prepared_v2(take(stmt));
	}
}

struct amount_msat wallet_htlc_forward_fees(struct wallet *wallet, u64 hin_dbid)
{
	struct db_stmt *stmt;
	struct amount_msat fees = AMOUNT_MSAT(0);

	/* origin_htlc has no index, but an outgoing HTLC always has a higher
	 * id than the incoming one, so we don't read the whole table. */
	stmt = db_prepare_v2(wallet->db, SQL("SELECT fees_msat"
					     " FROM channel_htlcs"
					     " WHERE id > ?"
					     " AND origin_htlc = ?"));
	db_bind_u64(stmt, hin_dbid);
	db_bind_u64(stmt, hin_dbid);
	db_query_prepared(stmt);
	if (db_step(stmt))
		fees = db_col_amount_msat(stmt, "fees_msat");
	tal_free(stmt);

	return fees;
}

static bool wallet_stmt2htlc_in(struct channel *channel,
				struct db_stmt *stmt, struct htlc_in *in)
{
	bool ok = true;
	in->dbid = db_col_u64(stmt, "id");
	in->key.id = db_col_u64(stmt, "channel_htlc_id");
	in->key.channel = channel;
	in->msat = db_col_amount_msat(stmt, "msatoshi");
	in->cltv_expiry = db_col_int(stmt, "cltv_expiry");
	in->hstate = db_col_int(stmt, "hstate");
	in->status = NULL;
	/* FIXME: save path_key in db !*/
	in->path_key = NULL;
	in->payload = NULL;
	/* FIXME: save extra_tlvs in db! But: check the implications that a
	 * spammy peer - giving us big extra tlvs - would have on our database.
	 * Right now, not saving the extra tlvs in the db seems OK as it is
	 * only relevant in the case that I forward but restart in the middle
	 * of a payment.
	 */
	in->extra_tlvs = NULL;

	db_col_sha256(stmt, "payment_hash", &in->payment_hash);

	in->preimage = db_col_optional(in, stmt, "payment_key", preimage);

	assert(db_col_bytes(stmt, "routing_onion")
	       == sizeof(in->onion_routing_packet));
	memcpy(&in->onion_routing_packet, db_col_blob(stmt, "routing_onion"),
	       sizeof(in->onion_routing_packet));

	if (db_col_is_null(stmt, "failuremsg"))
		in->failonion = NULL;
	else
		in->failonion = db_col_onionreply(in, stmt, "failuremsg");
	in->badonion = db_col_int(stmt, "malformed_onion");
	in->shared_secret = db_col_optional(in, stmt, "shared_secret", secret);
#ifdef COMPAT_V062
	if (in->shared_secret
	    && memeqzero(in->shared_secret, sizeof(*in->shared_secret)))
		in->shared_secret = tal_free(in->shared_secret);
#endif

#ifdef COMPAT_V072
	if (db_col_is_null(stmt, "received_time")) {
		in->received_time.ts.tv_sec = 0;
		in->received_time.ts.tv_nsec = 0;
	} else
#endif /* COMPAT_V072 */
	in->received_time = db_col_timeabs(stmt, "received_time");

#ifdef COMPAT_V080
	/* This field is now reserved for badonion codes: the rest should
	 * use the failonion field. */
	if (in->badonion && !(in->badonion & BADONION)) {
		log_broken(channel->log,
			   "Replacing incoming HTLC %"PRIu64" error "
			   "%s with WIRE_TEMPORARY_NODE_FAILURE",
			   in->key.id, onion_wire_name(in->badonion));
		in->badonion = 0;
		in->failonion = create_onionreply(in,
						  in->shared_secret,
						  towire_temporary_node_failure(tmpctx));
	}
#endif

	if (!db_col_is_null(stmt, "we_filled")) {
		in->we_filled = tal(in, bool);
		*in->we_filled = db_col_int(stmt, "we_filled");
	} else
		in->we_filled = NULL;

	in->fail_immediate = db_col_int(stmt, "fail_immediate");

	return ok;
}

/* Removes matching htlc from unconnected_htlcs_in */
static bool wallet_stmt2htlc_out(struct wallet *wallet,
				 struct channel *channel,
				 struct db_stmt *stmt, struct htlc_out *out,
				 struct htlc_in_map *unconnected_htlcs_in)
{
	bool ok = true;
	out->dbid = db_col_u64(stmt, "id");
	out->key.id = db_col_u64(stmt, "channel_htlc_id");
	out->key.channel = channel;
	out->msat = db_col_amount_msat(stmt, "msatoshi");
	out->cltv_expiry = db_col_int(stmt, "cltv_expiry");
	out->hstate = db_col_int(stmt, "hstate");
	db_col_sha256(stmt, "payment_hash", &out->payment_hash);
	/* FIXME: save path_key in db !*/
	out->path_key = NULL;
	/* FIXME: save extra_tlvs in db! But: check the implications that a
	 * spammy peer - giving us big extra tlvs - would have on our database.
	 * Right now, not saving the extra tlvs in the db seems OK as it is
	 * only relevant in the case that I forward but restart in the middle
	 * of a payment.
	 */
	out->extra_tlvs = NULL;

	out->preimage = db_col_optional(out, stmt, "payment_key", preimage);

	assert(db_col_bytes(stmt, "routing_onion")
	       == sizeof(out->onion_routing_packet));
	memcpy(&out->onion_routing_packet, db_col_blob(stmt, "routing_onion"),
	       sizeof(out->onion_routing_packet));

	if (db_col_is_null(stmt, "failuremsg"))
		out->failonion = NULL;
	else
		out->failonion = db_col_onionreply(out, stmt, "failuremsg");

	if (db_col_is_null(stmt, "localfailmsg"))
		out->failmsg = NULL;
	else
		out->failmsg = db_col_arr(out, stmt, "localfailmsg", u8);

	out->in = NULL;
	out->fees = db_col_amount_msat(stmt, "fees_msat");

	if (!db_col_is_null(stmt, "origin_htlc")) {
		u64 in_id = db_col_u64(stmt, "origin_htlc");
		struct htlc_in *hin;

		/* If it failed / succeeded already, we could have
		 * closed incoming htlc */
		hin = remove_htlc_in_by_dbid(unconnected_htlcs_in, in_id);
		if (hin)
			htlc_out_connect_htlc_in(out, hin);
		out->am_origin = false;
		db_col_ignore(stmt, "partid");
		db_col_ignore(stmt, "groupid");
	} else {
		out->partid = db_col_u64(stmt, "partid");
		out->groupid = db_col_u64(stmt, "groupid");
		out->am_origin = true;
	}

	return ok;
}

static void fixup_hin(struct wallet *wallet, struct htlc_in *hin)
{
	/* We didn't used to save failcore, failonion... */
#ifdef COMPAT_V061
	/* We care about HTLCs being removed only, not those being added. */
	if (hin->hstate < SENT_REMOVE_HTLC)
		return;

	/* Successful ones are fine. */
	if (hin->preimage)
		return;

	/* Failed ones (only happens after db fixed!) OK. */
	if (hin->badonion || hin->failonion)
		return;

	hin->failonion = create_onionreply(hin,
					   hin->shared_secret,
					   towire_temporary_node_failure(tmpctx));

	log_broken(wallet->log, "HTLC #%"PRIu64" (%s) "
		   " for amount %s"
		   " from %s"
		   " is missing a resolution:"
		   " subsituting temporary node failure",
		   hin->key.id, htlc_state_name(hin->hstate),
		   fmt_amount_msat(tmpctx, hin->msat),
		   fmt_node_id(tmpctx,
				  &hin->key.channel->peer->id));
#endif
}

bool wallet_htlcs_load_in_for_channel(struct wallet *wallet,
				      struct channel *chan,
				      struct htlc_in_map *htlcs_in)
{
	struct db_stmt *stmt;
	bool ok = true;
	int incount = 0;

	log_debug(chan->log,
		  "Loading in HTLCs for channel %"PRIu64" (state=%s)",
		  chan->dbid, channel_state_name(chan));

	/* Resolved HTLCs aren't loaded, but they're still in the db, so
	 * that's where we find the next id they may offer. */
	stmt = db_prepare_v2(wallet->db, SQL("SELECT channel_htlc_id"
					     " FROM channel_htlcs"
					     " WHERE channel_id = ?"
					     " AND direction = ?"
					     " ORDER BY channel_htlc_id DESC"
					     " LIMIT 1"));
	db_bind_u64(stmt, chan->dbid);
	db_bind_int(stmt, DIRECTION_INCOMING);
	db_query_prepared(stmt);
	if (db_step(stmt))
		chan->next_their_htlc_id = db_col_u64(stmt, "channel_htlc_id") + 1;
	else
		chan->next_their_htlc_id = 0;
	tal_free(stmt);

	stmt = db_prepare_v2(wallet->db, SQL("SELECT"
					     "  id"
					     ", channel_htlc_id"
					     ", msatoshi"
					     ", cltv_expiry"
					     ", hstate"
					     ", payment_hash"
					     ", payment_key"
					     ", routing_onion"
					     ", failuremsg"
					     ", malformed_onion"
					     ", shared_secret"
					     ", received_time"
					     ", we_filled"
					     ", fail_immediate"
					     " FROM channel_htlcs"
					     " WHERE direction= ?"
					     " AND channel_id= ?"
					     " AND hstate NOT IN (?, ?)"));
	db_bind_int(stmt, DIRECTION_INCOMING);
	db_bind_u64(stmt, chan->dbid);
	/* We need to generate `hstate NOT IN (9, 19)` in order to match
	 * the `WHERE` clause of the database index; incoming HTLCs will
	 * never actually get the state `RCVD_REMOVE_ACK_REVOCATION`.
	 * See https://sqlite.org/partialindex.html#queries_using_partial_indexes
	 */
	db_bind_int(stmt, RCVD_REMOVE_ACK_REVOCATION); /* Not gonna happen.  */
	db_bind_int(stmt, SENT_REMOVE_ACK_REVOCATION);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct htlc_in *in = tal(chan, struct htlc_in);
		ok &= wallet_stmt2htlc_in(chan, stmt, in);
		connect_htlc_in(htlcs_in, in);
		fixup_hin(wallet, in);
		ok &= htlc_in_check(in, NULL) != NULL;
		incount++;
	}
	tal_free(stmt);

	log_debug(wallet->log, "Restored %d incoming HTLCS", incount);
	return ok;
}

bool wallet_htlcs_load_out_for_channel(struct wallet *wallet,
				       struct channel *chan,
				       struct htlc_out_map *htlcs_out,
				       struct htlc_in_map *unconnected_htlcs_in)
{
	struct db_stmt *stmt;
	bool ok = true;
	int outcount = 0;

	stmt = db_prepare_v2(wallet->db, SQL("SELECT"
					     "  id"
					     ", channel_htlc_id"
					     ", msatoshi"
					     ", cltv_expiry"
					     ", hstate"
					     ", payment_hash"
					     ", payment_key"
					     ", routing_onion"
					     ", failuremsg"
					     ", origin_htlc"
					     ", partid"
					     ", localfailmsg"
					     ", groupid"
					     ", fees_msat"
					     " FROM channel_htlcs"
					     " WHERE direction = ?"
					     " AND channel_id = ?"
					     " AND hstate NOT IN (?, ?)"));
	db_bind_int(stmt, DIRECTION_OUTGOING);
	db_bind_u64(stmt, chan->dbid);
	/* We need to generate `hstate NOT IN (9, 19)` in order to match
	 * the `WHERE` clause of the database index; outgoing HTLCs will
	 * never actually get the state `SENT_REMOVE_ACK_REVOCATION`.
	 * See https://sqlite.org/partialindex.html#queries_using_partial_indexes
	 */
	db_bind_int(stmt, RCVD_REMOVE_ACK_REVOCATION);
	db_bind_int(stmt, SENT_REMOVE_ACK_REVOCATION); /* Not gonna happen.  */
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct htlc_out *out = tal(chan, struct htlc_out);
		ok &= wallet_stmt2htlc_out(wallet, chan, stmt, out,
					   unconnected_htlcs_in);
		connect_htlc_out(htlcs_out, out);
		/* Cannot htlc_out_check because we haven't wired the
		 * dependencies in yet */
		outcount++;
	}
	tal_free(stmt);

	log_debug(wallet->log, "Restored %d outgoing HTLCS", outcount);

	return ok;
}

struct htlc_stub *wallet_htlc_stubs(const tal_t *ctx, struct wallet *wallet,
				    struct channel *chan, u64 commit_num)
{
	struct htlc_stub *stubs;
	struct sha256 payment_hash;
	struct db_stmt *stmt;

	stmt = db_prepare_v2(wallet->db,
			     SQL("SELECT channel_id, direction, cltv_expiry, "
				 "channel_htlc_id, payment_hash, msatoshi "
				 "FROM channel_htlcs WHERE channel_id = ? AND min_commit_num <= ? AND ((max_commit_num IS NULL) OR max_commit_num >= ?);"));

	db_bind_u64(stmt, chan->dbid);
	db_bind_u64(stmt, commit_num);
	db_bind_u64(stmt, commit_num);
	db_query_prepared(stmt);

	stubs = tal_arr(ctx, struct htlc_stub, 0);

	while (db_step(stmt)) {
		struct htlc_stub stub;

		assert(db_col_u64(stmt, "channel_id") == chan->dbid);

		/* FIXME: merge these two enums */
		stub.owner = db_col_int(stmt, "direction")==DIRECTION_INCOMING?REMOTE:LOCAL;
		stub.cltv_expiry = db_col_int(stmt, "cltv_expiry");
		stub.id = db_col_u64(stmt, "channel_htlc_id");
		stub.amount = db_col_amount_msat(stmt, "msatoshi");

		db_col_sha256(stmt, "payment_hash", &payment_hash);
		ripemd160(&stub.ripemd, payment_hash.u.u8, sizeof(payment_hash.u));
		tal_arr_expand(&stubs, stub);
	}
	tal_free(stmt);
	return stubs;
}

/* FIXME: reorder! */
static
struct wallet_payment *wallet_payment_new(const tal_t *ctx,
					  u64 dbid,
					  u64 updated_index,
					  u32 timestamp,
					  const u32 *completed_at,
					  const struct sha256 *payment_hash,
					  u64 partid,
					  u64 groupid,
					  enum payment_status status,
					  /* The destination may not be known if we used `sendonion` */
					  const struct node_id *destination,
					  struct amount_msat msatoshi,
					  struct amount_msat msatoshi_sent,
					  struct amount_msat total_msat,
					  /* If and only if PAYMENT_COMPLETE */
					  const struct preimage *payment_preimage,
					  const struct secret *path_secrets,
					  const struct node_id *route_nodes,
					  const struct short_channel_id *route_channels,
					  const char *invstring,
					  const char *label,
					  const char *description,
					  const u8 *failonion,
					  const struct sha256 *local_invreq_id);

struct wallet_payment *wallet_add_payment(const tal_t *ctx,
					  struct wallet *wallet,
					  u32 timestamp,
					  const u32 *completed_at,
					  const struct sha256 *payment_hash,
					  u64 partid,
					  u64 groupid,
					  enum payment_status status,
					  /* The destination may not be known if we used `sendonion` */
					  const struct node_id *destination TAKES,
					  struct amount_msat msatoshi,
					  struct amount_msat msatoshi_sent,
					  struct amount_msat total_msat,
					  /* If and only if PAYMENT_COMPLETE */
					  const struct preimage *payment_preimage TAKES,
					  const struct secret *path_secrets TAKES,
					  const struct node_id *route_nodes TAKES,
					  const struct short_channel_id *route_channels TAKES,
					  const char *invstring TAKES,
					  const char *label TAKES,
					  const char *description TAKES,
					  const u8 *failonion TAKES,
					  const struct sha256 *local_invreq_id)
{
	struct db_stmt *stmt;
	struct wallet_payment *payment;
	u64 id;

	id = sendpay_index_created(wallet->ld,
				   payment_hash,
				   partid, groupid, status);

	payment = wallet_payment_new(ctx, id, 0,
				     timestamp,
				     completed_at,
				     payment_hash,
				     partid,
				     groupid,
				     status,
				     destination,
				     msatoshi,
				     msatoshi_sent,
				     total_msat,
				     payment_preimage,
				     path_secrets,
				     route_nodes,
				     route_channels,
				     invstring,
				     label,
				     description,
				     failonion,
				     local_invreq_id);
	stmt = db_prepare_v2(
		wallet->db,
		SQL("INSERT INTO payments ("
		    "  id,"
		    "  status,"
		    "  payment_hash,"
		    "  destination,"
		    "  msatoshi,"
		    "  timestamp,"
		    "  path_secrets,"
		    "  route_nodes,"
		    "  route_channels,"
		    "  msatoshi_sent,"
		    "  description,"
		    "  bolt11,"
		    "  total_msat,"
		    "  partid,"
		    "  local_invreq_id,"
		    "  groupid,"
		    "  paydescription"
		    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));

	assert(payment->id > 0);

	db_bind_u64(stmt, payment->id);
	db_bind_int(stmt, payment->status);
	db_bind_sha256(stmt, &payment->payment_hash);

	if (payment->destination != NULL)
		db_bind_node_id(stmt, payment->destination);
	else
		db_bind_null(stmt);

	db_bind_amount_msat(stmt, payment->msatoshi);
	db_bind_int(stmt, payment->timestamp);

	if (payment->path_secrets != NULL)
		db_bind_secret_arr(stmt, payment->path_secrets);
	else
		db_bind_null(stmt);

	assert((payment->route_channels == NULL) == (payment->route_nodes == NULL));
	if (payment->route_nodes) {
		db_bind_node_id_arr(stmt, payment->route_nodes);
		db_bind_short_channel_id_arr(stmt, payment->route_channels);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}

	db_bind_amount_msat(stmt, payment->msatoshi_sent);

	if (payment->label != NULL)
		db_bind_text(stmt, payment->label);
	else
		db_bind_null(stmt);

	if (payment->invstring != NULL)
		db_bind_text(stmt, payment->invstring);
	else
		db_bind_null(stmt);

	db_bind_amount_msat(stmt, payment->total_msat);
	db_bind_u64(stmt, payment->partid);

	if (payment->local_invreq_id != NULL)
		db_bind_sha256(stmt, payment->local_invreq_id);
	else
		db_bind_null(stmt);

	db_bind_u64(stmt, payment->groupid);

	if (payment->description != NULL)
		db_bind_text(stmt, payment->description);
	else
		db_bind_null(stmt);

	db_exec_prepared_v2(stmt);
	tal_free(stmt);

	return payment;
}

u64 wallet_payment_get_groupid(struct wallet *wallet,
			       const struct sha256 *payment_hash)
{
	struct db_stmt *stmt;
	u64 groupid = 0;
	stmt = db_prepare_v2(
		wallet->db, SQL("SELECT MAX(groupid) FROM payments WHERE payment_hash = ?"));

	db_bind_sha256(stmt, payment_hash);
	db_query_prepared(stmt);
	if (db_step(stmt) && !db_col_is_null(stmt, "MAX(groupid)")) {
		groupid = db_col_u64(stmt, "MAX(groupid)");
	}
	tal_free(stmt);
	return groupid;
}

void wallet_payment_delete(struct wallet *wallet,
			   const struct sha256 *payment_hash,
			   const u64 *groupid, const u64 *partid,
			   const enum payment_status *status)
{
	struct db_stmt *stmt;

	assert(status);
	if (groupid) {
		assert(partid);
		stmt = db_prepare_v2(wallet->db,
				     SQL("DELETE FROM payments"
					 " WHERE payment_hash = ?"
					 "   AND groupid = ?"
					 "   AND partid = ?"
					 "   AND status = ?"));
		db_bind_sha256(stmt, payment_hash);
		db_bind_u64(stmt, *groupid);
		db_bind_u64(stmt, *partid);
		db_bind_u64(stmt, *status);
		sendpay_index_deleted(wallet->ld, payment_hash, *partid, *groupid,
				      *status);
	} else {
		assert(!partid);
		stmt = db_prepare_v2(wallet->db,
				     SQL("DELETE FROM payments"
					 " WHERE payment_hash = ?"
					 "     AND status = ?"));
		db_bind_sha256(stmt, payment_hash);
		db_bind_u64(stmt, *status);
		/* FIXME: Increment deleted appropriately! */
	}
	db_exec_prepared_v2(take(stmt));
}

static
struct wallet_payment *wallet_payment_new(const tal_t *ctx,
					  u64 dbid,
					  u64 updated_index,
					  u32 timestamp,
					  const u32 *completed_at,
					  const struct sha256 *payment_hash,
					  u64 partid,
					  u64 groupid,
					  enum payment_status status,
					  /* The destination may not be known if we used `sendonion` */
					  const struct node_id *destination,
					  struct amount_msat msatoshi,
					  struct amount_msat msatoshi_sent,
					  struct amount_msat total_msat,
					  /* If and only if PAYMENT_COMPLETE */
					  const struct preimage *payment_preimage,
					  const struct secret *path_secrets,
					  const struct node_id *route_nodes,
					  const struct short_channel_id *route_channels,
					  const char *invstring,
					  const char *label,
					  const char *description,
					  const u8 *failonion,
					  const struct sha256 *local_invreq_id)
{
	struct wallet_payment *payment = tal(ctx, struct wallet_payment);

	payment->id = dbid;
	payment->updated_index = updated_index;
	payment->status = status;
	payment->timestamp = timestamp;
	payment->payment_hash = *payment_hash;
	payment->partid = partid;
	payment->groupid = groupid;
	payment->status = status;
	payment->msatoshi = msatoshi;
	payment->msatoshi_sent = msatoshi_sent;
	payment->total_msat = total_msat;

	/* Optional fields */
	payment->completed_at = tal_dup_or_null(payment, u32, completed_at);
	payment->destination = tal_dup_or_null(payment, struct node_id, destination);
	payment->payment_preimage = tal_dup_or_null(payment, struct preimage, payment_preimage);
	payment->path_secrets = tal_dup_talarr(payment, struct secret, path_secrets);
	payment->route_nodes = tal_dup_talarr(payment, struct node_id, route_nodes);
	payment->route_channels = tal_dup_talarr(payment, struct short_channel_id, route_channels);
	payment->invstring = tal_strdup_or_null(payment, invstring);
	payment->label = tal_strdup_or_null(payment, label);
	payment->description = tal_strdup_or_null(payment, description);
	payment->failonion = tal_dup_talarr(payment, u8, failonion);
	payment->local_invreq_id = tal_dup_or_null(payment, struct sha256, local_invreq_id);

	return payment;
}

struct wallet_payment *payment_get_details(const tal_t *ctx,
					   struct db_stmt *stmt)
{
	struct wallet_payment *payment;
	u32 *completed_at;
	struct sha256 payment_hash;

	db_col_sha256(stmt, "payment_hash", &payment_hash);

	if (!db_col_is_null(stmt, "completed_at")) {
		completed_at = tal(tmpctx, u32);
		*completed_at = db_col_int(stmt, "completed_at");
	} else
		completed_at = NULL;

	payment = wallet_payment_new(ctx,
				     db_col_u64(stmt, "id"),
				     db_col_u64(stmt, "updated_index"),
				     db_col_int(stmt, "timestamp"),
				     completed_at,
				     &payment_hash,
				     db_col_is_null(stmt, "partid") ? 0 : db_col_u64(stmt, "partid"),
				     db_col_u64(stmt, "groupid"),
				     payment_status_in_db(db_col_int(stmt, "status")),
				     take(db_col_optional(NULL, stmt, "destination", node_id)),
				     db_col_amount_msat(stmt, "msatoshi"),
				     db_col_amount_msat(stmt, "msatoshi_sent"),
				     db_col_is_null(stmt, "total_msat") ? AMOUNT_MSAT(0) : db_col_amount_msat(stmt, "total_msat"),
				     take(db_col_optional(NULL, stmt, "payment_preimage", preimage)),
				     take(db_col_secret_arr(NULL, stmt, "path_secrets")),
				     take(db_col_node_id_arr(NULL, stmt, "route_nodes")),
				     take(db_col_short_channel_id_arr(NULL, stmt, "route_channels")),
				     take(db_col_strdup_optional(NULL, stmt, "bolt11")),
				     take(db_col_strdup_optional(NULL, stmt, "description")),
				     take(db_col_strdup_optional(NULL, stmt, "paydescription")),
				     take(db_col_arr(NULL, stmt, "failonionreply", u8)),
				     take(db_col_optional(NULL, stmt, "local_invreq_id", sha256)));

	/* Either none, or both are set */
	assert(db_col_is_null(stmt, "route_nodes")
	       == db_col_is_null(stmt, "route_channels"));
	return payment;
}

struct wallet_payment *
wallet_payment_by_hash(const tal_t *ctx, struct wallet *wallet,
		       const struct sha256 *payment_hash,
		       u64 partid, u64 groupid)
{
	struct db_stmt *stmt;
	struct wallet_payment *payment;

	stmt = db_prepare_v2(wallet->db, SQL("SELECT"
					     "  id"
					     ", updated_index"
					     ", status"
					     ", destination"
					     ", msatoshi"
					     ", payment_hash"
					     ", timestamp"
					     ", payment_preimage"
					     ", path_secrets"
					     ", route_nodes"
					     ", route_channels"
					     ", msatoshi_sent"
					     ", description"
					     ", bolt11"
					     ", paydescription"
					     ", failonionreply"
					     ", total_msat"
					     ", partid"
					     ", local_invreq_id"
					     ", groupid"
					     ", completed_at"
					     " FROM payments"
					     " WHERE payment_hash = ?"
					     " AND partid = ? AND groupid=?"));

	db_bind_sha256(stmt, payment_hash);
	db_bind_u64(stmt, partid);
	db_bind_u64(stmt, groupid);
	db_query_prepared(stmt);
	if (db_step(stmt)) {
		payment = payment_get_details(ctx, stmt);
	} else {
		payment = NULL;
	}
	tal_free(stmt);
	return payment;
}

void wallet_payment_set_status(struct wallet *wallet,
			       const struct sha256 *payment_hash,
			       u64 partid, u64 groupid,
			       const enum payment_status newstatus,
			       const struct preimage *preimage)
{
	struct db_stmt *stmt;
	u32 completed_at = 0;

	if (newstatus != PAYMENT_PENDING)
		completed_at = clock_time().ts.tv_sec;

	stmt = db_prepare_v2(wallet->db,
			     SQL("UPDATE payments SET status=?, completed_at=?, updated_index=? "
				 "WHERE payment_hash=? AND partid=? AND groupid=?"));

	db_bind_int(stmt, payment_status_in_db(newstatus));
	if (completed_at != 0) {
		db_bind_u64(stmt, completed_at);
	} else {
		db_bind_null(stmt);
	}
	db_bind_u64(stmt, sendpay_index_update_status(wallet->ld, payment_hash,
						      partid, groupid, newstatus));
	db_bind_sha256(stmt, payment_hash);
	db_bind_u64(stmt, partid);
	db_bind_u64(stmt, groupid);
	db_exec_prepared_v2(take(stmt));

	if (preimage) {
		stmt = db_prepare_v2(wallet->db,
				     SQL("UPDATE payments SET payment_preimage=? "
					 "WHERE payment_hash=? AND partid=? AND groupid=?"));

		db_bind_preimage(stmt, preimage);
		db_bind_sha256(stmt, payment_hash);
		db_bind_u64(stmt, partid);
		db_bind_u64(stmt, groupid);
		db_exec_prepared_v2(take(stmt));
	}
	if (newstatus != PAYMENT_PENDING) {
		stmt =
		    db_prepare_v2(wallet->db, SQL("UPDATE payments"
						  "   SET path_secrets = NULL"
						  "     , route_nodes = NULL"
						  "     , route_channels = NULL"
						  " WHERE payment_hash = ?"
						  " AND partid = ? AND groupid=?;"));
		db_bind_sha256(stmt, payment_hash);
		db_bind_u64(stmt, partid);
		db_bind_u64(stmt, groupid);
		db_exec_prepared_v2(take(stmt));
	}
}

void wallet_payment_get_failinfo(const tal_t *ctx,
				 struct wallet *wallet,
				 const struct sha256 *payment_hash,
				 u64 partid,
				 u64 groupid,
				 /* outputs */
				 struct onionreply **failonionreply,
				 bool *faildestperm,
				 int *failindex,
				 enum onion_wire *failcode,
				 struct node_id **failnode,
				 struct short_channel_id **failchannel,
				 u8 **failupdate,
				 char **faildetail,
				 int *faildirection,
				 u8 **failmsg)
{
	struct db_stmt *stmt;
	bool resb;

	stmt = db_prepare_v2(wallet->db,
			     SQL("SELECT failonionreply, faildestperm"
				 ", failindex, failcode"
				 ", failnode, failscid"
				 ", failupdate, faildetail, faildirection"
				 ", failmsg"
				 "  FROM payments"
				 " WHERE payment_hash=? AND partid=? AND groupid=?;"));
	db_bind_sha256(stmt, payment_hash);
	db_bind_u64(stmt, partid);
	db_bind_u64(stmt, groupid);
	db_query_prepared(stmt);
	resb = db_step(stmt);
	assert(resb);

	if (db_col_is_null(stmt, "failonionreply"))
		*failonionreply = NULL;
	else {
		*failonionreply = db_col_onionreply(ctx, stmt, "failonionreply");
	}
	*faildestperm = db_col_int(stmt, "faildestperm") != 0;
	*failindex = db_col_int(stmt, "failindex");
	*failcode = (enum onion_wire) db_col_int(stmt, "failcode");
	*failnode = db_col_optional(ctx, stmt, "failnode", node_id);
	*failchannel = db_col_optional_scid(ctx, stmt, "failscid");
	if (*failchannel) {
		/* For pre-0.6.2 dbs, direction will be 0 */
		*faildirection = db_col_int(stmt, "faildirection");
	} else {
		db_col_ignore(stmt, "faildirection");
	}
	if (db_col_is_null(stmt, "failupdate"))
		*failupdate = NULL;
	else {
		*failupdate = db_col_arr(ctx, stmt, "failupdate", u8);
	}
	if (!db_col_is_null(stmt, "faildetail"))
		*faildetail = db_col_strdup(ctx, stmt, "faildetail");
	else
		*faildetail = NULL;
	if (db_col_is_null(stmt, "failmsg"))
		*failmsg = NULL;
	else
		*failmsg = db_col_arr(ctx, stmt, "failmsg", u8);

	tal_free(stmt);
}

void wallet_payment_set_failinfo(struct wallet *wallet,
				 const struct sha256 *payment_hash,
				 u64 partid,
				 u64 groupid,
				 const struct onionreply *failonionreply,
				 bool faildestperm,
				 int failindex,
				 enum onion_wire failcode,
				 const struct node_id *failnode,
				 const struct short_channel_id *failchannel,
				 const u8 *failupdate /*tal_arr*/,
				 const char *faildetail,
				 int faildirection,
				 const u8 *failmsg /*tal_arr*/)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(wallet->db, SQL("UPDATE payments"
					     "   SET failonionreply=?"
					     "     , faildestperm=?"
					     "     , failindex=?"
					     "     , failcode=?"
					     "     , failnode=?"
					     "     , failscid=?"
					     "     , faildirection=?"
					     "     , failupdate=?"
					     "     , faildetail=?"
					     "     , failmsg=?"
					     " WHERE payment_hash=?"
					     " AND partid=? AND groupid=?;"));
	if (failonionreply)
		db_bind_talarr(stmt, failonionreply->contents);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, faildestperm ? 1 : 0);
	db_bind_int(stmt, failindex);
	db_bind_int(stmt, (int) failcode);

	if (failnode)
		db_bind_node_id(stmt, failnode);
	else
		db_bind_null(stmt);

	if (failchannel) {
		db_bind_short_channel_id(stmt, *failchannel);
		db_bind_int(stmt, faildirection);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}

	db_bind_talarr(stmt, failupdate);

	if (faildetail != NULL)
		db_bind_text(stmt, faildetail);
	else
		db_bind_null(stmt);

	db_bind_talarr(stmt, failmsg);

	db_bind_sha256(stmt, payment_hash);
	db_bind_u64(stmt, partid);
	db_bind_u64(stmt, groupid);

	db_exec_prepared_v2(take(stmt));
}

struct db_stmt *payments_first(struct wallet *wallet,
			       const enum wait_index *listindex,
			       u64 liststart,
			       const u32 *listlimit)
{
	struct db_stmt *stmt;

	if (listindex && *listindex == WAIT_INDEX_UPDATED) {
		stmt = db_prepare_v2(wallet->db, SQL("SELECT"
						     "  id"
						     ", updated_index"
						     ", status"
						     ", destination"
						     ", msatoshi"
						     ", payment_hash"
						     ", timestamp"
						     ", payment_preimage"
						     ", path_secrets"
						     ", route_nodes"
						     ", route_channels"
						     ", msatoshi_sent"
						     ", description"
						     ", bolt11"
						     ", paydescription"
						     ", failonionreply"
						     ", total_msat"
						     ", partid"
						     ", local_invreq_id"
						     ", groupid"
						     ", completed_at"
						     " FROM payments"
						     " WHERE updated_index >= ?"
						     " ORDER BY updated_index"
						     " LIMIT ?;"));
	} else {
		stmt = db_prepare_v2(wallet->db, SQL("SELECT"
						     "  id"
						     ", updated_index"
						     ", status"
						     ", destination"
						     ", msatoshi"
						     ", payment_hash"
						     ", timestamp"
						     ", payment_preimage"
						     ", path_secrets"
						     ", route_nodes"
						     ", route_channels"
						     ", msatoshi_sent"
						     ", description"
						     ", bolt11"
						     ", paydescription"
						     ", failonionreply"
						     ", total_msat"
						     ", partid"
						     ", local_invreq_id"
						     ", groupid"
						     ", completed_at"
						     " FROM payments"
						     " WHERE id >= ?"
						     " ORDER BY id"
						     " LIMIT ?;"));
	}

	db_bind_u64(stmt, liststart);
	if (listlimit)
		db_bind_int(stmt, *listlimit);
	else
		db_bind_int(stmt, INT_MAX);
	db_query_prepared(stmt);
	return payments_next(wallet, stmt);
}

struct db_stmt *payments_by_hash(struct wallet *wallet,
				 const struct sha256 *payment_hash)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(wallet->db, SQL("SELECT"
					     "  id"
					     ", updated_index"
					     ", status"
					     ", destination"
					     ", msatoshi"
					     ", payment_hash"
					     ", timestamp"
					     ", payment_preimage"
					     ", path_secrets"
					     ", route_nodes"
					     ", route_channels"
					     ", msatoshi_sent"
					     ", description"
					     ", bolt11"
					     ", paydescription"
					     ", failonionreply"
					     ", total_msat"
					     ", partid"
					     ", local_invreq_id"
					     ", groupid"
					     ", completed_at"
					     " FROM payments"
					     " WHERE"
					     "  payment_hash = ?"
					     " ORDER BY id;"));
	db_bind_sha256(stmt, payment_hash);
	db_query_prepared(stmt);
	return payments_next(wallet, stmt);
}

struct db_stmt *payments_by_label(struct wallet *wallet,
				  const struct json_escape *label)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(wallet->db, SQL("SELECT"
					     "  id"
					     ", updated_index"
					     ", status"
					     ", destination"
					     ", msatoshi"
					     ", payment_hash"
					     ", timestamp"
					     ", payment_preimage"
					     ", path_secrets"
					     ", route_nodes"
					     ", route_channels"
					     ", msatoshi_sent"
					     ", description"
					     ", bolt11"
					     ", paydescription"
					     ", failonionreply"
					     ", total_msat"
					     ", partid"
					     ", local_invreq_id"
					     ", groupid"
					     ", completed_at"
					     " FROM payments"
					     " WHERE"
					     /* label is called "description" in db */
					     "  description = ?;"));
	db_bind_json_escape(stmt, label);
	db_query_prepared(stmt);
	return payments_next(wallet, stmt);
}

struct db_stmt *payments_by_status(struct wallet *wallet,
				   enum payment_status status,
				   const enum wait_index *listindex,
				   u64 liststart,
				   const u32 *listlimit)
{
	struct db_stmt *stmt;

	if (listindex && *listindex == WAIT_INDEX_UPDATED) {
		stmt = db_prepare_v2(wallet->db, SQL("SELECT"
						     "  id"
						     ", updated_index"
						     ", status"
						     ", destination"
						     ", msatoshi"
						     ", payment_hash"
						     ", timestamp"
						     ", payment_preimage"
						     ", path_secrets"
						     ", route_nodes"
						     ", route_channels"
						     ", msatoshi_sent"
						     ", description"
						     ", bolt11"
						     ", paydescription"
						     ", failonionreply"
						     ", total_msat"
						     ", partid"
						     ", local_invreq_id"
						     ", groupid"
						     ", completed_at"
						     " FROM payments"
						     " WHERE"
						     "  status = ?"
						     " AND"
						     "  updated_index >= ?"
						     " ORDER BY updated_index"
						     " LIMIT ?;"));
	} else {
		stmt = db_prepare_v2(wallet->db, SQL("SELECT"
						     "  id"
						     ", updated_index"
						     ", status"
						     ", destination"
						     ", msatoshi"
						     ", payment_hash"
						     ", timestamp"
						     ", payment_preimage"
						     ", path_secrets"
						     ", route_nodes"
						     ", route_channels"
						     ", msatoshi_sent"
						     ", description"
						     ", bolt11"
						     ", paydescription"
						     ", failonionreply"
						     ", total_msat"
						     ", partid"
						     ", local_invreq_id"
						     ", groupid"
						     ", completed_at"
						     " FROM payments"
						     " WHERE"
						     "  status = ?"
						     " AND"
						     "  id >= ?"
						     " ORDER BY id"
						     " LIMIT ?;"));
	}

	db_bind_int(stmt, payment_status_in_db(status));
	db_bind_u64(stmt, liststart);
	if (listlimit)
		db_bind_int(stmt, *listlimit);
	else
		db_bind_int(stmt, INT_MAX);
	db_query_prepared(stmt);
	return payments_next(wallet, stmt);
}

struct db_stmt *payments_by_invoice_request(struct wallet *wallet,
					    const struct sha256 *local_invreq_id)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(wallet->db, SQL("SELECT"
					     "  id"
					     ", updated_index"
					     ", status"
					     ", destination"
					     ", msatoshi"
					     ", payment_hash"
					     ", timestamp"
					     ", payment_preimage"
					     ", path_secrets"
					     ", route_nodes"
					     ", route_channels"
					     ", msatoshi_sent"
					     ", description"
					     ", bolt11"
					     ", paydescription"
					     ", failonionreply"
					     ", total_msat"
					     ", partid"
					     ", local_invreq_id"
					     ", groupid"
					     ", completed_at"
					     " FROM payments"
					     " WHERE local_invreq_id = ?;"));
	db_bind_sha256(stmt, local_invreq_id);
	db_query_prepared(stmt);

	return payments_next(wallet, stmt);
}

struct db_stmt *payments_next(struct wallet *w,
			      struct db_stmt *stmt)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	return stmt;
}

void wallet_htlc_sigs_save(struct wallet *w, u64 channel_id,
			   const struct bitcoin_signature *htlc_sigs)
{
	/* Clear any existing HTLC sigs for this channel */
	struct db_stmt *stmt = db_prepare_v2(
	    w->db, SQL("DELETE FROM htlc_sigs WHERE channelid = ?"));
	db_bind_u64(stmt, channel_id);
	db_exec_prepared_v2(take(stmt));

	/* Now insert the new ones */
	for (size_t i=0; i<tal_count(htlc_sigs); i++) {
		stmt = db_prepare_v2(w->db,
				     SQL("INSERT INTO htlc_sigs (channelid, "
					 "signature) VALUES (?, ?)"));
		db_bind_u64(stmt, channel_id);
		db_bind_signature(stmt, &htlc_sigs[i].s);
		db_exec_prepared_v2(take(stmt));
	}
}

void wallet_htlc_sigs_add(struct wallet *w, u64 channel_id,
			  struct bitcoin_outpoint inflight_outpoint,
			  const struct bitcoin_signature *htlc_sigs)
{
	struct db_stmt *stmt;

	/* Now insert the new ones */
	for (size_t i=0; i<tal_count(htlc_sigs); i++) {
		stmt = db_prepare_v2(w->db,
				     SQL("INSERT INTO htlc_sigs (channelid,"
					 " inflight_tx_id, inflight_tx_outnum,"
					 " signature) VALUES (?, ?, ?, ?)"));
		db_bind_u64(stmt, channel_id);
		db_bind_txid(stmt, &inflight_outpoint.txid);
		db_bind_int(stmt, inflight_outpoint.n);
		db_bind_signature(stmt, &htlc_sigs[i].s);
		db_exec_prepared_v2(take(stmt));
	}
}

void wallet_inflight_htlc_sigs_save(struct wallet *w, u64 channel_id,
				    const struct bitcoin_outpoint *inflight_outpoint,
				    const struct bitcoin_signature *htlc_sigs)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("DELETE FROM htlc_sigs"
					" WHERE channelid=?"
					" AND inflight_tx_id=?"
					" AND inflight_tx_outnum=?"));
	db_bind_u64(stmt, channel_id);
	db_bind_txid(stmt, &inflight_outpoint->txid);
	db_bind_int(stmt, inflight_outpoint->n);
	db_exec_prepared_v2(take(stmt));

	wallet_htlc_sigs_add(w, channel_id, *inflight_outpoint, htlc_sigs);
}

bool wallet_sanity_check(struct wallet *w)
{
	struct bitcoin_blkid chainhash;
	struct db_stmt *stmt = db_prepare_v2(
	    w->db, SQL("SELECT blobval FROM vars WHERE name='genesis_hash'"));
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		db_col_sha256d(stmt, "blobval", &chainhash.shad);
		tal_free(stmt);
		if (!bitcoin_blkid_eq(&chainhash,
				      &chainparams->genesis_blockhash)) {
			log_broken(w->log, "Wallet blockchain hash does not "
					   "match network blockchain hash: %s "
					   "!= %s. "
					   "Are you on the right network? "
					   "(--network={one of %s})",
				   fmt_bitcoin_blkid(w,
						  &chainhash),
				   fmt_bitcoin_blkid(w,
						  &chainparams->genesis_blockhash),
				   chainparams_get_network_names(tmpctx));
			return false;
		}
	} else {
		tal_free(stmt);
		/* Still a pristine wallet, claim it for the chain
		 * that we are running */
		stmt = db_prepare_v2(w->db, SQL("INSERT INTO vars (name, blobval) "
						"VALUES ('genesis_hash', ?);"));
		db_bind_sha256d(stmt, &chainparams->genesis_blockhash.shad);
		db_exec_prepared_v2(take(stmt));
	}

	stmt = db_prepare_v2(w->db,
			     SQL("SELECT blobval FROM vars WHERE name='node_id'"));
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		struct node_id id;
		db_col_node_id(stmt, "blobval", &id);
		tal_free(stmt);

		if (!node_id_eq(&id, &w->ld->our_nodeid)) {
			log_broken(w->log, "Wallet node_id does not "
					   "match HSM: %s "
					   "!= %s. "
					   "Did your hsm_secret change?",
				   fmt_node_id(tmpctx, &id),
				   fmt_node_id(tmpctx,
						  &w->ld->our_nodeid));
			return false;
		}
	} else {
		tal_free(stmt);
		/* Still a pristine wallet, claim it for the node_id we are now */
		stmt = db_prepare_v2(w->db, SQL("INSERT INTO vars (name, blobval) "
						"VALUES ('node_id', ?);"));
		db_bind_node_id(stmt, &w->ld->our_nodeid);
		db_exec_prepared_v2(take(stmt));
	}
	return true;
}

/**
 * wallet_utxoset_prune -- Remove spent UTXO entries that are old
 */
void wallet_utxoset_prune(struct wallet *w, u32 blockheight)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(
	    w->db,
	    SQL("SELECT txid, outnum FROM utxoset WHERE spendheight < ?"));
	db_bind_int(stmt, blockheight - UTXO_PRUNE_DEPTH);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct bitcoin_outpoint outpoint;
		db_col_txid(stmt, "txid", &outpoint.txid);
		outpoint.n = db_col_int(stmt, "outnum");
		outpointfilter_remove(w->utxoset_outpoints, &outpoint);
	}
	tal_free(stmt);

	stmt = db_prepare_v2(w->db,
			     SQL("DELETE FROM utxoset WHERE spendheight < ?"));
	db_bind_int(stmt, blockheight - UTXO_PRUNE_DEPTH);
	db_exec_prepared_v2(take(stmt));
}

void wallet_block_add(struct wallet *w, struct block *b)
{
	struct db_stmt *stmt =
	    db_prepare_v2(w->db, SQL("INSERT INTO blocks "
				     "(height, hash, prev_hash) "
				     "VALUES (?, ?, ?);"));
	db_bind_int(stmt, b->height);
	db_bind_sha256d(stmt, &b->blkid.shad);
	if (b->prev) {
		db_bind_sha256d(stmt, &b->prev->blkid.shad);
	} else {
		db_bind_null(stmt);
	}
	db_exec_prepared_v2(take(stmt));
}

/* Demote our_outputs/our_txs rows discovered in now-disconnected blocks
 * back to unconfirmed (the 0 sentinel), and undo spends recorded there.
 *
 * Demote, never delete: a row also carries state the chain cannot
 * re-deliver (reserved_til, onchaind close metadata), and this path runs
 * not just on real reorgs but on every startup, when chaintopology
 * invalidates its rescan window.  Rediscovery re-promotes the row via
 * wallet_add_our_output / wallet_transaction_add; a tx that never
 * re-confirms just stays unconfirmed and unspendable.  This matches the
 * legacy tables, whose blocks(height) foreign keys demote rows to NULL
 * when the block row is deleted.  Spend watches stay armed: the outpoint
 * is still ours, and it can confirm (and be spent) again. */
static void wallet_our_tables_reorg(struct wallet *w, u32 height)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("UPDATE our_outputs "
					"SET blockheight = 0, txindex = 0 "
					"WHERE blockheight >= ?"));
	db_bind_int(stmt, height);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(w->db, SQL("UPDATE our_outputs "
					"SET spendheight = NULL "
					"WHERE spendheight >= ?"));
	db_bind_int(stmt, height);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(w->db, SQL("UPDATE our_txs "
					"SET blockheight = 0, txindex = 0 "
					"WHERE blockheight >= ?"));
	db_bind_int(stmt, height);
	db_exec_prepared_v2(take(stmt));
}

void wallet_block_remove(struct wallet *w, struct block *b)
{
	struct db_stmt *stmt =
		db_prepare_v2(w->db, SQL("DELETE FROM blocks WHERE hash = ?"));
	db_bind_sha256d(stmt, &b->blkid.shad);
	db_exec_prepared_v2(take(stmt));

	/* Make sure that all descendants of the block are also deleted */
	stmt = db_prepare_v2(w->db,
			     SQL("SELECT * FROM blocks WHERE height >= ?;"));
	db_bind_int(stmt, b->height);
	db_query_prepared(stmt);
	assert(!db_step(stmt));
	tal_free(stmt);

	wallet_our_tables_reorg(w, b->height);

	/* We might need to watch more now-unspent UTXOs */
	refill_outpointfilters(w);
}

void wallet_blocks_rollback(struct wallet *w, u32 height)
{
	struct db_stmt *stmt = db_prepare_v2(w->db, SQL("DELETE FROM blocks "
							"WHERE height > ?"));
	db_bind_int(stmt, height);
	db_exec_prepared_v2(take(stmt));

	wallet_our_tables_reorg(w, height + 1);

	refill_outpointfilters(w);
}

bool wallet_outpoint_spend(const tal_t *ctx, struct wallet *w, const u32 blockheight,
			   const struct bitcoin_outpoint *outpoint)
{
	struct db_stmt *stmt;
	bool our_spend;
	if (outpointfilter_matches(w->owned_outpoints, outpoint)) {
		stmt = db_prepare_v2(w->db,
			SQL("UPDATE our_outputs SET spendheight = ? "
			    "WHERE txid = ? AND outnum = ?;"));
		db_bind_int(stmt, blockheight);
		db_bind_txid(stmt, &outpoint->txid);
		db_bind_int(stmt, outpoint->n);
		db_exec_prepared_v2(take(stmt));

		legacy_outputs_mark_spent(w, outpoint, blockheight);

		our_spend = true;
	} else
		our_spend = false;

	if (outpointfilter_matches(w->utxoset_outpoints, outpoint)) {
		stmt = db_prepare_v2(w->db, SQL("UPDATE utxoset "
						"SET spendheight = ? "
						"WHERE txid = ?"
						" AND outnum = ?"));

		db_bind_int(stmt, blockheight);
		db_bind_txid(stmt, &outpoint->txid);
		db_bind_int(stmt, outpoint->n);
		db_exec_prepared_v2(stmt);
		tal_free(stmt);
	}
	return our_spend;
}

void wallet_utxoset_add(struct wallet *w,
			const struct bitcoin_outpoint *outpoint,
			const u32 blockheight, const u32 txindex,
			const u8 *scriptpubkey, size_t scriptpubkey_len,
			struct amount_sat sat)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("INSERT INTO utxoset ("
					" txid,"
					" outnum,"
					" blockheight,"
					" spendheight,"
					" txindex,"
					" scriptpubkey,"
					" satoshis"
					") VALUES(?, ?, ?, ?, ?, ?, ?);"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_bind_int(stmt, blockheight);
	db_bind_null(stmt);
	db_bind_int(stmt, txindex);
	db_bind_blob(stmt, scriptpubkey, scriptpubkey_len);
	db_bind_amount_sat(stmt, sat);
	db_exec_prepared_v2(take(stmt));

	outpointfilter_add(w->utxoset_outpoints, outpoint);
}

void wallet_filteredblock_add(struct wallet *w, const struct filteredblock *fb)
{
	struct db_stmt *stmt;
	if (wallet_have_block(w, fb->height))
		return;

	stmt = db_prepare_v2(w->db, SQL("INSERT INTO blocks "
					"(height, hash, prev_hash) "
					"VALUES (?, ?, ?);"));
	db_bind_int(stmt, fb->height);
	db_bind_sha256d(stmt, &fb->id.shad);
	db_bind_sha256d(stmt, &fb->prev_hash.shad);
	db_exec_prepared_v2(take(stmt));

	for (size_t i = 0; i < tal_count(fb->outpoints); i++) {
		struct filteredblock_outpoint *o = fb->outpoints[i];
		stmt =
		    db_prepare_v2(w->db, SQL("INSERT INTO utxoset ("
					     " txid,"
					     " outnum,"
					     " blockheight,"
					     " spendheight,"
					     " txindex,"
					     " scriptpubkey,"
					     " satoshis"
					     ") VALUES(?, ?, ?, ?, ?, ?, ?);"));
		db_bind_txid(stmt, &o->outpoint.txid);
		db_bind_int(stmt, o->outpoint.n);
		db_bind_int(stmt, fb->height);
		db_bind_null(stmt);
		db_bind_int(stmt, o->txindex);
		db_bind_talarr(stmt, o->scriptPubKey);
		db_bind_amount_sat(stmt, o->amount);
		db_exec_prepared_v2(take(stmt));

		outpointfilter_add(w->utxoset_outpoints, &o->outpoint);
	}
}

bool wallet_have_block(struct wallet *w, u32 blockheight)
{
	bool result;
	struct db_stmt *stmt = db_prepare_v2(
	    w->db, SQL("SELECT height FROM blocks WHERE height = ?"));
	db_bind_int(stmt, blockheight);
	db_query_prepared(stmt);
	result = db_step(stmt);
	if (result)
		db_col_ignore(stmt, "height");
	tal_free(stmt);
	return result;
}

struct outpoint *wallet_outpoint_for_scid(const tal_t *ctx, struct wallet *w,
					  struct short_channel_id scid)
{
	struct db_stmt *stmt;
	struct outpoint *op;
	stmt = db_prepare_v2(w->db, SQL("SELECT"
					" txid,"
					" spendheight,"
					" scriptpubkey,"
					" satoshis "
					"FROM utxoset "
					"WHERE blockheight = ?"
					" AND txindex = ?"
					" AND outnum = ?"
					" AND spendheight IS NULL"));
	db_bind_int(stmt, short_channel_id_blocknum(scid));
	db_bind_int(stmt, short_channel_id_txnum(scid));
	db_bind_int(stmt, short_channel_id_outnum(scid));
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return NULL;
	}

	op = tal(ctx, struct outpoint);
	op->blockheight = short_channel_id_blocknum(scid);
	op->txindex = short_channel_id_txnum(scid);
	op->outpoint.n = short_channel_id_outnum(scid);
	db_col_txid(stmt, "txid", &op->outpoint.txid);
	if (db_col_is_null(stmt, "spendheight"))
		op->spendheight = 0;
	else
		op->spendheight = db_col_int(stmt, "spendheight");
	op->scriptpubkey = db_col_arr(op, stmt, "scriptpubkey", u8);
	op->sat = db_col_amount_sat(stmt, "satoshis");
	tal_free(stmt);

	return op;
}

/* Turns "SELECT blockheight, txindex, outnum" into scids */
static const struct short_channel_id *db_scids(const tal_t *ctx,
					       struct db_stmt *stmt STEALS)
{
	struct short_channel_id *res = tal_arr(ctx, struct short_channel_id, 0);

	while (db_step(stmt)) {
		struct short_channel_id scid;
		u64 blocknum, txnum, outnum;
		bool ok;
		blocknum = db_col_int(stmt, "blockheight");
		txnum = db_col_int(stmt, "txindex");
		outnum = db_col_int(stmt, "outnum");
		ok = mk_short_channel_id(&scid, blocknum, txnum, outnum);

		assert(ok);
		tal_arr_expand(&res, scid);
	}
	tal_free(stmt);
	return res;
}

const struct short_channel_id *
wallet_utxoset_get_spent(const tal_t *ctx, struct wallet *w,
			 u32 blockheight)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db, SQL("SELECT"
					" blockheight,"
					" txindex,"
					" outnum "
					"FROM utxoset "
					"WHERE spendheight = ?"));
	db_bind_int(stmt, blockheight);
	db_query_prepared(stmt);

	return db_scids(ctx, stmt);
}

u32 wallet_utxoset_oldest_spentheight(const tal_t *ctx, struct wallet *w)
{
	struct db_stmt *stmt;
	u32 height;
	stmt = db_prepare_v2(w->db, SQL("SELECT"
					" spendheight "
					"FROM utxoset "
					"WHERE spendheight IS NOT NULL "
					"ORDER BY spendheight ASC "
					"LIMIT 1"));
	db_query_prepared(stmt);

	if (db_step(stmt))
		height = db_col_int(stmt, "spendheight");
	else
		height = 0;
	tal_free(stmt);
	return height;
}

const struct short_channel_id *
wallet_utxoset_get_created(const tal_t *ctx, struct wallet *w,
			   u32 blockheight)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db, SQL("SELECT"
					" blockheight,"
					" txindex,"
					" outnum "
					"FROM utxoset "
					"WHERE blockheight = ?"));
	db_bind_int(stmt, blockheight);
	db_query_prepared(stmt);

	return db_scids(ctx, stmt);
}

void wallet_transaction_add(struct wallet *w, const struct wally_tx *tx,
			    u32 blockheight, u32 txindex)
{
	struct db_stmt *stmt;
	struct bitcoin_txid txid;

	wally_txid(tx, &txid);

	/* Insert if unknown, then promote to confirmed: an unconfirmed
	 * (re)add must never clobber a recorded confirmation, which a bare
	 * INSERT OR REPLACE would. */
	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO our_txs "
				 "(txid, blockheight, txindex, rawtx) "
				 "VALUES (?, ?, ?, ?) "
				 "ON CONFLICT(txid) DO NOTHING;"));
	db_bind_txid(stmt, &txid);
	db_bind_int(stmt, blockheight);
	db_bind_int(stmt, txindex);
	db_bind_talarr(stmt, linearize_wtx(tmpctx, tx));
	db_exec_prepared_v2(take(stmt));

	if (blockheight != 0) {
		/* <= : an equal-height replay still counts as a change, so
		 * 0 changes means only one thing, a downgrade attempt that
		 * skipped 0 (reorgs go through wallet_our_tables_reorg, which
		 * always resets to 0 first). */
		stmt = db_prepare_v2(w->db,
				     SQL("UPDATE our_txs "
					 "SET blockheight = ?, txindex = ? "
					 "WHERE txid = ? AND blockheight <= ?;"));
		db_bind_int(stmt, blockheight);
		db_bind_int(stmt, txindex);
		db_bind_txid(stmt, &txid);
		db_bind_int(stmt, blockheight);
		db_exec_prepared_v2(stmt);
		if (db_count_changes(stmt) == 0)
			log_broken(w->log,
				   "wallet_transaction_add: refused to move %s"
				   " down to blockheight %u",
				   fmt_bitcoin_txid(tmpctx, &txid), blockheight);
		tal_free(stmt);
	}

	/* Also keep the legacy transactions table written: the close path
	 * still depends on it (channeltxs.transaction_id has a foreign key
	 * on transactions(id), and wallet_get_funding_spend joins it for the
	 * rawtx).  It can only be frozen once onchaind is driven by bwatch.
	 *
	 * transactions.blockheight references blocks(height), which only
	 * chain_topology populates; bwatch can be ahead of it, so record the
	 * tx as unconfirmed if the block isn't known yet (topology's own
	 * add will promote it once it processes that block). */
	if (blockheight != 0) {
		bool block_known;

		stmt = db_prepare_v2(w->db,
				     SQL("SELECT height FROM blocks "
					 "WHERE height = ?;"));
		db_bind_int(stmt, blockheight);
		db_query_prepared(stmt);
		block_known = db_step(stmt);
		if (block_known)
			db_col_ignore(stmt, "height");
		tal_free(stmt);

		if (!block_known)
			blockheight = 0;
	}

	stmt = db_prepare_v2(w->db,
			     SQL("SELECT blockheight FROM transactions WHERE id=?"));
	db_bind_txid(stmt, &txid);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		stmt = db_prepare_v2(w->db,
				     SQL("INSERT INTO transactions ("
					 "  id"
					 ", blockheight"
					 ", txindex"
					 ", rawtx) VALUES (?, ?, ?, ?);"));
		db_bind_txid(stmt, &txid);
		if (blockheight) {
			db_bind_int(stmt, blockheight);
			db_bind_int(stmt, txindex);
		} else {
			db_bind_null(stmt);
			db_bind_null(stmt);
		}
		db_bind_talarr(stmt, linearize_wtx(tmpctx, tx));
		db_exec_prepared_v2(take(stmt));
	} else {
		db_col_ignore(stmt, "blockheight");
		tal_free(stmt);

		if (blockheight) {
			stmt = db_prepare_v2(w->db,
					     SQL("UPDATE transactions "
						 "SET blockheight = ?, txindex = ? "
						 "WHERE id = ?"));
			db_bind_int(stmt, blockheight);
			db_bind_int(stmt, txindex);
			db_bind_txid(stmt, &txid);
			db_exec_prepared_v2(take(stmt));
		}
	}
}

static void wallet_annotation_add(struct wallet *w, const struct bitcoin_txid *txid, int num,
				  enum wallet_tx_annotation_type annotation_type, enum wallet_tx_type type, u64 channel)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(
		w->db,SQL("INSERT INTO transaction_annotations "
			  "(txid, idx, location, type, channel) "
			  "VALUES (?, ?, ?, ?, ?) ON CONFLICT(txid,idx) DO NOTHING;"));

	db_bind_txid(stmt, txid);
	db_bind_int(stmt, num);
	db_bind_int(stmt, annotation_type);
	db_bind_int(stmt, type);
	if (channel != 0)
		db_bind_u64(stmt, channel);
	else
		db_bind_null(stmt);
	db_exec_prepared_v2(take(stmt));
}

void wallet_annotate_txout(struct wallet *w,
			   const struct bitcoin_outpoint *outpoint,
			   enum wallet_tx_type type, u64 channel)
{
	wallet_annotation_add(w, &outpoint->txid, outpoint->n,
			      OUTPUT_ANNOTATION, type, channel);
}

void wallet_annotate_txin(struct wallet *w, const struct bitcoin_txid *txid,
			  int innum, enum wallet_tx_type type, u64 channel)
{
	wallet_annotation_add(w, txid, innum, INPUT_ANNOTATION, type, channel);
}

struct bitcoin_tx *wallet_transaction_get(const tal_t *ctx, struct wallet *w,
					  const struct bitcoin_txid *txid)
{
	struct bitcoin_tx *tx;
	struct db_stmt *stmt = db_prepare_v2(
	    w->db, SQL("SELECT rawtx FROM our_txs WHERE txid=?"));
	db_bind_txid(stmt, txid);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return NULL;
	}

	if (!db_col_is_null(stmt, "rawtx"))
		tx = db_col_tx(ctx, stmt, "rawtx");
	else
		tx = NULL;

	tal_free(stmt);
	return tx;
}

u32 wallet_transaction_height(struct wallet *w, const struct bitcoin_txid *txid)
{
	u32 blockheight;
	struct db_stmt *stmt = db_prepare_v2(
	    w->db, SQL("SELECT blockheight FROM our_txs WHERE txid=?"));
	db_bind_txid(stmt, txid);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return 0;
	}

	/* blockheight is NOT NULL; 0 is the unconfirmed sentinel, which is
	 * exactly what our callers expect for "not in a block". */
	blockheight = db_col_int(stmt, "blockheight");
	tal_free(stmt);
	return blockheight;
}

struct bitcoin_txid *wallet_transactions_by_height(const tal_t *ctx,
						   struct wallet *w,
						   const u32 blockheight)
{
	struct db_stmt *stmt;
	struct bitcoin_txid *txids = tal_arr(ctx, struct bitcoin_txid, 0);
	int count = 0;

	/* Unlike the legacy transactions table (where unconfirmed was NULL
	 * and needed a separate IS NULL query), the 0 sentinel means a
	 * single equality query handles confirmed and unconfirmed alike. */
	stmt = db_prepare_v2(
		w->db, SQL("SELECT txid FROM our_txs WHERE blockheight = ?"));
	db_bind_int(stmt, blockheight);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		count++;
		tal_resize(&txids, count);
		db_col_txid(stmt, "txid", &txids[count-1]);
	}
	tal_free(stmt);

	return txids;
}

void wallet_insert_funding_spend(struct wallet *w,
				 const struct channel *chan,
				 const struct bitcoin_txid *txid,
				 const u32 input_num, const u32 blockheight)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db, SQL("INSERT INTO channeltxs ("
					"  channel_id"
					", type"
					", transaction_id"
					", input_num"
					", blockheight"
					") VALUES (?, ?, ?, ?, ?);"));
	db_bind_int(stmt, chan->dbid);
	/* FIXME: This is WIRE_ONCHAIND_INIT, accidentally leaked into db! */
	db_bind_int(stmt, 5001);
	db_bind_txid(stmt, txid);
	db_bind_int(stmt, input_num);
	db_bind_int(stmt, blockheight);

	db_exec_prepared_v2(take(stmt));
}

struct bitcoin_tx *wallet_get_funding_spend(const tal_t *ctx,
					    struct wallet *w,
					    u64 channel_id,
					    u32 *blockheight)
{
	struct db_stmt *stmt;
	struct bitcoin_tx *tx;

	stmt = db_prepare_v2(w->db,
			     SQL("SELECT"
				 " t.blockheight"
				 ", t.rawtx"
				 " FROM channeltxs c"
				 " JOIN transactions t ON t.id = c.transaction_id"
				 " WHERE c.channel_id = ? AND t.blockheight IS NOT NULL AND c.type = ?"
				 " ORDER BY c.id ASC;"));
	db_bind_int(stmt, channel_id);
	db_bind_int(stmt, WIRE_ONCHAIND_INIT);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		tx = db_col_tx(ctx, stmt, "t.rawtx");
		*blockheight = db_col_int(stmt, "t.blockheight");
	} else
		tx = NULL;
	tal_free(stmt);

	return tx;
}

static bool wallet_forwarded_payment_update(struct wallet *w,
					    const struct htlc_in *in,
					    const struct htlc_out *out,
					    enum forward_status state,
					    enum onion_wire failcode,
					    enum forward_failure_reason reason,
					    struct timeabs *resolved_time,
					    enum forward_style forward_style)
{
	struct db_stmt *stmt;
	bool changed;

	/* We update based solely on the htlc_in since an HTLC cannot be
	 * associated with more than one forwarded payment. This saves us from
	 * having to have two versions of the update statement (one with and
	 * one without the htlc_out restriction).*/
	stmt = db_prepare_v2(w->db,
			     SQL("UPDATE forwards SET"
				 "  updated_index=?"
				 ", in_msatoshi=?"
				 ", out_msatoshi=?"
				 ", state=?"
				 ", resolved_time=?"
				 ", failcode=?"
				 ", reason=?"
				 ", forward_style=?"
				 " WHERE in_htlc_id=? AND in_channel_scid=?"));
	/* This may not work so don't increment index yet! */
	db_bind_u64(stmt, w->ld->indexes[WAIT_SUBSYSTEM_FORWARD].i[WAIT_INDEX_UPDATED] + 1);
	db_bind_amount_msat(stmt, in->msat);

	if (out) {
		db_bind_amount_msat(stmt, out->msat);
	} else {
		db_bind_null(stmt);
	}

	db_bind_int(stmt, wallet_forward_status_in_db(state));

	if (resolved_time != NULL) {
		db_bind_timeabs(stmt, *resolved_time);
	} else {
		db_bind_null(stmt);
	}

	if (failcode != 0) {
		assert(state == FORWARD_FAILED || state == FORWARD_LOCAL_FAILED);
		db_bind_int(stmt, (int)failcode);
	} else {
		db_bind_null(stmt);
	}

	if (reason != FORWARD_FAIL_UNKNOWN) {
		assert(state == FORWARD_LOCAL_FAILED);
		db_bind_int(stmt, (int)reason);
	} else {
		db_bind_null(stmt);
	}

	/* This can happen for malformed onions, reload from db. */
	if (forward_style == FORWARD_STYLE_UNKNOWN)
		db_bind_null(stmt);
	else
		db_bind_int(stmt, forward_style_in_db(forward_style));
	db_bind_u64(stmt, in->key.id);
	db_bind_short_channel_id(stmt, channel_scid_or_local_alias(in->key.channel));
	db_exec_prepared_v2(stmt);
	changed = db_count_changes(stmt) != 0;
	tal_free(stmt);

	return changed;
}

void wallet_forwarded_payment_add(struct wallet *w, const struct htlc_in *in,
				  enum forward_style forward_style,
				  const struct short_channel_id *scid_out,
				  const struct htlc_out *out,
				  enum forward_status state,
				  enum onion_wire failcode,
				  enum forward_failure_reason reason)
{
	struct db_stmt *stmt;
	struct timeabs *resolved_time;
	u64 id, updated_index;

	if (state == FORWARD_SETTLED || state == FORWARD_FAILED) {
		resolved_time = tal(tmpctx, struct timeabs);
		*resolved_time = clock_time();
	} else {
		resolved_time = NULL;
	}

	if (wallet_forwarded_payment_update(w, in, out, state, failcode, reason, resolved_time, forward_style)) {
		updated_index =
			forward_index_update_status(w->ld,
						    state,
						    channel_scid_or_local_alias(in->key.channel),
						    in->key.id,
						    in->msat,
						    scid_out);
		id = 0;
		goto notify;
	}

	updated_index = 0;
	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO forwards ("
				 "  rowid"
				 ", in_htlc_id"
				 ", out_htlc_id"
				 ", in_channel_scid"
				 ", out_channel_scid"
				 ", in_msatoshi"
				 ", out_msatoshi"
				 ", state"
				 ", received_time"
				 ", resolved_time"
				 ", failcode"
				 ", reason"
				 ", forward_style"
				 ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));
	id = forward_index_created(w->ld,
				   state,
				   channel_scid_or_local_alias(in->key.channel),
				   in->key.id,
				   in->msat,
				   scid_out);

	db_bind_u64(stmt, id);
	db_bind_u64(stmt, in->key.id);

	/* FORWARD_LOCAL_FAILED may occur before we get htlc_out */
	if (!out || !scid_out) {
 		assert(failcode != 0);
 		assert(state == FORWARD_LOCAL_FAILED);
	}

	if (out)
		db_bind_u64(stmt, out->key.id);
	else
		db_bind_null(stmt);

	/* We use the LOCAL alias, since that's under our control, and
	 * we keep it stable, whereas the REMOTE alias is likely what
	 * the sender used to specify the channel, but that's under
	 * control of the remote end. */
	assert(in->key.channel->scid != NULL || in->key.channel->alias[LOCAL]);
	db_bind_short_channel_id(stmt, channel_scid_or_local_alias(in->key.channel));

	if (scid_out)
		db_bind_short_channel_id(stmt, *scid_out);
	else
		db_bind_null(stmt);
	db_bind_amount_msat(stmt, in->msat);
	if (out)
		db_bind_amount_msat(stmt, out->msat);
	else
		db_bind_null(stmt);

	db_bind_int(stmt, wallet_forward_status_in_db(state));
	db_bind_timeabs(stmt, in->received_time);

	if (resolved_time != NULL)
		db_bind_timeabs(stmt, *resolved_time);
	else
		db_bind_null(stmt);

	if (failcode != 0) {
		assert(state == FORWARD_FAILED || state == FORWARD_LOCAL_FAILED);
		db_bind_int(stmt, (int)failcode);
	} else {
		db_bind_null(stmt);
	}

	if (reason != FORWARD_FAIL_UNKNOWN) {
		assert(state == FORWARD_LOCAL_FAILED);
		db_bind_int(stmt, (int)reason);
	} else {
		db_bind_null(stmt);
	}

	/* This can happen for malformed onions, reload from db! */
	if (forward_style == FORWARD_STYLE_UNKNOWN)
		db_bind_null(stmt);
	else
		db_bind_int(stmt, forward_style_in_db(forward_style));

	db_exec_prepared_v2(take(stmt));

notify:
	notify_forward_event(w->ld, in, scid_out, out ? &out->msat : NULL,
			     state, failcode, reason, resolved_time, forward_style,
			     id, updated_index);
}

struct amount_msat wallet_total_forward_fees(struct wallet *w)
{
	struct db_stmt *stmt;
	struct amount_msat total, deleted;
	bool res;

	stmt = db_prepare_v2(w->db, SQL("SELECT"
					" CAST(COALESCE(SUM(in_msatoshi - out_msatoshi), 0) AS BIGINT)"
					" FROM forwards "
					"WHERE state = ?;"));
	db_bind_int(stmt, wallet_forward_status_in_db(FORWARD_SETTLED));
	db_query_prepared(stmt);

	res = db_step(stmt);
	assert(res);

	total = db_col_amount_msat(stmt, "CAST(COALESCE(SUM(in_msatoshi - out_msatoshi), 0) AS BIGINT)");
	tal_free(stmt);

	deleted = amount_msat(db_get_intvar(w->db, "deleted_forward_fees", 0));
	if (!amount_msat_accumulate(&total, deleted))
		db_fatal(w->db, "Adding forward fees %s + %s overflowed",
			 fmt_amount_msat(tmpctx, total),
			 fmt_amount_msat(tmpctx, deleted));

	return total;
}

struct db_stmt *forwarding_first(struct wallet *w,
				 enum forward_status status,
				 const struct short_channel_id *chan_in,
				 const struct short_channel_id *chan_out,
				 const enum wait_index *listindex,
				 u64 liststart,
				 const u32 *listlimit)
{
	struct db_stmt *stmt;

	// placeholder for any parameter, the value doesn't matter because it's discarded by sql
	const int any = -1;

	/* We don't support start/limits with this */
	if (chan_in || chan_out) {
		stmt = db_prepare_v2(
			w->db,
			SQL("SELECT"
			    "  state"
			    ", in_msatoshi"
			    ", out_msatoshi"
			    ", in_channel_scid"
			    ", out_channel_scid"
			    ", in_htlc_id"
			    ", out_htlc_id"
			    ", received_time"
			    ", resolved_time"
			    ", failcode "
			    ", reason "
			    ", forward_style "
			    ", rowid "
			    ", updated_index "
			    "FROM forwards "
			    "WHERE (1 = ? OR state = ?) AND "
			    "(1 = ? OR in_channel_scid = ?) AND "
			    "(1 = ? OR out_channel_scid = ?)"));

		if (status == FORWARD_ANY) {
			// any status
			db_bind_int(stmt, 1);
			db_bind_int(stmt, any);
		} else {
			// specific forward status
			db_bind_int(stmt, 0);
			db_bind_int(stmt, status);
		}

		if (chan_in) {
			// specific in_channel
			db_bind_int(stmt, 0);
			db_bind_short_channel_id(stmt, *chan_in);
		} else {
			// any in_channel
			db_bind_int(stmt, 1);
			db_bind_int(stmt, any);
		}

		if (chan_out) {
			// specific out_channel
			db_bind_int(stmt, 0);
			db_bind_short_channel_id(stmt, *chan_out);
		} else {
			// any out_channel
			db_bind_int(stmt, 1);
			db_bind_int(stmt, any);
		}
	} else if (listindex && *listindex == WAIT_INDEX_UPDATED) {
		stmt = db_prepare_v2(
			w->db,
			SQL("SELECT"
			    "  state"
			    ", in_msatoshi"
			    ", out_msatoshi"
			    ", in_channel_scid"
			    ", out_channel_scid"
			    ", in_htlc_id"
			    ", out_htlc_id"
			    ", received_time"
			    ", resolved_time"
			    ", failcode "
			    ", reason "
			    ", forward_style "
			    ", rowid "
			    ", updated_index "
			    "FROM forwards "
			    " WHERE"
			    "  (1 = ? OR state = ?)"
			    " AND"
			    "  updated_index >= ?"
			    " ORDER BY updated_index"
			    " LIMIT ?;"));
		if (status == FORWARD_ANY) {
			// any status
			db_bind_int(stmt, 1);
			db_bind_int(stmt, any);
		} else {
			// specific forward status
			db_bind_int(stmt, 0);
			db_bind_int(stmt, status);
		}
		db_bind_u64(stmt, liststart);
		if (listlimit)
			db_bind_int(stmt, *listlimit);
		else
			db_bind_int(stmt, INT_MAX);
	} else {
		stmt = db_prepare_v2(
			w->db,
			SQL("SELECT"
			    "  state"
			    ", in_msatoshi"
			    ", out_msatoshi"
			    ", in_channel_scid"
			    ", out_channel_scid"
			    ", in_htlc_id"
			    ", out_htlc_id"
			    ", received_time"
			    ", resolved_time"
			    ", failcode "
			    ", reason "
			    ", forward_style "
			    ", rowid "
			    ", updated_index "
			    "FROM forwards "
			    " WHERE"
			    "  (1 = ? OR state = ?)"
			    " AND"
			    "  rowid >= ?"
			    " ORDER BY rowid"
			    " LIMIT ?;"));
		if (status == FORWARD_ANY) {
			// any status
			db_bind_int(stmt, 1);
			db_bind_int(stmt, any);
		} else {
			// specific forward status
			db_bind_int(stmt, 0);
			db_bind_int(stmt, status);
		}
		db_bind_u64(stmt, liststart);
		if (listlimit)
			db_bind_int(stmt, *listlimit);
		else
			db_bind_int(stmt, INT_MAX);
	}
	db_query_prepared(stmt);
	return forwarding_next(w, stmt);
}

struct db_stmt *forwarding_next(struct wallet *w,
				struct db_stmt *stmt)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	return stmt;
}

const struct forwarding *forwarding_details(const tal_t *ctx,
					    struct wallet *w,
					    struct db_stmt *stmt)
{
	struct forwarding *fwd = tal(ctx, struct forwarding);

	fwd->status = db_col_int(stmt, "state");
	fwd->msat_in = db_col_amount_msat(stmt, "in_msatoshi");
	fwd->created_index = db_col_u64(stmt, "rowid");
	fwd->updated_index = db_col_u64(stmt, "updated_index");

	if (!db_col_is_null(stmt, "out_msatoshi")) {
		fwd->msat_out = db_col_amount_msat(stmt, "out_msatoshi");
		if (!amount_msat_sub(&fwd->fee, fwd->msat_in, fwd->msat_out)) {
			log_broken(w->log, "Forwarded in %s less than out %s!",
				   fmt_amount_msat(tmpctx, fwd->msat_in),
				   fmt_amount_msat(tmpctx, fwd->msat_out));
			fwd->fee = AMOUNT_MSAT(0);
		}
	}
	else {
		assert(fwd->status == FORWARD_LOCAL_FAILED);
		fwd->msat_out = AMOUNT_MSAT(0);
		/* For this case, this forward_payment doesn't have out channel,
		 * so the fee should be set as 0.*/
		fwd->fee =  AMOUNT_MSAT(0);
	}

	fwd->channel_in = db_col_short_channel_id(stmt, "in_channel_scid");

#ifdef COMPAT_V0121
	/* This can happen due to migration! */
	if (!db_col_is_null(stmt, "in_htlc_id"))
		fwd->htlc_id_in = db_col_u64(stmt, "in_htlc_id");
	else
		fwd->htlc_id_in = HTLC_INVALID_ID;
#else
	fwd->htlc_id_in = db_col_u64(stmt, "in_htlc_id");
#endif

	if (!db_col_is_null(stmt, "out_channel_scid")) {
		fwd->channel_out = db_col_short_channel_id(stmt, "out_channel_scid");
	} else {
		assert(fwd->status == FORWARD_LOCAL_FAILED);
		fwd->channel_out.u64 = 0;
	}
	if (!db_col_is_null(stmt, "out_htlc_id")) {
		fwd->htlc_id_out = tal(fwd, u64);
		*fwd->htlc_id_out = db_col_u64(stmt, "out_htlc_id");
	} else
		fwd->htlc_id_out = NULL;

	fwd->received_time = db_col_timeabs(stmt, "received_time");

	if (!db_col_is_null(stmt, "resolved_time")) {
		fwd->resolved_time = tal(fwd, struct timeabs);
		*fwd->resolved_time
			= db_col_timeabs(stmt, "resolved_time");
	} else {
		fwd->resolved_time = NULL;
	}

	if (!db_col_is_null(stmt, "failcode")) {
		assert(fwd->status == FORWARD_FAILED ||
		       fwd->status == FORWARD_LOCAL_FAILED);
		fwd->failcode = db_col_int(stmt, "failcode");
	} else {
		fwd->failcode = 0;
	}

	if (!db_col_is_null(stmt, "reason")) {
		assert(fwd->status == FORWARD_LOCAL_FAILED);
		fwd->reason = db_col_int(stmt, "reason");
	} else {
		fwd->reason = FORWARD_FAIL_UNKNOWN;
	}

	if (db_col_is_null(stmt, "forward_style")) {
		fwd->forward_style = FORWARD_STYLE_UNKNOWN;
	} else {
		fwd->forward_style
			= forward_style_in_db(db_col_int(stmt, "forward_style"));
	}

	return fwd;
}

bool wallet_forward_delete(struct wallet *w,
			   struct short_channel_id chan_in,
			   const u64 *htlc_id,
			   enum forward_status state)
{
	struct db_stmt *stmt;
	bool changed;

	/* When deleting settled ones, we have to add to deleted_forward_fees! */
	if (state == FORWARD_SETTLED) {
		/* Of course, it might not be settled: don't add if they're wrong! */
		if (htlc_id) {
			stmt = db_prepare_v2(w->db, SQL("SELECT"
							" CAST(COALESCE(SUM(in_msatoshi - out_msatoshi), 0) AS BIGINT)"
							" FROM forwards "
							" WHERE in_channel_scid = ?"
							" AND in_htlc_id = ?"
							" AND state = ?;"));
			db_bind_short_channel_id(stmt, chan_in);
			db_bind_u64(stmt, *htlc_id);
			db_bind_int(stmt, wallet_forward_status_in_db(FORWARD_SETTLED));
		} else {
			stmt = db_prepare_v2(w->db, SQL("SELECT"
							" CAST(COALESCE(SUM(in_msatoshi - out_msatoshi), 0) AS BIGINT)"
							" FROM forwards "
							" WHERE in_channel_scid = ?"
							" AND in_htlc_id IS NULL"
							" AND state = ?;"));
			db_bind_short_channel_id(stmt, chan_in);
			db_bind_int(stmt, wallet_forward_status_in_db(FORWARD_SETTLED));
		}
		db_query_prepared(stmt);

		if (db_step(stmt)) {
			struct amount_msat deleted;

			deleted = db_col_amount_msat(stmt, "CAST(COALESCE(SUM(in_msatoshi - out_msatoshi), 0) AS BIGINT)");
			deleted.millisatoshis += /* Raw: db access */
				db_get_intvar(w->db, "deleted_forward_fees", 0);
			db_set_intvar(w->db, "deleted_forward_fees",
				      deleted.millisatoshis); /* Raw: db access */
		}
		tal_free(stmt);
	}

	if (htlc_id) {
		stmt = db_prepare_v2(w->db,
				     SQL("DELETE FROM forwards"
					 " WHERE in_channel_scid = ?"
					 " AND in_htlc_id = ?"
					 " AND state = ?"));
		db_bind_short_channel_id(stmt, chan_in);
		db_bind_u64(stmt, *htlc_id);
		db_bind_int(stmt, wallet_forward_status_in_db(state));
	} else {
		stmt = db_prepare_v2(w->db,
				     SQL("DELETE FROM forwards"
					 " WHERE in_channel_scid = ?"
					 " AND in_htlc_id IS NULL"
					 " AND state = ?"));
		db_bind_short_channel_id(stmt, chan_in);
		db_bind_int(stmt, wallet_forward_status_in_db(state));
	}
	db_exec_prepared_v2(stmt);
	changed = db_count_changes(stmt) != 0;
	tal_free(stmt);

	if (changed) {
		/* FIXME: We don't set in->msat or out here, since that would
		 * need an extra lookup */
		forward_index_deleted(w->ld,
				      state,
				      chan_in,
				      htlc_id ? *htlc_id : HTLC_INVALID_ID,
				      NULL, NULL);
	}

	return changed;
}

struct wallet_transaction *wallet_transactions_get(const tal_t *ctx, struct wallet *w)
{
	struct db_stmt *stmt;
	struct wallet_transaction *txs = tal_arr(ctx, struct wallet_transaction, 0);

	stmt = db_prepare_v2(
	    w->db,
	    SQL("SELECT"
		"  t.txid"
		", t.rawtx"
		", t.blockheight"
		", t.txindex"
		" FROM our_txs t "
		"ORDER BY t.blockheight, t.txindex ASC"));
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct wallet_transaction *cur;

		tal_resize(&txs, tal_count(txs) + 1);
		cur = &txs[tal_count(txs) - 1];
		db_col_txid(stmt, "t.txid", &cur->id);
		cur->tx = db_col_tx(txs, stmt, "t.rawtx");
		cur->rawtx = db_col_arr(txs, stmt, "t.rawtx", u8);
		/* Both NOT NULL; 0 = unconfirmed/unknown, and writers
		 * guarantee blockheight 0 implies txindex 0. */
		cur->blockheight = db_col_int(stmt, "t.blockheight");
		cur->txindex = db_col_int(stmt, "t.txindex");
	}
	tal_free(stmt);
	return txs;
}

void wallet_penalty_base_add(struct wallet *w, u64 chan_id,
			     const struct penalty_base *pb)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO penalty_bases ("
				 "  channel_id"
				 ", commitnum"
				 ", txid"
				 ", outnum"
				 ", amount"
				 ") VALUES (?, ?, ?, ?, ?);"));

	db_bind_u64(stmt, chan_id);
	db_bind_u64(stmt, pb->commitment_num);
	db_bind_txid(stmt, &pb->txid);
	db_bind_int(stmt, pb->outnum);
	db_bind_amount_sat(stmt, pb->amount);

	db_exec_prepared_v2(take(stmt));
}

struct penalty_base *wallet_penalty_base_load_for_channel(const tal_t *ctx,
							  struct wallet *w,
							  u64 chan_id)
{
	struct db_stmt *stmt;
	struct penalty_base *res = tal_arr(ctx, struct penalty_base, 0);
	stmt = db_prepare_v2(
		w->db,
		SQL("SELECT commitnum, txid, outnum, amount "
		    "FROM penalty_bases "
		    "WHERE channel_id = ?"));

	db_bind_u64(stmt, chan_id);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct penalty_base pb;
		pb.commitment_num = db_col_u64(stmt, "commitnum");
		db_col_txid(stmt, "txid", &pb.txid);
		pb.outnum = db_col_int(stmt, "outnum");
		pb.amount = db_col_amount_sat(stmt, "amount");
		tal_arr_expand(&res, pb);
	}
	tal_free(stmt);
	return res;
}

void wallet_penalty_base_delete(struct wallet *w, u64 chan_id, u64 commitnum)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(
		w->db,
		SQL("DELETE FROM penalty_bases "
		    "WHERE channel_id = ? AND commitnum = ?"));
	db_bind_u64(stmt, chan_id);
	db_bind_u64(stmt, commitnum);
	db_exec_prepared_v2(take(stmt));
}

bool wallet_offer_create(struct wallet *w,
			 const struct sha256 *offer_id,
			 const char *bolt12,
			 const struct json_escape *label,
			 enum offer_status status,
			 bool force_paths)
{
	struct db_stmt *stmt;

	assert(offer_status_active(status));

	/* Test if already exists. */
	stmt = db_prepare_v2(w->db, SQL("SELECT 1"
					"  FROM offers"
					" WHERE offer_id = ?;"));
	db_bind_sha256(stmt, offer_id);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		db_col_ignore(stmt, "1");
		tal_free(stmt);
		return false;
	}
	tal_free(stmt);

	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO offers ("
				 "  offer_id"
				 ", bolt12"
				 ", label"
				 ", status"
				 ", force_paths"
				 ") VALUES (?, ?, ?, ?, ?);"));

	db_bind_sha256(stmt, offer_id);
	db_bind_text(stmt, bolt12);
	if (label)
		db_bind_json_escape(stmt, label);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, offer_status_in_db(status));
	db_bind_int(stmt, force_paths);
	db_exec_prepared_v2(take(stmt));
	return true;
}

char *wallet_offer_find(const tal_t *ctx,
			struct wallet *w,
			const struct sha256 *offer_id,
			const struct json_escape **label,
			enum offer_status *status,
			bool *force_paths)
{
	struct db_stmt *stmt;
	char *bolt12;

	stmt = db_prepare_v2(w->db, SQL("SELECT bolt12, label, status, force_paths"
					"  FROM offers"
					" WHERE offer_id = ?;"));
	db_bind_sha256(stmt, offer_id);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return NULL;
	}

	bolt12 = db_col_strdup(ctx, stmt, "bolt12");
	if (label) {
		if (db_col_is_null(stmt, "label"))
			*label = NULL;
		else
			*label = db_col_json_escape(ctx, stmt, "label");
	} else
		db_col_ignore(stmt, "label");

	if (status)
		*status = offer_status_in_db(db_col_int(stmt, "status"));
	else
		db_col_ignore(stmt, "status");
	if (force_paths)
		*force_paths = db_col_int(stmt, "force_paths");
	else
		db_col_ignore(stmt, "force_paths");

	tal_free(stmt);
	return bolt12;
}

struct db_stmt *wallet_offer_id_first(struct wallet *w, struct sha256 *offer_id)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT offer_id FROM offers;"));
	db_query_prepared(stmt);

	return wallet_offer_id_next(w, stmt, offer_id);
}

struct db_stmt *wallet_offer_id_next(struct wallet *w,
				     struct db_stmt *stmt,
				     struct sha256 *offer_id)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	db_col_sha256(stmt, "offer_id", offer_id);
	return stmt;
}

/* If we make an offer inactive, this also expires all invoices
 * which we issued for it. */
static void offer_status_update(struct db *db,
				const struct sha256 *offer_id,
				enum offer_status oldstatus,
				enum offer_status newstatus)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(db, SQL("UPDATE offers"
				     " SET status=?"
				     " WHERE offer_id = ?;"));
	db_bind_int(stmt, offer_status_in_db(newstatus));
	db_bind_sha256(stmt, offer_id);
	db_exec_prepared_v2(take(stmt));

	if (!offer_status_active(oldstatus)
	    || offer_status_active(newstatus))
		return;

	stmt = db_prepare_v2(db, SQL("UPDATE invoices"
				     " SET state=?"
				     " WHERE state=? AND local_offer_id = ?;"));
	db_bind_int(stmt, invoice_status_in_db(EXPIRED));
	db_bind_int(stmt, invoice_status_in_db(UNPAID));
	db_bind_sha256(stmt, offer_id);
	db_exec_prepared_v2(take(stmt));
}

enum offer_status wallet_offer_disable(struct wallet *w,
				       const struct sha256 *offer_id,
				       enum offer_status s)
{
	enum offer_status newstatus;

	assert(offer_status_active(s));

	newstatus = offer_status_in_db(s & ~OFFER_STATUS_ACTIVE_F);
	offer_status_update(w->db, offer_id, s, newstatus);

	return newstatus;
}

enum offer_status wallet_offer_enable(struct wallet *w,
				       const struct sha256 *offer_id,
				       enum offer_status s)
{
	enum offer_status newstatus;

	assert(!offer_status_active(s));

	newstatus = offer_status_in_db(s | OFFER_STATUS_ACTIVE_F);
	offer_status_update(w->db, offer_id, s, newstatus);

	return newstatus;
}

void wallet_offer_mark_used(struct db *db, const struct sha256 *offer_id)
{
	struct db_stmt *stmt;
	enum offer_status status;

	stmt = db_prepare_v2(db, SQL("SELECT status"
				     "  FROM offers"
				     " WHERE offer_id = ?;"));
	db_bind_sha256(stmt, offer_id);
	db_query_prepared(stmt);
	if (!db_step(stmt))
		fatal("%s: unknown offer_id %s",
		      __func__,
		      fmt_sha256(tmpctx, offer_id));

	status = offer_status_in_db(db_col_int(stmt, "status"));
	tal_free(stmt);

	if (!offer_status_active(status))
		fatal("%s: offer_id %s not active: status %i",
		      __func__,
		      fmt_sha256(tmpctx, offer_id),
		      status);

	if (!offer_status_used(status)) {
		enum offer_status newstatus;

		if (offer_status_single(status))
			newstatus = OFFER_SINGLE_USE_USED;
		else
			newstatus = OFFER_MULTIPLE_USE_USED;
		offer_status_update(db, offer_id, status, newstatus);
	}
}

bool wallet_invoice_request_create(struct wallet *w,
				   const struct sha256 *invreq_id,
				   const char *bolt12,
				   const struct json_escape *label,
				   enum offer_status status)
{
	struct db_stmt *stmt;

	assert(offer_status_active(status));

	/* Test if already exists. */
	stmt = db_prepare_v2(w->db, SQL("SELECT 1"
					"  FROM invoicerequests"
					" WHERE invreq_id = ?;"));
	db_bind_sha256(stmt, invreq_id);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		db_col_ignore(stmt, "1");
		tal_free(stmt);
		return false;
	}
	tal_free(stmt);

	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO invoicerequests ("
				 "  invreq_id"
				 ", bolt12"
				 ", label"
				 ", status"
				 ") VALUES (?, ?, ?, ?);"));

	db_bind_sha256(stmt, invreq_id);
	db_bind_text(stmt, bolt12);
	if (label)
		db_bind_json_escape(stmt, label);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, offer_status_in_db(status));
	db_exec_prepared_v2(take(stmt));
	return true;
}

char *wallet_invoice_request_find(const tal_t *ctx,
			struct wallet *w,
			const struct sha256 *invreq_id,
			const struct json_escape **label,
			enum offer_status *status)
{
	struct db_stmt *stmt;
	char *bolt12;

	stmt = db_prepare_v2(w->db, SQL("SELECT bolt12, label, status"
					"  FROM invoicerequests"
					" WHERE invreq_id = ?;"));
	db_bind_sha256(stmt, invreq_id);
	db_query_prepared(stmt);

	if (!db_step(stmt)) {
		tal_free(stmt);
		return NULL;
	}

	bolt12 = db_col_strdup(ctx, stmt, "bolt12");
	if (label) {
		if (db_col_is_null(stmt, "label"))
			*label = NULL;
		else
			*label = db_col_json_escape(ctx, stmt, "label");
	} else
		db_col_ignore(stmt, "label");

	if (status)
		*status = offer_status_in_db(db_col_int(stmt, "status"));
	else
		db_col_ignore(stmt, "status");

	tal_free(stmt);
	return bolt12;
}

struct db_stmt *wallet_invreq_id_first(struct wallet *w, struct sha256 *invreq_id)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db, SQL("SELECT invreq_id FROM invoicerequests;"));
	db_query_prepared(stmt);

	return wallet_invreq_id_next(w, stmt, invreq_id);
}

struct db_stmt *wallet_invreq_id_next(struct wallet *w,
				     struct db_stmt *stmt,
				     struct sha256 *invreq_id)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	db_col_sha256(stmt, "invreq_id", invreq_id);
	return stmt;
}

/* If we make an invoice_request inactive */
static void invoice_request_status_update(struct db *db,
					  const struct sha256 *invreq_id,
					  enum offer_status oldstatus,
					  enum offer_status newstatus)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(db, SQL("UPDATE invoicerequests"
				     " SET status=?"
				     " WHERE invreq_id = ?;"));
	db_bind_int(stmt, offer_status_in_db(newstatus));
	db_bind_sha256(stmt, invreq_id);
	db_exec_prepared_v2(take(stmt));
}

enum offer_status wallet_invoice_request_disable(struct wallet *w,
						 const struct sha256 *invreq_id,
						 enum offer_status s)
{
	enum offer_status newstatus;

	assert(offer_status_active(s));

	newstatus = offer_status_in_db(s & ~OFFER_STATUS_ACTIVE_F);
	invoice_request_status_update(w->db, invreq_id, s, newstatus);

	return newstatus;
}

void wallet_invoice_request_mark_used(struct db *db, const struct sha256 *invreq_id)
{
	struct db_stmt *stmt;
	enum offer_status status;

	stmt = db_prepare_v2(db, SQL("SELECT status"
				     "  FROM invoicerequests"
				     " WHERE invreq_id = ?;"));
	db_bind_sha256(stmt, invreq_id);
	db_query_prepared(stmt);
	if (!db_step(stmt))
		fatal("%s: unknown invreq_id %s",
		      __func__,
		      fmt_sha256(tmpctx, invreq_id));

	status = offer_status_in_db(db_col_int(stmt, "status"));
	tal_free(stmt);

	if (!offer_status_active(status))
		fatal("%s: invreq_id %s not active: status %i",
		      __func__,
		      fmt_sha256(tmpctx, invreq_id),
		      status);

	if (!offer_status_used(status)) {
		enum offer_status newstatus;

		if (offer_status_single(status))
			newstatus = OFFER_SINGLE_USE_USED;
		else
			newstatus = OFFER_MULTIPLE_USE_USED;
		invoice_request_status_update(db, invreq_id, status, newstatus);
	}
}

void wallet_datastore_update(struct wallet *w, const char **key, const u8 *data)
{
	bool need_tx = !db_in_transaction(w->db);
	if (need_tx)
		db_begin_transaction(w->db);
	db_datastore_update(w->db, key, data);
	if (need_tx)
		db_commit_transaction(w->db);
}

static void db_datastore_create(struct db *db, const char **key, const u8 *data)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(db,
			     SQL("INSERT INTO datastore VALUES (?, ?, 0);"));

	db_bind_datastore_key(stmt, key);
	db_bind_talarr(stmt, data);
	db_exec_prepared_v2(take(stmt));
}

void wallet_datastore_create(struct wallet *w, const char **key, const u8 *data)
{
	bool need_tx = !db_in_transaction(w->db);
	if (need_tx)
		db_begin_transaction(w->db);
	db_datastore_create(w->db, key, data);
	if (need_tx)
		db_commit_transaction(w->db);
}

static void db_datastore_remove(struct db *db, const char **key)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(db, SQL("DELETE FROM datastore"
				     " WHERE key = ?"));
	db_bind_datastore_key(stmt, key);
	db_exec_prepared_v2(take(stmt));
}

void wallet_datastore_save_utxo_description(struct db *db,
					    const struct bitcoin_outpoint *outpoint,
					    const char *desc)
{
	const char **key = mkdatastorekey(tmpctx,
					  "bookkeeper", "description", "utxo",
					  take(fmt_bitcoin_outpoint(NULL, outpoint)));

	/* In case it's a duplicate, remove first */
	db_datastore_remove(db, key);
	db_datastore_create(db, key, tal_dup_arr(key, u8, (u8 *)desc, strlen(desc), 0));
}

void wallet_datastore_save_payment_description(struct db *db,
					       const struct sha256 *payment_hash,
					       const char *desc)
{
	const char **key = mkdatastorekey(tmpctx,
					  "bookkeeper", "description", "payment",
					  take(fmt_sha256(NULL, payment_hash)));

	/* In case it's a duplicate, remove first */
	db_datastore_remove(db, key);
	db_datastore_create(db, key, tal_dup_arr(key, u8, (u8 *)desc, strlen(desc), 0));
}

void wallet_datastore_remove(struct wallet *w, const char **key)
{
	bool need_tx = !db_in_transaction(w->db);
	if (need_tx)
		db_begin_transaction(w->db);
	db_datastore_remove(w->db, key);
	if (need_tx)
		db_commit_transaction(w->db);
}

u8 *wallet_datastore_get(const tal_t *ctx,
			 struct wallet *w,
			 const char **key,
			 u64 *generation)
{
	bool need_tx = !db_in_transaction(w->db);
	u8 *ret;
	if (need_tx)
		db_begin_transaction(w->db);
	ret = db_datastore_get(ctx, w->db, key, generation);
	if (need_tx)
		db_commit_transaction(w->db);
	return ret;
}

struct db_stmt *wallet_datastore_first(const tal_t *ctx,
				       struct wallet *w,
				       const char **startkey,
				       const char ***key,
				       const u8 **data,
				       u64 *generation)
{
	return db_datastore_first(ctx, w->db, startkey, key, data, generation);
}

struct db_stmt *wallet_datastore_next(const tal_t *ctx,
				      const char **startkey,
				      struct db_stmt *stmt,
				      const char ***key,
				      const u8 **data,
				      u64 *generation)
{
	return db_datastore_next(ctx, stmt, startkey, key, data, generation);
}

/* We use a different query form if we only care about a single channel. */
struct wallet_htlc_iter {
	struct db_stmt *stmt;
	/* Non-zero if they specified it */
	struct short_channel_id scid;
};

struct wallet_htlc_iter *wallet_htlcs_first(const tal_t *ctx,
					    struct wallet *w,
					    const struct channel *chan,
					    const enum wait_index *listindex,
					    u64 liststart,
					    const u32 *listlimit,
					    struct short_channel_id *scid,
					    u64 *htlc_id,
					    int *cltv_expiry,
					    enum side *owner,
					    struct amount_msat *msat,
					    struct sha256 *payment_hash,
					    enum htlc_state *hstate,
					    u64 *created_index,
					    u64 *updated_index)
{
	struct wallet_htlc_iter *i = tal(ctx, struct wallet_htlc_iter);

	if (chan) {
		i->scid = channel_scid_or_local_alias(chan);
		assert(i->scid.u64 != 0);
		assert(chan->dbid != 0);

		if (listindex && *listindex == WAIT_INDEX_UPDATED) {
			i->stmt = db_prepare_v2(w->db,
					SQL("SELECT h.channel_htlc_id"
					    ", h.cltv_expiry"
					    ", h.direction"
					    ", h.msatoshi"
					    ", h.payment_hash"
					    ", h.hstate"
					    ", h.id"
					    ", h.updated_index"
					    " FROM channel_htlcs h"
					    " WHERE channel_id = ?"
					    " AND"
					    "  updated_index >= ?"
					    " ORDER BY h.updated_index ASC"
					    " LIMIT ?;"));
		} else {
			i->stmt = db_prepare_v2(w->db,
					SQL("SELECT h.channel_htlc_id"
					    ", h.cltv_expiry"
					    ", h.direction"
					    ", h.msatoshi"
					    ", h.payment_hash"
					    ", h.hstate"
					    ", h.id"
					    ", h.updated_index"
					    " FROM channel_htlcs h"
					    " WHERE channel_id = ?"
					    " AND"
					    "  id >= ?"
					    " ORDER BY h.id ASC"
					    " LIMIT ?;"));
		}
		db_bind_u64(i->stmt, chan->dbid);
	} else {
		i->scid.u64 = 0;
		if (listindex && *listindex == WAIT_INDEX_UPDATED) {
			i->stmt = db_prepare_v2(w->db,
					SQL("SELECT channels.scid"
					    ", channels.alias_local"
					    ", h.channel_htlc_id"
					    ", h.cltv_expiry"
					    ", h.direction"
					    ", h.msatoshi"
					    ", h.payment_hash"
					    ", h.hstate"
					    ", h.id"
					    ", h.updated_index"
					    " FROM channel_htlcs h"
					    " JOIN channels ON channels.id = h.channel_id"
					    " WHERE channels.state != ?"
					    "   AND h.updated_index >= ?"
					    " ORDER BY h.updated_index ASC"
					    " LIMIT ?;"));
		} else {
			i->stmt = db_prepare_v2(w->db,
					SQL("SELECT channels.scid"
					    ", channels.alias_local"
					    ", h.channel_htlc_id"
					    ", h.cltv_expiry"
					    ", h.direction"
					    ", h.msatoshi"
					    ", h.payment_hash"
					    ", h.hstate"
					    ", h.id"
					    ", h.updated_index"
					    " FROM channel_htlcs h"
					    " JOIN channels ON channels.id = h.channel_id"
					    " WHERE channels.state != ?"
					    "   AND h.id >= ?"
					    " ORDER BY h.id ASC"
					    " LIMIT ?;"));
		}
		db_bind_int(i->stmt, channel_state_in_db(CLOSED));
	}
	db_bind_u64(i->stmt, liststart);
	if (listlimit)
		db_bind_int(i->stmt, *listlimit);
	else
		db_bind_int(i->stmt, INT_MAX);

	/* FIXME: db_prepare should take ctx! */
	tal_steal(i, i->stmt);
	db_query_prepared(i->stmt);

	return wallet_htlcs_next(w, i,
				 scid, htlc_id, cltv_expiry, owner, msat,
				 payment_hash, hstate,
				 created_index, updated_index);
}

struct wallet_htlc_iter *wallet_htlcs_next(struct wallet *w,
					   struct wallet_htlc_iter *iter,
					   struct short_channel_id *scid,
					   u64 *htlc_id,
					   int *cltv_expiry,
					   enum side *owner,
					   struct amount_msat *msat,
					   struct sha256 *payment_hash,
					   enum htlc_state *hstate,
					   u64 *created_index,
					   u64 *updated_index)
{
	if (!db_step(iter->stmt))
		return tal_free(iter);

	if (iter->scid.u64 != 0)
		*scid = iter->scid;
	else {
		if (db_col_is_null(iter->stmt, "channels.scid"))
			*scid = db_col_short_channel_id(iter->stmt, "channels.alias_local");
		else {
			*scid = db_col_short_channel_id(iter->stmt, "channels.scid");
			db_col_ignore(iter->stmt, "channels.alias_local");
		}
	}
	*htlc_id = db_col_u64(iter->stmt, "h.channel_htlc_id");
	if (db_col_int(iter->stmt, "h.direction") == DIRECTION_INCOMING)
		*owner = REMOTE;
	else
		*owner = LOCAL;
	*msat = db_col_amount_msat(iter->stmt, "h.msatoshi");
	db_col_sha256(iter->stmt, "h.payment_hash", payment_hash);
	*cltv_expiry = db_col_int(iter->stmt, "h.cltv_expiry");
	*hstate = db_col_int(iter->stmt, "h.hstate");
	*created_index = db_col_u64(iter->stmt, "h.id");
	*updated_index = db_col_u64(iter->stmt, "h.updated_index");
	return iter;
}

u64 wallet_get_rune_next_unique_id(const tal_t *ctx, struct wallet *wallet)
{
	struct db_stmt *stmt;
	u64 next_unique_id;

	stmt = db_prepare_v2(wallet->db, SQL("SELECT (COALESCE(MAX(id), -1) + 1) FROM runes"));
	db_query_prepared(stmt);
	db_step(stmt);

	next_unique_id = db_col_u64(stmt, "(COALESCE(MAX(id), -1) + 1)");

	tal_free(stmt);
	return next_unique_id;
}

struct rune_blacklist *wallet_get_runes_blacklist(const tal_t *ctx, struct wallet *wallet)
{
	struct db_stmt *stmt;
	struct rune_blacklist *blist = tal_arr(ctx, struct rune_blacklist, 0);

	stmt = db_prepare_v2(wallet->db, SQL("SELECT start_index, end_index FROM runes_blacklist ORDER BY start_index ASC"));
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct rune_blacklist b;
		b.start = db_col_u64(stmt, "start_index");
		b.end = db_col_u64(stmt, "end_index");
		tal_arr_expand(&blist, b);
	}
	tal_free(stmt);
	return blist;
}

static struct timeabs db_col_time_from_nsec(struct db_stmt *stmt, const char *colname)
{
	struct timerel t;
	struct timeabs tabs;

	if (db_col_is_null(stmt, colname))
		t = time_from_nsec(0);
	else
		t = time_from_nsec(db_col_u64(stmt, colname));
	tabs.ts = t.ts;
	return tabs;
}

const char *wallet_get_rune(const tal_t *ctx, struct wallet *wallet, u64 unique_id, struct timeabs *last_used)
{
	struct db_stmt *stmt;
	const char *runestr;

	stmt = db_prepare_v2(wallet->db, SQL("SELECT rune, last_used_nsec FROM runes WHERE id = ?"));
	db_bind_u64(stmt, unique_id);
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		runestr = db_col_strdup(ctx, stmt, "rune");
		*last_used = db_col_time_from_nsec(stmt, "last_used_nsec");
	} else {
		runestr = NULL;
	}
	tal_free(stmt);
	return runestr;
}

/* Migration code needs db, and db does not have last_used_nsec yet */
static const char **db_get_runes(const tal_t *ctx, struct db *db)
{
	struct db_stmt *stmt;
	const char **strs = tal_arr(ctx, const char *, 0);

	stmt = db_prepare_v2(db, SQL("SELECT rune FROM runes"));
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		const char *str = db_col_strdup(strs, stmt, "rune");
		tal_arr_expand(&strs, str);
	}
	tal_free(stmt);
	return strs;
}

/* Wallet has last_used_nsec by now */
const char **wallet_get_runes(const tal_t *ctx, struct wallet *wallet, struct timeabs **last_used)
{
	struct db_stmt *stmt;
	const char **strs = tal_arr(ctx, const char *, 0);

	*last_used = tal_arr(ctx, struct timeabs, 0);
	stmt = db_prepare_v2(wallet->db, SQL("SELECT rune, last_used_nsec FROM runes"));
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		const char *str = db_col_strdup(strs, stmt, "rune");
		tal_arr_expand(&strs, str);
		tal_arr_expand(last_used, db_col_time_from_nsec(stmt, "last_used_nsec"));
	}
	tal_free(stmt);
	return strs;
}

static void db_rune_insert(struct db *db,
			   const struct rune *rune)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(db,
			     SQL("INSERT INTO runes (id, rune) VALUES (?, ?);"));
	db_bind_u64(stmt, atol(rune->unique_id));
	db_bind_text(stmt, rune_to_base64(tmpctx, rune));
	db_exec_prepared_v2(stmt);
	tal_free(stmt);
}

void wallet_rune_insert(struct wallet *wallet, const struct rune *rune)
{
	db_rune_insert(wallet->db, rune);
}

void wallet_rune_update_last_used(struct wallet *wallet, const struct rune *rune, struct timeabs last_used)
{
	struct db_stmt *stmt;
	struct timerel t;

	t.ts = last_used.ts;
	stmt = db_prepare_v2(wallet->db,
			     SQL("UPDATE runes SET last_used_nsec = ? WHERE id = ?;"));
	db_bind_u64(stmt, time_to_nsec(t));
	db_bind_u64(stmt, rune_unique_id(rune));
	db_exec_prepared_v2(stmt);
	tal_free(stmt);
}

/* Hardly a common operation!  Delete and rewrite entire table */
void wallet_set_blacklist(struct wallet *wallet, const struct rune_blacklist *blist)
{
	struct db_stmt *stmt;
	stmt = db_prepare_v2(wallet->db, SQL("DELETE FROM runes_blacklist"));
	db_exec_prepared_v2(take(stmt));

	for (size_t i = 0; i < tal_count(blist); i++) {
		stmt = db_prepare_v2(wallet->db,
				     SQL("INSERT INTO runes_blacklist VALUES (?,?)"));
		db_bind_u64(stmt, blist[i].start);
		db_bind_u64(stmt, blist[i].end);
		db_exec_prepared_v2(take(stmt));
	}
}

void migrate_datastore_commando_runes(struct lightningd *ld, struct db *db)
{
	const char **startkey;

	/* We deleted this from the datastore on migration. */
	startkey = mkdatastorekey(tmpctx, "commando", "rune_counter");
	if (db_datastore_get(tmpctx, db, startkey, NULL))
		db_fatal(db, "Commando runes still present?  Migration removed in v25.02: call Rusty!");
}

void migrate_runes_idfix(struct lightningd *ld, struct db *db)
{
	/* ID fields were wrong.  Pull them all out and put them back */
	const char **runes = db_get_runes(tmpctx, db);
	struct db_stmt *stmt;

	stmt = db_prepare_v2(db, SQL("DELETE FROM runes;"));
	db_exec_prepared_v2(stmt);
	tal_free(stmt);

	for (size_t i = 0; i < tal_count(runes); i++) {
		struct rune *r;

		r = rune_from_base64(tmpctx, runes[i]);
		if (!r)
			db_fatal(db, "Invalid databse rune %s", runes[i]);

		db_rune_insert(db, r);
	}
}

void wallet_set_local_anchor(struct wallet *w,
			     u64 channel_id,
			     const struct local_anchor_info *anchor,
			     u64 remote_index)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db,
			     SQL("INSERT INTO local_anchors VALUES (?,?,?,?,?,?)"));
	db_bind_u64(stmt, channel_id);
	db_bind_u64(stmt, remote_index);
	db_bind_txid(stmt, &anchor->anchor_point.txid);
	db_bind_int(stmt, anchor->anchor_point.n);
	db_bind_amount_sat(stmt, anchor->commitment_fee);
	db_bind_int(stmt, anchor->commitment_weight);
	db_exec_prepared_v2(stmt);
	tal_free(stmt);
}

void wallet_remove_local_anchors(struct wallet *w,
				 u64 channel_id,
				 u64 old_remote_index)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db,
			     SQL("DELETE FROM local_anchors "
				 "WHERE channel_id = ? and commitment_index <= ?;"));
	db_bind_u64(stmt, channel_id);
	db_bind_u64(stmt, old_remote_index);
	db_exec_prepared_v2(stmt);
	tal_free(stmt);
}

struct local_anchor_info *wallet_get_local_anchors(const tal_t *ctx,
						   struct wallet *w,
						   u64 channel_id)
{
	struct db_stmt *stmt;
	struct local_anchor_info *anchors;

	stmt = db_prepare_v2(w->db, SQL("SELECT"
					"  commitment_txid "
					", commitment_anchor_outnum "
					", commitment_fee "
					", commitment_weight "
					"FROM local_anchors"
					" WHERE channel_id = ?;"));
	db_bind_u64(stmt, channel_id);
	db_query_prepared(stmt);

	anchors = tal_arr(ctx, struct local_anchor_info, 0);
	while (db_step(stmt)) {
		struct local_anchor_info a;
		a.commitment_fee = db_col_amount_sat(stmt, "commitment_fee");
		a.commitment_weight = db_col_int(stmt, "commitment_weight");
		db_col_txid(stmt, "commitment_txid", &a.anchor_point.txid);
		a.anchor_point.n = db_col_int(stmt, "commitment_anchor_outnum");
		tal_arr_expand(&anchors, a);
	}
	tal_free(stmt);

	return anchors;
}

struct issued_address_type *wallet_list_addresses(const tal_t *ctx, struct wallet *wallet,
						   u64 liststart, const u32 *listlimit)
{
	struct db_stmt *stmt;
	struct issued_address_type *addresseslist = tal_arr(ctx, struct issued_address_type, 0);
	stmt = db_prepare_v2(wallet->db, SQL("SELECT keyidx, addrtype FROM addresses WHERE keyidx >= ? ORDER BY keyidx LIMIT ?;"));
	db_bind_u64(stmt, liststart);
	if (listlimit)
		db_bind_int(stmt, *listlimit);
	else
		db_bind_int(stmt, INT_MAX);
	db_query_prepared(stmt);
	while(db_step(stmt)) {
		struct issued_address_type a;
		a.keyidx = db_col_u64(stmt, "keyidx");
		a.addrtype = wallet_addrtype_in_db(db_col_int(stmt, "addrtype"));
		tal_arr_expand(&addresseslist, a);
	}
	tal_free(stmt);
	return addresseslist;
}

void db_bind_credit_debit(struct db_stmt *stmt,
			  struct amount_msat credit,
			  struct amount_msat debit)
{
	if (amount_msat_is_zero(debit))
		db_bind_amount_msat(stmt, credit);
	else {
		s64 debit_msats = debit.millisatoshis;  /* Raw: negating */
		assert(amount_msat_is_zero(credit));
		db_bind_s64(stmt, -debit_msats);
	}
}

void db_bind_mvt_account_id(struct db_stmt *stmt,
			    struct db *db,
			    const struct mvt_account_id *account)
{
	if (account->channel) {
		db_bind_u64(stmt, account->channel->dbid);
		db_bind_null(stmt);
	} else {
		db_bind_null(stmt);
		db_bind_u64(stmt, move_accounts_id(db, account->alt_account, true));
	}
}

void db_bind_mvt_tags(struct db_stmt *stmt, struct mvt_tags tags)
{
	assert(mvt_tags_valid(tags));
	db_bind_u64(stmt, tags.bits);
}

static u64 insert_channel_mvt(struct lightningd *ld,
			      struct db *db,
			      const struct channel_coin_mvt *chan_mvt)
{
	struct db_stmt *stmt;
	u64 id;

	stmt = db_prepare_v2(db,
			     SQL("INSERT INTO channel_moves ("
				 " id,"
				 " account_channel_id,"
				 " account_nonchannel_id,"
				 " credit_or_debit,"
				 " tag_bitmap,"
				 " timestamp,"
				 " payment_hash,"
				 " payment_part_id,"
				 " payment_group_id,"
				 " fees) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"));
	id = channel_mvt_index_created(ld, db,
				       &chan_mvt->account,
				       chan_mvt->credit, chan_mvt->debit);
	db_bind_u64(stmt, id);
	db_bind_mvt_account_id(stmt, db, &chan_mvt->account);
	db_bind_credit_debit(stmt, chan_mvt->credit, chan_mvt->debit);
	db_bind_mvt_tags(stmt, chan_mvt->tags);
	db_bind_u64(stmt, chan_mvt->timestamp);
	/* push funding / leases don't have a payment_hash */
	if (chan_mvt->payment_hash)
		db_bind_sha256(stmt, chan_mvt->payment_hash);
	else
		db_bind_null(stmt);
	if (chan_mvt->part_and_group) {
		db_bind_u64(stmt, chan_mvt->part_and_group->part_id);
		db_bind_u64(stmt, chan_mvt->part_and_group->group_id);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}
	db_bind_amount_msat(stmt, chan_mvt->fees);
	db_exec_prepared_v2(take(stmt));

	notify_channel_mvt(ld, chan_mvt, id);
	tal_free_if_taken(chan_mvt);

	return id;
}

/* The push (or lease fee) is recorded together with the channel open, which
 * we can see again on restart or reorg. */
static bool is_duplicate_push(struct db *db,
			      const struct channel_coin_mvt *chan_mvt)
{
	const struct channel *channel = chan_mvt->account.channel;
	enum mvt_tag tag = primary_mvt_tag(chan_mvt->tags);
	struct db_stmt *stmt;

	if (!channel || (tag != MVT_PUSHED && tag != MVT_LEASE_FEE))
		return false;

	/* As in is_duplicate(), a migrated move uses the nonchannel id. */
	stmt = db_prepare_v2(db, SQL("SELECT 1"
				     "  FROM channel_moves"
				     " WHERE tag_bitmap = ?"
				     "   AND (account_channel_id = ?"
				     "        OR account_nonchannel_id = ?);"));
	db_bind_mvt_tags(stmt, chan_mvt->tags);
	db_bind_u64(stmt, channel->dbid);
	db_bind_u64(stmt, move_accounts_id(db,
					   fmt_channel_id(tmpctx, &channel->cid),
					   false));
	db_query_prepared(stmt);

	if (db_step(stmt)) {
		db_col_ignore(stmt, "1");
		tal_free(stmt);
		return true;
	}
	tal_free(stmt);
	return false;
}

void wallet_save_channel_mvt(struct lightningd *ld,
			     const struct channel_coin_mvt *chan_mvt)
{
	if (is_duplicate_push(ld->wallet->db, chan_mvt)) {
		tal_free_if_taken(chan_mvt);
		return;
	}

	insert_channel_mvt(ld, ld->wallet->db, chan_mvt);
}

static u64 insert_chain_mvt(struct lightningd *ld,
			    struct db *db,
			    const struct chain_coin_mvt *chain_mvt)
{
	struct db_stmt *stmt;
	u64 id;

	stmt = db_prepare_v2(db,
			     SQL("INSERT INTO chain_moves ("
				 " id,"
				 " account_channel_id,"
				 " account_nonchannel_id,"
				 " tag_bitmap,"
				 " credit_or_debit,"
				 " timestamp,"
				 " utxo,"
				 " spending_txid,"
				 " peer_id,"
				 " payment_hash,"
				 " block_height,"
				 " output_sat,"
				 " originating_channel_id,"
				 " originating_nonchannel_id,"
				 " output_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
	id = chain_mvt_index_created(ld, db,
				     &chain_mvt->account,
				     chain_mvt->credit, chain_mvt->debit);
	db_bind_u64(stmt, id);
	db_bind_mvt_account_id(stmt, db, &chain_mvt->account);
	db_bind_mvt_tags(stmt, chain_mvt->tags);
	db_bind_credit_debit(stmt, chain_mvt->credit, chain_mvt->debit);
	db_bind_u64(stmt, chain_mvt->timestamp);
	db_bind_outpoint(stmt, &chain_mvt->outpoint);
	if (chain_mvt->spending_txid)
		db_bind_txid(stmt, chain_mvt->spending_txid);
	else
		db_bind_null(stmt);
	if (chain_mvt->peer_id)
		db_bind_node_id(stmt, chain_mvt->peer_id);
	else
		db_bind_null(stmt);
	if (chain_mvt->payment_hash)
		db_bind_sha256(stmt, chain_mvt->payment_hash);
	else
		db_bind_null(stmt);
	db_bind_int(stmt, chain_mvt->blockheight);
	db_bind_amount_sat(stmt, chain_mvt->output_val);
	if (chain_mvt->originating_acct) {
		db_bind_mvt_account_id(stmt, db, chain_mvt->originating_acct);
	} else {
		db_bind_null(stmt);
		db_bind_null(stmt);
	}
	if (chain_mvt->output_count > 0)
		db_bind_int(stmt, chain_mvt->output_count);
	else
		db_bind_null(stmt);
	db_exec_prepared_v2(take(stmt));
	return id;
}

static struct mvt_tags db_col_mvt_tags(struct db_stmt *stmt,
				       const char *colname)
{
	struct mvt_tags tags;
	tags.bits = db_col_u64(stmt, colname);
	assert(mvt_tags_valid(tags));
	return tags;
}

static bool find_duplicate_chain_move(struct db *db,
				      const char *nonchannel_acctname,
				      /* 0 if none */
				      u64 channel_dbid,
				      const struct bitcoin_outpoint *outpoint,
				      /* optional */
				      const struct bitcoin_txid *spending_txid,
				      struct mvt_tags tags,
				      u64 id_ceiling)
{
	struct db_stmt *stmt;
	u64 nonchannel_id;

	nonchannel_id = move_accounts_id(db, nonchannel_acctname, false);

	stmt = db_prepare_v2(db,
			     SQL("SELECT"
				 "  spending_txid, tag_bitmap, account_channel_id, account_nonchannel_id"
				 " FROM chain_moves"
				 " WHERE "
				 "  utxo = ?"
				 " AND "
				 "  id < ?"));
	db_bind_outpoint(stmt, outpoint);
	db_bind_u64(stmt, id_ceiling);
	db_query_prepared(stmt);

	/* Check that spending_txid and primary_tag match.  We could
	 * probably just match on spending_txid, but this is robust. */
	while (db_step(stmt)) {
		struct mvt_tags these_tags;
		u64 this_nonchannel_id, this_channel_id;
		bool have_spending_txid;

		/* Access this now so it never complains we don't */
		these_tags = db_col_mvt_tags(stmt, "tag_bitmap");
		have_spending_txid = !db_col_is_null(stmt, "spending_txid");
		this_nonchannel_id = db_col_is_null(stmt, "account_nonchannel_id") ? 0 : db_col_u64(stmt, "account_nonchannel_id");
		this_channel_id = db_col_is_null(stmt, "account_channel_id") ? 0 : db_col_u64(stmt, "account_channel_id");

		/* Either nonchannel id, or channel id must match */
		if (nonchannel_id != this_nonchannel_id
		    && channel_dbid != this_channel_id) {
			continue;
		}

		/* spending_txid must match */
		if (spending_txid) {
			struct bitcoin_txid txid;
			if (!have_spending_txid)
				continue;
			db_col_txid(stmt, "spending_txid", &txid);
			/* This would only happen for reorgs */
			if (!bitcoin_txid_eq(&txid, spending_txid))
				continue;
		} else {
			if (have_spending_txid)
				continue;
		}

		/* Tags must match */
		if (primary_mvt_tag(these_tags) != primary_mvt_tag(tags))
			continue;

		/* It's a duplicate. */
		tal_free(stmt);
		return true;
	}
	tal_free(stmt);
	return false;
}

static bool is_duplicate(struct db *db, const struct chain_coin_mvt *chain_mvt)
{
	const char *nonchannel_acctname;
	u64 channel_dbid;

	/* If we migrated in account_migration.c, it will use the
	 * nonchannel id!  But we don't worry about adding a
	 * non-channel which conflicts with a channel. */
	if (chain_mvt->account.channel) {
		nonchannel_acctname = fmt_channel_id(tmpctx, &chain_mvt->account.channel->cid);
		channel_dbid = chain_mvt->account.channel->dbid;
	} else {
		nonchannel_acctname = chain_mvt->account.alt_account;
		channel_dbid = 0;
	}

	return find_duplicate_chain_move(db, nonchannel_acctname,
					 channel_dbid,
					 &chain_mvt->outpoint,
					 chain_mvt->spending_txid,
					 chain_mvt->tags,
					 INT64_MAX);
}

void wallet_save_chain_mvt(struct lightningd *ld,
			   const struct chain_coin_mvt *chain_mvt)
{
	u64 id;

	/* On restart, we do chain replay.  For this (and other
	 * reorgs) we need to de-duplicate here.  The other db tables
	 * do this by deleting old entries on reorg, but we never
	 * delete. */
	if (is_duplicate(ld->wallet->db, chain_mvt))
		goto out;

	id = insert_chain_mvt(ld, ld->wallet->db, chain_mvt);
	notify_chain_mvt(ld, chain_mvt, id);
out:
	tal_free_if_taken(chain_mvt);
}

static void db_cols_account(struct db_stmt *stmt,
			    struct lightningd *ld,
			    const char *channel_colname,
			    const char *nonnonchannel_colname,
			    struct mvt_account_id *account)
{
	if (db_col_is_null(stmt, channel_colname)) {
		account->channel = NULL;
		account->alt_account = db_col_strdup(account, stmt, nonnonchannel_colname);
	} else {
		account->alt_account = NULL;
		db_col_ignore(stmt, nonnonchannel_colname);
		account->channel = channel_by_dbid(ld, db_col_u64(stmt, channel_colname));
		assert(account->channel);
	}
}

static void db_col_credit_or_debit(struct db_stmt *stmt,
				   const char *colname,
				   struct amount_msat *credit,
				   struct amount_msat *debit)
{
	s64 amount = db_col_s64(stmt, colname);
	if (amount < 0) {
		*credit = AMOUNT_MSAT(0);
		*debit = amount_msat(-amount);
	} else {
		*credit = amount_msat(amount);
		*debit = AMOUNT_MSAT(0);
	}
}

struct chain_coin_mvt *wallet_chain_move_extract(const tal_t *ctx,
						 struct db_stmt *stmt,
						 struct lightningd *ld,
						 u64 *id)
{
	struct chain_coin_mvt *chain_mvt = tal(ctx, struct chain_coin_mvt);

	*id = db_col_u64(stmt, "chain_moves.id");
	db_cols_account(stmt, ld,
			"account_channel_id", "ma1.name",
			&chain_mvt->account);
	chain_mvt->tags = db_col_mvt_tags(stmt, "tag_bitmap");
	db_col_credit_or_debit(stmt, "credit_or_debit",
			       &chain_mvt->credit,
			       &chain_mvt->debit);
	chain_mvt->timestamp = db_col_u64(stmt, "timestamp");
	db_col_outpoint(stmt, "utxo", &chain_mvt->outpoint);

	if (db_col_is_null(stmt, "spending_txid"))
		chain_mvt->spending_txid = NULL;
	else {
		/* Need non-const for db_col_txid */
		struct bitcoin_txid *txid;
		chain_mvt->spending_txid = txid = tal(chain_mvt, struct bitcoin_txid);
		db_col_txid(stmt, "spending_txid", txid);
	}
	if (db_col_is_null(stmt, "peer_id"))
		chain_mvt->peer_id = NULL;
	else {
		/* Need non-const temporary */
		struct node_id *peer_id;
		chain_mvt->peer_id = peer_id = tal(chain_mvt, struct node_id);
		db_col_node_id(stmt, "peer_id", peer_id);
	}
	if (db_col_is_null(stmt, "payment_hash"))
		chain_mvt->payment_hash = NULL;
	else {
		/* Need non-const temporary */
		struct sha256 *ph;
		chain_mvt->payment_hash = ph = tal(chain_mvt, struct sha256);
		db_col_sha256(stmt, "payment_hash", ph);
	}
	chain_mvt->blockheight = db_col_int(stmt, "block_height");
	if (db_col_is_null(stmt, "originating_channel_id") && db_col_is_null(stmt, "ma2.name")) {
		chain_mvt->originating_acct = NULL;
	} else {
		/* Need non-const temporary */
		struct mvt_account_id *acct;
		chain_mvt->originating_acct = acct = tal(chain_mvt, struct mvt_account_id);
		db_cols_account(stmt, ld,
				"originating_channel_id", "ma2.name",
				acct);
	}
	chain_mvt->output_val = db_col_amount_sat(stmt, "output_sat");
	if (db_col_is_null(stmt, "output_count"))
		chain_mvt->output_count = 0;
	else
		chain_mvt->output_count = db_col_int(stmt, "output_count");

	return chain_mvt;
}

struct db_stmt *wallet_chain_moves_first(struct wallet *wallet,
					 u64 liststart,
					 u32 *listlimit)
{
	struct db_stmt *stmt = db_prepare_v2(wallet->db,
					     SQL("SELECT"
						 " chain_moves.id"
						 ", account_channel_id"
						 ", ma1.name"
						 ", tag_bitmap"
						 ", credit_or_debit"
						 ", timestamp"
						 ", utxo"
						 ", spending_txid"
						 ", peer_id"
						 ", payment_hash"
						 ", block_height"
						 ", output_sat"
						 ", originating_channel_id"
						 ", ma2.name"
						 ", output_count"
						 " FROM chain_moves"
						 " LEFT JOIN"
						 "  move_accounts ma1 ON account_nonchannel_id = ma1.id"
						 " LEFT JOIN"
						 "  move_accounts ma2 ON originating_nonchannel_id = ma2.id"
						 " WHERE chain_moves.id >= ?"
						 " ORDER BY chain_moves.id"
						 " LIMIT ?;"));
	db_bind_u64(stmt, liststart);
	if (listlimit)
		db_bind_int(stmt, *listlimit);
	else
		db_bind_int(stmt, INT_MAX);
	db_query_prepared(stmt);
	return wallet_chain_moves_next(wallet, stmt);
}

struct db_stmt *wallet_chain_moves_next(struct wallet *wallet, struct db_stmt *stmt)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	return stmt;
}

struct channel_coin_mvt *wallet_channel_move_extract(const tal_t *ctx,
						     struct db_stmt *stmt,
						     struct lightningd *ld,
						     u64 *id)
{
	struct channel_coin_mvt *chan_mvt = tal(ctx, struct channel_coin_mvt);

	*id = db_col_u64(stmt, "channel_moves.id");
	db_cols_account(stmt, ld,
			"account_channel_id", "ma.name",
			&chan_mvt->account);
	db_col_credit_or_debit(stmt, "credit_or_debit",
			       &chan_mvt->credit,
			       &chan_mvt->debit);
	chan_mvt->tags = db_col_mvt_tags(stmt, "tag_bitmap");
	chan_mvt->timestamp = db_col_u64(stmt, "timestamp");
	if (db_col_is_null(stmt, "payment_hash"))
		chan_mvt->payment_hash = NULL;
	else {
		/* Need non-const temporary */
		struct sha256 *ph;
		chan_mvt->payment_hash = ph = tal(chan_mvt, struct sha256);
		db_col_sha256(stmt, "payment_hash", ph);
	}
	if (db_col_is_null(stmt, "payment_part_id")) {
		db_col_ignore(stmt, "payment_group_id");
		chan_mvt->part_and_group = NULL;
	} else {
		/* Non-const temporary */
		struct channel_coin_mvt_id *pandg;
		chan_mvt->part_and_group = pandg = tal(chan_mvt, struct channel_coin_mvt_id);
		pandg->part_id = db_col_u64(stmt, "payment_part_id");
		pandg->group_id = db_col_u64(stmt, "payment_group_id");
	}
	chan_mvt->fees = db_col_amount_msat(stmt, "fees");
	return chan_mvt;
}

struct db_stmt *wallet_channel_moves_first(struct wallet *wallet,
					   u64 liststart,
					   u32 *listlimit)
{
	struct db_stmt *stmt = db_prepare_v2(wallet->db,
					     SQL("SELECT"
						 " channel_moves.id"
						 ", account_channel_id"
						 ", ma.name"
						 ", credit_or_debit"
						 ", tag_bitmap"
						 ", timestamp"
						 ", payment_hash"
						 ", payment_part_id"
						 ", payment_group_id"
						 ", fees"
						 " FROM channel_moves"
						 " LEFT JOIN"
						 "  move_accounts ma ON account_nonchannel_id = ma.id"
						 " WHERE channel_moves.id >= ?"
						 " ORDER BY channel_moves.id"
						 " LIMIT ?;"));
	db_bind_u64(stmt, liststart);
	if (listlimit)
		db_bind_int(stmt, *listlimit);
	else
		db_bind_int(stmt, INT_MAX);
	db_query_prepared(stmt);
	return wallet_channel_moves_next(wallet, stmt);
}

struct db_stmt *wallet_channel_moves_next(struct wallet *wallet, struct db_stmt *stmt)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	return stmt;
}

struct db_stmt *wallet_network_events_first(struct wallet *w,
					    const struct node_id *specific_id,
					    u64 liststart,
					    u32 *listlimit)
{
	struct db_stmt *stmt;

	if (specific_id) {
		stmt = db_prepare_v2(w->db,
				     SQL("SELECT"
					 " id"
					 ", peer_id"
					 ", type"
					 ", reason"
					 ", timestamp"
					 ", duration_nsec"
					 ", connect_attempted"
					 " FROM network_events"
					 " WHERE peer_id = ? AND id >= ?"
					 " ORDER BY id"
					 " LIMIT ?;"));
		db_bind_node_id(stmt, specific_id);
	} else {
		stmt = db_prepare_v2(w->db,
				     SQL("SELECT"
					 " id"
					 ", peer_id"
					 ", type"
					 ", reason"
					 ", timestamp"
					 ", duration_nsec"
					 ", connect_attempted"
					 " FROM network_events"
					 " WHERE id >= ?"
					 " ORDER BY id"
					 " LIMIT ?;"));
	}
	db_bind_u64(stmt, liststart);
	if (listlimit)
		db_bind_int(stmt, *listlimit);
	else
		db_bind_int(stmt, INT_MAX);
	db_query_prepared(stmt);
	return wallet_channel_moves_next(w, stmt);
}

const char *network_event_name(enum network_event n)
{
	switch (n) {
	case NETWORK_EVENT_CONNECT:
		return "connect";
	case NETWORK_EVENT_CONNECTFAIL:
		return "connect_fail";
	case NETWORK_EVENT_PING:
		return "ping";
	case NETWORK_EVENT_DISCONNECT:
		return "disconnect";
	}
	fatal("%s: %u is invalid", __func__, n);
}

struct db_stmt *wallet_network_events_next(struct wallet *w,
					  struct db_stmt *stmt)
{
	if (!db_step(stmt))
		return tal_free(stmt);

	return stmt;
}

void wallet_network_events_extract(const tal_t *ctx,
				   struct db_stmt *stmt,
				   u64 *id,
				   struct node_id *peer_id,
				   u64 *timestamp,
				   enum network_event *etype,
				   const char **reason,
				   u64 *duration_nsec,
				   bool *connect_attempted)
{
	*id = db_col_u64(stmt, "id");
	db_col_node_id(stmt, "peer_id", peer_id);
	*etype = network_event_in_db(db_col_int(stmt, "type"));
	*timestamp = db_col_u64(stmt, "timestamp");
	*reason = db_col_strdup_optional(ctx, stmt, "reason");
	*duration_nsec = db_col_u64(stmt, "duration_nsec");
	*connect_attempted = db_col_int(stmt, "connect_attempted");
}

static u64 network_event_index_inc(struct lightningd *ld,
				   /* NULL means it's being created */
				   const u64 *created_index,
				   const enum network_event *etype,
				   const struct node_id *peer_id,
				   enum wait_index idx)
{
	return wait_index_increment(ld, ld->wallet->db,
				    WAIT_SUBSYSTEM_NETWORKEVENTS, idx,
				    /* "" is a magic value meaning 'current val' */
				    "=created_index", created_index ? tal_fmt(tmpctx, "%"PRIu64, *created_index) : "",
				    "type", etype ? network_event_name(*etype) : NULL,
				    "peer_id", peer_id ? fmt_node_id(tmpctx, peer_id) : NULL,
				    NULL);
}

static u64 network_event_index_created(struct lightningd *ld,
				       enum network_event etype,
				       const struct node_id *peer_id)
{
	return network_event_index_inc(ld, NULL,
				       &etype, peer_id,
				       WAIT_INDEX_CREATED);
}

static void network_event_index_deleted(struct lightningd *ld,
					u64 created_index)
{
	network_event_index_inc(ld, &created_index, NULL, NULL,
				WAIT_INDEX_DELETED);
}

/* Put the next network event into the db */
void wallet_save_network_event(struct lightningd *ld,
			       const struct node_id *peer_id,
			       enum network_event etype,
			       const char *reason,
			       u64 duration_nsec,
			       bool connect_attempted)
{
	u64 id;
	struct db_stmt *stmt;

	stmt = db_prepare_v2(ld->wallet->db,
			     SQL("INSERT INTO network_events ("
				 " id,"
				 " peer_id,"
				 " type, "
				 " timestamp,"
				 " reason,"
				 " duration_nsec,"
				 " connect_attempted) VALUES "
				 "(?, ?, ?, ?, ?, ?, ?);"));
	id = network_event_index_created(ld, etype, peer_id);
	db_bind_u64(stmt, id);
	db_bind_node_id(stmt, peer_id);
	db_bind_int(stmt, network_event_in_db(etype));
	db_bind_u64(stmt, clock_time().ts.tv_sec);
	if (reason)
		db_bind_text(stmt, reason);
	else
		db_bind_null(stmt);
	db_bind_u64(stmt, duration_nsec);
	db_bind_int(stmt, connect_attempted);
	db_exec_prepared_v2(take(stmt));
}

bool wallet_network_event_delete(struct wallet *w, u64 created_index)
{
	struct db_stmt *stmt;
	bool changed;

	stmt = db_prepare_v2(w->db,
			     SQL("DELETE FROM network_events"
				 " WHERE id = ?"));
	db_bind_u64(stmt, created_index);
	db_exec_prepared_v2(stmt);

	changed = db_count_changes(stmt) != 0;
	tal_free(stmt);

	if (changed) {
		/* FIXME: We don't set other details here, since that
		 * would need an extra lookup */
		network_event_index_deleted(w->ld, created_index);
	}

	return changed;

}

struct missing {
	size_t num_found;
	struct missing_addr *addrs;
};

struct missing_addr {
	u64 keyidx;
	const u8 *scriptpubkey;
};

static void mutual_close_p2pkh_catch(struct bitcoind *bitcoind,
				     u32 height,
				     struct bitcoin_blkid *blkid,
				     struct bitcoin_block *blk,
				     struct missing *missing)
{
	struct wallet *w = bitcoind->ld->wallet;

	/* Are we finished? */
	if (!blkid) {
		log_broken(bitcoind->ld->log,
			   "Rescan finished! %zu outputs recovered.  Let's never do that again.",
			   missing->num_found);
		db_set_intvar(w->db, "needs_p2wpkh_close_rescan", 0);
		/* Call is allocated off of this, so we can't free just yet */
		tal_steal(tmpctx, missing);
		return;
	}

	log_debug(bitcoind->ld->log, "Mutual close p2wpkh recovery block %u", height);
	for (size_t i = 0; i < tal_count(blk->tx); i++) {
		const struct wally_tx *wtx = blk->tx[i]->wtx;
		for (size_t outnum = 0; outnum < wtx->num_outputs; outnum++) {
			const struct wally_tx_output *txout = &wtx->outputs[outnum];
			for (size_t n = 0; n < tal_count(missing->addrs); n++) {
				struct bitcoin_outpoint outp;
				if (!memeq(txout->script, txout->script_len,
					   missing->addrs[n].scriptpubkey,
					   tal_bytelen(missing->addrs[n].scriptpubkey)))
					continue;
				got_utxo(w, missing->addrs[n].keyidx, ADDR_BECH32,
					 wtx, outnum, i == 0, height, &outp);
				log_broken(bitcoind->ld->log, "Rescan found %s!",
					   fmt_bitcoin_outpoint(tmpctx, &outp));
				missing->num_found++;
			}
		}
	}

	/* Next block! */
	bitcoind_getrawblockbyheight(missing, bitcoind, height + 1,
				     mutual_close_p2pkh_catch, missing);
}

void wallet_begin_old_close_rescan(struct lightningd *ld)
{
	struct db_stmt *stmt;
	u32 earliest_block = UINT32_MAX;
	struct missing *missing;
	int v = db_get_intvar(ld->wallet->db, "needs_p2wpkh_close_rescan", -1);
	if (v == 0)
		return;
	assert(v == 1);

	/* Channels where we might have already seen a mutual close,
	 * which said their key was only taproot, but we didn't see an
	 * output, may actually have closed to the p2wpkh address.
	 * Some debugging help with ChatGPT here!
	 */
	stmt = db_prepare_v2(ld->wallet->db,
			     SQL("SELECT "
				 " full_channel_id"
				 ", state"
				 ", scid"
				 ", shutdown_keyidx_local"
				 " FROM channels"
				 " JOIN addresses"
				 "  ON channels.shutdown_keyidx_local = addresses.keyidx"
				 " WHERE addresses.addrtype = ?"
				 " AND NOT EXISTS ("
				 "    SELECT 1"
				 "    FROM outputs"
				 "    WHERE outputs.keyindex = addresses.keyidx"
				 ");"));
	db_bind_int(stmt, wallet_addrtype_in_db(ADDR_P2TR));
	db_query_prepared(stmt);

	missing = tal(tmpctx, struct missing);
	missing->num_found = 0;
	missing->addrs = tal_arr(missing, struct missing_addr, 0);
	while (db_step(stmt)) {
		enum channel_state state;
		struct short_channel_id scid;
		struct channel_id cid;
		struct missing_addr maddr;
		struct ext_key ext;

		state = channel_state_in_db(db_col_int(stmt, "state"));
		switch (state) {
		case DUALOPEND_OPEN_INIT:
		case CHANNELD_AWAITING_LOCKIN:
		case CHANNELD_NORMAL:
		case CHANNELD_SHUTTING_DOWN:
		case CLOSINGD_SIGEXCHANGE:
		case DUALOPEND_OPEN_COMMITTED:
		case DUALOPEND_AWAITING_LOCKIN:
		case CHANNELD_AWAITING_SPLICE:
		case DUALOPEND_OPEN_COMMIT_READY:
			db_col_ignore(stmt, "full_channel_id");
			db_col_ignore(stmt, "scid");
			db_col_ignore(stmt, "shutdown_keyidx_local");
			continue;
		/* States where we may have already seen close */
		case CLOSINGD_COMPLETE:
		case AWAITING_UNILATERAL:
		case FUNDING_SPEND_SEEN:
		case ONCHAIN:
		case CLOSED:
			db_col_channel_id(stmt, "full_channel_id", &cid);
			maddr.keyidx = db_col_u64(stmt, "shutdown_keyidx_local");

			/* This can happen with zeroconf, but it's unusual.  In that case
			 * we haven't even seen the open, let alone the close.*/
			if (db_col_is_null(stmt, "scid"))
				continue;

			/* Don't search for close before open */
			scid = db_col_short_channel_id(stmt, "scid");
			if (short_channel_id_blocknum(scid) < earliest_block)
				earliest_block = short_channel_id_blocknum(scid);

			if (bip32_key_from_parent(ld->bip32_base, maddr.keyidx,
						  BIP32_FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH,
						  &ext) != WALLY_OK) {
				abort();
			}
			maddr.scriptpubkey = scriptpubkey_p2wpkh_derkey(missing, ext.pub_key);
			tal_arr_expand(&missing->addrs, maddr);
		}
	}
	tal_free(stmt);

	/* No results?  We didn't have a problem, never test again. */
	if (tal_count(missing->addrs) == 0) {
		db_set_intvar(ld->wallet->db, "needs_p2wpkh_close_rescan", 0);
		return;
	}

	/* We only released 24.11 in December, so don't go back before
	* block 870000 which was mid-November */
	if (streq(chainparams->network_name, "bitcoin") && earliest_block < 870000)
		earliest_block = 870000;

	log_broken(ld->log,
		   "Potentially missing %zu outputs from previous closes: scanning from block %u",
		   tal_count(missing->addrs), earliest_block);

	/* This is not a leak, though it may take a while! */
	tal_steal(ld, notleak(missing));
	bitcoind_getrawblockbyheight(missing, ld->topology->bitcoind, earliest_block,
				     mutual_close_p2pkh_catch, missing);
}

/* An existing node without accounting.  Fill in what we have so far. */
void migrate_setup_coinmoves(struct lightningd *ld, struct db *db)
{
	/* This migration runs at v25.09, before our_outputs exists (v26.04).
	 * Read confirmed, unspent wallet-owned UTXOs from the legacy outputs
	 * table directly. */
	struct utxo **utxos = tal_arr(tmpctx, struct utxo *, 0);
	struct db_stmt *stmt;
	u64 base_timestamp = clock_time().ts.tv_sec - 2;

	stmt = db_prepare_v2(db,
		SQL("SELECT prev_out_tx, prev_out_index, value,"
		    "       confirmation_height"
		    " FROM outputs"
		    " WHERE status != 2"	/* not spent */
		    "   AND confirmation_height IS NOT NULL"
		    "   AND spend_height IS NULL;"));
	db_query_prepared(stmt);
	while (db_step(stmt)) {
		struct utxo *utxo = tal(utxos, struct utxo);
		u32 confirmation_height;

		db_col_txid(stmt, "prev_out_tx", &utxo->outpoint.txid);
		utxo->outpoint.n = db_col_int(stmt, "prev_out_index");
		utxo->amount = db_col_amount_sat(stmt, "value");
		confirmation_height = db_col_int(stmt,
						 "confirmation_height");
		utxo->blockheight
			= tal_dup(utxo, u32, &confirmation_height);
		tal_arr_expand(&utxos, utxo);
	}
	tal_free(stmt);

	for (size_t i = 0; i < tal_count(utxos); i++) {
		struct chain_coin_mvt *mvt;

		/* Only confirmed ones */
		if (!utxos[i]->blockheight)
			continue;
		mvt = new_coin_wallet_deposit(tmpctx,
					       &utxos[i]->outpoint,
					       *utxos[i]->blockheight,
					       utxos[i]->amount,
					       mk_mvt_tags(MVT_DEPOSIT));
		/* Fixed timestamp, after channel_open but before journal. */
		mvt->timestamp = base_timestamp + 1;
		insert_chain_mvt(ld, db, mvt);
	}

	/* Now channels.  We create the open event, and then pushed/leased,
	 * the finally fixup with a journal entry. */
	stmt = db_prepare_v2(db, SQL("SELECT"
				     "  p.node_id"
				     ", scid"
				     ", full_channel_id"
				     ", funding_tx_id"
				     ", funding_tx_outnum"
				     ", funder"
				     ", push_msatoshi"
				     ", lease_commit_sig"
				     ", funding_satoshi"
				     ", our_funding_satoshi"
				     ", msatoshi_local"
				     " FROM channels c"
				     " JOIN peers p ON c.peer_id = p.id"
				     " WHERE c.scid IS NOT NULL"
				     "   AND c.state != ?;"));
	db_bind_int(stmt, CLOSED);
	db_query_prepared(stmt);

	while (db_step(stmt)) {
		struct chain_coin_mvt *mvt;
		struct bitcoin_outpoint funding;
		struct channel_id cid;
		struct node_id peerid;
		struct amount_sat funding_sat, our_funding_sat;
		struct amount_msat start_balance, our_msat, push_msat;
		struct short_channel_id scid;
		enum side opener;
		bool is_leased;

		db_col_node_id(stmt, "p.node_id", &peerid);
		scid = db_col_short_channel_id(stmt, "scid");
		db_col_txid(stmt, "funding_tx_id", &funding.txid);
		funding.n = db_col_int(stmt, "funding_tx_outnum");
		db_col_channel_id(stmt, "full_channel_id", &cid);
		opener = db_col_int(stmt, "funder");
		funding_sat = db_col_amount_sat(stmt, "funding_satoshi");
		our_funding_sat = db_col_amount_sat(stmt, "our_funding_satoshi");
		push_msat = db_col_amount_msat(stmt, "push_msatoshi");
		is_leased = !db_col_is_null(stmt, "lease_commit_sig");
		our_msat = db_col_amount_msat(stmt, "msatoshi_local");

		/* If funds were pushed, add/sub them from the starting balance */
		if (opener == LOCAL) {
			if (!amount_sat_sub_msat(&start_balance,
						 our_funding_sat, push_msat))
				abort();
		} else {
			if (!amount_msat_add_sat(&start_balance,
						 push_msat, our_funding_sat))
				abort();
		}
		mvt = new_coin_channel_open_general(tmpctx,
						    NULL,
						    &cid,
						    /* We ensure strict ordering of events */
						    base_timestamp,
						    &funding,
						    &peerid,
						    short_channel_id_blocknum(scid),
						    start_balance,
						    funding_sat,
						    opener == LOCAL,
						    is_leased);
		insert_chain_mvt(ld, db, mvt);

		/* If we pushed, mark that transfer in channel. */
		if (!amount_msat_is_zero(push_msat)) {
			struct channel_coin_mvt *chan_mvt;

			chan_mvt = new_coin_channel_push_general(tmpctx,
								 NULL,
								 &cid,
								 base_timestamp + 1,
								 opener == REMOTE ? COIN_CREDIT : COIN_DEBIT,
								 push_msat,
								 is_leased
								 ? mk_mvt_tags(MVT_LEASE_FEE)
								 : mk_mvt_tags(MVT_PUSHED));
			insert_channel_mvt(ld, db, chan_mvt);
		}

		/* If our funds are not exactly what we expect, journal entry to adjust */
		if (!amount_msat_eq(our_msat, start_balance)) {
			struct amount_msat diff;
			enum coin_mvt_dir direction;
			struct channel_coin_mvt *chan_mvt;
			if (amount_msat_sub(&diff, our_msat, start_balance))
				direction = COIN_CREDIT;
			else {
				if (!amount_msat_sub(&diff, start_balance, our_msat))
					abort();
				direction = COIN_DEBIT;
			}

			chan_mvt = new_channel_coin_mvt_general(tmpctx, NULL, &cid,
								base_timestamp + 2,
								NULL, NULL, NULL,
								direction,
								diff,
								mk_mvt_tags(MVT_JOURNAL),
								AMOUNT_MSAT(0));
			insert_channel_mvt(ld, db, chan_mvt);
		}
	}
	tal_free(stmt);
}

/* When we imported from accounts.db, we always used a reference into
 * the move_accounts table (via account_nonchannel_id).  But (on
 * replay) if a channel was live, we used the reference into the
 * channels table (via account_channel_id) and our duplicate detection
 * didn't trigger.  Now we need to get rid of such duplicates.
 *
 * Note that if the channel is now CLOSED, the references to account_channel_id
 * will have been converted to references using account_nonchannel_id. */
void migrate_remove_chain_moves_duplicates(struct lightningd *ld, struct db *db)
{
	/* This is O(n^2) but there just aren't that many! */
	u64 *to_delete = tal_arr(tmpctx, u64, 0);
	struct db_stmt *stmt;

	/* Gather */
	stmt = db_prepare_v2(db, SQL("SELECT"
				     " chain_moves.id,"
				     " utxo,"
				     " spending_txid,"
				     " tag_bitmap,"
				     " account_channel_id,"
				     " channels.full_channel_id,"
				     " move_accounts.name"
				     " FROM chain_moves "
				     " LEFT JOIN move_accounts "
				     "  ON move_accounts.id = chain_moves.account_nonchannel_id "
				     " LEFT JOIN channels "
				     "  ON channels.id = chain_moves.account_channel_id "
				     " ORDER BY move_accounts.id;"));
	db_query_prepared(stmt);
	while (db_step(stmt)) {
		struct bitcoin_outpoint outpoint;
		u64 id, channel_dbid;
		struct bitcoin_txid *spending_txid;
		struct mvt_tags tags;
		const char *nonchannel_acctname;

		id = db_col_u64(stmt, "chain_moves.id");
		db_col_outpoint(stmt, "utxo", &outpoint);
		if (db_col_is_null(stmt, "spending_txid"))
			spending_txid = NULL;
		else {
			spending_txid = tal(tmpctx, struct bitcoin_txid);
			db_col_txid(stmt, "spending_txid", spending_txid);
		}
		tags = db_col_mvt_tags(stmt, "tag_bitmap");
		if (db_col_is_null(stmt, "account_channel_id")) {
			channel_dbid = 0;
			nonchannel_acctname = db_col_strdup(tmpctx, stmt, "move_accounts.name");
			db_col_ignore(stmt, "channels.full_channel_id");
 		} else {
			struct channel_id cid;
			channel_dbid = db_col_u64(stmt, "account_channel_id");
			db_col_channel_id(stmt, "channels.full_channel_id", &cid);
			nonchannel_acctname = fmt_channel_id(tmpctx, &cid);
		}

		if (find_duplicate_chain_move(db, nonchannel_acctname,
					      channel_dbid,
					      &outpoint,
					      spending_txid,
					      tags,
					      id)) {
			log_unusual(ld->log,
				    "Deleting redundant chain_moves %"PRIu64" for account %s",
				    id, nonchannel_acctname);
			tal_arr_expand(&to_delete, id);
		}
	}
	tal_free(stmt);

	/* Do the delete.  We do it separately to avoid any db issues
	 * while iterating */
	for (size_t i = 0; i < tal_count(to_delete); i++) {
		stmt = db_prepare_v2(db,
				     SQL("DELETE FROM chain_moves "
					 "WHERE id = ?;"));
		db_bind_u64(stmt, to_delete[i]);
		db_exec_prepared_v2(take(stmt));
	}
}

/* ====================================================================
 * bwatch-driven wallet recording.
 *
 * When bwatch reports that a wallet-owned scriptpubkey appeared in a block
 * (or that a previously-seen output was reorged away), the dispatch table
 * in lightningd/watchman calls into the helpers below.  They write to the
 * `our_outputs` and `our_txs` tables, which the wallet reads; every write
 * is also mirrored into the legacy `outputs` / `transactions` tables so a
 * downgraded binary finds them up to date.  The mirroring (and the legacy
 * tables) go away once chaintopology does.
 * ==================================================================== */

/* Map a wallet output script to its address type.  Returns false if it's
 * not a form the wallet issues. */
static bool addrtype_from_script(const u8 *script, size_t script_len,
				 enum addrtype *addrtype)
{
	if (is_p2wpkh(script, script_len, NULL))
		*addrtype = ADDR_BECH32;
	else if (is_p2tr(script, script_len, NULL))
		*addrtype = ADDR_P2TR;
	else if (is_p2sh(script, script_len, NULL))
		*addrtype = ADDR_P2SH_SEGWIT;
	else
		return false;
	return true;
}

/* Owner-string form component for a concrete (single-form) addrtype. */
static const char *spk_owner_form(enum addrtype addrtype)
{
	switch (addrtype) {
	case ADDR_BECH32:
		return "p2wpkh";
	case ADDR_P2TR:
		return "p2tr";
	case ADDR_P2SH_SEGWIT:
		return "p2sh_p2wpkh";
	case ADDR_ALL:
		break;
	}
	abort();
}

/* Arm a scriptpubkey watch for an HD key under its wallet/spk/<keyidx>/<form>
 * owner.  The form comes from the script itself: one key can be watched in
 * several forms at once, and each needs a distinct owner because watchman
 * keeps at most one pending op per owner.  start_block tells bwatch where to
 * (re)scan from; UINT32_MAX means a perennial watch */
void wallet_add_bwatch_scriptpubkey(struct lightningd *ld,
				    u64 keyindex,
				    u32 start_block,
				    const u8 *script,
				    size_t script_len)
{
	enum addrtype addrtype;

	if (!addrtype_from_script(script, script_len, &addrtype)) {
		log_broken(ld->wallet->log,
			   "Not watching unrecognized wallet script %s (keyindex %"PRIu64")",
			   tal_hexstr(tmpctx, script, script_len), keyindex);
		return;
	}

	watchman_watch_scriptpubkey(ld,
				    owner_wallet_spk(tmpctx, keyindex,
						     spk_owner_form(addrtype)),
				    script, script_len, start_block);
}

/* Register perennial bwatch watches for every scriptpubkey wallet_can_spend()
 * recognizes, including keyscan_gap lookahead.  UINT32_MAX avoids a per-key
 * startup rescan; existing outputs come from migration and catch-up comes from
 * bwatch polling. */
void init_wallet_scriptpubkey_watches(struct wallet *w)
{
	struct wallet_address_htable_iter it;
	u64 bip32_max_index = db_get_intvar(w->db, "bip32_max_index", 0);
	u64 bip86_max_index = db_get_intvar(w->db, "bip86_max_index", 0);
	u64 max_index = bip32_max_index > bip86_max_index
		? bip32_max_index : bip86_max_index;
	u32 start_block = UINT32_MAX;

	/* Extend the table to cover every key we've derived plus lookahead;
	 * same rule wallet_can_spend applies. */
	if (w->our_addresses_maxindex < max_index + w->keyscan_gap) {
		our_addresses_add_range(w, (u64)w->our_addresses_maxindex + 1,
					max_index + w->keyscan_gap);
		w->our_addresses_maxindex = (u32)(max_index + w->keyscan_gap);
	}

	for (struct wallet_address *waddr
		     = wallet_address_htable_first(w->our_addresses, &it);
	     waddr;
	     waddr = wallet_address_htable_next(w->our_addresses, &it)) {
		wallet_add_bwatch_scriptpubkey(w->ld, waddr->index, start_block,
					       waddr->swl.script, waddr->swl.len);
	}
}

/* Insert a wallet-owned UTXO row into our_outputs.  If the outpoint was
 * previously inserted unconfirmed (blockheight=0) and we now have a real
 * blockheight, promote the row so coin selection can treat it as
 * spendable. */
void wallet_add_our_output(struct wallet *w,
			   const struct bitcoin_outpoint *outpoint,
			   u32 blockheight, u32 txindex,
			   const u8 *script, size_t script_len,
			   struct amount_sat sat,
			   u32 keyindex)
{
	struct db_stmt *stmt;

	stmt = db_prepare_v2(w->db,
		SQL("INSERT INTO our_outputs "
		    "(txid, outnum, blockheight, txindex, scriptpubkey, satoshis, keyindex) "
		    "VALUES (?, ?, ?, ?, ?, ?, ?) "
		    "ON CONFLICT(txid,outnum) DO NOTHING;"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_bind_int(stmt, blockheight);
	db_bind_int(stmt, txindex);
	db_bind_blob(stmt, script, script_len);
	db_bind_amount_sat(stmt, sat);
	db_bind_int(stmt, keyindex);
	db_exec_prepared_v2(take(stmt));

	if (blockheight != 0) {
		stmt = db_prepare_v2(w->db,
			SQL("UPDATE our_outputs SET blockheight = ?, txindex = ? "
			    "WHERE txid = ? AND outnum = ? AND blockheight < ?;"));
		db_bind_int(stmt, blockheight);
		db_bind_int(stmt, txindex);
		db_bind_txid(stmt, &outpoint->txid);
		db_bind_int(stmt, outpoint->n);
		db_bind_int(stmt, blockheight);
		db_exec_prepared_v2(take(stmt));
	}

	/* Mirror into legacy `outputs` for downgrade (see
	 * legacy_outputs_mark_spent).  Bwatch may be ahead of chaintopology,
	 * so only set the FK-backed confirmation_height once blocks has it;
	 * chaintopology's later pass promotes the row.  Coinbase convention
	 * matches ours: confirmed at txindex 0. */
	stmt = db_prepare_v2(w->db,
		SQL("INSERT INTO outputs ("
		    "  prev_out_tx"
		    ", prev_out_index"
		    ", value"
		    ", type"
		    ", status"
		    ", keyindex"
		    ", confirmation_height"
		    ", spend_height"
		    ", scriptpubkey"
		    ", is_in_coinbase"
		    ") VALUES (?, ?, ?, ?, ?, ?, "
		    "(SELECT height FROM blocks WHERE height = ?), ?, ?, ?) "
		    "ON CONFLICT(prev_out_tx,prev_out_index) DO NOTHING;"));
	db_bind_txid(stmt, &outpoint->txid);
	db_bind_int(stmt, outpoint->n);
	db_bind_amount_sat(stmt, sat);
	db_bind_int(stmt, wallet_output_type_in_db(
			    is_p2sh(script, script_len, NULL)
			    ? WALLET_OUTPUT_P2SH_WPKH
			    : WALLET_OUTPUT_OUR_CHANGE));
	db_bind_int(stmt, output_status_in_db(OUTPUT_STATE_AVAILABLE));
	db_bind_int(stmt, keyindex);
	db_bind_int(stmt, blockheight);
	db_bind_null(stmt);
	db_bind_blob(stmt, script, script_len);
	db_bind_int(stmt, blockheight != 0 && txindex == 0);
	db_exec_prepared_v2(take(stmt));

	if (blockheight != 0) {
		stmt = db_prepare_v2(w->db,
			SQL("UPDATE outputs SET confirmation_height = ? "
			    "WHERE prev_out_tx = ? AND prev_out_index = ? "
			    "AND EXISTS (SELECT 1 FROM blocks WHERE height = ?) "
			    "AND (confirmation_height IS NULL "
			    "     OR confirmation_height < ?);"));
		db_bind_int(stmt, blockheight);
		db_bind_txid(stmt, &outpoint->txid);
		db_bind_int(stmt, outpoint->n);
		db_bind_int(stmt, blockheight);
		db_bind_int(stmt, blockheight);
		db_exec_prepared_v2(take(stmt));
	}
}

/* Everything the scriptpubkey handler needs from its matching output.
 * Keeping extraction and validation together makes it explicit that no
 * wallet state is changed until the outnum and (on Elements) asset have
 * both been checked. */
struct wallet_watch_output {
	const struct wally_tx_output *txout;
	struct bitcoin_outpoint outpoint;
	struct amount_sat amount;
};

static bool wallet_watch_get_output(struct wallet *w,
				    const struct bitcoin_tx *tx,
				    size_t outnum,
				    struct wallet_watch_output *output)
{
	struct amount_asset asset;

	if (outnum >= tx->wtx->num_outputs) {
		log_broken(w->log, "Invalid outnum %zu for tx with %zu outputs",
			   outnum, tx->wtx->num_outputs);
		return false;
	}

	output->txout = &tx->wtx->outputs[outnum];
	asset = wally_tx_output_get_amount(output->txout);

	/* Elements outputs can hold arbitrary assets.  Only the chain's main
	 * asset belongs in our bitcoin-denominated wallet tables. */
	if (!amount_asset_is_main(&asset)) {
		log_debug(w->log, "Ignoring non-main asset output");
		return false;
	}

	bitcoin_txid(tx, &output->outpoint.txid);
	output->outpoint.n = outnum;
	output->amount = amount_asset_to_sat(&asset);
	return true;
}

static enum utxotype utxotype_from_addrtype(enum addrtype addrtype)
{
	/* No default: adding an address type should force this mapping to be
	 * considered.  ADDR_ALL is a selector, never a concrete output type. */
	switch (addrtype) {
	case ADDR_P2SH_SEGWIT:
		return UTXO_P2SH_P2WPKH;
	case ADDR_BECH32:
		return UTXO_P2WPKH;
	case ADDR_P2TR:
		return UTXO_P2TR;
	case ADDR_ALL:
		break;
	}
	abort();
}

/* Record a freshly-discovered wallet output: insert it into our_outputs,
 * arm bwatch to notify us when it's spent, and (if confirmed) emit a
 * deposit coin movement.  Bwatch counterpart to the legacy got_utxo()
 * defined earlier in this file; the legacy one is removed (and this one
 * renamed) once the chaintopology code path goes away. */
static void bwatch_got_utxo(struct wallet *w,
			    u64 keyindex,
			    enum addrtype addrtype,
			    const struct wallet_watch_output *output,
			    bool is_coinbase,
			    u32 blockheight,
			    u32 txindex)
{
	enum utxotype utxotype = utxotype_from_addrtype(addrtype);
	u32 start_block;

	log_debug(w->log, "Owning output %u %s (%s) txid %s%s%s",
		  output->outpoint.n,
		  fmt_amount_sat(tmpctx, output->amount),
		  utxotype_to_str(utxotype),
		  fmt_bitcoin_txid(tmpctx, &output->outpoint.txid),
		  blockheight ? " CONFIRMED" : "",
		  is_coinbase ? " COINBASE" : "");

	/* Coin movements describe final ledger history, so an unconfirmed
	 * discovery is persisted below but does not emit one yet. */
	if (blockheight)
		wallet_save_chain_mvt(
			w->ld,
			new_coin_wallet_deposit(tmpctx, &output->outpoint,
						blockheight, output->amount,
						mk_mvt_tags(MVT_DEPOSIT)));

	wallet_add_our_output(w, &output->outpoint,
			      blockheight, txindex, output->txout->script,
			      output->txout->script_len, output->amount, keyindex);

	/* Start at the containing block when confirmed.  For a mempool
	 * discovery, start at today's tip so a later spend cannot be missed. */
	start_block = blockheight
		? blockheight : get_block_height(w->ld->topology);
	watchman_watch_outpoint(w->ld,
				owner_wallet_utxo(tmpctx, &output->outpoint),
				&output->outpoint, start_block);
}

/* A wallet/spk watch owner suffix is "<keyindex>/<form>", as written by
 * owner_wallet_spk().  Only the keyindex is recovered here: the form is
 * rederived from the matched script.  Validated like
 * utxo_watch_suffix_to_outpoint: these strings round-trip through bwatch
 * (and its persisted state), so don't trust them blindly. */
static bool spk_watch_suffix_to_keyindex(const char *suffix, u32 *keyindex)
{
	char *end;
	unsigned long long val;

	/* The keyindex is the decimal number before the '/'. */
	val = strtoull(suffix, &end, 10);

	/* There must be at least one digit... */
	if (end == suffix)
		return false;
	/* ...then the '/' separator and a non-empty form... */
	if (end[0] != '/' || end[1] == '\0')
		return false;
	/* ...and BIP32 key indexes fit in 32 bits. */
	if (val > UINT32_MAX)
		return false;

	*keyindex = val;
	return true;
}

/* watch_found handler for wallet/spk/<keyidx>/<form>: a wallet HD address
 * received funds.  Cross-checks the matched output against any pending
 * invoice, records the transaction, and stores the new UTXO. */
void wallet_watch_spk(struct lightningd *ld,
		      const char *suffix,
		      const struct bitcoin_tx *tx,
		      size_t outnum,
		      u32 blockheight,
		      u32 txindex)
{
	struct wallet *w = ld->wallet;
	u32 keyindex;
	struct wallet_watch_output output;
	enum addrtype addrtype;
	bool is_coinbase = blockheight != 0 && txindex == 0;

	if (!spk_watch_suffix_to_keyindex(suffix, &keyindex)) {
		log_broken(w->log, "wallet/spk watch_found: invalid suffix %s",
			   suffix);
		return;
	}

	if (!wallet_watch_get_output(w, tx, outnum, &output))
		return;

	if (!addrtype_from_script(output.txout->script,
				  output.txout->script_len, &addrtype)) {
		log_broken(w->log, "wallet/spk watch_found: unrecognized script %s",
			   tal_hex(tmpctx, output.txout->script));
		return;
	}

	/* Invoice accounting and wallet persistence are separate consumers of
	 * the same discovery.  Check the invoice before recording the output,
	 * matching the ordering in the legacy scan path. */
	invoice_check_onchain_payment(ld, output.txout->script, output.amount,
				      &output.outpoint);

	/* Store the full transaction before the output that refers to it. */
	wallet_transaction_add(w, tx->wtx, blockheight, txindex);

	/* Record the owned output, its deposit metadata and its spend watch. */
	bwatch_got_utxo(w, keyindex, addrtype, &output, is_coinbase,
			blockheight, txindex);
}

/* Demote outputs discovered by this key in the disconnected block back to
 * unconfirmed, along with their transactions.
 *
 * A key can be watched in several address forms.  Reverting one form demotes
 * them all at this height, since the entire block was disconnected.  Later
 * revert notifications for the other forms therefore have nothing to do.
 *
 * Demote, never delete: the rows carry state a rediscovery cannot restore
 * (reserved_til, close metadata), and the still-armed watches re-promote
 * them if the tx confirms again.  Only our_outputs/our_txs are touched:
 * the legacy rows keep their historical reorg semantics, demoted by their
 * blocks(height) foreign keys when chaintopology removes the disconnected
 * block.  Coin movements and invoice state remain: those records are
 * append-only. */
void wallet_scriptpubkey_watch_revert(struct lightningd *ld,
				      const char *suffix,
				      u32 blockheight)
{
	struct wallet *w = ld->wallet;
	struct db_stmt *stmt;
	u32 keyindex;

	if (!spk_watch_suffix_to_keyindex(suffix, &keyindex)) {
		log_broken(w->log, "wallet/spk watch_revert: invalid suffix %s",
			   suffix);
		return;
	}

	/* The tx confirmed at this height, so demote it wherever some
	 * output of it was recorded for this key.  Do this before the
	 * our_outputs demotion below wipes the height we match on. */
	stmt = db_prepare_v2(w->db,
		SQL("UPDATE our_txs SET blockheight = 0, txindex = 0 "
		    "WHERE blockheight = ? "
		    "AND txid IN (SELECT txid FROM our_outputs "
		    "             WHERE keyindex = ? AND blockheight = ?)"));
	db_bind_int(stmt, blockheight);
	db_bind_int(stmt, keyindex);
	db_bind_int(stmt, blockheight);
	db_exec_prepared_v2(take(stmt));

	stmt = db_prepare_v2(w->db,
		SQL("UPDATE our_outputs SET blockheight = 0, txindex = 0 "
		    "WHERE keyindex = ? AND blockheight = ?"));
	db_bind_int(stmt, keyindex);
	db_bind_int(stmt, blockheight);
	db_exec_prepared_v2(take(stmt));
}

/* Record the wallet debit for a spent owned output.  The watch notification
 * identifies the outpoint but not its amount, so reload the persisted UTXO
 * before creating the movement. */
void wallet_record_spend(struct lightningd *ld,
			 const struct bitcoin_outpoint *outpoint,
			 const struct bitcoin_txid *txid,
			 u32 blockheight)
{
	struct utxo *utxo;

	/* We only armed this watch after storing the UTXO, so it must exist. */
	utxo = wallet_utxo_get(tmpctx, ld->wallet, outpoint);
	if (!utxo) {
		log_broken(ld->log, "No record of utxo %s",
			   fmt_bitcoin_outpoint(tmpctx, outpoint));
		return;
	}

	/* Ledger entry: utxo->amount left the wallet via @txid. */
	wallet_save_chain_mvt(ld, new_coin_wallet_withdraw(tmpctx, txid, outpoint,
							   blockheight,
							   utxo->amount,
							   mk_mvt_tags(MVT_WITHDRAWAL)));
}

/* A wallet/utxo watch owner suffix is "<txid>:<outnum>", as written by
 * owner_wallet_utxo(). */
static bool utxo_watch_suffix_to_outpoint(const char *suffix,
					  struct bitcoin_outpoint *outpoint)
{
	const char *colon = strchr(suffix, ':');
	const char *outnum_str;
	char *end;

	if (!colon)
		return false;
	if (!bitcoin_txid_from_hex(suffix, colon - suffix, &outpoint->txid))
		return false;

	/* The outnum is the decimal number after the colon. */
	outnum_str = colon + 1;
	outpoint->n = strtoul(outnum_str, &end, 10);

	/* There must be at least one digit... */
	if (end == outnum_str)
		return false;
	/* ...and nothing after the number. */
	if (*end != '\0')
		return false;

	return true;
}

/* watch_found handler for wallet/utxo/<txid>:<outnum>: a tx spent an output
 * we own (bwatch_got_utxo() armed this watch when it recorded the output).
 * @innum (which input of @tx did the spending) is part of the shared
 * watch_found_fn signature; unused here since the owner suffix already
 * names the spent outpoint. */
void wallet_utxo_spent_watch_found(struct lightningd *ld,
				   const char *suffix,
				   const struct bitcoin_tx *tx,
				   size_t innum UNUSED,
				   u32 blockheight,
				   u32 txindex)
{
	struct bitcoin_outpoint outpoint;
	struct db_stmt *stmt;
	struct bitcoin_txid spending_txid;

	if (!utxo_watch_suffix_to_outpoint(suffix, &outpoint)) {
		log_broken(ld->log, "wallet/utxo watch_found: invalid suffix %s",
			   suffix);
		return;
	}

	bitcoin_txid(tx, &spending_txid);

	/* Mark the output spent.  Like the legacy outputs table, the row is
	 * kept: spendheight excludes it from coin selection, history
	 * survives, and a reorg can undo this by clearing spendheight. */
	stmt = db_prepare_v2(ld->wallet->db,
		SQL("UPDATE our_outputs SET spendheight = ? "
		    "WHERE txid = ? AND outnum = ?;"));
	db_bind_int(stmt, blockheight);
	db_bind_txid(stmt, &outpoint.txid);
	db_bind_int(stmt, outpoint.n);
	db_exec_prepared_v2(take(stmt));

	legacy_outputs_mark_spent(ld->wallet, &outpoint, blockheight);

	/* The spending tx is wallet-relevant, so it goes into our_txs (like
	 * the legacy transactions table) for listtransactions. */
	wallet_transaction_add(ld->wallet, tx->wtx, blockheight, txindex);

	wallet_record_spend(ld, &outpoint, &spending_txid, blockheight);
}

/* watch_revert handler for wallet/utxo/<txid>:<outnum>: a reorg removed the
 * transaction that spent this output, so it is ours again. */
void wallet_utxo_spent_watch_revert(struct lightningd *ld,
				    const char *suffix,
				    u32 blockheight UNUSED)
{
	struct bitcoin_outpoint outpoint;
	struct db_stmt *stmt;

	if (!utxo_watch_suffix_to_outpoint(suffix, &outpoint)) {
		log_broken(ld->log, "wallet/utxo watch_revert: invalid suffix %s",
			   suffix);
		return;
	}

	/* Undo watch_found: clearing spendheight makes the UTXO unspent. */
	stmt = db_prepare_v2(ld->wallet->db,
		SQL("UPDATE our_outputs SET spendheight = NULL "
		    "WHERE txid = ? AND outnum = ?;"));
	db_bind_txid(stmt, &outpoint.txid);
	db_bind_int(stmt, outpoint.n);
	db_exec_prepared_v2(take(stmt));

	legacy_outputs_mark_unspent(ld->wallet, &outpoint);

	/* The withdrawal movement recorded by watch_found stays: coin
	 * movements are append-only, and wallet_save_chain_mvt won't record
	 * a duplicate if the spend re-confirms. */
	log_debug(ld->log, "wallet/utxo watch_revert: cleared spendheight for %s",
		  fmt_bitcoin_outpoint(tmpctx, &outpoint));
}
