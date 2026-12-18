#include "config.h"
#include <bitcoin/tx.h>
#include <ccan/array_size/array_size.h>
#include <ccan/crypto/siphash24/siphash24.h>
#include <ccan/htable/htable_type.h>
#include <ccan/json_escape/json_escape.h>
#include <ccan/json_out/json_out.h>
#include <ccan/tal/str/str.h>
#include <common/bolt11.h>
#include <common/bolt12.h>
#include <common/clock_time.h>
#include <common/daemon.h>
#include <common/dijkstra.h>
#include <common/features.h>
#include <common/gossip_constants.h>
#include <common/gossmap.h>
#include <common/gossmods_listpeerchannels.h>
#include <common/json_param.h>
#include <common/json_stream.h>
#include <common/memleak.h>
#include <common/onion_encode.h>
#include <common/onionreply.h>
#include <common/pseudorand.h>
#include <common/randbytes.h>
#include <common/route.h>
#include <common/trace.h>
#include <common/wireaddr.h>
#include <errno.h>
#include <inttypes.h>
#include <plugins/libplugin.h>
#include <plugins/xpay/listpays.h>
#include <plugins/xpay/onion_budget.h>
#include <plugins/xpay/xpay.h>
#include <stdarg.h>

#define PREIMAGE_TLV_TYPE 5482373484

/* For the whole plugin */
struct xpay {
	/* This is me. */
	struct pubkey local_id;
	/* These are my struct payments */
	struct list_head payments;
	/* Access via get_gossmap() */
	struct gossmap *global_gossmap;
	/* Creates unique layer names */
	size_t counter;
	/* Can-never-exist fake key for blinded paths */
	struct pubkey fakenode;
	/* We need to know current block height */
	u32 blockheight;
	/* Do we take over "pay" commands? */
	bool take_over_pay;
	/* Are we to wait for all parts to complete before returning? */
	bool slow_mode;
	/* Suppress calls to askrene-age */
	bool dev_no_age;
	const char **user_layers;

	/* How many times a forwarding node can give us a weird error before we
	 * disable it for the current payment session. */
	u32 fail_node_tolerance;
};

static struct xpay *xpay_of(struct plugin *plugin)
{
	return plugin_get_data(plugin, struct xpay);
}

/* This refreshes the gossmap. */
static struct gossmap *get_gossmap(struct xpay *xpay)
{
	gossmap_refresh(xpay->global_gossmap);
	return xpay->global_gossmap;
}

/* A record of a weird error returned by a forwarding node. */
struct weird_error {
	struct short_channel_id scid;
	enum onion_wire failcode;
};

/* A per node record of weird errors. */
struct noderr {
	struct node_id nodeid;
	struct weird_error *errs;
};

enum payment_type {
	XPAY_CMD, SENDAMOUNT_CMD, XKEYSEND_CMD,
};

/* The unifies bolt11 and bolt12 handling */
struct payment {
	/* Inside xpay->payments */
	struct list_node list;
	struct plugin *plugin;
	/* Stop sending new payments after this */
	struct timemono deadline;
	/* Blockheight when we started (if in future, wait for this!) */
	u32 start_blockheight;
	/* This is the command which is expecting the success/fail.  When
	 * it's NULL, that means we're just cleaning up */
	struct command *cmd;
	enum payment_type payment_type;
	/* Unique id */
	u64 unique_id;
	/* For logging, and for sendpays: NULL for xkeysend! */
	const char *invstring;
	/* Explicit layers they told us to include */
	const char **layers;
	/* Where we're trying to pay */
	struct pubkey destination;
	/* Hash we want the preimage for */
	struct sha256 payment_hash;
	/* Amount, either the desired deliver or desired spend amount depending
	 * on the context. */
	struct amount_msat amount;
	/* Relevant for partial payments. This is the value that must be written
	 * in the final hop's payload for MPP coordination. */
	struct amount_msat mpp_amount;
	/* Maximum fee we're prepare to pay */
	struct amount_msat maxfee;
	/* local invreqid to asociate with this payment, for atomicity. */
	const struct sha256 *localinvreqid;
	/* Optional label the user wants attached to these payments. */
	const struct json_escape *label;
	/* Maximum delay on the route we're ok with */
	u32 maxdelay;
	/* If non-zero: maximum number of payment routes that can be pending. */
	u32 maxparts;
	/* This is the maxparts set by the user, the internal one we send to
	 * getroutes might be different. */
	u32 user_maxparts;
	/* This payment does not support MPP.  This option overrides the user
	 * maxparts. */
	bool disable_mpp;
	/* BOLT-11 payment secret (NULL for BOLT-12, it uses blinded paths) */
	const struct secret *payment_secret;
	/* BOLT-11 payment metadata (NULL for BOLT-12, it uses blinded paths) */
	const u8 *payment_metadata;
	/* Final CLTV value */
	u32 final_cltv;
	/* Group id for this payment */
	uint64_t group_id;
	/* Counter for partids (also, total attempts) */
	uint64_t total_num_attempts;
	/* How many parts failed? */
	uint64_t num_failures;

	/* Name of our temporary additional layer */
	const char *private_layer;

	/* For bolt11 we have route hints */
	struct route_info **route_hints;

	/* For bolt12 we have blinded paths */
	struct blinded_path **paths;
	struct blinded_payinfo **payinfos;

	/* Any extra tlvs to include in final payload (keysend) */
	const u8 *extra_tlvs;

	/* Current attempts, waiting for injectpaymentonion. */
	struct list_head current_attempts;

	/* We keep these around, since they may still be cleaning up. */
	struct list_head past_attempts;

	/* Amount we just asked getroutes for (0 means no getroutes
	 * call outstanding). */
	struct amount_msat amount_being_routed;

	/* Useful information from prior attempts if any. */
	char *prior_results;

	/* Keep a record of nodes that returned weird errors. */
	struct noderr **noderrs;

	/* Requests currently outstanding */
	struct out_req **requests;

	/* Are we pretending to be "pay"? */
	bool pay_compat;
	/* When did we start? */
	struct timeabs start_time;

	/* sender pays for fees */
	bool includefees;

	/* Are we to add a shadow route? */
	bool use_shadow;

	/* Maximum number of forward hops we can afford for this payment. */
	u32 onion_budget;
};

/* One step in a path. */
struct hop {
	/* Node this hop leads to. */
	struct pubkey next_node;
	/* Via this channel */
	struct short_channel_id_dir scidd;
	/* This is amount the node needs (including fees) */
	struct amount_msat amount_in;
	/* ... to send this amount */
	struct amount_msat amount_out;
	/* This is the delay, including delay across node */
	u32 cltv_value_in;
	/* This is the delay, out from node. */
	u32 cltv_value_out;
	/* This is a fake channel. */
	bool fake_channel;
};

/* Each actual payment attempt */
struct attempt {
	/* Inside payment->attempts */
	struct list_node list;
	u64 partid;

	struct payment *payment;

	/* "amount" is either the intended deliver amount or the send amount,
	 * depending on the payment context. */
	struct amount_msat amount;
	struct timemono start_time;

	/* Path we tried, so we can unreserve, and tell askrene the results */
	const struct hop *hops;

	/* Secrets, so we can decrypt error onions */
	struct secret *shared_secrets;

	/* Preimage, iff we succeeded. */
	const struct preimage *preimage;
};

/* Recursion */
static struct command_result *xpay_core(struct command *cmd,
					enum payment_type payment_type,
					const char *invstring TAKES,
					const struct amount_msat *msat,
					const struct amount_msat *maxfee,
					const char **layers,
					u32 retryfor,
					const struct amount_msat *partial,
					u32 maxdelay,
					u32 user_maxparts,
					const struct json_escape *label,
					const struct sha256 *local_invreq_id,
					bool use_shadow,
					bool as_pay,
					const struct amount_msat *includefees_msat);

/* Wrapper for pending commands (ignores return) */
static void was_pending(const struct command_result *res)
{
	assert(res);
}

/* Recursion, so declare now */
static struct command_result *getroutes_for(struct command *cmd,
					    struct payment *payment,
					    struct amount_msat deliver);

/* Pretty printing paths */
static const char *fmt_path(const tal_t *ctx,
			    const struct attempt *attempt)
{
	char *s = tal_strdup(ctx, "");
	for (size_t i = 0; i < tal_count(attempt->hops); i++) {
		tal_append_fmt(&s, "->%s",
			       fmt_pubkey(tmpctx, &attempt->hops[i].next_node));
	}
	return s;
}

static void payment_log(struct payment *payment,
			enum log_level level,
			const char *fmt,
			...)
	PRINTF_FMT(3,4);

/* Logging: both to the command itself and the log file */
static void payment_log(struct payment *payment,
			enum log_level level,
			const char *fmt,
			...)
{
	va_list args;
	const char *msg;

	va_start(args, fmt);
	msg = tal_vfmt(tmpctx, fmt, args);
	va_end(args);

	if (payment->cmd)
		plugin_notify_message(payment->cmd, level, "%s", msg);
	plugin_log(payment->plugin, level, "%"PRIu64": %s",
		   payment->unique_id, msg);
}

static void attempt_log(struct attempt *attempt,
			enum log_level level,
			const char *fmt,
			...)
	PRINTF_FMT(3,4);

static void attempt_log(struct attempt *attempt,
			enum log_level level,
			const char *fmt,
			...)
{
	va_list args;
	const char *msg, *path;

	va_start(args, fmt);
	msg = tal_vfmt(tmpctx, fmt, args);
	va_end(args);
	path = fmt_path(tmpctx, attempt);

	payment_log(attempt->payment, level, "%s: %s", path, msg);
}

#define attempt_unusual(attempt, fmt, ...) \
	attempt_log((attempt), LOG_UNUSUAL, (fmt), __VA_ARGS__)
#define attempt_info(attempt, fmt, ...) \
	attempt_log((attempt), LOG_INFORM, (fmt), __VA_ARGS__)
#define attempt_debug(attempt, fmt, ...) \
	attempt_log((attempt), LOG_DBG, (fmt), __VA_ARGS__)

static struct command_result *ignore_result(struct command *aux_cmd,
					    const char *method,
					    const char *buf,
					    const jsmntok_t *result,
					    void *arg)
{
	return command_still_pending(aux_cmd);
}

static struct command_result *ignore_result_error(struct command *aux_cmd,
						  const char *method,
						  const char *buf,
						  const jsmntok_t *result,
						  struct attempt *attempt)
{
	attempt_unusual(attempt, "%s failed: '%.*s'",
			method,
			json_tok_full_len(result),
			json_tok_full(buf, result));
	return ignore_result(aux_cmd, method, buf, result, attempt);
}

/* A request, but we don't care about result.  Submit with send_payment_req */
static struct out_req *payment_ignored_req(struct command *aux_cmd,
					   struct attempt *attempt,
					   const char *method)
{
	return jsonrpc_request_start(aux_cmd, method,
				     ignore_result, ignore_result_error, attempt);
}

static struct command_result *cleanup_finished(struct command *aux_cmd,
					       const char *method,
					       const char *buf,
					       const jsmntok_t *result,
					       struct payment *payment)
{
	/* payment is a child of aux_cmd, so freed now */
	return aux_command_done(aux_cmd);
}

/* Last of all we destroy the private layer */
static struct command_result *cleanup(struct command *aux_cmd,
				      struct payment *payment)
{
	struct out_req *req;

	req = jsonrpc_request_start(aux_cmd,
				    "askrene-remove-layer",
				    cleanup_finished,
				    cleanup_finished,
				    payment);
	json_add_string(req->js, "layer", payment->private_layer);
	return send_outreq(req);
}

/* Last request finished after xpay command is done gets to clean up */
static void destroy_payment_request(struct out_req *req,
				    struct payment *payment)
{
	for (size_t i = 0; i < tal_count(payment->requests); i++) {
		if (payment->requests[i] == req) {
			tal_arr_remove(&payment->requests, i);
			if (tal_count(payment->requests) == 0 && payment->cmd == NULL) {
				cleanup(req->cmd, payment);
			}
			return;
		}
	}
	abort();
}

static struct command_result *
send_payment_req(struct command *aux_cmd,
		 struct payment *payment, struct out_req *req)
{
	tal_arr_expand(&payment->requests, req);
	tal_add_destructor2(req, destroy_payment_request, payment);
	return send_outreq(req);
}

/* For self-pay, we don't have hops. */
static struct amount_msat initial_sent(const struct attempt *attempt)
{
	if (tal_count(attempt->hops) == 0)
		return attempt->amount;
	return attempt->hops[0].amount_out;
}

static struct amount_msat inject_amount(const struct attempt *attempt)
{
	if (tal_count(attempt->hops) == 0)
		return attempt->amount;
	return attempt->hops[0].amount_in;
}

static struct amount_msat attempt_deliver(const struct attempt *attempt)
{
	const size_t len = tal_count(attempt->hops);
	if (len == 0)
		return attempt->amount;
	return attempt->hops[len - 1].amount_out;
}

static struct amount_msat attempt_mpp_amount(const struct attempt *attempt)
{
	if (!attempt->payment->includefees)
		return attempt->payment->mpp_amount;
	assert(attempt->payment->maxparts == 1);
	return attempt_deliver(attempt);
}

static u32 initial_cltv_delta(const struct attempt *attempt)
{
	if (tal_count(attempt->hops) == 0)
		return attempt->payment->final_cltv;
	return attempt->hops[0].cltv_value_in;
}

/* Find the total number of pending attempts */
static size_t count_current_attempts(const struct payment *payment)
{
	const struct attempt *i;
	size_t result = 0;
	list_for_each(&payment->current_attempts, i, list) { result++; }
	return result;
}

/* We total up all attempts which succeeded in the past, and then we
 * assume any others currently-in-flight will also succeed. */
static struct amount_msat total_sent(const struct payment *payment)
{
	struct amount_msat total = AMOUNT_MSAT(0);
	const struct attempt *i;

	list_for_each(&payment->past_attempts, i, list) {
		if (!i->preimage)
			continue;
		if (!amount_msat_accumulate(&total, initial_sent(i)))
			abort();
	}

	list_for_each(&payment->current_attempts, i, list) {
		if (!amount_msat_accumulate(&total, initial_sent(i)))
			abort();
	}
	return total;
}

/* Should we finish the (failing) command now?  Success never waits:
 * once we have the preimage, a success is final: lightningd will
 * resolve any future attempt for this hash without sending an HTLC
 * (see check_progress), so slow mode only ever matters for failure,
 * where the caller might retry (possibly elsewhere!) while our
 * stragglers could still be collected alongside theirs. */
static bool should_finish_command(const struct payment *payment)
{
	const struct xpay *xpay = xpay_of(payment->plugin);

	if (!xpay->slow_mode)
		return true;

	/* In slow mode, only finish when no remaining attempts
	 * (caller has already moved it to past_attempts). */
	return list_empty(&payment->current_attempts);
}

static void payment_succeeded(struct payment *payment,
			      const struct preimage *preimage)
{
	struct json_stream *js;

	/* Only succeed once.  We return as soon as we have the preimage,
	 * even in slow mode: a success is final, so stragglers cannot
	 * combine with a future attempt (lightningd hands that attempt
	 * the stored preimage without sending any HTLC). */
	if (payment->cmd) {
		js = jsonrpc_stream_success(payment->cmd);
		json_add_preimage(js, "payment_preimage", preimage);
		json_add_amount_msat(js, "amount_msat", payment->amount);
		json_add_amount_msat(js, "amount_sent_msat", total_sent(payment));
		/* Pay's schema expects these fields */
		if (payment->pay_compat) {
			json_add_u64(js, "parts", payment->total_num_attempts);
			json_add_pubkey(js, "destination", &payment->destination);
			json_add_sha256(js, "payment_hash", &payment->payment_hash);
			json_add_string(js, "status", "complete");
			json_add_timeabs(js, "created_at", payment->start_time);
		} else {
			json_add_u64(js, "failed_parts", payment->num_failures);
			json_add_u64(js, "successful_parts",
				     payment->total_num_attempts - payment->num_failures);
		}
		was_pending(command_finished(payment->cmd, js));
		payment->cmd = NULL;
	}
}

static void payment_give_up(struct command *aux_cmd,
			    struct payment *payment,
			    enum jsonrpc_errcode code,
			    const char *fmt,
			   ...)
	PRINTF_FMT(4,5);

/* Returns NULL if no past attempts succeeded, otherwise the preimage */
static const struct preimage *
any_attempts_succeeded(const struct payment *payment)
{
	struct attempt *attempt;
	list_for_each(&payment->past_attempts, attempt, list) {
		if (attempt->preimage)
			return attempt->preimage;
	}
	return NULL;
}

/* We won't try sending any more.  Usually this means we return this
 * failure to the user, but see below. */
static void payment_give_up(struct command *aux_cmd,
			    struct payment *payment,
			    enum jsonrpc_errcode code,
			    const char *fmt,
			    ...)
{
	va_list args;
	const char *msg;

	va_start(args, fmt);
	msg = tal_vfmt(tmpctx, fmt, args);
	va_end(args);

	/* Only fail once */
	if (payment->cmd && should_finish_command(payment)) {
		const struct preimage *preimage;

		/* Corner case: in slow_mode, an earlier one could have
		 * theoretically succeeded. */
		preimage = any_attempts_succeeded(payment);
		if (preimage)
			payment_succeeded(payment, preimage);
		else {
			was_pending(command_fail(payment->cmd, code, "%s", msg));
			payment->cmd = NULL;
		}
	}

	/* If no commands outstanding, we can now clean up */
	if (tal_count(payment->requests) == 0)
		cleanup(aux_cmd, payment);
}

static void add_result_summary(struct attempt *attempt,
			       enum log_level level,
			       const char *fmt, ...)
	PRINTF_FMT(3,4);

static void add_result_summary(struct attempt *attempt,
			       enum log_level level,
			       const char *fmt, ...)
{
	va_list args;
	const char *msg;

	va_start(args, fmt);
	msg = tal_vfmt(tmpctx, fmt, args);
	va_end(args);

	tal_append_fmt(&attempt->payment->prior_results, "%s. ", msg);
	attempt_log(attempt, level, "%s", msg);
}

static const char *describe_scidd(struct attempt *attempt, struct short_channel_id_dir scidd)
{
	struct payment *payment = attempt->payment;

	/* Blinded paths? */
	if (scidd.scid.u64 < tal_count(payment->paths)) {
		if (tal_count(payment->paths) == 1)
			return tal_fmt(tmpctx, "the invoice's blinded path (%s)",
				       fmt_short_channel_id_dir(tmpctx, &scidd));
		return tal_fmt(tmpctx, "the invoice's blinded path %s (%"PRIu64" of %zu)",
			       fmt_short_channel_id_dir(tmpctx, &scidd),
			       scidd.scid.u64 + 1,
			       tal_count(payment->paths));
	}

	/* Routehint?  Often they are a single hop. */
	if (tal_count(payment->route_hints) == 1
	    && tal_count(payment->route_hints[0]) == 1
	    && short_channel_id_eq(scidd.scid,
				   payment->route_hints[0][0].short_channel_id))
		return tal_fmt(tmpctx, "the invoice's route hint (%s)",
			       fmt_short_channel_id_dir(tmpctx, &scidd));

	for (size_t i = 0; i < tal_count(payment->route_hints); i++) {
		for (size_t j = 0; j < tal_count(payment->route_hints[i]); j++) {
			if (short_channel_id_eq(scidd.scid,
						payment->route_hints[i][j].short_channel_id)) {
				return tal_fmt(tmpctx, "%s inside invoice's route hint%s",
					       fmt_short_channel_id_dir(tmpctx, &scidd),
					       tal_count(payment->route_hints) == 1 ? "" : "s");
			}
		}
	}

	/* Just use normal names otherwise (may be public, may be local) */
	return fmt_short_channel_id_dir(tmpctx, &scidd);
}

static const char *describe_scidd_from_index(struct attempt *attempt, size_t index)
{
	assert(index < tal_count(attempt->hops));
	return describe_scidd(attempt, attempt->hops[index].scidd);
}

/* How much did previous successes deliver? */
static struct amount_msat total_delivered(const struct payment *payment)
{
	struct amount_msat sum = AMOUNT_MSAT(0);
	struct attempt *attempt;

	list_for_each(&payment->past_attempts, attempt, list) {
		if (!attempt->preimage)
			continue;
		if (!amount_msat_accumulate(&sum, attempt_deliver(attempt)))
			abort();
	}
	return sum;
}

/* This payment should deliver this amount. */
static struct amount_msat payment_deliver(const struct payment *payment)
{
	return payment->amount;
}

/* We can notify others of what the details are, so they can do their own
 * layer heuristics. */
static void json_add_attempt_fields(struct json_stream *js,
				    const struct attempt *attempt)
{
	/* These three uniquely identify this attempt */
	json_add_sha256(js, "payment_hash", &attempt->payment->payment_hash);
	json_add_u64(js, "groupid", attempt->payment->group_id);
	json_add_u64(js, "partid", attempt->partid);
}

static void outgoing_notify_start(const struct attempt *attempt)
{
	struct json_stream *js = plugin_notification_start(NULL, "pay_part_start");
	json_add_attempt_fields(js, attempt);
	json_add_amount_msat(js, "total_payment_msat", attempt->payment->amount);
	json_add_amount_msat(js, "attempt_msat", attempt->amount);
	json_array_start(js, "hops");
	for (size_t i = 0; i < tal_count(attempt->hops); i++) {
		const struct hop *hop = &attempt->hops[i];
		json_object_start(js, NULL);
		json_add_pubkey(js, "next_node", &hop->next_node);
		json_add_short_channel_id(js, "short_channel_id", hop->scidd.scid);
		json_add_u32(js, "direction", hop->scidd.dir);
		json_add_amount_msat(js, "channel_in_msat", hop->amount_in);
		json_add_amount_msat(js, "channel_out_msat", hop->amount_out);
		json_object_end(js);
	}
	json_array_end(js);
	plugin_notification_end(attempt->payment->plugin, js);
}

static void outgoing_notify_success(const struct attempt *attempt)
{
	struct json_stream *js = plugin_notification_start(NULL, "pay_part_end");
	json_add_string(js, "status", "success");
	json_add_timerel(js, "duration", timemono_between(time_mono(), attempt->start_time));
	json_add_attempt_fields(js, attempt);
	plugin_notification_end(attempt->payment->plugin, js);
}

static void outgoing_notify_failure(const struct attempt *attempt,
				    int failindex, int errcode,
				    const u8 *replymsg,
				    const char *errstr)
{
	struct json_stream *js = plugin_notification_start(NULL, "pay_part_end");
	json_add_string(js, "status", "failure");
	json_add_attempt_fields(js, attempt);
	if (replymsg)
		json_add_hex_talarr(js, "failed_msg", replymsg);
	json_add_timerel(js, "duration", timemono_between(time_mono(), attempt->start_time));
	if (failindex != -1) {
		if (failindex != 0)
			json_add_pubkey(js, "failed_node_id", &attempt->hops[failindex-1].next_node);
		if (failindex != tal_count(attempt->hops)) {
			const struct hop *hop = &attempt->hops[failindex];
			json_add_short_channel_id(js, "failed_short_channel_id", hop->scidd.scid);
			json_add_u32(js, "failed_direction", hop->scidd.dir);
		}
	}
	if (errcode != -1)
		json_add_u32(js, "error_code", errcode);
	json_add_string(js, "error_message", errstr);
	plugin_notification_end(attempt->payment->plugin, js);
}

/* Extract blockheight from the error */
static u32 error_blockheight(const u8 *errmsg)
{
	struct amount_msat htlc_msat;
	u32 height;

	if (!fromwire_incorrect_or_unknown_payment_details(errmsg,
							   &htlc_msat,
							   &height))
		return 0;
	return height;
}

static void add_node_bias(struct command *aux_cmd,
			  struct attempt *attempt,
			  const struct node_id *nodeid,
			  const char *layer_name,
			  int bias,
			  const char *why)
{
	struct out_req *req;
	add_result_summary(attempt, LOG_DBG, "adding a global bias to node %s",
			   fmt_node_id(tmpctx, nodeid));
	req = payment_ignored_req(aux_cmd, attempt, "askrene-bias-node");
	json_add_string(req->js, "layer", layer_name);
	json_add_node_id(req->js, "node", nodeid);
	json_add_string(req->js, "direction", "out");
	json_add_s32(req->js, "bias", bias);
	json_add_bool(req->js, "relative", true);
	if (why)
		json_add_string(req->js, "description", why);
	send_payment_req(aux_cmd, attempt->payment, req);
}

static void add_channel_bias(struct command *aux_cmd,
			     struct attempt *attempt,
			     const struct short_channel_id_dir scidd,
			     const char *layer_name,
			     int bias,
			     const char *why)
{
	struct out_req *req;
	add_result_summary(attempt, LOG_DBG,
			   "adding a global bias to channel %s",
			   describe_scidd(attempt, scidd));
	req = payment_ignored_req(aux_cmd, attempt, "askrene-bias-channel");
	json_add_string(req->js, "layer", layer_name);
	json_add_short_channel_id_dir(req->js, "short_channel_id_dir", scidd);
	json_add_s32(req->js, "bias", bias);
	json_add_bool(req->js, "relative", true);
	if (why)
		json_add_string(req->js, "description", why);
	send_payment_req(aux_cmd, attempt->payment, req);
}

/* Return true if this contained a channel_update which (potentially) changed something. */
static bool process_channel_update_from_onion_error(struct command *aux_cmd,
						    struct attempt *attempt,
						    size_t index,
						    const u8 *onion_message,
						    const char *errname)
{
	u8 *channel_update;
	struct amount_msat unused_msat;
	u32 unused32;
	secp256k1_ecdsa_signature signature;
	struct bitcoin_blkid chain_hash;
	struct short_channel_id_dir scidd;
	u32 timestamp;
	u8 message_flags, channel_flags;
	u16 cltv_expiry_delta;
	struct amount_msat htlc_minimum_msat, htlc_maximum_msat;
	u32 fee_base_msat, fee_proportional_millionths;
	struct out_req *req;
	const struct gossmap *gossmap;
	const struct gossmap_chan *c;

	/* Identify failcodes that have some channel_update.
	 *
	 * TODO > BOLT 1.0: Add new failcodes when updating to a
	 * new BOLT version. */
	if (!fromwire_temporary_channel_failure(tmpctx,
						onion_message,
						&channel_update) &&
	    !fromwire_amount_below_minimum(tmpctx,
					   onion_message, &unused_msat,
					   &channel_update) &&
	    !fromwire_fee_insufficient(tmpctx,
				       onion_message, &unused_msat,
				       &channel_update) &&
	    !fromwire_incorrect_cltv_expiry(tmpctx,
					    onion_message, &unused32,
					    &channel_update) &&
	    !fromwire_expiry_too_soon(tmpctx,
				      onion_message,
				      &channel_update))
		/* No channel update. */
		return false;

	/* LND before v0.18 (May 2024) would not include the
	 * WIRE_CHANNEL_UPDATE type field, but now they do. */
	if (!fromwire_channel_update(channel_update,
				     &signature,
				     &chain_hash,
				     &scidd.scid,
				     &timestamp,
				     &message_flags,
				     &channel_flags,
				     &cltv_expiry_delta,
				     &htlc_minimum_msat,
				     &fee_base_msat,
				     &fee_proportional_millionths,
				     &htlc_maximum_msat))
		return false;

	scidd.dir = (channel_flags & ROUTING_FLAGS_DIRECTION);

	if (!short_channel_id_dir_eq(&scidd, &attempt->hops[index].scidd)) {
		attempt_log(attempt, LOG_UNUSUAL,
			   "Ignoring channel_update for %s in error %s:"
			   " does not match failing channel %s",
			   fmt_short_channel_id_dir(tmpctx, &scidd),
			   errname,
			   fmt_short_channel_id_dir(tmpctx, &attempt->hops[index].scidd));
		return false;
	}

	/* If this is substantially the same as the one we already have, ignore it. */
	gossmap = get_gossmap(xpay_of(aux_cmd->plugin));
	c = gossmap_find_chan(gossmap, &scidd.scid);
	if (c) {
		const struct half_chan *hc = &c->half[scidd.dir];
		if (gossmap_chan_set(c, scidd.dir)
		    && hc->enabled == !(channel_flags & ROUTING_FLAGS_DISABLED)
		    /* We convert the same way gossmap.c does */
		    && u64_to_fp16(htlc_minimum_msat.millisatoshis, false) == hc->htlc_min /* Raw: convert */
		    && u64_to_fp16(htlc_maximum_msat.millisatoshis, true) == hc->htlc_max /* Raw: convert */
		    && fee_base_msat == hc->base_fee
		    && fee_proportional_millionths == hc->proportional_fee
		    && cltv_expiry_delta == hc->delay) {
			return false;
		}
	}

	attempt_log(attempt, LOG_DBG, "Got channel_update from error for %s: %s",
		    fmt_short_channel_id_dir(tmpctx, &scidd),
		    tal_hex(tmpctx, channel_update));

	/* Update our local layer so it applies to this payment *only*.  We
	 * dont bother checking the signature, but we know its for the
	 * channel which actually failed (checked above) */
	req = payment_ignored_req(aux_cmd, attempt, "askrene-update-channel");
	json_add_string(req->js, "layer", attempt->payment->private_layer);
	json_add_short_channel_id_dir(req->js,
				      "short_channel_id_dir",
				      scidd);
	json_add_bool(req->js, "enabled", !(channel_flags & ROUTING_FLAGS_DISABLED));
	json_add_amount_msat(req->js, "htlc_minimum_msat", htlc_minimum_msat);
	json_add_amount_msat(req->js, "htlc_maximum_msat", htlc_maximum_msat);
	json_add_u32(req->js, "fee_base_msat", fee_base_msat);
	json_add_u32(req->js, "fee_proportional_millionths", fee_proportional_millionths);
	json_add_u32(req->js, "cltv_expiry_delta", cltv_expiry_delta);
	send_payment_req(aux_cmd, attempt->payment, req);

	/* We also bias *against* the channel.  This should help if the node is
	 * stuck somehow, or trying to track us. */
	add_channel_bias(
	    aux_cmd, attempt, scidd, attempt->payment->private_layer, -1,
	    tal_fmt(tmpctx, "negative bias due to channel_update in error %s",
		    errname));
	return true;
}

/* pay used to "work" if you asked it to pay again. */
static struct command_result *
payment_listsendpays_previous(struct command *cmd,
			      const char *method,
			      const char *buf,
			      const jsmntok_t *result,
			      struct payment *payment)
{
	size_t i;
	const jsmntok_t *t, *arr;
	size_t parts = 0;
	struct preimage preimage;
	struct amount_msat sent, msat;
	u32 created_at;

	arr = json_get_member(buf, result, "payments");
	json_for_each_arr(i, t, arr) {
		const jsmntok_t *status = json_get_member(buf, t, "status");
		if (!json_tok_streq(buf, status, "complete"))
			continue;

		if (parts == 0) {
			json_scan(tmpctx, buf, t,
				  "{created_at:%"
				  ",amount_msat:%"
				  ",amount_sent_msat:%"
				  ",payment_preimage:%}",
				  JSON_SCAN(json_to_u32, &created_at),
				  JSON_SCAN(json_to_msat, &msat),
				  JSON_SCAN(json_to_msat, &sent),
				  JSON_SCAN(json_to_preimage, &preimage));
		} else {
			struct amount_msat diff_msat, diff_sent;
			json_scan(tmpctx, buf, t,
				  "{amount_msat:%"
				  ",amount_sent_msat:%}",
				  JSON_SCAN(json_to_msat, &diff_msat),
				  JSON_SCAN(json_to_msat, &diff_sent));
			if (!amount_msat_accumulate(&msat, diff_msat) ||
			    !amount_msat_accumulate(&sent, diff_sent))
				plugin_err(cmd->plugin,
					   "msat overflow adding up parts");
		}
		parts++;
	}

	/* Avoid terminating twice */
	payment->cmd = NULL;
	/* Shouldn't happen! */
	if (parts == 0) {
		return command_fail(cmd,
				    PAY_INJECTPAYMENTONION_ALREADY_PAID,
				    "Already paid this invoice successfully");
	} else {
		struct json_stream *js = jsonrpc_stream_success(cmd);
		json_add_preimage(js, "payment_preimage", &preimage);
		json_add_string(js, "status", "complete");
		json_add_amount_msat(js, "amount_msat", msat);
		json_add_amount_msat(js, "amount_sent_msat", sent);
		json_add_pubkey(js, "destination", &payment->destination);
		json_add_sha256(js, "payment_hash", &payment->payment_hash);
		json_add_u32(js, "created_at", created_at);
		json_add_num(js, "parts", parts);
		return command_finished(cmd, js);
	}
}

static void payment_already_paid(struct payment *payment)
{
	struct out_req *req;

	req = jsonrpc_request_start(payment->cmd, "listsendpays",
				    payment_listsendpays_previous,
				    payment_listsendpays_previous,
				    payment);

	json_add_sha256(req->js, "payment_hash", &payment->payment_hash);
	send_outreq(req);
}

static void append_node_error(struct noderr *noderr,
			      struct short_channel_id scid,
			      enum onion_wire failcode)
{
	struct weird_error err;
	err.scid = scid;
	err.failcode = failcode;
	tal_arr_expand(&noderr->errs, err);
}

static const char *fmt_onion_error(const tal_t *ctx, enum onion_wire failcode)
{
	const char *name = onion_wire_name(failcode), *str;
	if (strstarts(name, "WIRE_"))
		str = str_lowering(ctx, name + strlen("WIRE_"));
	else
		str = tal_strdup(ctx, name);
	return str;
}

/* eg. "unknown_next_peer on 1x2x3, fee_insufficient on 4x5x6" */
static const char *fmt_noderr(const tal_t *ctx, const struct noderr *noderr)
{
	char *s = tal_strdup(ctx, "");

	for (size_t i = 0; i < tal_count(noderr->errs); i++) {
		const char *name =
		    fmt_onion_error(tmpctx, noderr->errs[i].failcode);
		tal_append_fmt(
		    &s, "%s%s on %s", i == 0 ? "" : ", ", name,
		    fmt_short_channel_id(tmpctx, noderr->errs[i].scid));
	}
	return s;
}

/* A node failing too often with weird errors is probably going to fail every
 * other request. */
static void maybe_exclude_node(struct command *aux_cmd, struct attempt *attempt,
			       size_t index, enum onion_wire failcode,
			       u32 exclude_tolerance)
{
	struct payment *payment = attempt->payment;
	struct out_req *req;
	struct node_id nodeid;
	struct short_channel_id scid;
	struct noderr *current_noderr = NULL;
	bool same_channel = false;
	u32 apply_bias_tolerance = 2;

	/* By default we apply the first bias after 2 hits, but if the fail
	 * tolerance option is lower than that we apply the bias together with
	 * the node disable. */
	if (exclude_tolerance < apply_bias_tolerance)
		apply_bias_tolerance = exclude_tolerance;

	/* we returned the error ourselves */
	if (index == 0)
		return;

	scid = attempt->hops[index].scidd.scid;
	node_id_from_pubkey(&nodeid, &attempt->hops[index - 1].next_node);

	for (size_t i = 0; i < tal_count(payment->noderrs); i++) {
		if (node_id_eq(&payment->noderrs[i]->nodeid, &nodeid)) {
			current_noderr = payment->noderrs[i];

			for (size_t j = 0; j < tal_count(current_noderr->errs);
			     j++) {
				if (short_channel_id_eq(
					scid, current_noderr->errs[j].scid)) {
					same_channel = true;
					break;
				}
			}

			if (!same_channel) {
				/* We have not seen this scid failing for this
				 * node before. */
				append_node_error(current_noderr, scid,
						  failcode);
			}

			break;
		}
	}

	if (!current_noderr) {
		current_noderr = tal(payment, struct noderr);
		current_noderr->nodeid = nodeid;
		current_noderr->errs =
		    tal_arr(current_noderr, struct weird_error, 0);
		tal_arr_expand(&payment->noderrs, current_noderr);

		append_node_error(current_noderr, scid, failcode);
	}

	if (same_channel) {
		/* Our fault.  We already saw some weird error on this channel
		 * and we still try it a second time.  Probably two parallel
		 * attempts shared the same channel.  But we don't want to
		 * penalize this node twice for the same observation. */
		return;
	}

	/* Also add a bias to this channel, so that future payments avoid it.
	 * It doesn't apply to fake channels because of name clash, these are
	 * kept private between payments. */
	if (!attempt->hops[index].fake_channel) {
		add_channel_bias(
		    aux_cmd, attempt, attempt->hops[index].scidd,
		    /* layer = */ "xpay",
		    /* bias = */ -5 /* cost x 1.18 */,
		    tal_fmt(tmpctx, "xpay: weird error %s during payment %s",
			    fmt_onion_error(tmpctx, failcode),
			    fmt_sha256(tmpctx, &payment->payment_hash)));
	}

	if (tal_count(current_noderr->errs) >= apply_bias_tolerance) {
		/* Also add a bias to this node, so that future payments avoid
		 * it. */
		add_node_bias(
		    aux_cmd, attempt, &current_noderr->nodeid,
		    /* layer = */ "xpay",
		    /* bias = */ -10 /* cost x 1.41 */,
		    tal_fmt(
			tmpctx,
			"xpay: too many weird errors (%s) during payment %s",
			fmt_noderr(tmpctx, current_noderr),
			fmt_sha256(tmpctx, &payment->payment_hash)));
	}

	/* Our tolerance could be any number, but the higher it is
	 * we risk failing the payment retrying too much on a bad node. */
	if (tal_count(current_noderr->errs) >= exclude_tolerance) {
		/* FIXME: we should check if this node is a compulsory bridge
		 * between us and the destination (eg. an LSP), and in that case
		 * we should not disable it.  A high tolerance value reduces
		 * this risk. */
		add_result_summary(
		    attempt, LOG_DBG,
		    "Repeated weird errors (%s) from %s: "
		    "disabling node for this payment",
		    fmt_noderr(tmpctx, current_noderr),
		    fmt_node_id(tmpctx, &current_noderr->nodeid));
		req = payment_ignored_req(aux_cmd, attempt,
					  "askrene-disable-node");
		json_add_string(req->js, "layer", payment->private_layer);
		json_add_node_id(req->js, "node", &current_noderr->nodeid);
		send_payment_req(aux_cmd, attempt->payment, req);
	}
}

static void update_knowledge_from_error(struct command *aux_cmd,
					const char *buf,
					const jsmntok_t *error,
					struct attempt *attempt)
{
	struct xpay *xpay = xpay_of(attempt->payment->plugin);
	const jsmntok_t *tok;
	struct onionreply *reply;
	struct out_req *req;
	const u8 *replymsg;
	int index;
	enum onion_wire failcode;
	bool from_final;
	const char *failcode_name, *errmsg, *description;
	enum jsonrpc_errcode ecode;

	tok = json_get_member(buf, error, "code");
	if (!tok || !json_to_jsonrpc_errcode(buf, tok, &ecode))
		plugin_err(aux_cmd->plugin, "Invalid injectpaymentonion result '%.*s'",
			   json_tok_full_len(error), json_tok_full(buf, error));

	if (ecode == PAY_INJECTPAYMENTONION_ALREADY_PAID) {
		/* pay was OK when this happened, so we fake it up. */
		if (attempt->payment->pay_compat && attempt->payment->cmd) {
			payment_already_paid(attempt->payment);
			return;
		}
		payment_give_up(aux_cmd, attempt->payment,
				PAY_INJECTPAYMENTONION_ALREADY_PAID,
				"Already paid this invoice successfully");
		return;
	}
	if (ecode != PAY_INJECTPAYMENTONION_FAILED) {
		payment_give_up(aux_cmd, attempt->payment,
				PLUGIN_ERROR,
				"Unexpected injectpaymentonion error %i: %.*s",
				ecode,
				json_tok_full_len(error),
				json_tok_full(buf, error));
		return;
	}

	tok = json_get_member(buf, error, "data");
	if (!tok)
		plugin_err(aux_cmd->plugin, "Invalid injectpaymentonion result '%.*s'",
			   json_tok_full_len(error), json_tok_full(buf, error));
	tok = json_get_member(buf, tok, "onionreply");
	if (!tok)
		plugin_err(aux_cmd->plugin, "Invalid injectpaymentonion result '%.*s'",
			   json_tok_full_len(error), json_tok_full(buf, error));
	reply = new_onionreply(tmpctx, take(json_tok_bin_from_hex(NULL, buf, tok)));

	replymsg = unwrap_onionreply(tmpctx,
				     attempt->shared_secrets,
				     tal_count(attempt->shared_secrets),
				     reply,
				     &index);

	/* Garbled?  Blame random hop. */
	if (!replymsg) {
		outgoing_notify_failure(attempt, -1, -1, replymsg, "Garbled error message");
		index = pseudorand(tal_count(attempt->hops));
		description = "Garbled error message";
		add_result_summary(attempt, LOG_UNUSUAL,
				   "We got a garbled error message, and chose to (randomly) to disable %s for this payment",
				   describe_scidd_from_index(attempt, index));
		goto disable_channel;
	}

	/* BOLT #4:
	 * Error handling for HTLCs with `path_key` is particularly fraught,
	 * since differences in implementations (or versions) may be leveraged
	 * to de-anonymize elements of the blinded path. Thus the decision turn
	 * every error into `invalid_onion_blinding` which will be converted to
	 * a normal onion error by the introduction point.
	 */
	/* A well-behaved blinded path returns errors at the introduction node's
	 * layer, but our hops stop at the fake hop into it.  A larger index can
	 * only come from a node which didn't do that: treat it as coming from the
	 * destination, and never index hops[] with it. */
	if (index > tal_count(attempt->hops))
		index = tal_count(attempt->hops);

	/* We learned something about prior nodes */
	for (size_t i = 0; i < index; i++) {
		req = payment_ignored_req(aux_cmd, attempt, "askrene-channel-observation");
		/* Put what we learned in xpay, unless it's a fake channel */
		json_add_string(req->js, "layer",
				attempt->hops[i].fake_channel
				? attempt->payment->private_layer
				: "xpay");
		json_add_short_channel_id_dir(req->js,
					      "short_channel_id_dir",
					      attempt->hops[i].scidd);
		json_add_amount_msat(req->js, "amount_msat",
				     attempt->hops[i].amount_out);
		json_add_string(req->js, "result", "accepted");
		send_payment_req(aux_cmd, attempt->payment, req);
	}

	/* Because we might include blinded paths, final node is end of route, OR destination node id */
	if (index == tal_count(attempt->hops)) {
		from_final = true;
	} else if (index > 0 && pubkey_eq(&attempt->hops[index-1].next_node,
					  &attempt->payment->destination)) {
		from_final = true;
	} else
		from_final = false;
	failcode = fromwire_peektype(replymsg);
	failcode_name = fmt_onion_error(tmpctx, failcode);

	/* For local errors, error message is informative. */
	if (index == 0) {
		tok = json_get_member(buf, error, "message");
		errmsg = json_strdup(tmpctx, buf, tok);
	} else
		errmsg = failcode_name;

	outgoing_notify_failure(attempt, index, failcode, replymsg, errmsg);
	description = tal_fmt(tmpctx,
			      "Error %s for path %s, from %s",
			      errmsg,
			      fmt_path(tmpctx, attempt),
			      from_final ? "destination"
			      : index == 0 ? "local node"
			      : fmt_pubkey(tmpctx, &attempt->hops[index-1].next_node));
	attempt_debug(attempt, "%s", description);

	/* Final node sent an error */
	/* BOLT #4:
	 * - if the _final node_ is returning the error:
	 *   - if the PERM bit is set:
	 *     - SHOULD fail the payment.
	 *   - otherwise:
	 *     - if the error code is understood and valid:
	 *       - MAY retry the payment.
	 */
	if (from_final) {
		switch (failcode) {
		/* This is possible if we're keysending */
		case WIRE_INVALID_ONION_PAYLOAD:
			if (!attempt->payment->invstring) {
				payment_give_up(aux_cmd, attempt->payment,
						PAY_DESTINATION_PERM_FAIL,
						"Destination reported %s (likely doesn't support keysend)",
						errmsg);
				return;
			}
			/* Fall thru */
		/* These two are deprecated */
		case WIRE_FINAL_INCORRECT_CLTV_EXPIRY:
		case WIRE_FINAL_INCORRECT_HTLC_AMOUNT:

		/* These ones are weird any time (did we encode wrongly?) */
		case WIRE_INVALID_ONION_VERSION:
		case WIRE_INVALID_ONION_HMAC:
		case WIRE_INVALID_ONION_KEY:

		/* These should not be sent by final node */
		case WIRE_TEMPORARY_CHANNEL_FAILURE:
		case WIRE_PERMANENT_CHANNEL_FAILURE:
		case WIRE_REQUIRED_CHANNEL_FEATURE_MISSING:
		case WIRE_UNKNOWN_NEXT_PEER:
		case WIRE_AMOUNT_BELOW_MINIMUM:
		case WIRE_FEE_INSUFFICIENT:
		case WIRE_INCORRECT_CLTV_EXPIRY:
		case WIRE_EXPIRY_TOO_FAR:
		case WIRE_EXPIRY_TOO_SOON:
		case WIRE_CHANNEL_DISABLED:
		case WIRE_PERMANENT_NODE_FAILURE:
		case WIRE_TEMPORARY_NODE_FAILURE:
		case WIRE_REQUIRED_NODE_FEATURE_MISSING:
		case WIRE_INVALID_ONION_BLINDING:
			/* Handled below the switch */
			break;

		case WIRE_INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS: {
			u32 blockheight = error_blockheight(replymsg);
			if (blockheight > attempt->payment->start_blockheight) {
				attempt_log(attempt, LOG_INFORM,
					    "Destination failed and said their blockheight was %u (we're at %u): waiting",
					    blockheight, xpay->blockheight);
				/* This will make the next attempt wait. */
				attempt->payment->start_blockheight = blockheight;
				return;
			}

			payment_give_up(aux_cmd, attempt->payment,
					PAY_DESTINATION_PERM_FAIL,
					"Destination said it doesn't know invoice: %s",
					errmsg);
			return;
		}

		case WIRE_MPP_TIMEOUT:
			/* Not actually an error at all, nothing to do. */
			add_result_summary(attempt, LOG_DBG,
					   "Payment of %s reached destination,"
					   " but timed out before the rest arrived.",
					   fmt_amount_msat(tmpctx, attempt_deliver(attempt)));
			return;
		}

		/* The cases above which break get here, as do failcodes which
		 * aren't onion_wire types at all (a one-byte reply gives -1).
		 * No default: above, so the compiler flags a new type. */

		/* A self-payment has no hops, so there is no channel to
		 * blame. */
		if (tal_count(attempt->hops) == 0) {
			payment_give_up(aux_cmd, attempt->payment,
					PAY_DESTINATION_PERM_FAIL,
					"Self-payment failed: %s",
					errmsg);
			return;
		}
		/* Blame hop *leading to* final node */
		index--;
		add_result_summary(
		    attempt, LOG_UNUSUAL,
		    "Unexpected error (%s) from final node: disabling "
		    "%s for this payment",
		    errmsg, describe_scidd_from_index(attempt, index));
		goto disable_channel;
	} else {
		/* Non-final node */
		if (process_channel_update_from_onion_error(aux_cmd, attempt, index,
							    replymsg, errmsg)) {
			add_result_summary(attempt, LOG_DBG,
					   "We got %s for %s, containing a channel_update:"
					   " updating our map",
					   errmsg, describe_scidd_from_index(attempt, index));
			goto check_previous_success;
		}

		switch (failcode) {
		/* These ones are weird any time (did we encode wrongly?) */
		case WIRE_INVALID_ONION_VERSION:
		case WIRE_INVALID_ONION_HMAC:
		case WIRE_INVALID_ONION_KEY:
			add_result_summary(
			    attempt, LOG_UNUSUAL,
			    "Unexpected error (%s) from intermediate node: "
			    "disabling %s for this payment",
			    errmsg, describe_scidd_from_index(attempt, index));
			goto disable_channel;

		/* These should not be sent by non-final node */
		case WIRE_FINAL_INCORRECT_CLTV_EXPIRY:
		case WIRE_FINAL_INCORRECT_HTLC_AMOUNT:
		case WIRE_INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS:
		case WIRE_MPP_TIMEOUT:
			/* We disable the erroneous channel for this */
			add_result_summary(
			    attempt, LOG_UNUSUAL,
			    "Unexpected error (%s) from intermediate node: "
			    "disabling %s for this payment",
			    errmsg, describe_scidd_from_index(attempt, index));

			maybe_exclude_node(aux_cmd, attempt, index, failcode,
					   /* tolerance = */ 0);
			goto disable_channel;

		case WIRE_TEMPORARY_CHANNEL_FAILURE:
			/* A full slot table is not a capacity shortfall.
			 * channeld's failstr for CHANNEL_ERR_TOO_MANY_HTLCS
			 * is "Too many HTLCs".  injectpaymentonion does not
			 * expose the structured reason, so this has to match
			 * that string.  Disabling the channel for this payment
			 * stops the 1 msat shrink loop.  Remote errors are
			 * the failcode name, so only index 0 is special. */
			if (index == 0 && strstr(errmsg, "Too many HTLCs")) {
				add_result_summary(attempt, LOG_DBG,
						   "We got %s for %s: HTLC slots are full,"
						   " disabling it for this payment",
						   errmsg,
						   describe_scidd_from_index(attempt, index));
				goto disable_channel;
			}
			add_result_summary(attempt, LOG_DBG,
					   "We got %s for %s, assuming it can't carry %s",
					   errmsg,
					   describe_scidd_from_index(attempt, index),
					   fmt_amount_msat(tmpctx, attempt->hops[index].amount_out));
			goto channel_capacity;

		case WIRE_INVALID_ONION_PAYLOAD:
		case WIRE_UNKNOWN_NEXT_PEER:
		case WIRE_PERMANENT_CHANNEL_FAILURE:
		case WIRE_REQUIRED_CHANNEL_FEATURE_MISSING:
		case WIRE_AMOUNT_BELOW_MINIMUM:
		case WIRE_FEE_INSUFFICIENT:
		case WIRE_INCORRECT_CLTV_EXPIRY:
		case WIRE_EXPIRY_TOO_FAR:
		case WIRE_EXPIRY_TOO_SOON:
		case WIRE_CHANNEL_DISABLED:
			add_result_summary(attempt, LOG_DBG,
					   "We got a weird error (%s) for %s: disabling it for this payment",
					   errmsg,
					   describe_scidd_from_index(attempt, index));
			maybe_exclude_node(aux_cmd, attempt, index, failcode,
					   xpay->fail_node_tolerance);
			goto disable_channel;

		case WIRE_PERMANENT_NODE_FAILURE:
		case WIRE_TEMPORARY_NODE_FAILURE:
		case WIRE_REQUIRED_NODE_FEATURE_MISSING:
			add_result_summary(attempt, LOG_DBG,
					   "We got a weird error (%s) for %s: disabling it for this payment",
					   errmsg,
					   describe_scidd_from_index(attempt, index));
			maybe_exclude_node(aux_cmd, attempt, index, failcode,
					   /* tolerance = */ 0);
			goto disable_channel;

		case WIRE_INVALID_ONION_BLINDING:
			/* FIXME: This could be an MPP_TIMEOUT! */
			add_result_summary(attempt, LOG_DBG,
					   "We got an error from inside the blinded path %s:"
					   " we assume it means insufficient capacity",
					   fmt_short_channel_id_dir(tmpctx,
								    &attempt->hops[index].scidd));
			goto channel_capacity;
		}
	}

disable_channel:
	/* We only do this for the current payment */
	req = payment_ignored_req(aux_cmd, attempt, "askrene-update-channel");
	json_add_string(req->js, "layer", attempt->payment->private_layer);
	json_add_short_channel_id_dir(req->js,
				      "short_channel_id_dir",
				      attempt->hops[index].scidd);
	json_add_bool(req->js, "enabled", false);
	send_payment_req(aux_cmd, attempt->payment, req);
	goto check_previous_success;

channel_capacity:
	req = payment_ignored_req(aux_cmd, attempt, "askrene-channel-observation");
	/* Put what we learned in xpay, unless it's a fake channel */
	json_add_string(req->js, "layer",
			attempt->hops[index].fake_channel
			? attempt->payment->private_layer
			: "xpay");
	json_add_short_channel_id_dir(req->js,
				      "short_channel_id_dir",
				      attempt->hops[index].scidd);
	json_add_amount_msat(req->js, "amount_msat", attempt->hops[index].amount_out);
	json_add_string(req->js, "result", "failed");
	send_payment_req(aux_cmd, attempt->payment, req);

check_previous_success:
	/* If they give us the preimage but we didn't succeed in giving them
	 * all the money, that's a win for us.  But either the destination is
	 * buggy, or someone along the way lost money! */
	if (any_attempts_succeeded(attempt->payment)) {
		payment_log(attempt->payment, LOG_UNUSUAL,
			    "Destination accepted partial payment,"
			    " failed a part (%s), but accepted only %s of %s."
			    "  Winning?!",
			    description,
			    fmt_amount_msat(tmpctx,
					    total_delivered(attempt->payment)),
			    fmt_amount_msat(tmpctx, payment_deliver(attempt->payment)));
	}
}

static struct command_result *unreserve_path(struct command *aux_cmd,
					     struct attempt *attempt)
{
	struct out_req *req;

	req = payment_ignored_req(aux_cmd, attempt, "askrene-unreserve");
	json_array_start(req->js, "path");
	for (size_t i = 0; i < tal_count(attempt->hops); i++) {
		const struct hop *hop = &attempt->hops[i];
		json_object_start(req->js, NULL);
		json_add_short_channel_id_dir(req->js, "short_channel_id_dir", hop->scidd);
		json_add_amount_msat(req->js, "amount_msat", hop->amount_out);
		if (hop->fake_channel)
			json_add_string(req->js, "layer", attempt->payment->private_layer);
		json_object_end(req->js);
	}
	json_array_end(req->js);
	return send_payment_req(aux_cmd, attempt->payment, req);
}

static struct command_result *injectpaymentonion_failed(struct command *aux_cmd,
							const char *method,
							const char *buf,
							const jsmntok_t *error,
							struct attempt *attempt)
{
	struct payment *payment = attempt->payment;
	struct amount_msat amount = attempt->amount;
	trace_span_resume(attempt->payment);
	trace_span_resume(attempt);
	trace_span_end(attempt);
	trace_span_suspend(attempt->payment);

	payment->num_failures++;

	/* Move from current_attempts to past_attempts */
	list_del_from(&payment->current_attempts, &attempt->list);
	list_add(&payment->past_attempts, &attempt->list);

	/* We're no longer using this path: submit request to release it */
	unreserve_path(aux_cmd, attempt);

	/* Once reserve is removed, we can tell lightningd what we
	 * learned.  Might fail payment! */
	update_knowledge_from_error(aux_cmd, buf, error, attempt);

	/* If xpay is done, return now */
	if (!payment->cmd)
		return command_still_pending(aux_cmd);

	/* If we're not waiting for getroutes, kick one off */
	if (amount_msat_is_zero(payment->amount_being_routed))
		return getroutes_for(aux_cmd, payment, amount);

	/* Wait for getroutes to finish */
	return command_still_pending(aux_cmd);
}

static struct amount_msat total_being_delivered(const struct payment *payment)
{
	struct attempt *attempt;
	struct amount_msat sum = AMOUNT_MSAT(0);

	list_for_each(&payment->current_attempts, attempt, list) {
		if (!amount_msat_accumulate(&sum, attempt_deliver(attempt)))
			abort();
	}
	return sum;
}

static struct amount_msat payment_current_amount(const struct payment *payment)
{
	struct attempt *attempt;
	struct amount_msat sum = AMOUNT_MSAT(0);

	list_for_each(&payment->current_attempts, attempt, list) {
		if (!amount_msat_accumulate(&sum, attempt->amount))
			abort();
	}
	return sum;
}

static struct amount_msat attempt_fee(const struct attempt *attempt)
{
	const size_t len = tal_count(attempt->hops);
	if (len == 0)
		return AMOUNT_MSAT(0);
	struct amount_msat fee;
	if (!amount_msat_sub(&fee, attempt->hops[0].amount_in,
			     attempt->hops[len - 1].amount_out))
		abort();
	return fee;
}

static struct amount_msat total_fees_being_sent(const struct payment *payment)
{
	struct attempt *attempt;
	struct amount_msat sum = AMOUNT_MSAT(0);

	list_for_each(&payment->current_attempts, attempt, list) {
		struct amount_msat fee = attempt_fee(attempt);
		if (!amount_msat_accumulate(&sum, fee))
			abort();
	}
	return sum;
}

static struct command_result *injectpaymentonion_succeeded(struct command *aux_cmd,
							   const char *method,
							   const char *buf,
							   const jsmntok_t *result,
							   struct attempt *attempt)
{
	struct preimage preimage;
	struct payment *payment = attempt->payment;
	trace_span_resume(attempt->payment);
	trace_span_resume(attempt);
	trace_span_end(attempt);
	trace_span_suspend(attempt->payment);

	if (!json_to_preimage(buf,
			      json_get_member(buf, result, "payment_preimage"),
			      &preimage))
		plugin_err(aux_cmd->plugin, "Invalid injectpaymentonion result '%.*s'",
			   json_tok_full_len(result), json_tok_full(buf, result));

	/* We don't tell it about payment success for the local channel, since
	 * auto.localchans is exact: adding an offset would make it worse! */
	for (size_t i = 1; i < tal_count(attempt->hops); i++) {
		struct out_req *req;
		req = payment_ignored_req(aux_cmd, attempt, "askrene-channel-observation");
		/* Put what we learned in xpay, unless it's a fake channel */
		json_add_string(req->js, "layer",
				attempt->hops[i].fake_channel
				? attempt->payment->private_layer
				: "xpay");
		json_add_short_channel_id_dir(req->js,
					      "short_channel_id_dir",
					      attempt->hops[i].scidd);
		json_add_amount_msat(req->js, "amount_msat",
				     attempt->hops[i].amount_out);
		json_add_string(req->js, "result", "succeeded");
		send_payment_req(aux_cmd, attempt->payment, req);
	}

	outgoing_notify_success(attempt);

	/* Move from current_attempts to past_attempts */
	list_del_from(&payment->current_attempts, &attempt->list);
	list_add(&payment->past_attempts, &attempt->list);

	attempt_info(attempt, "Success: preimage=%s", fmt_preimage(tmpctx, &preimage));
	attempt->preimage = tal_dup(attempt, struct preimage, &preimage);
	payment_succeeded(payment, &preimage);

	/* And we're no longer using the path. */
	return unreserve_path(aux_cmd, attempt);
}

static void append_blinded_payloads(struct sphinx_path *sp,
				    const struct attempt *attempt,
				    u32 effective_bheight,
				    size_t path_num)
{
	const struct blinded_path *path = attempt->payment->paths[path_num];
	u32 final_cltv = effective_bheight;
	struct amount_msat deliver = attempt_deliver(attempt);
	const struct amount_msat mpp_amount = attempt_mpp_amount(attempt);

	for (size_t i = 0; i < tal_count(path->path); i++) {
		const u8 *payload = onion_blinded_payload(tmpctx,
							  path,
							  i,
							  &deliver,
							  &mpp_amount,
							  &final_cltv);
		sphinx_add_hop_has_length(sp,
					  i == 0
					      ? &path->first_node_id.pubkey
					      : &path->path[i]->blinded_node_id,
					  take(payload));
	}
}

struct xpay_onion {
	/* Serialized onion. */
	const u8 *raw_onion;

	/* Number of forwarding hops before the tail including the sender. */
	u32 num_forwards;

	/* Bytes (payloads + HMACs) used by forward hops. */
	size_t forward_bytes;

	/* Bytes in the final payload plus blinded hops if present. */
	size_t tail_bytes;
};

static struct xpay_onion *create_onion(const tal_t *ctx,
				       struct attempt *attempt,
				       u32 effective_bheight)
{
	struct xpay *xpay = xpay_of(attempt->payment->plugin);
	bool blinded_path = false;
	struct onionpacket *packet;
	struct sphinx_path *sp;
	const u8 *payload;
	const struct pubkey *node;
	const struct amount_msat mpp_amount = attempt_mpp_amount(attempt);
	struct xpay_onion *xpay_onion = talz(ctx, struct xpay_onion);

	sp = sphinx_path_new(ctx, attempt->payment->payment_hash.u.u8,
			     sizeof(attempt->payment->payment_hash.u.u8));

	/* First hop is to the local node */
	node = &xpay->local_id;

	for (size_t i = 0; i < tal_count(attempt->hops); i++) {
		const struct hop *hop = &attempt->hops[i];

		if (pubkey_eq(&hop->next_node, &xpay->fakenode)
		    && hop->scidd.scid.u64 < tal_count(attempt->payment->paths)) {
			blinded_path = true;
			xpay_onion->forward_bytes = sphinx_path_payloads_size(sp);
			append_blinded_payloads(sp, attempt, effective_bheight,
						hop->scidd.scid.u64);
			/* This must be at the end, unless they put the fake nodeid
			 * in a layer, in which case it doesn't matter what we put
			 * in the rest of the onion. */
			break;
		}
		/* We tell it how much to send *out* */
		payload = onion_forward_payload(tmpctx,
						&hop->scidd.scid,
						hop->amount_out,
						hop->cltv_value_out + effective_bheight);
		sphinx_add_hop_has_length(sp, node, take(payload));
		xpay_onion->num_forwards++;
		node = &hop->next_node;
	}

	/* If we use a blinded path, final has to be special, so
	 * that's done in append_blinded_payloads. */
	if (!blinded_path) {
		xpay_onion->forward_bytes = sphinx_path_payloads_size(sp);
		u8 *final = onion_final_payload(tmpctx,
						attempt_deliver(attempt),
						attempt->payment->final_cltv + effective_bheight,
						mpp_amount,
						attempt->payment->payment_secret,
						attempt->payment->payment_metadata,
						attempt->payment->extra_tlvs);
		sphinx_add_hop_has_length(sp, node, take(final));
	}
	xpay_onion->tail_bytes =
	    sphinx_path_payloads_size(sp) - xpay_onion->forward_bytes;

	/* Fails if would be too long */
	packet = create_onionpacket(attempt, sp, ROUTING_INFO_SIZE,
				    &attempt->shared_secrets);
	if (packet)
		xpay_onion->raw_onion =
		    serialize_onionpacket(xpay_onion, packet);

	tal_free(sp);
	tal_free(packet);
	return xpay_onion;
}

static struct command_result *do_inject(struct command *aux_cmd,
					struct attempt *attempt)
{
	struct out_req *req;
	const struct xpay_onion *xpay_onion;
	struct xpay *xpay = xpay_of(attempt->payment->plugin);
	/* In case a block comes in, we give CLTVs an extra 1. */
	u32 effective_bheight = xpay->blockheight + 1;

	xpay_onion = create_onion(tmpctx, attempt, effective_bheight);
	if (!xpay_onion->raw_onion) {
		char *error;
		size_t total =
		    xpay_onion->forward_bytes + xpay_onion->tail_bytes;
		if (total > ROUTING_INFO_SIZE)
			error = tal_fmt(
			    tmpctx,
			    "%zu bytes needed (%" PRIu32
			    " hops using %zu bytes, plus %zu bytes for the "
			    "final payload or blinded path)",
			    total, xpay_onion->num_forwards,
			    xpay_onion->forward_bytes, xpay_onion->tail_bytes);
		else
			error = tal_fmt(tmpctx, "failed to derive shared secrets");

		payment_log(attempt->payment, LOG_BROKEN,
			    "create_onion failed: %s", error);
		payment_give_up(aux_cmd, attempt->payment,
				PAY_UNSPECIFIED_ERROR,
				"Could not create payment onion: %s", error);
		return command_still_pending(aux_cmd);
	}

	outgoing_notify_start(attempt);
	attempt->start_time = time_mono();
	trace_span_resume(attempt->payment); // payment is the parent span
	trace_span_start("xpay/injectpaymentonion", attempt);
	trace_span_tag(attempt, "partid",
		       tal_fmt(attempt, "%d", (int)(attempt->partid)));
	trace_span_suspend(attempt);
	trace_span_suspend(attempt->payment);

	req = jsonrpc_request_start(aux_cmd,
				    "injectpaymentonion",
				    injectpaymentonion_succeeded,
				    injectpaymentonion_failed,
				    attempt);
	json_add_hex_talarr(req->js, "onion", xpay_onion->raw_onion);
	json_add_sha256(req->js, "payment_hash", &attempt->payment->payment_hash);
	/* If no route, its the same as delivery (self-pay) */
	json_add_amount_msat(req->js, "amount_msat", inject_amount(attempt));
	json_add_u32(req->js, "cltv_expiry", initial_cltv_delta(attempt) + effective_bheight);
	json_add_u64(req->js, "partid", attempt->partid);
	json_add_u64(req->js, "groupid", attempt->payment->group_id);
	/* Use invstring for payments, destination directly for keysend */
	if (attempt->payment->invstring)
		json_add_string(req->js, "invstring", attempt->payment->invstring);
	else
		json_add_pubkey(req->js, "destination", &attempt->payment->destination);
	json_add_amount_msat(req->js, "destination_msat", attempt_deliver(attempt));
	if (attempt->payment->localinvreqid)
		json_add_sha256(req->js, "localinvreqid", attempt->payment->localinvreqid);
	if (attempt->payment->label)
		json_add_escaped_string(req->js, "label", attempt->payment->label);
	return send_payment_req(aux_cmd, attempt->payment, req);
}

static struct command_result *reserve_done(struct command *aux_cmd,
					   const char *method,
					   const char *buf,
					   const jsmntok_t *result,
					   struct attempt *attempt)
{
	attempt_debug(attempt, "%s", "Reserve done!");

	return do_inject(aux_cmd, attempt);
}

static struct command_result *reserve_done_err(struct command *aux_cmd,
					       const char *method,
					       const char *buf,
					       const jsmntok_t *result,
					       struct attempt *attempt)
{
	payment_give_up(aux_cmd, attempt->payment, PAY_UNSPECIFIED_ERROR,
			"Reservation failed: '%.*s'",
			json_tok_full_len(result),
			json_tok_full(buf, result));
	return command_still_pending(aux_cmd);
}

/* Does not set shared_secrets */
static struct attempt *new_attempt(struct payment *payment,
				   struct amount_msat amount,
				   const struct hop *hops TAKES)
{
	struct attempt *attempt = tal(payment, struct attempt);

	attempt->payment = payment;
	attempt->amount = amount;
	attempt->preimage = NULL;
	attempt->partid = ++payment->total_num_attempts;
	attempt->hops = tal_dup_talarr(attempt, struct hop, hops);
	list_add_tail(&payment->current_attempts, &attempt->list);

	return attempt;
}

/* BOLT #7:
 *
 * In order to create a plausible offset, the origin node MAY start a limited
 * random walk on the graph, starting from the intended recipient and summing the
 * `cltv_expiry_delta`s, and use the resulting sum as the offset.
 * This effectively creates a _shadow route extension_ to the actual route and
 * provides better protection against this attack vector than simply picking a
 * random offset would.
 */
static void add_cltv_shadow(struct payment *payment,
			    struct gossmap *gossmap,
			    struct hop *hops)
{
	struct node_id last_node;

	assert(tal_count(hops) > 0);
	node_id_from_pubkey(&last_node, &hops[tal_count(hops) - 1].next_node);

	/* Coinflip up to three times to extend. */
	for (size_t i = 0; i < 3; i++) {
		const struct gossmap_node *n;
		const struct gossmap_chan *c;
		int dir;
		struct short_channel_id_dir scidd;

		if (pseudorand(2) == 0) {
			payment_log(payment, LOG_DBG, "shadow #%zu: stopping", i);
			break;
		}

		n = gossmap_find_node(gossmap, &last_node);
		if (!n) {
			payment_log(payment, LOG_DBG, "shadow #%zu: can't find node %s",
				    i, fmt_node_id(tmpctx, &last_node));
			break;
		}

		/* Pick random channel as shadow */
		c = gossmap_nth_chan(gossmap, n, pseudorand(n->num_chans), &dir);
		scidd.scid = gossmap_chan_scid(gossmap, c);
		scidd.dir = dir;

		if (!gossmap_chan_set(c, dir)) {
			payment_log(payment, LOG_DBG, "shadow #%zu: %s no channel_update",
				    i, fmt_short_channel_id_dir(tmpctx, &scidd));
			break;
		}

		if (hops[0].cltv_value_in + c->half[dir].delay > payment->maxdelay) {
			payment_log(payment, LOG_DBG, "shadow #%zu: %s adds too much delay (%u)",
				    i, fmt_short_channel_id_dir(tmpctx, &scidd),
				    c->half[dir].delay);
			break;
		}

		gossmap_node_get_id(gossmap, gossmap_nth_node(gossmap, c, !dir), &last_node);
		payment_log(payment, LOG_DBG, "shadow #%zu: adding %s to %s",
			    i, fmt_short_channel_id_dir(tmpctx, &scidd),
			    fmt_node_id(tmpctx, &last_node));
		for (size_t j = 0; j < tal_count(hops); j++) {
			hops[j].cltv_value_in += c->half[dir].delay;
			hops[j].cltv_value_out += c->half[dir].delay;
		}
	}
}

/* Just a wrapper around payment so that we can trace the execution time of a
 * getroutes request. */
struct getroutes_request {
	struct payment *payment;
};

static u32 get_askrene_onion_budget(const struct payment *payment)
{
	if (payment->paths) {
		/* For bolt12 payments we try to route through a blinded route,
		 * the destination is hidden behind the fake channels
		 * representing the blinded tail of the payment.
		 * Therefore in askrene's terms the onion_budget is the
		 * real maximum forwarding hops including the sender plus one
		 * more hop that accounts for the blinded path. */
		return payment->onion_budget + 1;
	} else {
		/* For bolt11 payments we try to hit the bare destination so the
		 * onion_budget is the real maximum forwarding hops including
		 * the sender. */
		return payment->onion_budget;
	}
}

static const struct pubkey *
get_askrene_destination(const struct payment *payment)
{
	struct xpay *xpay = xpay_of(payment->plugin);
	if (payment->paths)
		return &xpay->fakenode;
	else
		return &payment->destination;
}

static struct command_result *getroutes_done(struct command *aux_cmd,
					     const char *method,
					     const char *buf,
					     const jsmntok_t *result,
					     struct getroutes_request *getroutes_request)
{
	const jsmntok_t *t, *routes;
	size_t i;
	struct amount_msat needs_routing, was_routing;
	struct payment *payment = getroutes_request->payment;
	struct gossmap *gossmap = get_gossmap(xpay_of(payment->plugin));
	u32 askrene_onion_budget = get_askrene_onion_budget(payment);
	trace_span_resume(payment);
	trace_span_resume(getroutes_request);
	trace_span_end(getroutes_request);
	trace_span_suspend(payment);
	tal_free(getroutes_request);

	payment_log(payment, LOG_DBG, "getroutes_done: %s",
		    payment->cmd ? "continuing" : "ignoring");

	/* If we're finished, ignore. */
	if (!payment->cmd)
		return command_still_pending(aux_cmd);

	/* Do we have more that needs routing?  If so, re-ask */
	if (!amount_msat_sub(&needs_routing,
			     payment_deliver(payment),
			     total_being_delivered(payment)))
		abort();

	was_routing = payment->amount_being_routed;
	payment->amount_being_routed = AMOUNT_MSAT(0);

	if (!amount_msat_eq(needs_routing, was_routing)) {
		payment_log(payment, LOG_DBG,
			    "getroutes_done: need more (was_routing %s, needs_routing %s)",
			    fmt_amount_msat(tmpctx, was_routing),
			    fmt_amount_msat(tmpctx, needs_routing));
		return getroutes_for(aux_cmd, payment, needs_routing);
	}

	/* Even if we're amazingly slow, we should make one attempt. */
	if (payment->total_num_attempts > 0
	    && time_greater_(time_mono().ts, payment->deadline.ts)) {
		payment_give_up(aux_cmd, payment, PAY_UNSPECIFIED_ERROR,
				"Timed out after after %"PRIu64" attempts. %s",
				payment->total_num_attempts,
				payment->prior_results);
		return command_still_pending(aux_cmd);
	}

	routes = json_get_member(buf, result, "routes");
	payment_log(payment, LOG_DBG, "routes for %s = %.*s",
		    fmt_amount_msat(tmpctx, was_routing),
		    json_tok_full_len(result), json_tok_full(buf, result));
	json_for_each_arr(i, t, routes) {
		size_t j;
		const jsmntok_t *hoptok, *path;
		struct out_req *req;
		struct amount_msat delivers;
		struct hop *hops;
		struct attempt *attempt;

		json_to_msat(buf, json_get_member(buf, t, "amount_msat"),
			     &delivers);
		path = json_get_member(buf, t, "path");
		if (path->type != JSMN_ARRAY)
			plugin_err(aux_cmd->plugin,
				   "Malformed getroutes result: "
				   "routes[%zu].path should be an array",
				   i);
		if(path->size > askrene_onion_budget){
			char *error = tal_fmt(
			    tmpctx,
			    "We asked for maxhops=%" PRIu32
			    ", but getroutes gave us a route with %d hops",
			    askrene_onion_budget, path->size);

			payment_log(payment, LOG_BROKEN, "%s", error);

			payment_give_up(aux_cmd, payment,
					PAY_UNSPECIFIED_ERROR, "%s", error);
			return command_still_pending(aux_cmd);
		}

		hops = tal_arr(NULL, struct hop, path->size);
		json_for_each_arr(j, hoptok, path) {
			const char *err;
			struct hop *hop = &hops[j];
			err = json_scan(tmpctx, buf, hoptok,
					"{short_channel_id_dir:%"
					",amount_in_msat:%"
					",amount_out_msat:%"
					",node_id_out:%"
					",cltv_in:%"
					",cltv_out:%}",
					JSON_SCAN(json_to_short_channel_id_dir,
						  &hop->scidd),
					JSON_SCAN(json_to_msat, &hop->amount_in),
					JSON_SCAN(json_to_msat, &hop->amount_out),
					JSON_SCAN(json_to_pubkey, &hop->next_node),
					JSON_SCAN(json_to_u32, &hop->cltv_value_in),
					JSON_SCAN(json_to_u32, &hop->cltv_value_out));
			if (err)
				plugin_err(aux_cmd->plugin, "Malformed routes: %s",
					   err);
			hop->fake_channel = !gossmap_find_chan(gossmap, &hop->scidd.scid);
		}

		if (payment->use_shadow)
			add_cltv_shadow(payment, gossmap, hops);

		attempt = new_attempt(payment, delivers, take(hops));

		/* Reserve this route */
		attempt_debug(attempt, "%s", "doing askrene-reserve");

		req = jsonrpc_request_start(aux_cmd,
					    "askrene-reserve",
					    reserve_done,
					    reserve_done_err,
					    attempt);
		json_array_start(req->js, "path");
		for (j = 0; j < tal_count(attempt->hops); j++) {
			const struct hop *hop = &attempt->hops[j];
			json_object_start(req->js, NULL);
			json_add_short_channel_id_dir(req->js, "short_channel_id_dir",
						      hop->scidd);
			json_add_amount_msat(req->js, "amount_msat", hop->amount_out);
			if (hop->fake_channel)
				json_add_string(req->js, "layer", payment->private_layer);
			json_object_end(req->js);
		}
		json_array_end(req->js);
		send_payment_req(aux_cmd, attempt->payment, req);
	}

	payment_log(payment, LOG_DBG, "waiting...");
	return command_still_pending(aux_cmd);
}

static struct command_result *getroutes_done_err(struct command *aux_cmd,
						 const char *method,
						 const char *buf,
						 const jsmntok_t *error,
						 struct getroutes_request *getroutes_request)
{
	struct payment *payment = getroutes_request->payment;
	trace_span_resume(payment);
	trace_span_resume(getroutes_request);
	trace_span_end(getroutes_request);
	trace_span_suspend(payment);
	tal_free(getroutes_request);
	int code;
	const char *msg, *complaint;

	/* getroutes gives nice error messages: we may need to annotate though. */
	msg = json_strdup(tmpctx, buf, json_get_member(buf, error, "message"));
	json_to_int(buf, json_get_member(buf, error, "code"), &code);

	/* If we were restricting the number of parts, we relax it up to the
	 * user's provided maxparts (if any) and try again.  Unless MPP is
	 * disabled. */
	if (payment->maxparts &&
	    (payment->user_maxparts == 0 ||
	     payment->user_maxparts > payment->maxparts) &&
	    !payment->disable_mpp) {

		if (payment->user_maxparts)
			payment_log(payment, LOG_INFORM,
				    "getroute failed with maxparts=%u, so "
				    "retrying with maxparts=%" PRIu32,
				    payment->maxparts, payment->user_maxparts);
		else
			payment_log(payment, LOG_INFORM,
				    "getroute failed with maxparts=%u, so "
				    "retrying without that restriction",
				    payment->maxparts);
		payment->maxparts = payment->user_maxparts;
		return getroutes_for(aux_cmd, payment, payment->amount_being_routed);
	}

	/* Simple case: failed immediately. */
	if (payment->total_num_attempts == 0) {
		payment_give_up(aux_cmd, payment, code, "Failed: %s", msg);
		return command_still_pending(aux_cmd);
	}

	/* FIXME: If we fail due to exceeding maxfee, we *could* try waiting for
	 * any outstanding payments to fail and then try again? */

	/* More elaborate explanation. */
	if (amount_msat_eq(payment->amount_being_routed, payment->amount))
		complaint = "Then routing failed";
	else
		complaint = tal_fmt(tmpctx, "Then routing for remaining %s failed",
				    fmt_amount_msat(tmpctx, payment->amount_being_routed));
	payment_give_up(aux_cmd, payment, PAY_UNSPECIFIED_ERROR,
			"Failed after %"PRIu64" attempts. %s%s: %s",
			payment->total_num_attempts,
			payment->prior_results,
			complaint,
			msg);
	return command_still_pending(aux_cmd);
}

static struct command_result *waitblockheight_done(struct command *aux_cmd,
						   const char *method,
						   const char *buf,
						   const jsmntok_t *result,
						   struct payment *payment)
{
	/* Kick off however much is outstanding */
	struct amount_msat needs_routing;

	if (!amount_msat_sub(&needs_routing,
			     payment->amount,
			     payment_current_amount(payment)))
		abort();
	return getroutes_for(aux_cmd, payment, needs_routing);
}

static struct command_result *waitblockheight_failed(struct command *aux_cmd,
						     const char *method,
						     const char *buf,
						     const jsmntok_t *result,
						     struct payment *payment)
{
	payment_give_up(aux_cmd, payment, PAY_UNSPECIFIED_ERROR,
			"Timed out waiting for blockheight %u. %s",
			payment->start_blockheight,
			payment->prior_results);
	return command_still_pending(aux_cmd);
}

static struct command_result *getroutes_for(struct command *aux_cmd,
					    struct payment *payment,
					    struct amount_msat deliver)
{
	struct xpay *xpay = xpay_of(aux_cmd->plugin);
	struct out_req *req;
	const struct pubkey *dst;
	struct amount_msat maxfee;
	u32 askrene_onion_budget = get_askrene_onion_budget(payment);

	/* I would normally assert here, but we have reports of this happening... */
	if (amount_msat_is_zero(deliver)) {
		payment_log(payment, LOG_BROKEN, "getroutes for 0msat!");
		send_backtrace("getroutes for 0msat!");
	}

	/* If we get injectpaymentonion responses, they can wait */
	payment->amount_being_routed = deliver;
	dst = get_askrene_destination(payment);

	/* Self-pay?  Shortcut all this */
	if (pubkey_eq(&xpay->local_id, dst)) {
		struct attempt *attempt = new_attempt(payment, deliver, NULL);
		return do_inject(aux_cmd, attempt);
	}

	/* Failure message indicated a blockheight difference. */
	if (payment->start_blockheight > xpay->blockheight) {
		struct timemono now = time_mono();
		u64 seconds;

		if (time_greater_(now.ts, payment->deadline.ts))
			seconds = 0;
		else
			seconds = time_to_sec(timemono_between(payment->deadline, now));

		payment_log(payment, LOG_UNUSUAL,
			    "Our blockheight may be too low: waiting %"PRIu64" seconds for height %u (we are at %u)",
			    seconds, payment->start_blockheight, xpay->blockheight);
		req = jsonrpc_request_start(aux_cmd, "waitblockheight",
					    waitblockheight_done,
					    waitblockheight_failed,
					    payment);
		json_add_u32(req->js, "blockheight", payment->start_blockheight);
		json_add_u64(req->js, "timeout", seconds);
		return send_payment_req(aux_cmd, payment, req);
	}

	if (!amount_msat_sub(&maxfee, payment->maxfee, total_fees_being_sent(payment))) {
		payment_log(payment, LOG_BROKEN, "more fees (%s) in flight than allowed (%s)!",
			    fmt_amount_msat(tmpctx, total_fees_being_sent(payment)),
			    fmt_amount_msat(tmpctx, payment->maxfee));
		maxfee = AMOUNT_MSAT(0);
	}

	struct getroutes_request *getroutes_request =
	    tal(payment, struct getroutes_request);
	getroutes_request->payment = payment;
	trace_span_resume(payment); // payment is the parent span
	trace_span_start("xpay/getroutes", getroutes_request);
	trace_span_suspend(getroutes_request);
	trace_span_suspend(payment);
	req = jsonrpc_request_start(aux_cmd, "getroutes",
				    getroutes_done,
				    getroutes_done_err,
				    getroutes_request);

	json_add_pubkey(req->js, "source", &xpay->local_id);
	json_add_pubkey(req->js, "destination", dst);

	payment_log(payment, LOG_DBG, "getroutes from %s to %s",
		    fmt_pubkey(tmpctx, &xpay->local_id),
		    payment->paths
		    ? fmt_pubkey(tmpctx, &xpay->fakenode)
		    : fmt_pubkey(tmpctx, &payment->destination));
	json_add_amount_msat(req->js, "amount_msat", deliver);
	json_array_start(req->js, "layers");
	/* Add local channels */
	json_add_string(req->js, NULL, "auto.localchans");
	/* For the MCF computation we must discard the cost of routing through
	 * our own channels because we don't pay fees for that. */
	json_add_string(req->js, NULL, "auto.sourcefree");
	/* Add xpay global channel */
	json_add_string(req->js, NULL, "xpay");
	/* Add private layer */
	json_add_string(req->js, NULL, payment->private_layer);
	/* Add user-specified layers */
	for (size_t i = 0; i < tal_count(payment->layers); i++)
		json_add_string(req->js, NULL, payment->layers[i]);
	for (size_t i = 0; i < tal_count(xpay->user_layers); i++)
		json_add_string(req->js, NULL, xpay->user_layers[i]);
	if (payment->includefees)
		json_add_string(req->js, NULL, "auto.include_fees");
	json_array_end(req->js);
	json_add_amount_msat(req->js, "maxfee_msat", maxfee);
	json_add_u32(req->js, "final_cltv", payment->final_cltv);
	json_add_u32(req->js, "maxdelay", payment->maxdelay);
	if (payment->maxparts) {
		size_t count_pending = count_current_attempts(payment);
		assert(payment->maxparts > count_pending);
		json_add_u32(req->js, "maxparts", payment->maxparts - count_pending);
	}
	json_add_u32(req->js, "maxhops", askrene_onion_budget);

	return send_payment_req(aux_cmd, payment, req);
}

/* First time, we ask getroutes for the entire payment */
static struct command_result *start_getroutes(struct command *aux_cmd,
					      struct payment *payment)
{
	struct xpay *xpay = xpay_of(aux_cmd->plugin);
	struct gossmap *gossmap = get_gossmap(xpay);
	struct node_id dstid;
	const char *why_maxparts;

	/* Let's use this wrapper function to set the value of maxparts for the
	 * first round of getroutes request. */

	/* First, we are constrained by the maxparts set by the user. */
	payment->maxparts = payment->user_maxparts;
	why_maxparts = "set by the user";

	/* If we are using an unannounced channel, we assume we can
	 * only do 6 HTLCs at a time.  This is currently true for
	 * Phoenix, which is a large and significant node. */
	node_id_from_pubkey(&dstid, &payment->destination);
	if (!gossmap_find_node(gossmap, &dstid) &&
	    (payment->maxparts == 0 || payment->maxparts > 6)) {
		/* Notice we can decrease maxparts but not increase it, that
		 * would break our promise to the user. */
		payment->maxparts = 6;
		why_maxparts = "the destination is unannounced";
	}

	/* Next deciding factor is the payment type. */
	switch (payment->payment_type) {
		case XPAY_CMD:
			if (payment->disable_mpp) {
				payment->maxparts = 1;
				why_maxparts = "No MPP support";
			}
			break;
		case SENDAMOUNT_CMD:
			payment->disable_mpp = true;
			payment->maxparts = 1;
			why_maxparts = "paying with sendamount";
			break;
		case XKEYSEND_CMD:
			payment->disable_mpp = true;
			payment->maxparts = 1;
			why_maxparts = "paying with xkeysend";
			break;
	}

	if (payment->maxparts)
		payment_log(payment, LOG_INFORM,
			    "Limiting maxparts to %" PRIu32 ": %s",
			    payment->maxparts, why_maxparts);

	return getroutes_for(aux_cmd, payment, payment->amount);
}

/* Helper to create a fake channel in temporary layer */
static void add_fake_channel(struct command *aux_cmd,
			     struct request_batch *batch,
			     struct payment *payment,
			     const struct node_id *src,
			     const struct node_id *dst,
			     struct short_channel_id scid,
			     struct amount_msat capacity,
			     struct amount_msat htlc_min,
			     struct amount_msat htlc_max,
			     struct amount_msat fee_base_msat,
			     u32 fee_proportional_millionths,
			     u16 cltv_expiry_delta)
{
	struct out_req *req;
	struct short_channel_id_dir scidd;

	/* We're not allowed to send these to askrene-create-channel,
	 * so catch them now */
	if (node_id_eq(src, dst)) {
		payment_log(payment, LOG_UNUSUAL,
			    "Invoice gave bad self-node route %s->%s",
			    fmt_node_id(tmpctx, src),
			    fmt_node_id(tmpctx, dst));
		return;
	}

	scidd.scid = scid;
	scidd.dir = node_id_idx(src, dst);
	payment_log(payment, LOG_DBG,
		    "Invoice gave route %s->%s (%s)",
		    fmt_node_id(tmpctx, src),
		    fmt_node_id(tmpctx, dst),
		    fmt_short_channel_id_dir(tmpctx, &scidd));
	req = add_to_batch(aux_cmd, batch, "askrene-create-channel");
	json_add_string(req->js, "layer", payment->private_layer);
	json_add_node_id(req->js, "source", src);
	json_add_node_id(req->js, "destination", dst);
	json_add_short_channel_id(req->js, "short_channel_id", scid);
	json_add_amount_msat(req->js, "capacity_msat", capacity);
	send_payment_req(aux_cmd, payment, req);

	req = add_to_batch(aux_cmd, batch, "askrene-update-channel");
	json_add_string(req->js, "layer", payment->private_layer);
	json_add_short_channel_id_dir(req->js, "short_channel_id_dir", scidd);
	json_add_bool(req->js, "enabled", true);
	json_add_amount_msat(req->js, "htlc_minimum_msat", htlc_min);
	json_add_amount_msat(req->js, "htlc_maximum_msat", htlc_max);
	json_add_amount_msat(req->js, "fee_base_msat", fee_base_msat);
	json_add_u32(req->js, "fee_proportional_millionths",
		     fee_proportional_millionths);
	json_add_u32(req->js, "cltv_expiry_delta", cltv_expiry_delta);
	send_payment_req(aux_cmd, payment, req);
}

static void add_routehint(struct request_batch *batch,
			  struct command *aux_cmd,
			  struct payment *payment,
			  const struct route_info *route)
{
	struct xpay *xpay = xpay_of(payment->plugin);
	struct amount_msat big_cap;
	struct node_id me;

	node_id_from_pubkey(&me, &xpay->local_id);

	/* We add these channels to our private layer.  We start with assuming
	 * they have 100x the capacity we need (including fees!): we'll figure
	 * it out quickly if we're wrong, but this gives a success probability
	 * of 99%. */
	if (!amount_msat_add(&big_cap, payment->amount, payment->maxfee)
	    || !amount_msat_mul(&big_cap, big_cap, 100))
		big_cap = payment->amount; /* Going to fail route anyway! */

	for (size_t i = 0; i < tal_count(route); i++) {
		struct node_id next;

		if (i + 1 < tal_count(route)) {
			next = route[i+1].pubkey;
		} else {
			node_id_from_pubkey(&next, &payment->destination);
		}

		/* Don't add hints from ourselves, since we know all those,
		 * and the error from this would be confusing! */
		if (node_id_eq(&route[i].pubkey, &me))
			continue;

		add_fake_channel(aux_cmd, batch, payment,
				 &route[i].pubkey, &next,
				 route[i].short_channel_id,
				 big_cap,
				 /* We don't know htlc_min/max */
				 AMOUNT_MSAT(0), big_cap,
				 amount_msat(route[i].fee_base_msat),
				 route[i].fee_proportional_millionths,
				 route[i].cltv_expiry_delta);
	}
}

/* If it fails, returns error, otherwise NULL */
static char *add_blindedpath(const tal_t *ctx,
			     struct request_batch *batch,
			     struct command *aux_cmd,
			     struct payment *payment,
			     size_t blindedpath_num,
			     const struct blinded_path *path,
			     const struct blinded_payinfo *payinfo)
{
	struct xpay *xpay = xpay_of(payment->plugin);
	struct amount_msat big_cap, per_route_reduction;
	int badf;
	struct short_channel_id scid;
	struct node_id src, dst;

	/* BOLT #12:
	 *   - SHOULD prefer to use earlier `invoice_paths` over later ones if
	 *     it has no other reason for preference.
	 */
	/* We do this by telling askrene that the first one is the largest
	 * capacity channel. */

	/* We add these channels to our private layer.  We start with assuming
	 * they have 100x the capacity we need (including fees!): we'll figure
	 * it out quickly if we're wrong, but this gives a success probability
	 * of 99%. */
	if (!amount_msat_add(&per_route_reduction,
			     payment->amount, payment->maxfee)
	    || !amount_msat_mul(&big_cap,
				per_route_reduction,
				100 + (tal_count(payment->paths) - blindedpath_num))) {
		/* Going to fail route anyway! */
		per_route_reduction = AMOUNT_MSAT(0);
		big_cap = payment->amount;
	}

	assert(path->first_node_id.is_pubkey);

	/* BOLT #12:
	 *   - For each `invoice_blindedpay`.`payinfo`:
	 *     - MUST NOT use the corresponding `invoice_paths`.`path`
	 *       if `payinfo`.`features` has any unknown even bits set.
	 *     - MUST reject the invoice if this leaves no usable paths.
	 */
	badf = features_unsupported(plugin_feature_set(payment->plugin),
				    payinfo->features,
				    BOLT12_INVOICE_FEATURE);
	if (badf != -1)
		return tal_fmt(ctx, "unknown feature %i", badf);

	node_id_from_pubkey(&src, &path->first_node_id.pubkey);
	node_id_from_pubkey(&dst, &xpay->fakenode);
	/* We make the "scid" for the blinded path block 0, which is impossible */
	scid.u64 = blindedpath_num;

	add_fake_channel(aux_cmd, batch, payment,
			 &src, &dst, scid, big_cap,
			 payinfo->htlc_minimum_msat,
			 payinfo->htlc_maximum_msat,
			 amount_msat(payinfo->fee_base_msat),
			 payinfo->fee_proportional_millionths,
			 payinfo->cltv_expiry_delta);
	return NULL;
}

static struct command_result *log_payment_err(struct command *aux_cmd,
					      const char *methodname,
					      const char *buf,
					      const jsmntok_t *result,
					      struct payment *payment)
{
	payment_log(payment, LOG_UNUSUAL,
		    "%s failed: '%.*s'",
		    methodname,
		    json_tok_full_len(result),
		    json_tok_full(buf, result));
	return command_still_pending(aux_cmd);
}

static struct command_result *populate_private_layer(struct command *cmd,
						     struct payment *payment);

static struct command_result *create_private_layer_succeed(struct command *cmd,
							   const char *method,
							   const char *buf,
							   const jsmntok_t *result,
							   struct payment *payment)
{
	return populate_private_layer(cmd, payment);
}

/* Create a private layer for the current payment */
static struct command_result *create_private_layer(struct command *cmd,
						   struct payment *payment)
{
	struct out_req *req;

	req = jsonrpc_request_start(cmd, "askrene-create-layer",
				    create_private_layer_succeed, forward_error,
				    payment);
	json_add_string(req->js, "layer", payment->private_layer);
	return send_outreq(req);
}

/* Populate the private layer with our payment-specific topology information */
static struct command_result *populate_private_layer(struct command *cmd,
						     struct payment *payment)
{
	struct request_batch *batch;
	bool all_failed;
	char *errors = NULL;
	struct command *aux_cmd;

	/* Everything else is parented to a separate command, which
	 * can outlive the one we respond to. */
	aux_cmd = aux_command(cmd);
	tal_steal(aux_cmd, payment);
	batch = request_batch_new(aux_cmd, NULL, log_payment_err, start_getroutes,
				  payment);

	for (size_t i = 0; i < tal_count(payment->route_hints); i++)
		add_routehint(batch, aux_cmd, payment, payment->route_hints[i]);

	all_failed = tal_count(payment->paths) ? true : false;
	for (size_t i = 0; i < tal_count(payment->paths); i++) {
		char *err = add_blindedpath(tmpctx, batch,
					    aux_cmd, payment, i,
					    payment->paths[i],
					    payment->payinfos[i]);
		if (!err) {
			all_failed = false;
			continue;
		}
		if (!errors)
			errors = err;
		else
			tal_append_fmt(&errors, ", %s", err);
	}

	/* Nothing actually created yet, so this is the last point we don't use
	 * "payment_give_up" */
	if (all_failed)
		return command_fail(aux_cmd, PAY_ROUTE_NOT_FOUND,
				    "No usable blinded paths: %s", errors);

	return batch_done(aux_cmd, batch);
}

static struct command_result *age_layer(struct command *cmd, struct payment *payment);

static struct command_result *
preapprove_succeed(struct command *cmd, const char *method, const char *buf,
		   const jsmntok_t *result, struct payment *payment)
{
	/* Now we can conclude `check` command */
	if (command_check_only(cmd)) {
		return command_check_done(cmd);
	}

	return age_layer(cmd, payment);
}

/* If it returns NULL, *authorized is the most we agreed to pay. */
static struct command_result *check_offer_payable(struct command *cmd,
						  const char *offerstr,
						  const struct amount_msat *msat,
						  struct amount_msat *authorized)
{
	const char *err;
	struct tlv_offer *b12offer = offer_decode(tmpctx,
						  offerstr,
						  strlen(offerstr),
						  plugin_feature_set(cmd->plugin),
						  chainparams, &err);
	if (!b12offer)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Invalid bolt12 offer: %s", err);
	/* BOLT #12:
	 *     - if `offer_amount` is not present:
	 *       - MUST specify `invreq_amount`.
	 *     - otherwise:
	 *       - MAY omit `invreq_amount`.
	 *       - if it sets `invreq_amount`:
	 *         - MUST specify `invreq_amount`.`msat` as greater or equal to amount expected by `offer_amount` (and, if present, `offer_currency` and `invreq_quantity`).
	 */
	/* We can't work out the expected amount without a conversion rate, so we
	 * refuse currency offers here.  We also require the exact offer amount,
	 * which is stricter than the "greater or equal" the spec allows. */
	/* We will only one-shot if we know amount!  (FIXME: Convert!) */
	if (b12offer->offer_currency)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Cannot pay offer in different currency %.*s",
				    (int)tal_bytelen(b12offer->offer_currency),
				    b12offer->offer_currency);
	if (b12offer->offer_amount) {
		if (msat && !amount_msat_eq(amount_msat(*b12offer->offer_amount), *msat)) {
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Offer amount is %s, you tried to pay %s",
					    fmt_amount_msat(tmpctx, amount_msat(*b12offer->offer_amount)),
					    fmt_amount_msat(tmpctx, *msat));
		}
	} else {
		if (!msat)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Must specify amount for this offer");
	}
	if (offer_recurrence(b12offer))
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Cannot xpay recurring offers");

	if (msat)
		*authorized = *msat;
	else
		*authorized = amount_msat(*b12offer->offer_amount);

	return NULL;
}

static struct command_result *
check_offer_sendamount_payable(struct command *cmd, const char *offerstr)
{
	const char *err;
	struct tlv_offer *b12offer =
	    offer_decode(tmpctx, offerstr, strlen(offerstr),
			 plugin_feature_set(cmd->plugin), chainparams, &err);
	/* Is it a valid offer? */
	if (!b12offer)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Invalid bolt12 offer: %s", err);
	/* FIXME: add currency support */
	if (b12offer->offer_currency)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Cannot pay offer in different currency %.*s",
				    (int)tal_bytelen(b12offer->offer_currency),
				    b12offer->offer_currency);
	/* Can only be applied to *any amount* offers. */
	if (b12offer->offer_amount)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Expecting an offer with no amount.");

	/* Not recurrence, one time only. */
	if (offer_recurrence(b12offer))
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "Cannot sendamount recurring offers");
	return NULL;
}

struct xpay_params {
	struct amount_msat *msat, *maxfee, *partial, *includefees_msat;
	/* What we agreed to pay, if we're paying an offer: the amount we sent
	 * as invreq_amount, or the offer amount if we sent none.  NULL for
	 * sendamount, where xpay_core demands the invoice match *msat. */
	struct amount_msat *authorized_msat;
	const char **layers;
	unsigned int retryfor;
	u32 maxdelay;
	u32 maxparts;
	const char *bip353;
	const char *payer_note;
	struct json_escape *label;
	enum payment_type payment_type;
};

static struct command_result *
invoice_fetched(struct command *cmd,
		const char *method,
		const char *buf,
		const jsmntok_t *result,
		struct xpay_params *params)
{
	const char *inv, *err;

	inv = json_strdup(tmpctx, buf, json_get_member(buf, result, "invoice"));
	inv = to_canonical_invstr(tmpctx, inv);

	/* BOLT #12:
	 *   - if `invreq_amount` is present:
	 *     - MUST reject the invoice if `invoice_amount` is not equal to `invreq_amount`
	 *   - otherwise:
	 *     - SHOULD confirm authorization if `invoice_amount`.`msat` is not within
	 *       the amount range authorized.
	 */
	/* invoice_amount is not one of the fields the invoice must copy from our
	 * invoice_request, so it is set independently of what we asked for and
	 * has to be checked here.  We set invreq_amount iff we were given an
	 * amount, which selects which of the two rules above applies. */
	if (params->authorized_msat) {
		struct amount_msat invoice_msat;
		struct tlv_invoice *b12inv
			= invoice_decode(tmpctx, inv, strlen(inv),
					 plugin_feature_set(cmd->plugin),
					 chainparams, &err);
		if (!b12inv)
			return command_fail(cmd, OFFER_BAD_INVREQ_REPLY,
					    "Invalid bolt12 invoice: %s", err);
		/* invoice_decode() has already insisted on invoice_amount. */
		invoice_msat = amount_msat(*b12inv->invoice_amount);
		if (params->msat) {
			if (!amount_msat_eq(invoice_msat, *params->authorized_msat))
				return command_fail(cmd, OFFER_BAD_INVREQ_REPLY,
						    "Invoice amount is %s, but we asked for %s",
						    fmt_amount_msat(tmpctx, invoice_msat),
						    fmt_amount_msat(tmpctx,
								    *params->authorized_msat));
		} else if (amount_msat_greater(invoice_msat,
					       *params->authorized_msat)) {
			return command_fail(cmd, OFFER_BAD_INVREQ_REPLY,
					    "Invoice amount is %s, more than the %s we authorized",
					    fmt_amount_msat(tmpctx, invoice_msat),
					    fmt_amount_msat(tmpctx,
							    *params->authorized_msat));
		}
	}

	return xpay_core(cmd, params->payment_type, inv,
			 NULL, params->maxfee, params->layers,
			 params->retryfor, params->partial, params->maxdelay,
			 params->maxparts,
			 params->label, NULL, false, false,
			 params->includefees_msat);
}

static struct command_result *
do_fetchinvoice(struct command *cmd, const char *offerstr, struct xpay_params *xparams)
{
	struct out_req *req;

	req = jsonrpc_request_start(cmd, "fetchinvoice",
				    invoice_fetched,
				    forward_error,
				    xparams);
	json_add_string(req->js, "offer", offerstr);
	if (xparams->msat)
		json_add_amount_msat(req->js, "amount_msat", *xparams->msat);
        if (xparams->bip353)
            json_add_string(req->js, "bip353", xparams->bip353);
        if (xparams->payer_note)
            json_add_string(req->js, "payer_note", xparams->payer_note);

    return send_outreq(req);
}

static struct command_result *
bip353_fetched(struct command *cmd,
		const char *method,
		const char *buf,
		const jsmntok_t *result,
		struct xpay_params *xparams)
{
	const jsmntok_t *instructions, *t, *offertok;
	const char *offerstr;
	struct command_result *ret;
	size_t i;

	instructions = json_get_member(buf, result, "instructions");
	json_for_each_arr(i, t, instructions) {
		offertok = json_get_member(buf, t, "offer");
		if (offertok)
			break;
	}

	if (!offertok)
		return command_fail(cmd, PAY_UNSPECIFIED_ERROR,
				    "BIP353 response did not contain an offer (%.*s)",
				    json_tok_full_len(result),
				    json_tok_full(buf, result));
	offerstr = json_strdup(tmpctx, buf, offertok);

	if (xparams->includefees_msat)
		ret = check_offer_sendamount_payable(cmd, offerstr);
	else {
		struct amount_msat authorized;
		ret = check_offer_payable(cmd, offerstr, xparams->msat,
					  &authorized);
		if (!ret)
			xparams->authorized_msat
				= tal_dup(xparams, struct amount_msat,
					  &authorized);
	}

	if (ret)
		return ret;

	return do_fetchinvoice(cmd, offerstr, xparams);
}

static struct command_result *json_xpay_params(struct command *cmd,
					       const char *buffer,
					       const jsmntok_t *params,
					       bool as_pay)
{
	struct amount_msat *msat, *maxfee, *partial;
	const char *invstring;
	const char **layers;
	u32 *maxdelay, *maxparts;
        const char *payer_note;
        unsigned int *retryfor;
	struct sha256 *localinvreqid;
	struct json_escape *label;
	struct out_req *req;
	struct xpay_params *xparams;
	bool *dev_use_shadow;

	if (!param_check(cmd, buffer, params,
			 p_req("invstring", param_invstring, &invstring),
			 p_opt("amount_msat", param_msat, &msat),
			 p_opt("maxfee", param_msat, &maxfee),
			 p_opt("layers", param_string_array, &layers),
			 p_opt_def("retry_for", param_number, &retryfor, 60),
			 p_opt("partial_msat", param_msat, &partial),
			 p_opt_def("maxdelay", param_u32, &maxdelay, 2016),
			 p_opt("payer_note", param_string, &payer_note),
			 p_opt("label", param_label, &label),
			 p_opt("localinvreqid", param_sha256, &localinvreqid),
			 p_opt_def("maxparts", param_u32, &maxparts, 0),
			 p_opt_dev("dev_use_shadow", param_bool, &dev_use_shadow, true),
                         NULL))
		return command_param_failed();

	/* Is this a one-shot vibe payment?  Kids these days! */
	if (!as_pay && bolt12_has_offer_prefix(invstring)) {
		struct command_result *ret;
		struct amount_msat authorized;

		ret = check_offer_payable(cmd, invstring, msat, &authorized);
		if (ret)
			return ret;

		if (localinvreqid)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot use localinvreqid with offer payment");

		if (*dev_use_shadow == false)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot use dev_use_shadow=false with offer payment");

		if (command_check_only(cmd))
			return command_check_done(cmd);

		xparams = tal(cmd, struct xpay_params);
		xparams->msat = msat;
		xparams->maxfee = maxfee;
		xparams->partial = partial;
		xparams->layers = layers;
		xparams->retryfor = *retryfor;
		xparams->maxdelay = *maxdelay;
		xparams->maxparts = *maxparts;
		xparams->bip353 = NULL;
                xparams->payer_note = payer_note;
		xparams->label = label;
		xparams->payment_type = XPAY_CMD;
                xparams->includefees_msat = NULL;
		xparams->authorized_msat = tal_dup(xparams, struct amount_msat,
						   &authorized);

		return do_fetchinvoice(cmd, invstring, xparams);
	}

	/* BIP353? */
	if (!as_pay && strchr(invstring, '@')) {
		if (localinvreqid)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot use localinvreqid with BIP353 payment");

		if (*dev_use_shadow == false)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot use dev_use_shadow=false with BIP353 payment");

		if (command_check_only(cmd))
			return command_check_done(cmd);

		xparams = tal(cmd, struct xpay_params);
		xparams->msat = msat;
		xparams->maxfee = maxfee;
		xparams->partial = partial;
		xparams->layers = layers;
		xparams->retryfor = *retryfor;
		xparams->maxdelay = *maxdelay;
		xparams->maxparts = *maxparts;
		xparams->bip353 = invstring;
                xparams->payer_note = payer_note;
		xparams->label = label;
		xparams->payment_type = XPAY_CMD;
                xparams->includefees_msat = NULL;
		/* Set once bip353_fetched() knows the offer. */
		xparams->authorized_msat = NULL;

		req = jsonrpc_request_start(cmd, "fetchbip353",
					    bip353_fetched,
					    forward_error, xparams);
		json_add_string(req->js, "address", invstring);
		return send_outreq(req);
	}

	return xpay_core(cmd, XPAY_CMD, invstring, msat, maxfee, layers, *retryfor,
			 partial, *maxdelay, *maxparts, label, localinvreqid,
			 *dev_use_shadow, as_pay, NULL);
}

static void destroy_payment(struct payment *payment)
{
	struct xpay *xpay = xpay_of(payment->plugin);

	list_del_from(&xpay->payments, &payment->list);
}

/* Does NOT set:
 * ->maxparts
 * ->use_shadow
 * ->disable_mpp
 *
 * On bad settings, return NULL and sets *err.
 */
static struct payment *new_payment(const tal_t *ctx,
				   struct command *cmd,
				   enum payment_type payment_type,
				   u32 retryfor,
				   u32 maxdelay,
				   u32 user_maxparts,
				   const char **layers,
				   const char *invstring TAKES,
				   const struct pubkey *destination,
				   const struct sha256 *payment_hash,
				   struct amount_msat mpp_amount,
				   /* If set, we're not paying mpp_amount */
				   const struct amount_msat *partial,
				   /* If unset, based on amount we're paying */
				   const struct amount_msat *maxfee,
				   const struct secret *payment_secret,
				   const u8 *payment_metadata,
				   u32 final_cltv,
				   const struct json_escape *label,
				   const struct sha256 *localinvreqid,
				   bool as_pay,
				   bool includefees,
				   const char **err)
{
	struct xpay *xpay = xpay_of(cmd->plugin);
	struct payment *payment = tal(ctx, struct payment);
	/* Start tracing the payment until it is destroyed. */
	trace_span_start("xpay/payment", payment);
	trace_span_tag(payment, "payment_hash",
		       fmt_sha256(payment, payment_hash));
	trace_span_suspend_may_free(payment);

	payment->payment_type = payment_type;
	payment->plugin = cmd->plugin;
	payment->deadline = timemono_add(time_mono(), time_from_sec(retryfor));
	payment->start_blockheight = xpay->blockheight;
	payment->cmd = cmd;
	payment->invstring = tal_strdup_or_null(payment, invstring);
	payment->localinvreqid = tal_dup_or_null(payment, struct sha256, localinvreqid);
	if (label)
		payment->label = json_escape_dup(payment, label);
	else
		payment->label = NULL;
	if (layers)
		payment->layers = tal_dup_talarr(payment, const char *, layers);
	else
		payment->layers = NULL;
	payment->destination = *destination;
	payment->payment_hash = *payment_hash;
	payment->mpp_amount = mpp_amount;
	payment->includefees = includefees;
	if (partial) {
		payment->amount = *partial;
		if (amount_msat_greater(*partial, payment->mpp_amount)) {
			*err = tal_fmt(ctx, "partial_msat must be less or equal to total amount %s",
				       fmt_amount_msat(tmpctx, payment->mpp_amount));
			return tal_free(payment);
		}
		if (amount_msat_is_zero(*partial)) {
			*err = tal_fmt(ctx, "partial_msat must be non-zero");
			return tal_free(payment);
		}
	} else {
		payment->amount = payment->mpp_amount;
	}
	if (maxfee) {
		payment->maxfee = *maxfee;
	} else {
		if (!amount_msat_fee(&payment->maxfee, payment->amount, 0, 1000000 / 100)) {
			*err = tal_fmt(ctx, "Invalid amount: fee overflows");
			return tal_free(payment);
		}
		payment->maxfee = amount_msat_max(payment->maxfee,
						  AMOUNT_MSAT(5000));
	}
	payment->maxdelay = maxdelay;
	payment->user_maxparts = user_maxparts;
	payment->payment_secret = tal_dup_or_null(payment, struct secret, payment_secret);
	payment->payment_metadata = tal_dup_talarr(payment, u8, payment_metadata);
	payment->final_cltv = final_cltv;
	payment->group_id = pseudorand(INT64_MAX);
	payment->total_num_attempts = payment->num_failures = 0;

	/* Filled in by caller if necessary */
	payment->route_hints = NULL;
	payment->paths = NULL;
	payment->payinfos = NULL;
	payment->extra_tlvs = NULL;

	list_head_init(&payment->current_attempts);
	list_head_init(&payment->past_attempts);
	payment->amount_being_routed = AMOUNT_MSAT(0);
	payment->prior_results = tal_strdup(payment, "");
	payment->noderrs = tal_arr(payment, struct noderr*, 0);
	payment->requests = tal_arr(payment, struct out_req *, 0);
	payment->start_time = clock_time();
	payment->pay_compat = as_pay;
	payment->unique_id = xpay->counter++;
	payment->private_layer = tal_fmt(payment,
					 "xpay-%"PRIu64, payment->unique_id);
	/* If we don't compute the onion budget ahead this is still a reference
	 * value to keep in mind. */
	payment->onion_budget = ROUTING_MAX_HOPS;

	list_add_tail(&xpay->payments, &payment->list);
	tal_add_destructor(payment, destroy_payment);
	return payment;
}

bool attempt_ongoing(struct plugin *plugin, const struct sha256 *payment_hash,
		     u64 groupid)
{
	struct xpay *xpay = xpay_of(plugin);
	const struct payment *payment;

	list_for_each(&xpay->payments, payment, list) {
		if (sha256_eq(&payment->payment_hash, payment_hash) &&
		    payment->group_id == groupid)
			return true;
	}
	return false;
}

static struct command_result *xpay_core(struct command *cmd,
					enum payment_type payment_type,
					const char *invstring TAKES,
					const struct amount_msat *msat,
					const struct amount_msat *maxfee,
					const char **layers,
					u32 retryfor,
					const struct amount_msat *partial,
					u32 maxdelay,
					u32 user_maxparts,
					const struct json_escape *label,
					const struct sha256 *localinvreqid,
					bool use_shadow,
					bool as_pay,
					const struct amount_msat *includefees_msat)
{
	struct payment *payment;
	struct xpay *xpay = xpay_of(cmd->plugin);
	struct gossmap *gossmap = get_gossmap(xpay);
	u64 now, invexpiry;
	struct out_req *req;
	const char *err;
	/* Invoice amount for fee-cap calculation when includefees_msat is set */
	struct amount_msat invoice_msat = AMOUNT_MSAT(0);

	/* Make our own copy here, in case we exit early. */
	invstring = tal_strdup(tmpctx, invstring);

	if (bolt12_has_prefix(invstring)) {
		struct tlv_invoice *b12inv
			= invoice_decode(tmpctx, invstring,
					 strlen(invstring),
					 plugin_feature_set(cmd->plugin),
					 chainparams, &err);
		if (!b12inv)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Invalid bolt12 invoice: %s", err);

		if (includefees_msat) {
			/* msat is the expected invoice amount for validation */
			if (msat && !amount_msat_eq(*msat, amount_msat(*b12inv->invoice_amount)))
				return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
						    "Expecting a bolt12 invoice with amount %s, got %s instead",
						    fmt_amount_msat(tmpctx, *msat),
						    fmt_amount_msat(tmpctx, amount_msat(*b12inv->invoice_amount)));
		} else {
			if (msat)
				return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
						    "Cannot override amount for bolt12 invoices");
		}
		/* FIXME: This is actually spec legal, since invoice_amount is
		 * the *minumum* it will accept.  We could change this to
		 * 1msat if required. */
 		if (amount_msat_is_zero(amount_msat(*b12inv->invoice_amount)))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Invalid bolt12 invoice with zero amount");
		/* BOLT #12:
		 *   - if `invoice_relative_expiry` is present:
		 *     - MUST reject the invoice if the current time since 1970-01-01 UTC is greater than `invoice_created_at` plus `seconds_from_creation`.
		 *   - otherwise:
		 *     - MUST reject the invoice if the current time since 1970-01-01 UTC is greater than `invoice_created_at` plus 7200.
		 */
		/* invoice_expiry() applies the 7200 second default for us. */
		invexpiry = invoice_expiry(b12inv);
		invoice_msat = amount_msat(*b12inv->invoice_amount);

		payment = new_payment(cmd, cmd,
				      payment_type,
				      retryfor,
				      maxdelay,
				      user_maxparts,
				      layers,
				      take(invstring),
				      b12inv->invoice_node_id,
				      b12inv->invoice_payment_hash,
				      invoice_msat,
				      includefees_msat ? NULL : partial,
				      maxfee,
				      /* No payment_secret, payment_metdata
				       * for bolt12 */
				      NULL, NULL,
				      /* We don't actually know the final_cltv
				       * for blinded paths, we just know the
				       * cltv we use to enter the final
				       * hop. */
				      0,
				      label,
				      localinvreqid,
				      as_pay,
				      false,
				      &err);
		if (!payment)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "%s", err);
		payment->paths = tal_steal(payment, b12inv->invoice_paths);
		payment->payinfos = tal_steal(payment, b12inv->invoice_blindedpay);

		/* Resolve introduction points if possible */
		for (size_t i = 0; i < tal_count(payment->paths); i++) {
			if (!gossmap_scidd_pubkey(gossmap, &payment->paths[i]->first_node_id)) {
				payment_log(payment, LOG_UNUSUAL,
					    "Could not resolve blinded path start %s: discarding",
					    fmt_sciddir_or_pubkey(tmpctx,
								  &payment->paths[i]->first_node_id));
				tal_arr_remove(&payment->paths, i);
				tal_arr_remove(&payment->payinfos, i);
				i--;
			}
		}
		/* In case we remove them all! */
		if (tal_count(payment->paths) == 0) {
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Could not resolve any paths: unknown short_channel_id");
		}

		/* We DO NOT use a shadow path if there's a non-self blinded path */
		if (tal_count(payment->paths) > 1
		    || !pubkey_eq(&payment->paths[0]->first_node_id.pubkey, b12inv->invoice_node_id)) {
			payment_log(payment, LOG_DBG,
				    "Non-trivial blinded path: not using shadow routing");
			use_shadow = false;
		}

		/* BOLT #12:
		 *   - if `invoice_features` contains the MPP/compulsory bit:
		 *    - MUST pay the invoice via multiple separate blinded paths.
		 *  - otherwise, if `invoice_features` contains the MPP/optional bit:
		 *    - MAY pay the invoice via multiple separate payments.
		 *  - otherwise:
		 *    - MUST NOT use multiple parts to pay the invoice.
		 */
		payment->disable_mpp =
		    !feature_offered(b12inv->invoice_features, OPT_BASIC_MPP);
	} else {
		struct pubkey dst;
		struct bolt11 *b11
			= bolt11_decode(tmpctx, invstring,
					plugin_feature_set(cmd->plugin),
					NULL,
					chainparams, &err);
		if (!b11)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Invalid bolt11 invoice: %s", err);

		if (localinvreqid)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot use localinvreqid with BOLT11 payment");

		if (!pubkey_from_node_id(&dst, &b11->receiver_id))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Invalid destination id %s",
					    fmt_node_id(tmpctx, &b11->receiver_id));
		if (!b11->payment_secret)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "need payment_secret");

		if (includefees_msat) {
			/* sendamount requires an amountless bolt11 invoice */
			if (b11->msat)
				return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
						    "Expecting a Bolt11 invoice with no amount.");
			/* msat is the expected delivery amount for fee-cap purposes */
			if (msat)
				invoice_msat = *msat;
		} else {
			if (!b11->msat) {
				if (!msat)
					return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
							    "amount_msat required");
			} else {
				if (msat)
					return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
							    "amount_msat unnecessary");
				msat = b11->msat;
			}
		}
		payment = new_payment(cmd, cmd,
				      payment_type,
				      retryfor,
				      maxdelay,
				      user_maxparts,
				      layers,
				      take(invstring),
				      &dst,
				      &b11->payment_hash,
				      includefees_msat ? AMOUNT_MSAT(0) : *msat,
				      includefees_msat ? NULL : partial,
				      maxfee,
				      b11->payment_secret,
				      b11->metadata,
				      b11->min_final_cltv_expiry,
				      label,
				      localinvreqid,
				      as_pay,
				      false,
				      &err);
		if (!payment)
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "%s", err);

		payment->route_hints = tal_steal(payment, b11->routes);
		payment->disable_mpp = !feature_offered(b11->features, OPT_BASIC_MPP);
		if (!includefees_msat && amount_msat_is_zero(payment->mpp_amount))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Cannot pay bolt11 invoice with zero amount");
		invexpiry = b11->timestamp + b11->expiry;
	}

	now = clock_time().ts.tv_sec;
	if (now > invexpiry)
		return command_fail(cmd, PAY_INVOICE_EXPIRED,
				    "Invoice expired %"PRIu64" seconds ago",
				    now - invexpiry);

	/* sendamount needs some tweaks */
	if (includefees_msat) {
		struct amount_msat diff;
		/* Override amount to be what we actually route (including fees) */
		payment->amount = *includefees_msat;
		payment->mpp_amount = AMOUNT_MSAT(0);
		payment->includefees = true;
		/* Force single-part: fee semantics break with MPP */
		payment->disable_mpp = true;
		/* Piecewise default maxfee based on send amount, unless user specified */
		if (!maxfee) {
			if (amount_msat_less_eq(*includefees_msat, AMOUNT_MSAT(10000)))
				payment->maxfee = amount_msat_div(*includefees_msat, 2);
			else if (amount_msat_less_eq(*includefees_msat, AMOUNT_MSAT(500000)))
				payment->maxfee = AMOUNT_MSAT(5000);
			else
				payment->maxfee = amount_msat_div(*includefees_msat, 100);
		}
		/* Even if maxfee is specified, we cap it at half_amount because
		 * we cannot pay more than half_amount in fees otherwise the
		 * received amount will be smaller than the invoice amount. */
		/* BOLT #4:
		 * The writer:
		 *...
		 *     - if the invoice specifies an `amount`:
		 *       - MUST set `total_msat` to at least that `amount`, and less
		 *         than or equal to twice `amount`.
		 */
		if (!amount_msat_sub(&diff, *includefees_msat, invoice_msat))
			return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
					    "Invoice amount (%s) is greater than send amount (%s).",
					    fmt_amount_msat(tmpctx, invoice_msat),
					    fmt_amount_msat(tmpctx, *includefees_msat));
		payment->maxfee = amount_msat_min(payment->maxfee, diff);
		use_shadow = false;
	}

	payment->use_shadow = use_shadow;

	/* Now preapprove, then start payment. */
	if (command_check_only(cmd)) {
		req = jsonrpc_request_start(cmd, "check",
					    &preapprove_succeed,
					    &forward_error, payment);
		json_add_string(req->js, "command_to_check", "preapproveinvoice");
	} else {
		req = jsonrpc_request_start(cmd, "preapproveinvoice",
					    &preapprove_succeed,
					    &forward_error, payment);
	}
	json_add_string(req->js, "bolt11", payment->invstring);
	return send_outreq(req);
}

static struct command_result *json_xpay(struct command *cmd,
					const char *buffer,
					const jsmntok_t *params)
{
	return json_xpay_params(cmd, buffer, params, false);
}

static struct command_result *json_xpay_as_pay(struct command *cmd,
					       const char *buffer,
					       const jsmntok_t *params)
{
	return json_xpay_params(cmd, buffer, params, true);
}

/* When to use this?
 * If we want to be specific about the amount we send and not about the amount
 * the other end receives.
 * Same pattern as json_xpay. */
static struct command_result *json_sendamount(struct command *cmd,
					      const char *buffer,
					      const jsmntok_t *params)
{
	struct amount_msat *send_msat, *maxfee;
	struct amount_msat invoice_msat;
	const char *invstring;
	const char **layers;
	u32 *maxdelay;
	const char *payer_note;
	unsigned int *retryfor;
	struct json_escape *label;
	struct xpay_params *xparams;
	struct out_req *req;

	if (!param_check(cmd, buffer, params,
			 p_req("invstring", param_invstring, &invstring),
			 p_req("amount_msat", param_msat, &send_msat),
			 p_opt("maxfee", param_msat, &maxfee),
			 p_opt("layers", param_string_array, &layers),
			 p_opt_def("retry_for", param_number, &retryfor, 60),
			 p_opt_def("maxdelay", param_u32, &maxdelay, 2016),
			 p_opt("payer_note", param_string, &payer_note),
			 p_opt("label", param_label, &label),
			 NULL))
		return command_param_failed();

	// FIXME: why does xpay returns this only after
	// preapproveinvoice_succeed?
	if (command_check_only(cmd))
		return command_check_done(cmd);

	/* We need the recepient to generate an invoice for send_msat/2
	 * so that we can deliver any value from send_msat/2 up to
	 * send_msat. We don't know the fees in advance. We could use
	 * getroutes to estimate some fees though, but the use of
	 * blinded paths already invalidates this procedure: we can't
	 * use getroutes until we have an invoice. */
	invoice_msat = amount_msat_div_ceil(*send_msat, 2);
	// FIXME: could this work with invoice_msat = 0?

	/* Bolt12 offer */
	if (bolt12_has_prefix(invstring)) {
		struct command_result *ret;
		ret = check_offer_sendamount_payable(cmd, invstring);
		if (ret)
			return ret;
		xparams = tal(cmd, struct xpay_params);
		xparams->msat =
		    tal_dup(xparams, struct amount_msat, &invoice_msat);
		xparams->maxfee = maxfee;
		xparams->partial = NULL;
		xparams->includefees_msat = send_msat;
		xparams->layers = layers;
		xparams->retryfor = *retryfor;
		xparams->maxdelay = *maxdelay;
		xparams->maxparts = 0;
		xparams->bip353 = NULL;
		xparams->payer_note = payer_note;
		xparams->label = label;
		xparams->payment_type = SENDAMOUNT_CMD;
		/* xpay_core() insists the invoice match *msat exactly here. */
		xparams->authorized_msat = NULL;

		return do_fetchinvoice(cmd, invstring, xparams);
	}

	/* BIP353 */
	if (strchr(invstring, '@')) {
		xparams = tal(cmd, struct xpay_params);
		xparams->msat =
		    tal_dup(xparams, struct amount_msat, &invoice_msat);
		xparams->maxfee = maxfee;
		xparams->partial = NULL;
		xparams->includefees_msat = send_msat;
		xparams->layers = layers;
		xparams->retryfor = *retryfor;
		xparams->maxdelay = *maxdelay;
		xparams->maxparts = 0;
		xparams->bip353 = invstring;
		xparams->payer_note = payer_note;
		xparams->label = label;
		xparams->payment_type = SENDAMOUNT_CMD;
		/* xpay_core() insists the invoice match *msat exactly here. */
		xparams->authorized_msat = NULL;

		req = jsonrpc_request_start(cmd, "fetchbip353", bip353_fetched,
					    forward_error, xparams);
		json_add_string(req->js, "address", invstring);
		return send_outreq(req);
	}

	/* Probably a bolt11, an invoice already. */
	return xpay_core(cmd, SENDAMOUNT_CMD, invstring, &invoice_msat, maxfee,
			 layers, *retryfor, NULL, *maxdelay, /* user_maxparts = */ 0,
			 label, NULL, false, false, send_msat);
}

static struct command_result *getchaininfo_done(struct command *aux_cmd,
						const char *method,
						const char *buf,
						const jsmntok_t *result,
						void *unused)
{
	struct xpay *xpay = xpay_of(aux_cmd->plugin);

	/* We use headercount from the backend, in case we're still syncing */
	if (!json_to_u32(buf, json_get_member(buf, result, "headercount"),
			 &xpay->blockheight)) {
		plugin_err(aux_cmd->plugin, "Bad getchaininfo '%.*s'",
			   json_tok_full_len(result),
			   json_tok_full(buf, result));
	}
	return aux_command_done(aux_cmd);
}

static struct command_result *getinfo_done(struct command *aux_cmd,
					   const char *method,
					   const char *buf,
					   const jsmntok_t *result,
					   void *unused)
{
	struct xpay *xpay = xpay_of(aux_cmd->plugin);
	const char *err;

	err = json_scan(tmpctx, buf, result,
			"{id:%}", JSON_SCAN(json_to_pubkey, &xpay->local_id));
	if (err) {
		plugin_err(aux_cmd->plugin, "Bad getinfo '%.*s': %s",
			   json_tok_full_len(result),
			   json_tok_full(buf, result),
			   err);
	}
	return aux_command_done(aux_cmd);
}

static struct command_result *create_private_layer(struct command *cmd,
						   struct payment *payment);

static struct command_result *check_onion_budget(struct command *cmd,
						 struct payment *payment)
{
	struct xpay *xpay = xpay_of(payment->plugin);
	const u32 blockheight_slack = 100;
	u32 max_hops;
	size_t tail_size, smallest_tail_size = SIZE_MAX;
	char *error;
	const struct pubkey *dst;
	bool this_node_front = false;

	if (payment->paths) {
		/* Among all possible blinded routes assume the worst case. */
		max_hops = UINT32_MAX;
		if (tal_count(payment->paths) == 0) {
			error =
			    tal_fmt(tmpctx, "Weird! There are no blinded paths "
					    "left to build routes to.");
			payment_log(payment, LOG_UNUSUAL, "%s", error);
			return command_fail(cmd, PAY_ROUTE_NOT_FOUND, "%s",
					    error);
		}
		for (size_t i = 0; i < tal_count(payment->paths); i++) {
			u32 this_hops = onion_budget(payment->mpp_amount,
						     payment->maxfee,
						     /* give some blockheight
						      * slack */
						     payment->start_blockheight + blockheight_slack,
						     payment->maxdelay,
						     payment->paths[i],
						     payment->payment_secret,
						     payment->payment_metadata,
						     payment->extra_tlvs,
						     &tail_size);

			if (smallest_tail_size > tail_size)
				smallest_tail_size = tail_size;

			if (this_hops == UINT32_MAX) {
				payment_log(payment, LOG_UNUSUAL,
					    "discarding blinded path: requires "
					    "%zu bytes",
					    tail_size);
				/* Remove blinded paths that cannot be used. */
				tal_arr_remove(&payment->paths, i);
				tal_arr_remove(&payment->payinfos, i);
				i--;
				continue;
			}

			/* Using the worst case here to make all blinded paths
			 * equivalently *good* down the line, which is simpler.
			 * A more complicated approach could be: "try with this
			 * number, if no path is found try the next worst case
			 * and remove the blinded paths under this number." */
			if (this_hops < max_hops)
				max_hops = this_hops;

			if (payment->paths[i]->first_node_id.is_pubkey &&
			    pubkey_eq(&xpay->local_id,
				      &payment->paths[i]->first_node_id.pubkey))
				this_node_front = true;
		}
		if(tal_count(payment->paths) == 0) {
			error = tal_fmt(
			    tmpctx,
			    "Cannot use any blinded path, the smallest one "
			    "needs at least %zu byte onion packet",
			    smallest_tail_size);
			payment_log(payment, LOG_INFORM, "%s", error);
			return command_fail(cmd, PAY_ROUTE_NOT_FOUND, "%s",
					    error);
		}
	} else {
		max_hops = onion_budget(payment->mpp_amount,
					payment->maxfee,
					/* give some blockheight slack */
					payment->start_blockheight + blockheight_slack,
					payment->maxdelay,
					NULL,
					payment->payment_secret,
					payment->payment_metadata,
					payment->extra_tlvs,
					&tail_size);
		if (max_hops == UINT32_MAX) {
			error = tal_fmt(tmpctx,
					"The final payload is too big to "
					"fit an onion packet: %zu bytes",
					tail_size);
			payment_log(payment, LOG_INFORM, "%s", error);
			return command_fail(cmd, PAY_ROUTE_NOT_FOUND, "%s",
					    error);
		}
	}

	payment_log(payment, LOG_DBG, "onion budget is %" PRIu32 ".", max_hops);
	payment->onion_budget = max_hops;

	dst = get_askrene_destination(payment);
	/* This is bolt11 payment with 0 hops and we are not the destination. */
	if (max_hops == 0 && !payment->paths &&
	    !pubkey_eq(&xpay->local_id, dst)) {
		error = tal_fmt(
		    tmpctx,
		    "onion budget is 0 and we are not the destination node, "
		    "this payment is impossible");
		payment_log(payment, LOG_INFORM, "%s", error);
		return command_fail(cmd, PAY_ROUTE_NOT_FOUND, "%s", error);
	}

	/* It is a payment through a blinded path and we are not the front node.
	 */
	if (max_hops == 0 && payment->paths &&
	    pubkey_eq(&xpay->fakenode, dst) && !this_node_front) {
		error = tal_fmt(tmpctx, "onion budget is 0 and we are not a "
					"front node in any blinded path, "
					"this payment is impossible");
		payment_log(payment, LOG_INFORM, "%s", error);
		return command_fail(cmd, PAY_ROUTE_NOT_FOUND, "%s", error);
	}

	return create_private_layer(cmd, payment);
}

static struct command_result *age_done(struct command *cmd,
				       const char *method UNUSED,
				       const char *buf UNUSED,
				       const jsmntok_t *result UNUSED,
				       struct payment *payment)
{
	return check_onion_budget(cmd, payment);
}

static struct command_result *age_layer(struct command *cmd, struct payment *payment)
{
	struct xpay *xpay = xpay_of(cmd->plugin);

	if (xpay->dev_no_age)
		return check_onion_budget(cmd, payment);

	struct out_req *req;
	req = jsonrpc_request_start(cmd, "askrene-age",
				    age_done,
				    plugin_broken_cb,
				    payment);
	json_add_string(req->js, "layer", "xpay");
	json_add_u64(req->js, "cutoff", clock_time().ts.tv_sec - 3600);
	return send_outreq(req);
}

static struct command_result *xpay_layer_created(struct command *aux_cmd,
						 const char *method,
						 const char *buf,
						 const jsmntok_t *result,
						 void *unused)
{
	return aux_command_done(aux_cmd);
}

static struct command_result *json_xkeysend(struct command *cmd,
					    const char *buf,
					    const jsmntok_t *params)
{
	struct xpay *xpay = xpay_of(cmd->plugin);
	struct amount_msat *msat, *maxfee;
	struct pubkey *dst;
	u32 *maxdelay;
	unsigned int *retryfor;
	struct payment *payment;
	struct json_escape *label;
	const char *err;
	struct preimage preimage;
	struct sha256 payment_hash;
	const char **layers;
	struct tlv_field *extra_fields;
	u8 *tlvs;
	struct out_req *req;

	if (!param_check(cmd, buf, params,
			 p_req("destination", param_pubkey, &dst),
			 p_req("amount_msat", param_msat, &msat),
			 p_opt("label", param_label, &label),
			 p_opt("maxfee", param_msat, &maxfee),
			 p_opt("layers", param_string_array, &layers),
			 p_opt_def("retry_for", param_number, &retryfor, 60),
			 p_opt_def("maxdelay", param_number, &maxdelay, 2016),
			 p_opt("extratlvs", param_extra_tlvs, &extra_fields),
			 NULL))
		return command_param_failed();

	randbytes(&preimage, sizeof(preimage));
	sha256(&payment_hash, &preimage, sizeof(preimage));

	/* We explicitly prohibit self-keysends */
	if (pubkey_eq(&xpay->local_id, dst)) {
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "We are the destination. Keysend cannot be used to send funds to yourself");
	}

	payment = new_payment(cmd, cmd,
			      XKEYSEND_CMD,
			      *retryfor,
			      *maxdelay,
			      /* user_maxparts =  */ 0,
			      layers,
			      NULL, /* NULL invstring is the marker of a keysend vs pay */
			      dst,
			      &payment_hash,
			      *msat,
			      NULL,
			      maxfee,
			      NULL, NULL,
			      // 22 is the Rust-Lightning default and the
			      // highest minimum CLTV we know of.
			      22,
			      label,
			      NULL,
			      false,
			      false,
			      &err);
	if (!payment)
		return command_fail(cmd, JSONRPC2_INVALID_PARAMS,
				    "%s", err);

	if (!extra_fields)
		extra_fields = tal_arr(cmd, struct tlv_field, 0);
	tlvstream_set_raw(&extra_fields, PREIMAGE_TLV_TYPE,
			  &preimage, sizeof(struct preimage));

	/* Single payments should always use shadow routes */
	payment->use_shadow = true;

	/* Convert tlvs into their array representation for appending (assumes
	 * they're greater than any TLV we set!) */
	tlvs = tal_arr(payment, u8, 0);
	towire_tlvstream_raw(&tlvs, extra_fields);
	payment->extra_tlvs = tlvs;

	/* We do pre-approval immediately (note: even if command_check_only!) */
	if (command_check_only(cmd)) {
		req = jsonrpc_request_start(cmd, "check",
					    preapprove_succeed,
					    forward_error, payment);
		json_add_string(req->js, "command_to_check", "preapprovekeysend");
	} else {
		req = jsonrpc_request_start(cmd, "preapprovekeysend",
					    preapprove_succeed,
					    forward_error, payment);
	}
	json_add_pubkey(req->js, "destination", &payment->destination);
	json_add_sha256(req->js, "payment_hash", &payment->payment_hash);
	json_add_amount_msat(req->js, "amount_msat", payment->amount);
	return send_outreq(req);
}

static const char *init(struct command *init_cmd,
			const char *buf UNUSED, const jsmntok_t *config UNUSED)
{
	struct plugin *plugin = init_cmd->plugin;
	struct xpay *xpay = xpay_of(plugin);
	struct out_req *req;

	xpay->global_gossmap = gossmap_load(xpay,
					    GOSSIP_STORE_FILENAME,
					    plugin_gossmap_logcb,
					    plugin);
	if (!xpay->global_gossmap)
		plugin_err(plugin, "Could not load gossmap %s: %s",
			   GOSSIP_STORE_FILENAME, strerror(errno));
	xpay->counter = 0;
	if (!pubkey_from_hexstr("02" "0000000000000000000000000000000000000000000000000000000000000001", 66, &xpay->fakenode))
		abort();

	/* Cannot use rpc_scan, as we intercept rpc_command: would block. */
	req = jsonrpc_request_start(aux_command(init_cmd), "getchaininfo",
				    getchaininfo_done,
				    plugin_broken_cb,
				    "getchaininfo");
	json_add_u32(req->js, "last_height", 0);
	send_outreq(req);

	req = jsonrpc_request_start(aux_command(init_cmd), "getinfo",
				    getinfo_done,
				    plugin_broken_cb,
				    "getinfo");
	send_outreq(req);

	req = jsonrpc_request_start(aux_command(init_cmd), "askrene-create-layer",
				    xpay_layer_created,
				    plugin_broken_cb,
				    "askrene-create-layer");
	json_add_string(req->js, "layer", "xpay");
	json_add_bool(req->js, "persistent", true);
	send_outreq(req);

	return NULL;
}

static const struct plugin_command commands[] = {
	{
		"xpay",
		json_xpay,
	},
	{
		"xpay-as-pay",
		json_xpay_as_pay,
	},
	{
		"xkeysend",
		json_xkeysend,
	},
	{
		"listpays",
		json_listpays
	},
	{
		"sendamount",
		json_sendamount,
	},
};

static struct command_result *handle_block_added(struct command *cmd,
						 const char *buf,
						 const jsmntok_t *params)
{
	struct xpay *xpay = xpay_of(cmd->plugin);
	u32 blockheight;
	const char *err;

	err = json_scan(tmpctx, buf, params,
			"{block_added:{height:%}}",
			JSON_SCAN(json_to_u32, &blockheight));
	if (err)
		plugin_err(cmd->plugin, "Bad block_added notification: %s",
			   err);

	/* If we were using header height, we might not have passed it yet */
	if (blockheight > xpay->blockheight)
		xpay->blockheight = blockheight;

	return notification_handled(cmd);
}

static const struct plugin_notification notifications[] = {
	{
		"block_added",
		handle_block_added,
	},
};

/* xpay doesn't have maxfeepercent or exemptfee, so we convert them to
 * an absolute restriction here.  If we can't, fail and let pay handle
 * it. */
static bool calc_maxfee(struct command *cmd,
			const char **maxfeestr,
			const char *buf,
			const jsmntok_t *invstringtok,
			const jsmntok_t *amount_msattok,
			const jsmntok_t *exemptfeetok,
			const jsmntok_t *maxfeepercenttok)
{
	u64 maxfeepercent_ppm;
	struct amount_msat amount, maxfee, exemptfee;

	if (!exemptfeetok && !maxfeepercenttok)
		return true;

	/* Can't have both */
	if (*maxfeestr)
		return false;

	/* If they specify amount easy, otherwise take from invoice */
	if (amount_msattok) {
		if (!parse_amount_msat(&amount, buf + amount_msattok->start,
				       amount_msattok->end - amount_msattok->start))
			return false;
	} else {
		const struct bolt11 *b11;
		const char *invstr, *fail;

		/* We need to know total amount to calc fee */
		if (!invstringtok)
			return false;

		invstr = json_strdup(tmpctx, buf, invstringtok);
		b11 = bolt11_decode(tmpctx, invstr, NULL, NULL, NULL, &fail);
		if (b11 != NULL) {
			if (b11->msat == NULL)
				return false;
			amount = *b11->msat;
		} else {
			const struct tlv_invoice *b12;
			b12 = invoice_decode(tmpctx, invstr, strlen(invstr),
					     NULL, NULL, &fail);
			if (b12 == NULL || b12->invoice_amount == NULL)
				return false;
			amount = amount_msat(*b12->invoice_amount);
		}
	}

	if (maxfeepercenttok) {
		if (!json_to_millionths(buf,
					maxfeepercenttok,
					&maxfeepercent_ppm))
			return false;
	} else
		maxfeepercent_ppm = 500000;

	if (!amount_msat_fee(&maxfee, amount, 0, maxfeepercent_ppm / 100))
		return false;

	if (exemptfeetok) {
		if (!parse_amount_msat(&exemptfee, buf + exemptfeetok->start,
				       exemptfeetok->end - exemptfeetok->start))
			return false;
	} else
		exemptfee = AMOUNT_MSAT(5000);

	if (amount_msat_less(maxfee, exemptfee))
		maxfee = exemptfee;

	*maxfeestr = fmt_amount_msat(cmd, maxfee);
	plugin_log(cmd->plugin, LOG_DBG,
		   "Converted maxfeepercent=%.*s, exemptfee=%.*s to maxfee %s",
		   maxfeepercenttok ? json_tok_full_len(maxfeepercenttok) : 5,
		   maxfeepercenttok ? json_tok_full(buf, maxfeepercenttok) : "UNSET",
		   exemptfeetok ? json_tok_full_len(exemptfeetok) : 5,
		   exemptfeetok ? json_tok_full(buf, exemptfeetok) : "UNSET",
		   *maxfeestr);

	return true;
}

static struct command_result *handle_rpc_command(struct command *cmd,
						 const char *buf,
						 const jsmntok_t *params)
{
	struct xpay *xpay = xpay_of(cmd->plugin);
	const jsmntok_t *rpc_tok, *method_tok, *params_tok, *id_tok,
		*bolt11 = NULL, *amount_msat = NULL,
		*partial_msat = NULL, *retry_for = NULL, *maxdelay = NULL, *localinvreqid = NULL, *label = NULL;
	const char *maxfee = NULL;
	struct json_stream *response;

	/* pay extra params */
	const jsmntok_t *maxfeepercent = NULL, *exemptfee = NULL;

	if (!xpay->take_over_pay)
		goto dont_redirect;

	rpc_tok = json_get_member(buf, params, "rpc_command");
	method_tok = json_get_member(buf, rpc_tok, "method");
	params_tok = json_get_member(buf, rpc_tok, "params");
	id_tok = json_get_member(buf, rpc_tok, "id");

	if (!json_tok_streq(buf, method_tok, "pay"))
		goto dont_redirect;

	plugin_log(cmd->plugin, LOG_DBG, "Got command %s",
		   json_strdup(tmpctx, buf, method_tok));

	/* Array params?  Only handle up to two args (bolt11, msat) */
	if (params_tok->type == JSMN_ARRAY) {
		if (params_tok->size != 1 && params_tok->size != 2) {
			plugin_log(cmd->plugin, LOG_INFORM,
				   "Not redirecting pay (only handle 1 or 2 args): %.*s",
				   json_tok_full_len(params),
				   json_tok_full(buf, params));
			goto dont_redirect;
		}

		bolt11 = params_tok + 1;
		if (params_tok->size == 2)
			amount_msat = json_next(bolt11);

		/* some arguments could have null values in the list */
		if (bolt11 && json_tok_is_null(buf, bolt11))
			bolt11 = NULL;
		if (amount_msat && json_tok_is_null(buf, amount_msat))
			amount_msat = NULL;
	} else if (params_tok->type == JSMN_OBJECT) {
		const jsmntok_t *t;
		size_t i;

		json_for_each_obj(i, t, params_tok) {
			if (json_tok_streq(buf, t, "bolt11"))
				bolt11 = t + 1;
			else if (json_tok_streq(buf, t, "amount_msat"))
				amount_msat = t + 1;
			else if (json_tok_streq(buf, t, "retry_for"))
				retry_for = t + 1;
			else if (json_tok_streq(buf, t, "maxfee"))
				maxfee = json_strdup(cmd, buf, t + 1);
			else if (json_tok_streq(buf, t, "partial_msat"))
				partial_msat = t + 1;
			else if (json_tok_streq(buf, t, "maxfeepercent"))
				maxfeepercent = t + 1;
			else if (json_tok_streq(buf, t, "exemptfee"))
				exemptfee = t + 1;
			else if (json_tok_streq(buf, t, "maxdelay"))
				maxdelay = t + 1;
			else if (json_tok_streq(buf, t, "label"))
				label = t + 1;
			else if (json_tok_streq(buf, t, "localinvreqid"))
				localinvreqid = t + 1;
			else {
				plugin_log(cmd->plugin, LOG_INFORM,
					   "Unknown arg %.*s, xpay will ignore it.",
					   json_tok_full_len(t),
					   json_tok_full(buf, t));
			}
		}
	} else {
		plugin_log(cmd->plugin, LOG_INFORM,
			   "Not redirecting pay (unexpected params type)");
		goto dont_redirect;
	}

	if (!bolt11) {
		plugin_log(cmd->plugin, LOG_INFORM,
			   "Not redirecting pay (missing bolt11 parameter)");
		goto dont_redirect;
	}
	/* If this returns NULL, we let pay handle the weird case */
	if (!calc_maxfee(cmd, &maxfee, buf, bolt11, amount_msat, exemptfee,
			 maxfeepercent)) {
		plugin_log(cmd->plugin, LOG_INFORM,
			   "Not redirecting pay (weird maxfee params)");
		goto dont_redirect;
	}

	plugin_log(cmd->plugin, LOG_INFORM, "Redirecting pay->xpay");
	response = jsonrpc_stream_success(cmd);
	json_object_start(response, "replace");
	json_add_string(response, "jsonrpc", "2.0");
	json_add_tok(response, "id", id_tok, buf);
	json_add_string(response, "method", "xpay-as-pay");
	json_object_start(response, "params");
	json_add_tok(response, "invstring", bolt11, buf);
	if (amount_msat)
		json_add_tok(response, "amount_msat", amount_msat, buf);
	if (retry_for)
		json_add_tok(response, "retry_for", retry_for, buf);
	/* Even if this was a number token, handing it as a string is
	 * allowed by parse_msat */
	if (maxfee)
		json_add_string(response, "maxfee", maxfee);
	if (partial_msat)
		json_add_tok(response, "partial_msat", partial_msat, buf);
	if (maxdelay)
		json_add_tok(response, "maxdelay", maxdelay, buf);
	if (label)
		json_add_tok(response, "label", label, buf);
	if (localinvreqid)
		json_add_tok(response, "localinvreqid", localinvreqid, buf);
	json_object_end(response);
	json_object_end(response);
	return command_finished(cmd, response);

dont_redirect:
	return command_hook_success(cmd);
}

static const char *cmd_hook_filters[] = {"pay"};
static const struct plugin_hook hooks[] = {
	{
		.name = "rpc_command",
		.handle = handle_rpc_command,
		.strfilters = cmd_hook_filters,
		.num_strfilters = ARRAY_SIZE(cmd_hook_filters),
	},
};

/* Notifications for each payment part we attempt */
static const char *outgoing_notifications[] = {
	"pay_part_start",
	"pay_part_end",
};

int main(int argc, char *argv[])
{
	struct xpay *xpay;

	setup_locale();
	xpay = tal(NULL, struct xpay);
	xpay->take_over_pay = true;
	xpay->slow_mode = false;
	xpay->dev_no_age = false;
	xpay->user_layers = tal_arr(xpay, const char *, 0);
	xpay->fail_node_tolerance = 4;
	list_head_init(&xpay->payments);
	plugin_main(argv, init, take(xpay),
		    PLUGIN_RESTARTABLE, true, NULL,
		    commands, ARRAY_SIZE(commands),
		    notifications, ARRAY_SIZE(notifications),
		    hooks, ARRAY_SIZE(hooks),
	            outgoing_notifications, ARRAY_SIZE(outgoing_notifications),
		    plugin_option_deprecated_dynamic("xpay-handle-pay",
						     "bool",
						     "Make xpay take over pay commands it can handle.",
						     "v26.12",
						     "v27.03",
						     bool_option,
						     NULL,
						     &xpay->take_over_pay),
		    plugin_option_dynamic("xpay-slow-mode", "bool",
					  "Wait until all parts have completed before returning failure (success is always returned immediately)",
					  bool_option, bool_jsonfmt, &xpay->slow_mode),
		    plugin_option_dynamic("xpay-failing-node-tolerance", "int",
					  "How many times a node can give us a weird error before we disable it.",
					  u32_option, u32_jsonfmt, &xpay->fail_node_tolerance),
		    plugin_option_multi("xpay-user-layer", "string",
					"Add a layer that will be used for every payment",
					multi_string_option, string_array_jsonfmt, &xpay->user_layers),
		    plugin_option_dev("dev-xpay-no-age", "flag",
				      "Don't call askrene-age",
				      flag_option, flag_jsonfmt, &xpay->dev_no_age),
		    NULL);
}
