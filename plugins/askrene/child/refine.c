#include "config.h"
#include <ccan/asort/asort.h>
#include <ccan/cast/cast.h>
#include <ccan/tal/str/str.h>
#include <common/gossmap.h>
#include <common/utils.h>
#include <plugins/askrene/child/child_log.h>
#include <plugins/askrene/child/flow.h>
#include <plugins/askrene/child/refine.h>
#include <plugins/askrene/child/route_query.h>
#include <plugins/askrene/reserve.h>
#include <string.h>

/* We (ab)use the reservation system to place temporary reservations
 * on channels while we are refining each flow.  This has the effect
 * of making flows aware of each other. */

/* Get the scidd for the i'th hop in flow */
static void get_scidd(const struct gossmap *gossmap,
		      const struct flow *flow,
		      size_t i,
		      struct short_channel_id_dir *scidd)
{
	scidd->scid = gossmap_chan_scid(gossmap, flow->path[i]);
	scidd->dir = flow->dirs[i];
}

static void destroy_reservations(struct reserve_hop *rhops, struct reserve_htable *reserved)
{
	for (size_t i = 0; i < tal_count(rhops); i++) {
		if (!reserve_remove(reserved, &rhops[i])) {
			child_log(tmpctx,
				  LOG_BROKEN,
				  "reserve_remove failed: %s on %s",
				  fmt_amount_msat(tmpctx, rhops[i].amount),
				  fmt_short_channel_id_dir(tmpctx, &rhops[i].scidd));
		}
	}
}

struct reserve_hop *new_reservations(const tal_t *ctx,
				     const struct route_query *rq)
{
	struct reserve_hop *rhops = tal_arr(ctx, struct reserve_hop, 0);

	/* Unreserve on free */
	tal_add_destructor2(rhops, destroy_reservations, rq->reserved);
	return rhops;
}

static struct reserve_hop *find_reservation(struct reserve_hop *rhops,
					    const struct short_channel_id_dir *scidd)
{
	for (size_t i = 0; i < tal_count(rhops); i++) {
		if (short_channel_id_dir_eq(scidd, &rhops[i].scidd))
			return &rhops[i];
	}
	return NULL;
}

/* Add/update reservation: we (ab)use this to temporarily avoid over-usage as
 * we refine. */
static void add_reservation(struct reserve_hop **reservations,
			    const struct route_query *rq,
			    const struct gossmap_chan *chan,
			    const struct short_channel_id_dir *scidd,
			    struct amount_msat amt)
{
	struct reserve_hop rhop, *prev;
	size_t idx;

	/* Update in-place if possible */
	prev = find_reservation(*reservations, scidd);
	if (prev) {
		reserve_remove(rq->reserved, prev);
		if (!amount_msat_accumulate(&prev->amount, amt))
			abort();
		reserve_add(rq->reserved, prev, rq->cmd_id);
		return;
	}
	rhop.scidd = *scidd;
	rhop.amount = amt;
	/* We don't have to restrict it to a layer, since it's transitory:
	 * nobody else will see this. */
	rhop.layer = NULL;
	reserve_add(rq->reserved, &rhop, rq->cmd_id);

	/* Set capacities entry to 0 so it get_constraints() looks in reserve. */
	idx = gossmap_chan_idx(rq->gossmap, chan);
	if (idx < tal_count(rq->capacities))
		rq->capacities[idx] = 0;

	/* Record so destructor will unreserve */
	tal_arr_expand(reservations, rhop);
}

void create_flow_reservations(const struct route_query *rq,
			      struct reserve_hop **reservations,
			      const struct flow *flow)
{
	struct amount_msat msat;

	msat = flow->delivers;
	for (int i = tal_count(flow->path) - 1; i >= 0; i--) {
		const struct half_chan *h = flow_edge(flow, i);
		struct amount_msat amount_to_reserve;
		struct short_channel_id_dir scidd;

		get_scidd(rq->gossmap, flow, i, &scidd);

		/* Reserve more for local channels if it reduces capacity */
		if (!amount_msat_add(&amount_to_reserve, msat,
				     get_additional_per_htlc_cost(rq, &scidd)))
			abort();

		add_reservation(reservations, rq, flow->path[i], &scidd,
				amount_to_reserve);
		if (!amount_msat_add_fee(&msat,
					 h->base_fee, h->proportional_fee))
			child_err("Adding fee to amount");
	}
}

bool create_flow_reservations_verify(const struct route_query *rq,
				     struct reserve_hop **reservations,
				     const struct flow *flow)
{
	struct amount_msat msat;
	msat = flow->delivers;
	for (int i = tal_count(flow->path) - 1; i >= 0; i--) {
		struct amount_msat known_min, known_max;
		const struct half_chan *h = flow_edge(flow, i);
		struct amount_msat amount_to_reserve = msat;
		struct short_channel_id_dir scidd;

		get_scidd(rq->gossmap, flow, i, &scidd);
		get_constraints(rq, flow->path[i], flow->dirs[i], &known_min,
				&known_max);
		if (amount_msat_greater(amount_to_reserve, known_max))
			return false;

		if (!amount_msat_add_fee(&msat, h->base_fee,
					 h->proportional_fee))
			abort();
	}
	create_flow_reservations(rq, reservations, flow);
	return true;
}

/* We use an fp16_t approximatin for htlc_max/min: this gets the exact value. */
static struct amount_msat get_chan_htlc_max(const struct route_query *rq,
					    const struct gossmap_chan *c,
					    int dir)
{
	struct amount_msat htlc_max;

	gossmap_chan_get_update_details(rq->gossmap,
					c, dir,
					NULL, NULL, NULL, NULL, NULL, NULL,
					NULL, &htlc_max);
	return htlc_max;
}

static struct amount_msat get_chan_htlc_min(const struct route_query *rq,
					    const struct gossmap_chan *c,
					    int dir)
{
	struct amount_msat htlc_min;

	gossmap_chan_get_update_details(rq->gossmap,
					c, dir,
					NULL, NULL, NULL, NULL, NULL, NULL,
					&htlc_min, NULL);
	return htlc_min;
}

enum why_capped {
	CAPPED_HTLC_MAX,
	CAPPED_CAPACITY,
};

/* Reverse order: bigger first */
static int revcmp_flows(struct flow *const *a, struct flow *const *b, void *unused)
{
	if (amount_msat_eq((*a)->delivers, (*b)->delivers))
		return 0;
	if (amount_msat_greater((*a)->delivers, (*b)->delivers))
		return -1;
	return 1;
}

// TODO: unit test:
//      -> make a path
//      -> compute x = flow_max_deliverable
//      -> check that htlc_max are all satisfied
//      -> check that (x+1) at least one htlc_max is violated
/* Given the channel constraints, return the maximum amount that can be
 * delivered. */
static struct amount_msat flow_max_deliverable(const struct route_query *rq,
					       const struct flow *flow)
{
	struct amount_msat deliver = AMOUNT_MSAT(-1);
	for (size_t i = 0; i < tal_count(flow->path); i++) {
		const struct half_chan *hc = &flow->path[i]->half[flow->dirs[i]];
		struct amount_msat unused, known_max, htlc_max;
		deliver = amount_msat_sub_fee(deliver, hc->base_fee,
					      hc->proportional_fee);
		htlc_max = get_chan_htlc_max(rq, flow->path[i], flow->dirs[i]);
		if (amount_msat_greater(deliver, htlc_max))
			deliver = htlc_max;

		get_constraints(rq, flow->path[i], flow->dirs[i],
				&unused, &known_max);
		if (amount_msat_greater(deliver, known_max))
			deliver = known_max;
	}
	return deliver;
}

// TODO: unit test:
//      -> make a path
//      -> compute x = path_min_deliverable
//      -> check that htlc_min are all satisfied
//      -> check that (x-1) at least one htlc_min is violated
/* The least amount that we can deliver at the destination such that when one
 * computes the hop amounts backwards the htlc_min are always met. */
static struct amount_msat flow_min_deliverable(const struct route_query *rq,
					       const struct flow *flow)
{
	struct amount_msat least_send = AMOUNT_MSAT(1);
	const size_t pathlen = tal_count(flow->path);

	for (size_t i = pathlen - 1; i < pathlen; i--) {
		const struct half_chan *hc = &flow->path[i]->half[flow->dirs[i]];
		struct amount_msat htlc_min = get_chan_htlc_min(rq, flow->path[i], flow->dirs[i]);

		least_send = amount_msat_max(least_send, htlc_min);
		if (!amount_msat_add_fee(&least_send, hc->base_fee,
					 hc->proportional_fee))
			abort();
	}

	/* least_send: is the least amount we can send in order to deliver at
	 * least 1 msat at the destination. */
	struct amount_msat least_destination = least_send;
	for (size_t i = 0; i < pathlen; i++) {
		const struct half_chan *hc = &flow->path[i]->half[flow->dirs[i]];
		struct amount_msat htlc_min = get_chan_htlc_min(rq, flow->path[i], flow->dirs[i]);
		struct amount_msat in_value = least_destination;
		struct amount_msat out_value =
		    amount_msat_sub_fee(in_value, hc->base_fee,
					hc->proportional_fee);
		assert(amount_msat_greater_eq(out_value, htlc_min));
		struct amount_msat x = out_value;
		if (!amount_msat_add_fee(&x, hc->base_fee,
					 hc->proportional_fee))
			abort();
		/* if the in_value computed from the out_value is smaller than
		 * it should, then we add 1msat */
		if (amount_msat_less(x, in_value) &&
		    !amount_msat_accumulate(&out_value, AMOUNT_MSAT(1)))
			abort();
		/* check conditions */
		assert(amount_msat_greater_eq(out_value, htlc_min));
		x = out_value;
		assert(
		    amount_msat_add_fee(&x, hc->base_fee,
					hc->proportional_fee) &&
		    amount_msat_greater_eq(x, in_value));
		least_destination = out_value;
	}
	return least_destination;
}

static const char *
remove_htlc_min_violations(const tal_t *ctx, struct route_query *rq,
			   const struct flow *flow)
{
	const char *error_message = NULL;
	struct amount_msat msat = flow->delivers;
	for (size_t i = tal_count(flow->path) - 1; i < tal_count(flow->path);
	     i--) {
		struct amount_msat htlc_min = get_chan_htlc_min(rq, flow->path[i], flow->dirs[i]);
		const struct half_chan *hc = &flow->path[i]->half[flow->dirs[i]];
		if (amount_msat_less(msat, htlc_min)) {
			struct short_channel_id_dir scidd;
			/* FIXME: hoist this! */
			size_t idx = flow->dirs[i]
				+ 2 * gossmap_chan_idx(rq->gossmap, flow->path[i]);

			get_scidd(rq->gossmap, flow, i, &scidd);
			child_log(
			    ctx, LOG_INFORM,
			    "Sending %s across %s would violate htlc_min "
			    "(~%s), disabling this channel",
			    fmt_amount_msat(ctx, msat),
			    fmt_short_channel_id_dir(ctx, &scidd),
			    fmt_amount_msat(ctx, htlc_min));
			bitmap_set_bit(rq->disabled_chans, idx);
			break;
		}
		if (!amount_msat_add_fee(
			&msat, hc->base_fee,
			hc->proportional_fee)) {
			error_message =
			    child_log(ctx, LOG_BROKEN,
				      "%s: Adding fee to amount", __func__);
			break;
		}
	}
	return error_message;
}

/* Loop over the channels in the path and disable the one with the least
 * permiting amount based on htlc_max and known max liquidity. */
static const char *remove_bottleneck(const tal_t *ctx, struct route_query *rq,
				     const struct flow *flow)
{
	const char *error_message = NULL;
	struct amount_msat min = AMOUNT_MSAT(-1);
	u32 min_pos = UINT32_MAX;
	struct amount_msat htlc_max, known_max, unused;
	struct short_channel_id_dir scidd;
	size_t idx;
	for (u32 i = 0; i < tal_count(flow->path); i++) {
		htlc_max = get_chan_htlc_max(rq, flow->path[i], flow->dirs[i]);
		get_constraints(rq, flow->path[i], flow->dirs[i], &unused,
				&known_max);
		known_max = amount_msat_min(known_max, htlc_max);
		if (amount_msat_less(known_max, min)) {
			min = known_max;
			min_pos = i;
		}
	}
	if (min_pos >= tal_count(flow->path)) {
		error_message = child_log(
		    ctx, LOG_BROKEN,
		    "%s: failed to find any bottleneck, flow has no hops? %s",
		    __func__, fmt_flow_full(tmpctx, rq, flow));
	} else {
		get_scidd(rq->gossmap, flow, min_pos, &scidd);
		child_log(tmpctx, LOG_INFORM,
		       "Disabling bottleneck channel %s with "
		       "htlc_max/known_max at %s",
		       fmt_short_channel_id_dir(ctx, &scidd),
		       fmt_amount_msat(ctx, min));
		idx = flow->dirs[min_pos] +
		      2 * gossmap_chan_idx(rq->gossmap, flow->path[min_pos]);
		bitmap_set_bit(rq->disabled_chans, idx);
	}
	return error_message;
}

static struct amount_msat sum_all_deliver(struct flow **flows)
{
	struct amount_msat all_deliver = AMOUNT_MSAT(0);
	for (size_t i = 0; i < tal_count(flows); i++) {
		if (!amount_msat_accumulate(&all_deliver,
					    flows[i]->delivers))
			abort();
	}
	return all_deliver;
}

/* Remove and free the flow */
static void del_flow_from_arr(struct flow ***flows, size_t i)
{
	tal_free((*flows)[i]);
	tal_arr_remove(flows, i);
}

/* It reduces the amount of the flows and/or removes some flows in order to
 * deliver no more than max_deliver. It will leave at least one flow.
 * Returns the total delivery amount. */
static struct amount_msat remove_excess(struct flow ***flows,
					struct amount_msat max_deliver)
{
	if (tal_count(*flows) == 0)
		return AMOUNT_MSAT(0);

	struct amount_msat all_deliver, excess;
	all_deliver = sum_all_deliver(*flows);

	/* early exit: there is no excess */
	if (!amount_msat_sub(&excess, all_deliver, max_deliver) ||
	    amount_msat_is_zero(excess))
		return all_deliver;

	asort(*flows, tal_count(*flows), revcmp_flows, NULL);

	/* Remove the smaller parts if they deliver less than the
	 * excess.  */
	for (int i = tal_count(*flows) - 1; i >= 0; i--) {
		if (!amount_msat_deduct(&excess,
				     (*flows)[i]->delivers))
			break;
		if (!amount_msat_deduct(&all_deliver,
				     (*flows)[i]->delivers))
			abort();
		del_flow_from_arr(flows, i);
	}

	/* If we still have some excess, remove it from the
	 * current flows in the same proportion every flow contributes to the
	 * total. */
	struct amount_msat old_excess = excess;
	struct amount_msat old_deliver = all_deliver;
	for (size_t i = 0; i < tal_count(*flows); i++) {
		double fraction = amount_msat_ratio(
			(*flows)[i]->delivers, old_deliver);
		struct amount_msat remove;

		if (!amount_msat_scale(&remove, old_excess, fraction))
			abort();

		/* rounding errors: don't remove more than excess */
		remove = amount_msat_min(remove, excess);

		if (!amount_msat_deduct(&excess, remove))
			abort();

		if (!amount_msat_deduct(&all_deliver, remove) ||
		    !amount_msat_deduct(&(*flows)[i]->delivers, remove))
			abort();
	}

	/* any rounding error left, take it from the first */
	assert(tal_count(*flows) > 0);
	if (!amount_msat_deduct(&all_deliver, excess) ||
	    !amount_msat_deduct(&(*flows)[0]->delivers, excess))
		abort();
	return all_deliver;
}

/* Return true (and set shortage) if flow doesn't deliver this much */
static bool flows_short(struct flow **flows,
			struct amount_msat deliver,
			struct amount_msat *shortage)
{
	return amount_msat_sub(shortage, deliver, sum_all_deliver(flows))
		&& !amount_msat_is_zero(*shortage);
}

struct edge_cap {
	u32 chan_dir;
	struct amount_msat known_max;
	struct amount_msat htlc_max;
	struct amount_msat per_htlc;
	struct amount_msat used;
};

static size_t get_or_add_edge(const struct route_query *rq,
			      struct edge_cap **edges,
			      const struct gossmap_chan *c, int dir)
{
	u32 chan_idx = gossmap_chan_idx(rq->gossmap, c);
	u32 cd = (chan_idx << 1) | dir;

	for (size_t i = 0; i < tal_count(*edges); i++) {
		if ((*edges)[i].chan_dir == cd)
			return i;
	}

	struct edge_cap e;
	struct amount_msat unused;
	struct short_channel_id_dir scidd = {
	    .scid = gossmap_chan_scid(rq->gossmap, c),
	    .dir = dir,
	};

	/* Match add_reservation: bypass fp16 cache for exact capacity. */
	if (chan_idx < tal_count(rq->capacities))
		rq->capacities[chan_idx] = 0;

	e.chan_dir = cd;
	get_constraints(rq, c, dir, &unused, &e.known_max);
	e.htlc_max = get_chan_htlc_max(rq, c, dir);
	e.per_htlc = get_additional_per_htlc_cost(rq, &scidd);
	e.used = AMOUNT_MSAT(0);

	size_t idx = tal_count(*edges);
	tal_arr_expand(edges, e);
	return idx;
}

static void update_flow_edge_usage(const struct flow *flow,
				   struct edge_cap *edges,
				   const size_t *hop_edges,
				   struct amount_msat *hop_res,
				   bool add)
{
	struct amount_msat msat = flow->delivers;
	const size_t pathlen = tal_count(flow->path);

	for (int i = (int)pathlen - 1; i >= 0; i--) {
		const struct half_chan *h = flow_edge(flow, i);
		struct edge_cap *e = &edges[hop_edges[i]];

		if (add) {
			struct amount_msat to_res;
			if (!amount_msat_add(&to_res, msat, e->per_htlc))
				abort();
			hop_res[i] = to_res;
			if (!amount_msat_accumulate(&e->used, to_res))
				abort();
		} else {
			if (!amount_msat_deduct(&e->used, hop_res[i]))
				abort();
		}
		if (!amount_msat_add_fee(&msat, h->base_fee,
					 h->proportional_fee))
			child_err("Adding fee to amount");
	}
}

static struct amount_msat
flow_remaining_local(const struct route_query *rq,
		     const struct flow *flow,
		     const struct edge_cap *edges,
		     const size_t *hop_edges,
		     const struct amount_msat *hop_res,
		     struct amount_msat ceiling)
{
	struct amount_msat deliver = AMOUNT_MSAT(-1), remaining;

	if (amount_msat_greater_eq(flow->delivers, ceiling))
		return AMOUNT_MSAT(0);

	for (size_t i = 0; i < tal_count(flow->path); i++) {
		const struct half_chan *hc = &flow->path[i]->half[flow->dirs[i]];
		const struct edge_cap *e = &edges[hop_edges[i]];
		struct amount_msat other_used, avail;

		deliver = amount_msat_sub_fee(deliver, hc->base_fee,
					      hc->proportional_fee);
		if (amount_msat_greater(deliver, e->htlc_max))
			deliver = e->htlc_max;

		if (!amount_msat_sub(&other_used, e->used, hop_res[i]))
			abort();
		if (!amount_msat_sub(&avail, e->known_max, other_used))
			avail = AMOUNT_MSAT(0);
		if (amount_msat_greater(deliver, avail))
			deliver = avail;
	}

	if (amount_msat_greater(deliver, ceiling))
		deliver = ceiling;

	if (!amount_msat_sub(&remaining, deliver, flow->delivers)) {
		child_log(rq, LOG_BROKEN,
			  "%s: flow %s delivers %s which is more than the path's capacity %s",
			  __func__,
			  fmt_flow_full(tmpctx, rq, flow),
			  fmt_amount_msat(tmpctx, flow->delivers),
			  fmt_amount_msat(tmpctx, deliver));
		return AMOUNT_MSAT(0);
	}
	return remaining;
}

/* It increases the flows to meet the deliver target. It does not increase any
 * flow beyond the tolerance fraction (unless negative).
 * Returns true if it managed to increase total amount to "deliver". */
static bool increase_flows(const struct route_query *rq,
			   struct flow **flows,
			   struct amount_msat deliver,
			   double tolerance)
{
	const tal_t *working_ctx = tal(NULL, tal_t);
	const size_t nflows = tal_count(flows);
	struct amount_msat shortage, *ceiling, *remaining;

	/* Record max we can deliver for each flow, so we don't exceed it */
	ceiling = tal_arr(working_ctx, struct amount_msat, nflows);
	remaining = tal_arr(working_ctx, struct amount_msat, nflows);
	for (size_t i = 0; i < nflows; i++) {
		if (tolerance < 0)
			ceiling[i] = deliver;
		else if (!amount_msat_scale(&ceiling[i], flows[i]->delivers, 1.0 + tolerance))
			abort();
	}

	if (!flows_short(flows, deliver, &shortage)) {
		tal_free(working_ctx);
		return true;
	}

	/* Track per-edge usage locally instead of repeatedly mutating the
	 * global reservation hash table. */
	struct edge_cap *edges = tal_arr(working_ctx, struct edge_cap, 0);
	size_t **hop_edges = tal_arr(working_ctx, size_t *, nflows);
	struct amount_msat **hop_res =
	    tal_arr(working_ctx, struct amount_msat *, nflows);

	for (size_t i = 0; i < nflows; i++) {
		size_t pathlen = tal_count(flows[i]->path);
		hop_edges[i] = tal_arr(working_ctx, size_t, pathlen);
		hop_res[i] = tal_arr(working_ctx, struct amount_msat, pathlen);
		for (size_t j = 0; j < pathlen; j++)
			hop_edges[i][j] = get_or_add_edge(
			    rq, &edges, flows[i]->path[j], flows[i]->dirs[j]);
		update_flow_edge_usage(flows[i], edges, hop_edges[i],
				       hop_res[i], true);
	}

	for (size_t i = 0; i < nflows; i++)
		remaining[i] = flow_remaining_local(
		    rq, flows[i], edges, hop_edges[i], hop_res[i], ceiling[i]);

	while (!amount_msat_is_zero(shortage)) {
		size_t best_flownum = 0;
		struct amount_msat best_remaining = AMOUNT_MSAT(0);
		struct amount_msat addition;

		for (size_t i = 0; i < nflows; i++) {
			if (amount_msat_greater(remaining[i], best_remaining)) {
				best_flownum = i;
				best_remaining = remaining[i];
			}
		}

		/* Add 1/n of the remainder, or all we can if that's less than 10 sats. */
		if (amount_msat_less_sat(shortage, AMOUNT_SAT(10)))
			addition = shortage;
		else
			addition = amount_msat_div_ceil(shortage, nflows);

		/* Can't add it? */
		if (amount_msat_less(best_remaining, addition)) {
			tal_free(working_ctx);
			return false;
		}

		update_flow_edge_usage(flows[best_flownum], edges,
				       hop_edges[best_flownum],
				       hop_res[best_flownum], false);
		if (!amount_msat_accumulate(&flows[best_flownum]->delivers, addition))
			abort();
		if (!amount_msat_deduct(&shortage, addition))
			abort();

		if (amount_msat_is_zero(shortage))
			break;

		update_flow_edge_usage(flows[best_flownum], edges,
				       hop_edges[best_flownum],
				       hop_res[best_flownum], true);

		for (size_t i = 0; i < nflows; i++) {
			remaining[i] = flow_remaining_local(
			    rq, flows[i], edges, hop_edges[i], hop_res[i],
			    ceiling[i]);
		}
	}
	tal_free(working_ctx);
	return true;
}

const char *refine_flows(const tal_t *ctx, struct route_query *rq,
			 struct amount_msat deliver, struct flow ***flows)
{
	const tal_t *working_ctx = tal(ctx, tal_t);
	const char *error_message = NULL;
	struct amount_msat *min_deliverable;
	size_t *flows_index;

	/* do not deliver more than HTLC_MAX allow us */
	for (size_t i = 0; i < tal_count(*flows);) {
		struct amount_msat try_deliver = (*flows)[i]->delivers;
		struct amount_msat deliverable =
		    flow_max_deliverable(rq, (*flows)[i]);

		/* We don't expect to have a zero flow amount here. Just report
		 * it. */
		if (amount_msat_is_zero(try_deliver)) {
			child_log(tmpctx, LOG_UNUSUAL,
				  "Tried to refine a flow with zero amount: %s",
				  fmt_flow_full(tmpctx, rq, (*flows)[i]));
			del_flow_from_arr(flows, i);
			continue;
		}

		/* A path with a very small deliverable amount is not worth the
		 * effort, and we don't want either a path that for fees and
		 * HTLC max constraints removes too much from the actual
		 * delivery amount. In theory the MCF already has partitioned
		 * the payment in different paths. The refinement step is not
		 * expected to change the flow by much. */
		if (amount_msat_less(deliverable, AMOUNT_MSAT(1000)) ||
		    amount_msat_ratio(deliverable, try_deliver) < 0.2) {
			error_message = remove_bottleneck(ctx, rq, (*flows)[i]);
			if (error_message)
				goto fail;
			del_flow_from_arr(flows, i);
			continue;
		}

		(*flows)[i]->delivers =
		    amount_msat_min(try_deliver, deliverable);
		i++;
	}
	if (tal_count(*flows) == 0) {
		/* No flows left to complete the next steps, early exit. */
		goto fail;
	}

	/* remove excess from MCF granularity if any */
	remove_excess(flows, deliver);

	min_deliverable = tal_arrz(working_ctx, struct amount_msat,
				   tal_count(*flows));
	flows_index = tal_arrz(working_ctx, size_t, tal_count(*flows));
	for (size_t i = 0; i < tal_count(*flows); i++) {
		// FIXME: does flow_max_deliverable work for a single
		// channel with 0 fees?
		min_deliverable[i] = flow_min_deliverable(rq, (*flows)[i]);
		/* We use an array of indexes to keep track of the order
		 * of the flows. Likewise flows can be removed by simply
		 * shrinking the flows_index array. */
		flows_index[i] = i;
	}

	/* increase flows if necessary to meet the target */
	increase_flows(rq, *flows, deliver, /* tolerance = */ 0.02);

	/* detect htlc_min violations */
	for (size_t i = 0; i < tal_count(*flows);) {
		if (amount_msat_greater_eq((*flows)[i]->delivers,
					   flow_min_deliverable(rq, (*flows)[i]))) {
			i++;
			continue;
		}
		error_message = remove_htlc_min_violations(
		    ctx, rq, (*flows)[i]);
		if (error_message)
			goto fail;
		/* htlc_min is not met for this flow */
		del_flow_from_arr(flows, i);
	}

	/* remove 0 amount flows if any */
	asort(*flows, tal_count(*flows), revcmp_flows, NULL);
	for (int i = tal_count(*flows) - 1; i >= 0; i--) {
		if (!amount_msat_is_zero((*flows)[i]->delivers))
			break;
		del_flow_from_arr(flows, i);
	}

	tal_free(working_ctx);
	return NULL;

fail:
	tal_free(working_ctx);
	return error_message;
}

/* Order of flows in lexicographic order */
static int cmppath_flows(struct flow *const *a, struct flow *const *b, void *unused)
{
	const struct flow *fa = *a, *fb = *b;
	for (size_t i = 0; i < tal_count(fa->path); i++) {
		/* Shorter comes first */
		if (i >= tal_count(fb->path))
			return 1;
		if (fa->path[i] < fb->path[i])
			return -1;
		if (fa->path[i] > fb->path[i])
			return 1;
	}
	/* fa equal to fb, but is fb longer? */
	if (tal_count(fb->path) > tal_count(fa->path))
		return -1;
	/* equal */
	return 0;
}

void squash_flows(const tal_t *ctx, struct route_query *rq,
		  struct flow ***flows)
{
	asort(*flows, tal_count(*flows), cmppath_flows, NULL);
	for (size_t i = 0; i < tal_count(*flows); i++) {
		struct flow *flow = (*flows)[i];

		/* same path? We merge */
		while (i + 1 < tal_count(*flows) &&
		       cmppath_flows(&flow, &(*flows)[i+1], NULL) == 0) {
			struct amount_msat combined, max = flow_max_deliverable(rq, flow);

			if (!amount_msat_add(&combined, flow->delivers, (*flows)[i+1]->delivers))
				abort();
			/* do we break any HTLC max limits */
			if (amount_msat_greater(combined, max))
				break;
			flow->delivers = combined;
			del_flow_from_arr(flows, i+1);
		}
	}
}

double flows_probability(const tal_t *ctx, struct route_query *rq,
			 struct flow ***flows)
{
	const tal_t *working_ctx = tal(ctx, tal_t);
	struct reserve_hop *reservations = new_reservations(working_ctx, rq);
	double probability = 1.0;

	for (size_t i = 0; i < tal_count(*flows); i++) {
		probability *= flow_probability((*flows)[i], rq);
		create_flow_reservations(rq, &reservations, (*flows)[i]);
	}
	tal_free(working_ctx);
	return probability;
}

const char *reduce_num_flows(const tal_t *ctx,
			     const struct route_query *rq,
			     struct flow ***flows,
			     struct amount_msat deliver,
			     size_t num_parts)
{
	/* Keep the largest flows (not as I originally implemented, the largest
	 * capacity flows).  Here's Lagrang3's analysis:
	 *
	 * I think it is better to keep the largest-deliver flows.  If we only
	 * go for the highest capacity we may throw away the low cost benefits
	 * of the MCF.

	 * Hypothetical scenario: MCF finds 3 flows but maxparts=2,
	 * flow 1: deliver=10, cost=0, capacity=0
	 * flow 2: deliver=7, cost=1, capacity=5
	 * flow 3: deliver=1, cost=10, capacity=100
	 *
	 * It is better to keep flows 1 and 2 by accomodating 1 more unit of
	 * flow in flow2 at 1 value expense (per flow), than to keep flows 2 and
	 * 3 by accomodating 5 more units of flow in flow2 at cost 1 and 5 in
	 * flow3 at cost 100.
	 *
	 * The trade-off is: if we prioritize the delivery value already
	 * computed by MCF then we find better solutions, but we might fail to
	 * find feasible solutions sometimes. If we prioritize capacity then we
	 * generally find bad solutions though we find feasibility more often
	 * than the alternative.
	 */
	size_t orig_num_flows = tal_count(*flows);
	asort(*flows, orig_num_flows, revcmp_flows, NULL);
	while (tal_count(*flows) > num_parts)
		del_flow_from_arr(flows, tal_count(*flows) - 1);

	if (!increase_flows(rq, *flows, deliver, -1.0))
		return child_log(ctx, LOG_INFORM,
				 "Failed to reduce %zu flows down to maxparts (%zu)",
				 orig_num_flows, num_parts);

	return NULL;
}
