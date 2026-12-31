#include "config.h"
#include <assert.h>
#include <common/dijkstra.h>
#include <common/features.h>
#include <common/gossmap.h>
#include <common/route.h>
#include <common/utils.h>

/* Most gossip feature fields fit in this stack buffer. */
#define FEATURE_STACK 512

static bool feature_bytes_unknown_even(const struct gossmap *map,
				       const struct gossmap_chan *c,
				       const struct gossmap_node *n)
{
	u8 stack[FEATURE_STACK];
	u8 *heap = NULL;
	const u8 *features = stack;
	size_t len;
	bool unknown;

	if (c) {
		len = gossmap_chan_copy_features(map, c, stack, sizeof(stack));
		if (len > sizeof(stack)) {
			heap = tal_arr(tmpctx, u8, len);
			gossmap_chan_copy_features(map, c, heap, len);
			features = heap;
		}
	} else {
		if (!gossmap_node_copy_features(map, n, stack, sizeof(stack),
						&len))
			return false;
		if (len > sizeof(stack)) {
			heap = tal_arr(tmpctx, u8, len);
			gossmap_node_copy_features(map, n, heap, len, &len);
			features = heap;
		}
	}

	unknown = features_have_unknown_even_n(features, len);
	tal_free(heap);
	return unknown;
}

bool route_features_usable(const struct gossmap *map,
			   const struct gossmap_chan *c,
			   int dir,
			   const struct gossmap_node *source,
			   const struct gossmap_node *skip_sender)
{
	const struct gossmap_node *sender;

	/* BOLT #7:
	 * - if there is an unknown even bit in the `features` field:
	 *   - MUST NOT attempt to route messages through the channel.
	 */
	if (feature_bytes_unknown_even(map, c, NULL))
		return false;

	/* BOLT #7:
	 *     - MUST NOT route a payment _through_ the node.
	 */
	/* dir is the sender half. The destination is never a sender, except
	 * for renepay's dummy hop, which passes that node as skip_sender. */
	sender = gossmap_nth_node(map, c, dir);
	if (sender == source || sender == skip_sender)
		return true;
	if (feature_bytes_unknown_even(map, NULL, sender))
		return false;
	return true;
}

bool route_node_features_usable(const struct gossmap *map,
				const struct gossmap_node *n)
{
	return !feature_bytes_unknown_even(map, NULL, n);
}

bool route_can_carry_even_disabled(const struct gossmap *map,
				   const struct gossmap_chan *c,
				   int dir,
				   struct amount_msat amount,
				   void *source)
{
	if (!gossmap_chan_set(c, dir))
		return false;
	/* Amount 0 is a special "ignore min" probe case */
	if (!amount_msat_is_zero(amount)
	    && !gossmap_chan_has_capacity(c, dir, amount))
		return false;
	if (!route_features_usable(map, c, dir, source, NULL))
		return false;
	return true;
}

/* Generally only one side gets marked disabled, but it's disabled. */
bool route_can_carry(const struct gossmap *map,
		       const struct gossmap_chan *c,
		       int dir,
		       struct amount_msat amount,
		       void *arg)
{
	if (!c->half[dir].enabled)
		return false;
	return route_can_carry_even_disabled(map, c, dir, amount, arg);
}

/* Squeeze total costs into a u32 */
static u32 costs_to_score(struct amount_msat fee,
			  struct amount_msat risk)
{
	u64 costs = fee.millisatoshis + risk.millisatoshis; /* Raw: score */
	if (costs > 0xFFFFFFFF)
		costs = 0xFFFFFFFF;
	return costs;
}

/* Prioritize distance over costs */
u64 route_score_shorter(struct amount_msat fee,
			struct amount_msat risk,
			struct amount_msat total UNUSED,
			int dir UNUSED,
			const struct gossmap_chan *c UNUSED)
{
	return costs_to_score(fee, risk) + ((u64)1 << 32);
}

/* Prioritize costs over distance */
u64 route_score_cheaper(struct amount_msat fee,
			struct amount_msat risk,
			struct amount_msat total UNUSED,
			int dir UNUSED,
			const struct gossmap_chan *c UNUSED)
{
	return ((u64)costs_to_score(fee, risk) << 32) + 1;
}

/* Recursive version: return false if we can't get there.
 *
 * amount and cltv are updated, and reflect the amount we
 * and delay would have to put into the first channel (usually
 * ignored, since we don't pay for our own channels!).
 */
static bool dijkstra_to_hops(struct route_hop **hops,
			     const struct gossmap *gossmap,
			     const struct dijkstra *dij,
			     const struct gossmap_node *cur,
			     struct amount_msat *amount,
			     u32 *cltv)
{
	u32 curidx = gossmap_node_idx(gossmap, cur);
	u32 dist = dijkstra_distance(dij, curidx);
	struct gossmap_chan *c;
	const struct gossmap_node *next;
	size_t num_hops = tal_count(*hops);
	const struct half_chan *h;
	struct amount_msat total_msat;

	if (dist == 0)
		return true;

	if (dist == UINT_MAX)
		return false;

	tal_resize(hops, num_hops + 1);

	/* OK, populate other fields. */
	c = dijkstra_best_chan(dij, curidx);

	assert(c->half[0].nodeidx == curidx || c->half[1].nodeidx == curidx);
	(*hops)[num_hops].direction = c->half[0].nodeidx == curidx ? 0 : 1;
	(*hops)[num_hops].scid = gossmap_chan_scid(gossmap, c);

	/* Find other end of channel. */
	next = gossmap_nth_node(gossmap, c, !(*hops)[num_hops].direction);
	gossmap_node_get_id(gossmap, next, &(*hops)[num_hops].node_id);

	if (!dijkstra_to_hops(hops, gossmap, dij, next, amount, cltv))
		return false;

	total_msat = gossmap_chan_get_capacity(gossmap, c);
	(*hops)[num_hops].capacity = total_msat;
	(*hops)[num_hops].amount = *amount;
	(*hops)[num_hops].delay = *cltv;

	h = &c->half[(*hops)[num_hops].direction];
	if (!amount_msat_add_fee(amount, h->base_fee, h->proportional_fee))
		/* Shouldn't happen, since we said it would route,
		 * amounts must be sane. */
		abort();
	*cltv += h->delay;
	return true;
}

struct route_hop *route_from_dijkstra(const tal_t *ctx,
				      const struct gossmap *map,
				      const struct dijkstra *dij,
				      const struct gossmap_node *src,
				      struct amount_msat final_amount,
				      u32 final_cltv)
{
	struct route_hop *hops = tal_arr(ctx, struct route_hop, 0);

	if (!dijkstra_to_hops(&hops, map, dij, src, &final_amount, &final_cltv))
		return tal_free(hops);

	return hops;
}
