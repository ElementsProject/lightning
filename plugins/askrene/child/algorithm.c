#include "config.h"
#include <ccan/bitmap/bitmap.h>
#include <ccan/tal/tal.h>
#include <plugins/askrene/child/algorithm.h>
#include <plugins/askrene/child/priorityqueue.h>
#include <string.h>

static const s64 INFINITE = INT64_MAX;

#define MAX(x, y) (((x) > (y)) ? (x) : (y))
#define MIN(x, y) (((x) < (y)) ? (x) : (y))

struct active_duals {
	u32 *first;
	u32 *next;
	bitmap *linked;
};

static inline void activate_dual(struct active_duals *duals,
				 const struct graph *graph,
				 struct arc fwd_arc)
{
	const u32 k = fwd_arc.idx >> 1;
	if (bitmap_test_bit(duals->linked, k))
		return;
	bitmap_set_bit(duals->linked, k);
	const u32 dual_tail = graph->arc_tail[fwd_arc.idx + 1].idx;
	duals->next[k] = duals->first[dual_tail];
	duals->first[dual_tail] = k;
}

/* Lazily index traversable dual arcs on a CSR graph; returns NULL when none
 * meet cap_threshold (the common single-path case with zero residual flow). */
static struct active_duals *
active_duals_from_capacity(const tal_t *ctx, const struct graph *graph,
			   const s64 *capacity, s64 cap_threshold)
{
	const size_t num_fwd = graph->max_num_arcs / 2;
	struct active_duals *duals = NULL;

	for (u32 k = 0; k < num_fwd; k++) {
		if (capacity[(k << 1) | 1] < cap_threshold)
			continue;
		if (!duals) {
			duals = tal(ctx, struct active_duals);
			duals->first =
			    tal_arr(duals, u32, graph->max_num_nodes);
			duals->next = tal_arr(duals, u32, num_fwd);
			duals->linked = tal_arrz(duals, bitmap,
						 BITMAP_NWORDS(num_fwd));
			memset(duals->first, 0xff,
			       graph->max_num_nodes * sizeof(u32));
		}
		activate_dual(duals, graph, arc_obj(k << 1));
	}
	return duals;
}

static inline void bfs_visit_arc(const s64 *capacity, s64 cap_threshold,
				 u32 arc_idx, u32 next_idx, u32 source_idx,
				 struct arc *prev, u32 *queue,
				 size_t *queue_end, size_t max_num_nodes)
{
	if (capacity[arc_idx] < cap_threshold)
		return;
	if (prev[next_idx].idx != INVALID_INDEX || next_idx == source_idx)
		return;
	prev[next_idx] = arc_obj(arc_idx);
	assert(*queue_end < max_num_nodes);
	queue[(*queue_end)++] = next_idx;
}

bool BFS_path(const tal_t *ctx, const struct graph *graph,
	      const struct node source, const struct node destination,
	      const s64 *capacity, const s64 cap_threshold, struct arc *prev)
{
	const tal_t *this_ctx = tal(ctx, tal_t);
	bool target_found = false;
	assert(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	const size_t max_num_nodes = graph_max_num_nodes(graph);

	/* check preconditions */
	assert(source.idx < max_num_nodes);
	assert(capacity);
	assert(prev);
	assert(tal_count(capacity) == max_num_arcs);
	assert(tal_count(prev) == max_num_nodes);

	memset(prev, 0xff, max_num_nodes * sizeof(*prev));

	struct active_duals *duals = NULL;
	if (graph->fwd_start)
		duals = active_duals_from_capacity(this_ctx, graph, capacity,
						   cap_threshold);

	/* A minimalistic queue is implemented here. Nodes are not visited more
	 * than once, therefore a maximum size of max_num_nodes is sufficient.
	 * max_num_arcs would work as well but we expect max_num_arcs to be a
	 * factor >10 greater than max_num_nodes. */
	u32 *queue = tal_arr(this_ctx, u32, max_num_nodes);
	size_t queue_start = 0, queue_end = 0;

	queue[queue_end++] = source.idx;

	while (queue_start < queue_end) {
		struct node cur = {.idx = queue[queue_start++]};

		if (cur.idx == destination.idx) {
			target_found = true;
			break;
		}

		if (graph->fwd_start) {
			const u32 start = graph->fwd_start[cur.idx];
			const u32 end = graph->fwd_start[cur.idx + 1];
			const struct node *arc_tail = graph->arc_tail;

			for (u32 k = start; k < end; k++) {
				const u32 arc_idx = k << 1;
				bfs_visit_arc(capacity, cap_threshold, arc_idx,
					      arc_tail[arc_idx + 1].idx,
					      source.idx, prev, queue,
					      &queue_end, max_num_nodes);
			}
			if (duals) {
				for (u32 k = duals->first[cur.idx];
				     k != INVALID_INDEX; k = duals->next[k]) {
					const u32 arc_idx = (k << 1) | 1;
					bfs_visit_arc(capacity, cap_threshold,
						      arc_idx,
						      arc_tail[arc_idx ^ 1].idx,
						      source.idx, prev, queue,
						      &queue_end,
						      max_num_nodes);
				}
			}
		} else {
			for (struct arc arc = node_adjacency_begin(graph, cur);
			     !node_adjacency_end(arc);
			     arc = node_adjacency_next(graph, arc)) {
				bfs_visit_arc(capacity, cap_threshold, arc.idx,
					      arc_head(graph, arc).idx,
					      source.idx, prev, queue,
					      &queue_end, max_num_nodes);
			}
		}
	}

	tal_free(this_ctx);
	return target_found;
}

static inline bool relax_arc(struct priorityqueue *q,
			     const s64 *dijkstra_distance,
			     const s64 *cost,
			     const s64 *potential,
			     struct arc *prev,
			     u32 arc_idx, u32 next_idx,
			     s64 d_cur, s64 pot_cur)
{
#ifndef ASKRENE_UNITTEST
	if (dijkstra_distance[next_idx] <= d_cur)
		return true;
#endif
	const s64 cij = cost[arc_idx] - pot_cur + potential[next_idx];
	if (cij < 0)
		return false;

	const s64 new_dist = d_cur + cij;
	if (dijkstra_distance[next_idx] > new_dist) {
		priorityqueue_update(q, next_idx, new_dist);
		prev[next_idx] = arc_obj(arc_idx);
	}
	return true;
}

bool dijkstra_path(const tal_t *ctx, const struct graph *graph,
		   const struct node source, const struct node destination,
		   bool prune, const s64 *capacity, const s64 cap_threshold,
		   const s64 *cost, const s64 *potential, struct arc *prev,
		   s64 *distance)
{
	bool target_found = false;
	assert(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	const size_t max_num_nodes = graph_max_num_nodes(graph);
	const tal_t *this_ctx = tal(ctx, tal_t);

	/* check preconditions */
	assert(source.idx<max_num_nodes);
	assert(cost);
	assert(capacity);
	assert(prev);

	/* if prune is true then the destination cannot be invalid */
	assert(destination.idx < max_num_nodes || !prune);

	assert(tal_count(cost) == max_num_arcs);
	assert(tal_count(capacity) == max_num_arcs);
	assert(tal_count(prev) == max_num_nodes);
	assert(!distance || tal_count(distance) == max_num_nodes);

	memset(prev, 0xff, max_num_nodes * sizeof(*prev));

	struct active_duals *duals = NULL;
	if (graph->fwd_start)
		duals = active_duals_from_capacity(this_ctx, graph, capacity,
						   cap_threshold);

	struct priorityqueue *q;
	q = priorityqueue_new(this_ctx, max_num_nodes);
	const s64 *const dijkstra_distance = priorityqueue_value(q);

	priorityqueue_init(q);
	priorityqueue_update(q, source.idx, 0);

	while (!priorityqueue_empty(q)) {
		const u32 cur = priorityqueue_top(q);
		priorityqueue_pop(q);

		if (cur == destination.idx) {
			target_found = true;
			if (prune)
				break;
		}

		const s64 d_cur = dijkstra_distance[cur];
		const s64 pot_cur = potential[cur];

		if (graph->fwd_start) {
			const u32 start = graph->fwd_start[cur];
			const u32 end = graph->fwd_start[cur + 1];
			const struct node *arc_tail = graph->arc_tail;

			for (u32 k = start; k < end; k++) {
				const u32 arc_idx = k << 1;
				if (capacity[arc_idx] < cap_threshold)
					continue;
				bool ok = relax_arc(q, dijkstra_distance, cost,
						    potential, prev, arc_idx,
						    arc_tail[arc_idx + 1].idx,
						    d_cur, pot_cur);
				assert(ok);
				(void)ok;
			}
			if (duals) {
				for (u32 k = duals->first[cur];
				     k != INVALID_INDEX; k = duals->next[k]) {
					const u32 arc_idx = (k << 1) | 1;
					if (capacity[arc_idx] < cap_threshold)
						continue;
					bool ok = relax_arc(
					    q, dijkstra_distance, cost,
					    potential, prev, arc_idx,
					    arc_tail[arc_idx ^ 1].idx, d_cur,
					    pot_cur);
					assert(ok);
					(void)ok;
				}
			}
		} else {
			for (struct arc arc =
				 node_adjacency_begin(graph, node_obj(cur));
			     !node_adjacency_end(arc);
			     arc = node_adjacency_next(graph, arc)) {
				if (capacity[arc.idx] < cap_threshold)
					continue;
				bool ok = relax_arc(
				    q, dijkstra_distance, cost, potential, prev,
				    arc.idx, arc_head(graph, arc).idx, d_cur,
				    pot_cur);
				assert(ok);
				(void)ok;
			}
		}
	}
	if (distance)
		memcpy(distance, dijkstra_distance,
		       max_num_nodes * sizeof(*distance));

	tal_free(this_ctx);
	return target_found;
}

/* Get the max amount of flow one can send from source to target along the path
 * encoded in `prev`. */
static s64 get_augmenting_flow(const struct graph *graph,
			       const struct node source,
			       const struct node target, const s64 *capacity,
			       const struct arc *prev)
{
	const size_t max_num_nodes = graph_max_num_nodes(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	assert(max_num_nodes == tal_count(prev));
	assert(max_num_arcs == tal_count(capacity));

	/* count the number of arcs in the path */
	int path_length = 0;
	s64 flow = INFINITE;

	struct node cur = target;
	while (cur.idx != source.idx) {
		assert(cur.idx < max_num_nodes);
		const struct arc arc = prev[cur.idx];
		assert(arc.idx < max_num_arcs);
		flow = MIN(flow, capacity[arc.idx]);

		/* we are traversing in the opposite direction to the flow,
		 * hence the next node is at the tail of the arc. */
		cur = arc_tail(graph, arc);

		/* We may never have a path exceeds the number of nodes, it this
		 * happens it means we have an infinite loop. */
		path_length++;
		if(path_length >= max_num_nodes){
			flow = -1;
			break;
		}
	}

	assert(flow < INFINITE && flow > 0);
	return flow;
}


/* Helper.
 * Sends an amount of flow through an arc, changing the flow balance of the
 * nodes connected by the arc and the [residual] capacity of the arc and its
 * dual. */
static void sendflow(const struct graph *graph, const struct arc arc,
		     const s64 flow, s64 *arc_capacity, s64 *node_balance,
		     struct active_duals *duals)
{
	const struct arc dual = arc_dual(graph, arc);

	arc_capacity[arc.idx] -= flow;
	arc_capacity[dual.idx] += flow;

	if (duals && !(arc.idx & 1) && arc_capacity[dual.idx] > 0)
		activate_dual(duals, graph, arc);

	if (node_balance) {
		const struct node src = arc_tail(graph, arc),
				  dst = arc_tail(graph, dual);

		node_balance[src.idx] -= flow;
		node_balance[dst.idx] += flow;
	}
}

/* Augment a `flow` amount along the path defined by `prev`.*/
static void augment_flow(const struct graph *graph,
			 const struct node source,
			 const struct node target,
			 const struct arc *prev,
			 s64 *excess,
			 s64 *capacity,
			 s64 flow,
			 struct active_duals *duals)
{
	const size_t max_num_nodes = graph_max_num_nodes(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	assert(max_num_nodes == tal_count(prev));
	assert(max_num_arcs == tal_count(capacity));

	struct node cur = target;
	/* count the number of arcs in the path */
	int path_length = 0;

	while (cur.idx != source.idx) {
		assert(cur.idx < max_num_nodes);
		const struct arc arc = prev[cur.idx];

		sendflow(graph, arc, flow, capacity, excess, duals);

		/* we are traversing in the opposite direction to the flow,
		 * hence the next node is at the tail of the arc. */
		cur = arc_tail(graph, arc);

		/* We may never have a path exceeds the number of nodes, it this
		 * happens it means we have an infinite loop. */
		path_length++;
		if (path_length >= max_num_nodes)
			break;
	}
	assert(path_length < max_num_nodes);
}

bool simple_feasibleflow(const tal_t *ctx,
			 const struct graph *graph,
			 const struct node source,
			 const struct node destination,
			 s64 *capacity,
			 s64 amount)
{
	const tal_t *this_ctx = tal(ctx, tal_t);
	assert(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	const size_t max_num_nodes = graph_max_num_nodes(graph);

	/* check preconditions */
	assert(amount > 0);
	assert(source.idx < max_num_nodes);
	assert(destination.idx < max_num_nodes);
	assert(capacity);
	assert(tal_count(capacity) == max_num_arcs);

	/* path information
	 * prev: is the id of the arc that lead to the node. */
	struct arc *prev = tal_arr(this_ctx, struct arc, max_num_nodes);
	if (!prev)
		goto finish;

	while (amount > 0) {
		/* find a path from source to target */
		if (!BFS_path(this_ctx, graph, source, destination, capacity, 1,
			      prev))
			goto finish;

		/* traverse the path and see how much flow we can send */
		s64 delta = get_augmenting_flow(graph, source, destination,
						capacity, prev);

		/* commit that flow to the path */
		delta = MIN(amount, delta);
		assert(delta > 0 && delta <= amount);

		augment_flow(graph, source, destination, prev, NULL, capacity,
			     delta, NULL);
		amount -= delta;
	}
finish:
	tal_free(this_ctx);
	return amount == 0;
}

s64 node_balance(const struct graph *graph,
		 const struct node node,
		 const s64 *capacity)
{
	s64 balance = 0;

	if (graph->fwd_start) {
		const size_t num_fwd = graph->max_num_arcs / 2;
		for (u32 k = 0; k < num_fwd; k++) {
			const u32 fwd = k << 1;
			const s64 flow = capacity[fwd | 1];
			if (flow == 0)
				continue;
			if (graph->arc_tail[fwd].idx == node.idx)
				balance -= flow;
			if (graph->arc_tail[fwd | 1].idx == node.idx)
				balance += flow;
		}
		return balance;
	}

	for (struct arc arc = node_adjacency_begin(graph, node);
	     !node_adjacency_end(arc); arc = node_adjacency_next(graph, arc)) {
		struct arc dual = arc_dual(graph, arc);

		if (arc_is_dual(graph, arc))
			balance += capacity[arc.idx];
		else
			balance -= capacity[dual.idx];
	}
	return balance;
}

/* Helper.
 * Compute the reduced cost of an arc. */
static s64 reduced_cost(const struct graph *graph, const struct arc arc,
			const s64 *cost, const s64 *potential)
{
	struct node src = arc_tail(graph, arc);
	struct node dst = arc_head(graph, arc);
	return cost[arc.idx] - potential[src.idx] + potential[dst.idx];
}

/* Finds an optimal path from the source to the nearest sink node, by definition
 * a node i is a sink if node_balance[i]<0. It uses a reduced cost:
 *	reduced_cost[i,j] = cost[i,j] - potential[i] + potential[j]
 *
 * */
static struct node dijkstra_nearest_sink(const tal_t *ctx UNUSED,
					 const struct graph *graph,
					 const struct node source,
					 const s64 *node_balance,
					 const s64 *capacity,
					 const s64 cap_threshold,
					 const s64 *cost,
					 const s64 *potential,
					 struct priorityqueue *q,
					 struct arc *prev,
					 u32 *settled,
					 size_t *num_settled,
					 const struct active_duals *duals,
					 bool *neg_reduced_cost)
{
	struct node target = {.idx = INVALID_INDEX};

	/* check preconditions */
	assert(graph);
	assert(node_balance);
	assert(capacity);
	assert(cost);
	assert(potential);
	assert(q);
	assert(prev);
	assert(settled);
	assert(num_settled);

	const size_t max_num_arcs = graph_max_num_arcs(graph);
	const size_t max_num_nodes = graph_max_num_nodes(graph);

	assert(source.idx < max_num_nodes);
	assert(tal_count(node_balance) == max_num_nodes);
	assert(tal_count(capacity) == max_num_arcs);
	assert(tal_count(cost) == max_num_arcs);
	assert(tal_count(potential) == max_num_nodes);
	assert(tal_count(prev) == max_num_nodes);

	*num_settled = 0;
	if (neg_reduced_cost)
		*neg_reduced_cost = false;

#ifdef ASKRENE_UNITTEST
	const tal_t *this_ctx = tal(ctx, tal_t);
	for (size_t i = 0; i < max_num_arcs; i++) {
		if (capacity[i] < cap_threshold)
			continue;

		struct arc arc = {.idx = i};
		struct node tail = arc_tail(graph, arc);
		struct node head = arc_head(graph, arc);
		s64 red_cost =
		    cost[i] - potential[tail.idx] + potential[head.idx];

		if (red_cost < 0) {
			if (neg_reduced_cost)
				*neg_reduced_cost = true;
			goto finish;
		}
	}
	bitmap *visited =
	    tal_arrz(this_ctx, bitmap, BITMAP_NWORDS(max_num_nodes));
#endif

	const s64 *const dijkstra_distance = priorityqueue_value(q);

	priorityqueue_init(q);
	priorityqueue_update(q, source.idx, 0);

	while (!priorityqueue_empty(q)) {
		const u32 idx = priorityqueue_top(q);
		const struct node cur = {.idx = idx};
		priorityqueue_pop(q);

#ifdef ASKRENE_UNITTEST
		assert(!bitmap_test_bit(visited, cur.idx));
		bitmap_set_bit(visited, cur.idx);
#endif

		if (node_balance[cur.idx] < 0) {
			target = cur;
			break;
		}

		settled[(*num_settled)++] = cur.idx;
		const s64 d_cur = dijkstra_distance[cur.idx];
		const s64 pot_cur = potential[cur.idx];

		if (graph->fwd_start) {
			const u32 start = graph->fwd_start[cur.idx];
			const u32 end = graph->fwd_start[cur.idx + 1];
			const struct node *arc_tail = graph->arc_tail;

			for (u32 k = start; k < end; k++) {
				const u32 arc_idx = k << 1;
				if (capacity[arc_idx] < cap_threshold)
					continue;
				if (!relax_arc(q, dijkstra_distance, cost,
					       potential, prev, arc_idx,
					       arc_tail[arc_idx + 1].idx,
					       d_cur, pot_cur)) {
					if (neg_reduced_cost)
						*neg_reduced_cost = true;
					goto finish;
				}
			}
			for (u32 k = duals->first[cur.idx]; k != INVALID_INDEX;
			     k = duals->next[k]) {
				const u32 arc_idx = (k << 1) | 1;
				if (capacity[arc_idx] < cap_threshold)
					continue;
				if (!relax_arc(q, dijkstra_distance, cost,
					       potential, prev, arc_idx,
					       arc_tail[arc_idx ^ 1].idx,
					       d_cur, pot_cur)) {
					if (neg_reduced_cost)
						*neg_reduced_cost = true;
					goto finish;
				}
			}
		} else {
			for (struct arc arc = node_adjacency_begin(graph, cur);
			     !node_adjacency_end(arc);
			     arc = node_adjacency_next(graph, arc)) {
				if (capacity[arc.idx] < cap_threshold)
					continue;
				if (!relax_arc(q, dijkstra_distance, cost,
					       potential, prev, arc.idx,
					       arc_head(graph, arc).idx, d_cur,
					       pot_cur)) {
					if (neg_reduced_cost)
						*neg_reduced_cost = true;
					goto finish;
				}
			}
		}
	}

finish:
#ifdef ASKRENE_UNITTEST
	tal_free(this_ctx);
#endif
	return target;
}

/* Problem: find a potential and capacity redistribution such that:
 *	excess[all nodes] = 0
 *	capacity[all arcs] >= 0
 *	cost/potential [i,j] < 0 implies capacity[i,j] = 0
 *
 *	Q. Is this a feasible solution?
 *
 *	A. If we use flow conserving function sendflow, then
 *	if for all nodes excess[i] = 0 and capacity[i,j] >= 0 for all arcs
 *	then we have reached a feasible flow.
 *
 *	Q. Is this flow optimal?
 *
 *	A. According to Theorem 9.4 (Ahuja page 309) we have reached an optimal
 *	solution if we are able to find a potential and flow that satisfy the
 *	slackness optimality conditions:
 *
 *		if cost_reduced[i,j] > 0 then x[i,j] = 0
 *		if 0 < x[i,j] < u[i,j] then cost_reduced[i,j] = 0
 *		if cost_reduced[i,j] < 0 then x[i,j] = u[i,j]
 *
 *	In our representation the slackness optimality conditions are equivalent
 *	to the following condition in the residual network:
 *
 *		cost_reduced[i,j] < 0 then capacity[i,j] = 0
 *
 *	Therefore yes, the solution is optimal.
 *
 *	Q. Why is this useful?
 *
 *	A. It can be used to compute a MCF from scratch or build an optimal
 *	solution starting from a non-optimal one, eg. if we first test the
 *	solution feasibility we already have a solution canditate, we use that
 *	flow as input to this function, in another example we might have an
 *	algorithm that changes the cost function at every iteration and we need
 *	to find the MCF every time.
 * */
bool mcf_refinement(const tal_t *ctx,
		    const struct graph *graph,
		    s64 *excess,
		    s64 *capacity,
		    const s64 *cost,
		    s64 *potential,
		    bool *broken)
{
	bool solved = false;
	const tal_t *this_ctx = tal(ctx, tal_t);

	if (broken)
		*broken = false;

	assert(graph);
	assert(excess);
	assert(capacity);
	assert(cost);
	assert(potential);

	const size_t max_num_arcs = graph_max_num_arcs(graph);
	const size_t max_num_nodes = graph_max_num_nodes(graph);

	assert(tal_count(excess) == max_num_nodes);
	assert(tal_count(capacity) == max_num_arcs);
	assert(tal_count(cost) == max_num_arcs);
	assert(tal_count(potential) == max_num_nodes);

	s64 total_excess = 0;
	for (u32 i = 0; i < max_num_nodes; i++)
		total_excess += excess[i];

	if (total_excess) {
		/* there is no way to satisfy the constraints if supply does not
		 * match demand */
		if (broken)
			*broken = true;
		goto finish;
	}

	struct active_duals duals_storage, *duals = NULL;
	if (graph->fwd_start) {
		const size_t num_fwd = max_num_arcs / 2;
		duals = &duals_storage;
		duals->first = tal_arr(this_ctx, u32, max_num_nodes);
		duals->next = tal_arr(this_ctx, u32, num_fwd);
		duals->linked =
		    tal_arrz(this_ctx, bitmap, BITMAP_NWORDS(num_fwd));
		memset(duals->first, 0xff, max_num_nodes * sizeof(u32));
	}

	/* Enforce the complementary slackness condition, rolls back
	 * constraints.  */
	for (u32 arc_id = 0; arc_id < max_num_arcs; arc_id++) {
		const s64 r = capacity[arc_id];
		if (r <= 0)
			continue;
		struct arc arc = {.idx = arc_id};
		if (!arc_enabled(graph, arc))
			continue;
		if (reduced_cost(graph, arc, cost, potential) < 0) {
			/* This arc's reduced cost is negative and non
			 * saturated. */
			sendflow(graph, arc, r, capacity, excess, duals);
		} else if (duals && (arc_id & 1)) {
			activate_dual(duals, graph, arc_obj(arc_id ^ 1));
		}
	}

	struct arc *prev = tal_arr(this_ctx, struct arc, max_num_nodes);
	u32 *settled = tal_arr(this_ctx, u32, max_num_nodes);
	struct priorityqueue *q = priorityqueue_new(this_ctx, max_num_nodes);
	if (!prev || !settled || !q) {
		if (broken)
			*broken = true;
		goto finish;
	}

	const s64 *const dijkstra_distance = priorityqueue_value(q);

	/* Now build back constraints again keeping the complementary slackness
	 * condition. */
	for (u32 node_id = 0; node_id < max_num_nodes; node_id++) {
		struct node src = {.idx = node_id};

		/* is this node a source */
		while (excess[src.idx] > 0) {
			size_t num_settled;
			bool neg_reduced_cost = false;

			/* where is the nearest sink */
			struct node dst = dijkstra_nearest_sink(
			    this_ctx, graph, src, excess, capacity, 1, cost,
			    potential, q, prev, settled, &num_settled, duals,
			    &neg_reduced_cost);

			if (dst.idx >= max_num_nodes) {
				/* we failed to find a reacheable sink */
				if (neg_reduced_cost && broken)
					*broken = true;
				goto finish;
			}

			/* traverse the path and see how much flow we can send
			 */
			s64 delta = get_augmenting_flow(graph, src, dst,
							capacity, prev);

			delta = MIN(excess[src.idx], delta);
			delta = MIN(-excess[dst.idx], delta);
			assert(delta > 0);

			/* commit that flow to the path */
			augment_flow(graph, src, dst, prev, excess, capacity,
				     delta, duals);

			/* Shift potentials by +distance[dst] so only settled
			 * nodes change; differences potential[j]-potential[i]
			 * match potential[n] -= MIN(d[dst], d[n]). */
			const s64 dst_dist = dijkstra_distance[dst.idx];
			for (size_t i = 0; i < num_settled; i++) {
				u32 n = settled[i];
				potential[n] += dst_dist - dijkstra_distance[n];
			}
		}
	}

#ifdef ASKRENE_UNITTEST
	/* verify that we have satisfied all constraints */
	for (u32 i = 0; i < max_num_nodes; i++) {
		assert(excess[i] == 0);
	}
	for (u32 i = 0; i < max_num_arcs; i++) {
		struct arc arc = {.idx = i};
		if(!arc_enabled(graph, arc))
			continue;
		const s64 cap = capacity[arc.idx];
		const s64 rc = reduced_cost(graph, arc, cost, potential);

		assert(cap >= 0);
		/* asserts logic implication: (rc<0 -> cap==0)*/
		assert(!(rc < 0) || cap == 0);
	}
#endif
	solved = true;

finish:
	tal_free(this_ctx);
	return solved;
}

bool simple_mcf(const tal_t *ctx, const struct graph *graph,
		const struct node source, const struct node destination,
		s64 *capacity, s64 amount, const s64 *cost)
{
	const tal_t *this_ctx = tal(ctx, tal_t);

	assert(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	const size_t max_num_nodes = graph_max_num_nodes(graph);

	/* check preconditions */
	assert(amount > 0);
	assert(source.idx < max_num_nodes);
	assert(destination.idx < max_num_nodes);
	assert(capacity);
	assert(cost);
	assert(tal_count(capacity) == max_num_arcs);
	assert(tal_count(cost) == max_num_arcs);

	s64 *potential = tal_arrz(this_ctx, s64, max_num_nodes);
	s64 *excess = tal_arrz(this_ctx, s64, max_num_nodes);

	excess[source.idx] = amount;
	excess[destination.idx] = -amount;

	if (!mcf_refinement(this_ctx, graph, excess, capacity, cost, potential,
			    NULL))
		goto fail;

	tal_free(this_ctx);
	return true;

fail:
	tal_free(this_ctx);
	return false;
}

s64 flow_cost(const struct graph *graph, const s64 *capacity, const s64 *cost)
{
	assert(graph);
	const size_t max_num_arcs = graph_max_num_arcs(graph);
	s64 total_cost = 0;

	/* check preconditions */
	assert(capacity);
	assert(cost);
	assert(tal_count(capacity) == max_num_arcs);
	assert(tal_count(cost) == max_num_arcs);

	for (u32 i = 0; i < max_num_arcs; i++) {
		struct arc arc = {.idx = i};
		struct arc dual = arc_dual(graph, arc);

		if (arc_is_dual(graph, arc))
			continue;

		total_cost += capacity[dual.idx] * cost[arc.idx];
	}
	return total_cost;
}
