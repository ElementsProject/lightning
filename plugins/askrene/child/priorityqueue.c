#define NDEBUG 1
#include "config.h"
#include <assert.h>
#include <plugins/askrene/child/priorityqueue.h>
#include <stdint.h>
#include <string.h>

#define PQ_NOT_IN_HEAP UINT32_MAX

static const s64 INFINITE = INT64_MAX;

struct pq_entry {
	s64 value;
	u32 key;
};

/* Indexed binary min-heap for pairs (key, value) with 0 <= key < maxsize. */
struct priorityqueue {
	s64 *value;
	struct pq_entry *heap;
	u32 *pos;
	u32 *touched;
	size_t num_touched;
	size_t heapsize;
	size_t maxsize;
};

static void sift_up(struct priorityqueue *q, size_t root, size_t idx,
		    struct pq_entry e)
{
	while (idx > root) {
		size_t parent = (idx - 1) >> 2;
		if (q->heap[parent].value <= e.value)
			break;
		q->heap[idx] = q->heap[parent];
		q->pos[q->heap[idx].key] = idx;
		idx = parent;
	}
	q->heap[idx] = e;
	q->pos[e.key] = idx;
}

static void sift_down(struct priorityqueue *q, size_t root, struct pq_entry e)
{
	const size_t n = q->heapsize;
	size_t idx = root;

	for (;;) {
		size_t c = (idx << 2) + 1;
		if (c >= n)
			break;
		size_t best = c;
		s64 best_val = q->heap[c].value;
		size_t end = c + 4;
		if (end > n)
			end = n;
		for (size_t j = c + 1; j < end; j++) {
			if (q->heap[j].value < best_val) {
				best = j;
				best_val = q->heap[j].value;
			}
		}
		if (e.value <= best_val)
			break;
		q->heap[idx] = q->heap[best];
		q->pos[q->heap[idx].key] = idx;
		idx = best;
	}
	q->heap[idx] = e;
	q->pos[e.key] = idx;
}

struct priorityqueue *priorityqueue_new(const tal_t *ctx,
					size_t max_num_nodes)
{
	struct priorityqueue *q = tal(ctx, struct priorityqueue);
	if (!q)
		return NULL;

	q->value = tal_arr(q, s64, max_num_nodes);
	q->heap = tal_arr(q, struct pq_entry, max_num_nodes);
	q->pos = tal_arr(q, u32, max_num_nodes);
	q->touched = tal_arr(q, u32, max_num_nodes);
	if (!q->value || !q->heap || !q->pos || !q->touched)
		return tal_free(q);

	for (size_t i = 0; i < max_num_nodes; ++i)
		q->value[i] = INFINITE;
	memset(q->pos, 0xff, max_num_nodes * sizeof(u32));

	q->num_touched = 0;
	q->heapsize = 0;
	q->maxsize = max_num_nodes;
	return q;
}

void priorityqueue_init(struct priorityqueue *q)
{
	for (size_t i = 0; i < q->heapsize; i++)
		q->pos[q->heap[i].key] = PQ_NOT_IN_HEAP;
	for (size_t i = 0; i < q->num_touched; i++) {
		u32 k = q->touched[i];
		q->value[k] = INFINITE;
		q->pos[k] = PQ_NOT_IN_HEAP;
	}
	q->num_touched = 0;
	q->heapsize = 0;
}

size_t priorityqueue_size(const struct priorityqueue *q)
{
	return q->heapsize;
}

size_t priorityqueue_maxsize(const struct priorityqueue *q)
{
	return q->maxsize;
}

void priorityqueue_update(struct priorityqueue *q, u32 key, s64 value)
{
	assert(key < q->maxsize);

	if (q->value[key] == INFINITE && value != INFINITE)
		q->touched[q->num_touched++] = key;

	u32 p = q->pos[key];
	struct pq_entry e = {.value = value, .key = key};
	if (p == PQ_NOT_IN_HEAP) {
		size_t idx = q->heapsize++;
		assert(idx < q->maxsize);
		q->value[key] = value;
		sift_up(q, 0, idx, e);
		return;
	}

	s64 old = q->value[key];
	q->value[key] = value;
	if (value < old)
		sift_up(q, 0, p, e);
	else if (value > old)
		sift_down(q, p, e);
}

u32 priorityqueue_top(const struct priorityqueue *q)
{
	assert(!priorityqueue_empty(q));
	return q->heap[0].key;
}

bool priorityqueue_empty(const struct priorityqueue *q)
{
	return q->heapsize == 0;
}

void priorityqueue_pop(struct priorityqueue *q)
{
	if (q->heapsize == 0)
		return;

	const u32 top = q->heap[0].key;
	q->pos[top] = PQ_NOT_IN_HEAP;
	q->heapsize--;
	if (q->heapsize > 0)
		sift_down(q, 0, q->heap[q->heapsize]);
}

const s64 *priorityqueue_value(const struct priorityqueue *q)
{
	return q->value;
}
