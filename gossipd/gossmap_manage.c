#include "config.h"
#include <bitcoin/script.h>
#include <ccan/array_size/array_size.h>
#include <ccan/closefrom/closefrom.h>
#include <ccan/err/err.h>
#include <ccan/read_write_all/read_write_all.h>
#include <ccan/tal/str/str.h>
#include <common/clock_time.h>
#include <common/daemon_conn.h>
#include <common/gossip_store.h>
#include <common/gossip_store_wiregen.h>
#include <common/gossmap.h>
#include <common/memleak.h>
#include <common/status.h>
#include <common/timeout.h>
#include <common/utils.h>
#include <common/wire_error.h>
#include <errno.h>
#include <fcntl.h>
#include <gossipd/gossip_store.h>
#include <gossipd/gossipd.h>
#include <gossipd/gossipd_wiregen.h>
#include <gossipd/gossmap_manage.h>
#include <gossipd/seeker.h>
#include <gossipd/sigcheck.h>
#include <gossipd/txout_failures.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wire/peer_wire.h>

#define PENDING_LIMIT 10000
#define GOSSIP_STORE_COMPACT_FILENAME "gossip_store.compact"

struct pending_cannounce {
	const u8 *scriptpubkey;
	const u8 *channel_announcement;
	struct node_id node_id[2];
	const struct node_id *source_peer;
};

struct pending_cupdate {
	struct short_channel_id scid;
	secp256k1_ecdsa_signature signature;
	u8 message_flags;
	u8 channel_flags;
	u16 cltv_expiry_delta;
	struct amount_msat htlc_minimum_msat, htlc_maximum_msat;
	u32 fee_base_msat, fee_proportional_millionths;
	u32 timestamp;
	const u8 *update;
	const struct node_id *source_peer;
};

struct pending_nannounce {
	struct node_id node_id;
	secp256k1_ecdsa_signature signature;
	u32 timestamp;
	const u8 *nannounce;
	const struct node_id *source_peer;
};

struct cannounce_map {
	UINTMAP(struct pending_cannounce *) map;
	size_t count;

	/* Name, for flood reporting */
	const char *name;
	bool flood_reported;
};

struct compactd {
	struct io_conn *in_conn;
	u64 old_size;
	bool dev_compact;
	u8 ignored;
	int outfd;
	pid_t pid;
	u8 uuid[32];
};

struct gossmap_manage {
	struct daemon *daemon;

	/* For us to write to gossip_store */
	int fd;

	/* gossip map itself (access via gossmap_manage_get_gossmap, so it's fresh!) */
	struct gossmap *raw_gossmap;

	/* The gossip_store, which writes to the gossip_store file */
	struct gossip_store *gs;

	/* Announcements we're checking, indexed by scid */
	struct cannounce_map pending_ann_map;

	/* Updates we've deferred for above */
	struct pending_cupdate **pending_cupdates;

	/* Announcements which are too early to check. */
	struct cannounce_map early_ann_map;
	struct pending_cupdate **early_cupdates;

	/* Node announcements (waiting for a pending_cannounce maybe) */
	struct pending_nannounce **pending_nannounces;

	/* Lookups we've failed recently */
	struct txout_failures *txf;

	/* Blockheights of scids to remove */
	struct chan_dying *dying_channels;

	/* Occasional check for dead channels */
	struct oneshot *prune_timer;

	/* Are we populated yet? */
	bool gossip_store_populated;

	/* Non-NULL if a compactd is running. */
	struct compactd *compactd;

	/* Roughly how much of gossip_store is live: its length right after
	 * our last compaction, or at startup, its length minus deleted
	 * records. */
	u64 compacted_len;
};

/* Timer recursion */
static void start_prune_timer(struct gossmap_manage *gm);

static void enqueue_cupdate(struct pending_cupdate ***queue,
			    struct short_channel_id scid,
			    const secp256k1_ecdsa_signature *signature,
			    u8 message_flags,
			    u8 channel_flags,
			    u16 cltv_expiry_delta,
			    struct amount_msat htlc_minimum_msat,
			    struct amount_msat htlc_maximum_msat,
			    u32 fee_base_msat,
			    u32 fee_proportional_millionths,
			    u32 timestamp,
			    const u8 *update TAKES,
			    const struct node_id *source_peer)
{
	struct pending_cupdate *pcu;

	if (tal_count(*queue) > PENDING_LIMIT) {
		static bool warned = false;
		status_unusual_once(&warned,
				    CI_UNEXPECTED
				    "channel_updates being flooded by %s: dropping some",
				    source_peer
				    ? fmt_node_id(tmpctx, source_peer)
				    : "unknown");
		tal_free_if_taken(update);
		tal_free_if_taken(source_peer);
		return;
	}

	pcu = tal(*queue, struct pending_cupdate);

	pcu->scid = scid;
	pcu->signature = *signature;
	pcu->message_flags = message_flags;
	pcu->channel_flags = channel_flags;
	pcu->cltv_expiry_delta = cltv_expiry_delta;
	pcu->htlc_minimum_msat = htlc_minimum_msat;
	pcu->htlc_maximum_msat = htlc_maximum_msat;
	pcu->fee_base_msat = fee_base_msat;
	pcu->fee_proportional_millionths = fee_proportional_millionths;
	pcu->timestamp = timestamp;
	pcu->update = tal_dup_talarr(pcu, u8, update);
	pcu->source_peer = tal_dup_or_null(pcu, struct node_id, source_peer);

	tal_arr_expand(queue, pcu);
}

static void enqueue_nannounce(struct pending_nannounce ***queue,
			      const struct node_id *node_id,
			      const secp256k1_ecdsa_signature *signature,
			      u32 timestamp,
			      const u8 *nannounce TAKES,
			      const struct node_id *source_peer TAKES)
{
	struct pending_nannounce *pna;

	if (tal_count(*queue) > PENDING_LIMIT) {
		static bool warned = false;
		status_unusual_once(&warned,
				    CI_UNEXPECTED
				    "node_announcements being flooded by %s: dropping some",
				    source_peer
				    ? fmt_node_id(tmpctx, source_peer)
				    : "unknown");
		tal_free_if_taken(nannounce);
		tal_free_if_taken(source_peer);
		return;
	}

	pna = tal(*queue, struct pending_nannounce);

	pna->node_id = *node_id;
	pna->signature = *signature;
	pna->timestamp = timestamp;
	pna->nannounce = tal_dup_talarr(pna, u8, nannounce);
	pna->source_peer = tal_dup_or_null(pna, struct node_id, source_peer);

	tal_arr_expand(queue, pna);
}

/* Helpers to keep counters in sync with maps! */
static void map_init(struct cannounce_map *map, const char *name)
{
	uintmap_init(&map->map);
	map->count = 0;
	map->name = name;
	map->flood_reported = false;
}

static bool map_add(struct cannounce_map *map,
		    struct short_channel_id scid,
		    struct pending_cannounce *pca)
{
	/* More than 10000 pending things?  Stop! */
	if (map->count > PENDING_LIMIT) {
		status_unusual_once(&map->flood_reported,
				    CI_UNEXPECTED
				    "%s being flooded by %s: dropping some",
				    map->name,
				    pca->source_peer
				    ? fmt_node_id(tmpctx, pca->source_peer)
				    : "unknown");
		return false;
	}

	if (uintmap_add(&map->map, scid.u64, pca)) {
		map->count++;
		return true;
	}
	return false;
}

static struct pending_cannounce *map_del(struct cannounce_map *map,
					 struct short_channel_id scid)
{
	struct pending_cannounce *pca = uintmap_del(&map->map, scid.u64);
	if (pca) {
		assert(map->count);
		map->count--;
		if (map->flood_reported && uintmap_empty(&map->map)) {
			status_unusual("%s flood has subsided", map->name);
			map->flood_reported = false;
		}
	}
	return pca;
}

static bool map_empty(const struct cannounce_map *map)
{
	if (uintmap_empty(&map->map)) {
		assert(map->count == 0);
		return true;
	}
	assert(map->count != 0);
	return false;
}

static struct pending_cannounce *map_get(struct cannounce_map *map,
					 struct short_channel_id scid)
{
	return uintmap_get(&map->map, scid.u64);
}

/* Does any channel_announcement preceed this offset in the gossip_store? */
static bool any_cannounce_preceeds_offset(struct gossmap *gossmap,
					  const struct gossmap_node *node,
					  const struct gossmap_chan *exclude_chan,
					  u64 offset)
{
	for (size_t i = 0; i < node->num_chans; i++) {
		struct gossmap_chan *chan = gossmap_nth_chan(gossmap, node, i, NULL);

		if (chan == exclude_chan)
			continue;
		if (chan->cann_off > offset)
			continue;
		/* Dying channels don't help! */
		if (gossmap_chan_is_dying(gossmap, chan))
			continue;
		return true;
	}
	return false;
}

/* Are all channels associated with this node dying?  (Perhaps ignoring one)*/
static bool all_node_channels_dying(struct gossmap *gossmap,
				    const struct gossmap_node *n,
				    const struct gossmap_chan *ignore)
{
	for (size_t i = 0; i < n->num_chans; i++) {
		const struct gossmap_chan *c = gossmap_nth_chan(gossmap, n, i, NULL);
		if (c != ignore && !gossmap_chan_is_dying(gossmap, c))
			return false;
	}
	return true;
}

/* Store updates for removing a channel, without txout or pending maps.
 * Used at startup, before those maps exist.
 */
static void remove_channel_records(struct gossmap_manage *gm,
				   struct gossmap *gossmap,
				   struct gossmap_chan *chan,
				   struct short_channel_id scid)
{
	/* Put in tombstone marker. */
	gossip_store_add(gm->gs,
			 towire_gossip_store_delete_chan(tmpctx, scid),
			 0);

	/* Delete from store */
	gossip_store_del(gm->gs, chan->cann_off, WIRE_CHANNEL_ANNOUNCEMENT);
	for (int dir = 0; dir < 2; dir++) {
		if (gossmap_chan_set(chan, dir))
			gossip_store_del(gm->gs, chan->cupdate_off[dir], WIRE_CHANNEL_UPDATE);
	}

	/* Check for node_announcements which should no longer be there */
	for (int dir = 0; dir < 2; dir++) {
		struct gossmap_node *node;
		u64 offset;

		node = gossmap_nth_node(gossmap, chan, dir);

		/* Don't get confused if a node has a channel with self! */
		if (dir == 1 && node == gossmap_nth_node(gossmap, chan, 0))
			continue;

		/* If there was a node announcement, we might need to fix things up. */
		if (!gossmap_node_announced(node))
			continue;

		/* Last channel?  Delete node announce */
		if (node->num_chans == 1) {
			gossip_store_del(gm->gs, node->nann_off, WIRE_NODE_ANNOUNCEMENT);
			continue;
		}

		/* Maybe this was the last channel_announcement which preceeded node_announcement? */
		if (chan->cann_off < node->nann_off
		    && !any_cannounce_preceeds_offset(gossmap, node, chan, node->nann_off)) {
			const u8 *nannounce;
			u32 timestamp;

			/* To maintain order, delete and re-add node_announcement */
			nannounce = gossmap_node_get_announce(tmpctx, gossmap, node);
			timestamp = gossip_store_get_timestamp(gm->gs, node->nann_off);

			gossip_store_del(gm->gs, node->nann_off, WIRE_NODE_ANNOUNCEMENT);
			offset = gossip_store_add(gm->gs, nannounce, timestamp);
		} else {
			/* Are all remaining channels dying but we weren't?
			 * Can happen if we removed this channel immediately
			 * for our own channels, without marking them
			 * dying. */
			if (gossmap_chan_is_dying(gossmap, chan))
				continue;
			offset = node->nann_off;
		}

		/* Be sure to set DYING flag when we move (ignore current
		 * channel, we haven't reloaded gossmap yet!) */
		if (all_node_channels_dying(gossmap, node, chan))
			gossip_store_set_flag(gm->gs, offset,
					      GOSSIP_STORE_DYING_BIT,
					      WIRE_NODE_ANNOUNCEMENT);
	}
}

/* To actually remove a channel:
 * - Suppress future lookups in case we receive another channel_update.
 * - Put deleted tombstone in gossip_store.
 * - Mark records deleted in gossip_store.
 * - See if node_announcement(s) need to be removed, marked dying, or moved.
 */
static void remove_channel(struct gossmap_manage *gm,
			   struct gossmap *gossmap,
			   struct gossmap_chan *chan,
			   struct short_channel_id scid)
{
	/* Suppress any now-obsolete updates/announcements */
	txout_failures_add(gm->txf, scid);

	/* Cover race where we were looking up this UTXO as it was spent. */
	tal_free(map_del(&gm->pending_ann_map, scid));
	tal_free(map_del(&gm->early_ann_map, scid));

	remove_channel_records(gm, gossmap, chan, scid);
}

/* If we don't know, we assume it's good */
static u32 get_timestamp(struct gossmap *gossmap,
			 const struct gossmap_chan *chan,
			 int dir)
{
	u32 timestamp;

	if (!gossmap_chan_set(chan, dir))
		return UINT32_MAX;

	gossmap_chan_get_update_details(gossmap, chan, dir,
					&timestamp,
					NULL, NULL, NULL, NULL, NULL, NULL, NULL);
	return timestamp;
}

static bool channel_already_dying(const struct chan_dying dying_channels[],
				  struct short_channel_id scid)
{
	for (size_t i = 0; i < tal_count(dying_channels); i++) {
		if (short_channel_id_eq(dying_channels[i].scid, scid))
			return true;
	}
	return false;
}

/* Every half a week we look for dead channels (faster in dev) */
static void prune_network(struct gossmap_manage *gm)
{
	u64 now = clock_time().ts.tv_sec;
	/* Anything below this highwater mark ought to be pruned */
	const s64 highwater = now - GOSSIP_PRUNE_INTERVAL(gm->daemon->dev_fast_gossip_prune);
	const struct gossmap_node *me;
	struct gossmap *gossmap;

	/* We reload this every time we delete a channel: that way we can tell if it's
	 * time to remove a node! */
	gossmap = gossmap_manage_get_gossmap(gm);
	me = gossmap_find_node(gossmap, &gm->daemon->id);

	/* Now iterate through all channels and see if it is still alive */
	for (size_t i = 0; i < gossmap_max_chan_idx(gossmap); i++) {
		struct gossmap_chan *chan = gossmap_chan_byidx(gossmap, i);
		u32 timestamp[2];
		struct short_channel_id scid;

		if (!chan)
			continue;

		/* BOLT #7:
		 * - if the `timestamp` of the latest `channel_update` in
		 *   either direction is older than two weeks (1209600 seconds):
		 *    - MAY prune the channel.
		 */
		/* This is a fancy way of saying "both ends must refresh!" */
		timestamp[0] = get_timestamp(gossmap, chan, 0);
		timestamp[1] = get_timestamp(gossmap, chan, 1);

		if (timestamp[0] >= highwater && timestamp[1] >= highwater)
			continue;

		scid = gossmap_chan_scid(gossmap, chan);

		/* If it's dying anyway, don't bother pruning. */
		if (channel_already_dying(gm->dying_channels, scid))
			continue;

		/* Is it one of mine? */
		if (gossmap_nth_node(gossmap, chan, 0) == me
		    || gossmap_nth_node(gossmap, chan, 1) == me) {
			int local = (gossmap_nth_node(gossmap, chan, 1) == me);
			status_unusual("Pruning local channel %s from gossip_store: local channel_update time %u, remote %u",
				       fmt_short_channel_id(tmpctx, scid),
				       timestamp[local], timestamp[!local]);
		}

		status_debug("Pruning channel %s from network view (ages %u and %u)",
			     fmt_short_channel_id(tmpctx, scid),
			     timestamp[0], timestamp[1]);

		remove_channel(gm, gossmap, chan, scid);

		gossmap = gossmap_manage_get_gossmap(gm);
		me = gossmap_find_node(gossmap, &gm->daemon->id);
	}

	/* Note: some nodes may have been left with no channels!  Gossmap will
	 * remove them on next refresh. */
	start_prune_timer(gm);
}

static void start_prune_timer(struct gossmap_manage *gm)
{
	/* Schedule next run now */
	gm->prune_timer = new_reltimer(&gm->daemon->timers, gm,
				       time_from_sec(GOSSIP_PRUNE_INTERVAL(gm->daemon->dev_fast_gossip_prune)/4),
				       prune_network, gm);
}

static void reprocess_queued_msgs(struct gossmap_manage *gm);

static void gossmap_logcb(struct gossmap_manage *gm,
			  enum log_level level,
			  const char *fmt,
			  ...)
{
	va_list ap;

	va_start(ap, fmt);
	status_vfmt(level, NULL, fmt, ap);
	va_end(ap);
}

/* A leading zero byte means features are not minimally encoded. */
static bool features_nonminimal(const u8 *features)
{
	return tal_bytelen(features) > 0 && features[0] == 0;
}

static void gossmap_add_dying_chan(struct short_channel_id scid,
				   u32 blockheight,
				   u64 offset,
				   struct gossmap_manage *gm)
{
	struct chan_dying cd;

	cd.scid = scid;
	cd.deadline = blockheight;
	cd.gossmap_offset = offset;
	tal_arr_expand(&gm->dying_channels, cd);
}

/* Drop stored announcements whose features are not minimally encoded. */
static size_t remove_nonminimal_announcements(struct gossmap_manage *gm)
{
	struct gossmap *gossmap = gm->raw_gossmap;
	size_t num_removed = 0;

	/* Channels first: removing one can move or delete node announcements. */
	for (size_t i = 0; i < gossmap_max_chan_idx(gossmap); i++) {
		struct gossmap_chan *chan = gossmap_chan_byidx(gossmap, i);
		struct short_channel_id scid;
		u8 *features;

		if (!chan || gossmap_chan_is_localmod(gossmap, chan))
			continue;

		features = gossmap_chan_get_features(tmpctx, gossmap, chan);
		if (!features_nonminimal(features))
			continue;

		scid = gossmap_chan_scid(gossmap, chan);
		/* Do not record a txout failure: a later valid announce is ok. */
		remove_channel_records(gm, gossmap, chan, scid);

		for (size_t j = 0; j < tal_count(gm->dying_channels); ) {
			if (!short_channel_id_eq(gm->dying_channels[j].scid,
						 scid)) {
				j++;
				continue;
			}
			gossip_store_del(gm->gs,
					 gm->dying_channels[j].gossmap_offset,
					 WIRE_GOSSIP_STORE_CHAN_DYING);
			tal_arr_remove(&gm->dying_channels, j);
		}

		/* Node announcements may have moved. */
		gossmap = gossmap_manage_get_gossmap(gm);
		num_removed++;
	}

	for (struct gossmap_node *node = gossmap_first_node(gossmap);
	     node;
	     node = gossmap_next_node(gossmap, node)) {
		u8 *features;

		if (!gossmap_node_announced(node))
			continue;

		features = gossmap_node_get_features(tmpctx, gossmap, node);
		if (!features_nonminimal(features))
			continue;

		gossip_store_del(gm->gs, node->nann_off,
				 WIRE_NODE_ANNOUNCEMENT);
		num_removed++;
	}

	if (num_removed)
		status_unusual("gossip_store: removed %zu announcements"
			       " with nonminimal features", num_removed);
	return num_removed;
}

static bool load_gossmap(struct gossmap_manage *gm)
{
	tal_free(gm->dying_channels);
	gm->dying_channels = tal_arr(gm, struct chan_dying, 0);

	/* This actually loads it into memory, with strict checks. */
	gm->raw_gossmap = gossmap_load_initial(gm, GOSSIP_STORE_FILENAME,
					       gossip_store_len_written(gm->gs),
					       gossmap_logcb,
					       gossmap_add_dying_chan,
					       gm);
	return gm->raw_gossmap != NULL;
}

static bool setup_gossmap(struct gossmap_manage *gm,
			  struct daemon *daemon)
{
	u64 num_live, num_dead;

	/* This does creates or converts if necessary. */
	gm->gs = gossip_store_new(gm,
				  daemon,
				  &gm->gossip_store_populated);
	if (!gm->gs)
		return false;

	if (!load_gossmap(gm)) {
		gm->gs = tal_free(gm->gs);
		return false;
	}

	/* gossmap doesn't notice records deleted in place, so reload if we
	 * removed any. */
	if (remove_nonminimal_announcements(gm)) {
		gm->raw_gossmap = tal_free(gm->raw_gossmap);
		if (!load_gossmap(gm)) {
			gm->gs = tal_free(gm->gs);
			return false;
		}
	}

	gossmap_stats(gm->raw_gossmap, &num_live, &num_dead);
	status_debug("gossip_store: %"PRIu64" live records, %"PRIu64" deleted",
		     num_live, num_dead);
	return true;
}

void gossmap_manage_memleak(struct htable *memtable,
			    const struct gossmap_manage *gm)
{
	memleak_scan_uintmap(memtable, &gm->pending_ann_map.map);
	memleak_scan_uintmap(memtable, &gm->early_ann_map.map);
}

struct gossmap_manage *gossmap_manage_new(const tal_t *ctx,
					  struct daemon *daemon)
{
	struct gossmap_manage *gm = tal(ctx, struct gossmap_manage);
	u64 deleted;

	gm->dying_channels = NULL;
	if (!setup_gossmap(gm, daemon)) {
		gossip_store_corrupt();
		if (!setup_gossmap(gm, daemon))
			status_failed(STATUS_FAIL_INTERNAL_ERROR,
				      "Could not re-initialize %s", GOSSIP_STORE_FILENAME);
	}
	assert(gm->gs);
	assert(gm->raw_gossmap);
	gm->daemon = daemon;
	gm->compactd = NULL;
	deleted = gossmap_deleted_bytes_read(gm->raw_gossmap);
	if (deleted < gossip_store_len_written(gm->gs))
		gm->compacted_len = gossip_store_len_written(gm->gs) - deleted;
	else
		gm->compacted_len = 0;

	map_init(&gm->pending_ann_map, "pending announcements");
	gm->pending_cupdates = tal_arr(gm, struct pending_cupdate *, 0);
	map_init(&gm->early_ann_map, "too-early announcements");
	gm->early_cupdates = tal_arr(gm, struct pending_cupdate *, 0);
	gm->pending_nannounces = tal_arr(gm, struct pending_nannounce *, 0);
	gm->txf = txout_failures_new(gm, daemon);

	start_prune_timer(gm);
	return gm;
}

/* Catch CI giving out-of-order gossip: definitely happens IRL though */
static void bad_gossip(const struct node_id *source_peer, const char *str)
{
	status_peer_trace(source_peer, "Bad gossip order: %s", str);
}

/* Send peer a warning message, if non-NULL. */
static void peer_warning(struct gossmap_manage *gm,
			 const struct node_id *source_peer,
			 const char *fmt, ...)
{
	va_list ap;
	char *formatted;

	va_start(ap, fmt);
	formatted = tal_vfmt(tmpctx, fmt, ap);
	va_end(ap);

	bad_gossip(source_peer, formatted);
	if (!source_peer)
		return;

	queue_peer_msg(gm->daemon, source_peer,
		       take(towire_warningfmt(NULL, NULL, "%s", formatted)));
}

/* Subtle: if a new channel appears, it means those node announcements are no longer "dying" */
static void node_announcements_not_dying(struct gossmap_manage *gm,
					 const struct gossmap *gossmap,
					 const struct pending_cannounce *pca)
{
	for (size_t i = 0; i < ARRAY_SIZE(pca->node_id); i++) {
		struct gossmap_node *n = gossmap_find_node(gossmap, &pca->node_id[i]);
		if (!n || !gossmap_node_announced(n))
			continue;
		if (gossip_store_get_flags(gm->gs, n->nann_off, WIRE_NODE_ANNOUNCEMENT)
		    & GOSSIP_STORE_DYING_BIT) {
			gossip_store_clear_flag(gm->gs, n->nann_off,
						GOSSIP_STORE_DYING_BIT,
						WIRE_NODE_ANNOUNCEMENT);
		}
	}
}

const char *gossmap_manage_channel_announcement(const tal_t *ctx,
						struct gossmap_manage *gm,
						const u8 *announce TAKES,
						const struct node_id *source_peer TAKES,
						const struct amount_sat *known_amount)
{
	secp256k1_ecdsa_signature node_signature_1, node_signature_2;
	secp256k1_ecdsa_signature bitcoin_signature_1, bitcoin_signature_2;
	u8 *features;
	struct bitcoin_blkid chain_hash;
	struct short_channel_id scid;
	struct node_id node_id_1;
	struct node_id node_id_2;
	struct pubkey bitcoin_key_1;
	struct pubkey bitcoin_key_2;
	struct pending_cannounce *pca;
	const char *warn;
	u32 blockheight = gm->daemon->current_blockheight;
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);

	/* Make sure we own msg, even if we don't save it. */
	if (taken(announce))
		tal_steal(tmpctx, announce);

	/* Ignore messages larger than any valid one. */
	if (is_oversized_gossip_msg(announce)) {
		status_debug("Ignoring oversized channel_announcement (%zu bytes)",
			     tal_bytelen(announce));
		tal_free_if_taken(source_peer);
		return NULL;
	}

	if (!fromwire_channel_announcement(tmpctx, announce, &node_signature_1, &node_signature_2,
					   &bitcoin_signature_1, &bitcoin_signature_2, &features, &chain_hash,
					   &scid, &node_id_1, &node_id_2, &bitcoin_key_1, &bitcoin_key_2)) {
		return tal_fmt(ctx, "Malformed channel_announcement %s",
			       tal_hex(tmpctx, announce));
	}

	if (features_nonminimal(features))
		return NULL;

	/* BOLT-gossip-node-check #7:
	 * The receiving node:
	 *...
	 *   - if `node_id_1` is not lexicographically less than `node_id_2`:
	 *     - SHOULD send a `warning`.
	 *     - MAY close the connection.
	 *     - MUST ignore the message.
	 */
	if (!(node_id_cmp(&node_id_1, &node_id_2) < 0)) {
		return tal_fmt(ctx, "node_id_1 must be the lesser node id! 1=%s, 2=%s",
			       fmt_node_id(tmpctx, &node_id_1),
			       fmt_node_id(tmpctx, &node_id_2));
	}

	/* BOLT #7:
	 *   - if the specified `chain_hash` is unknown to the receiver:
	 *     - MUST ignore the message.
	 */
	if (!bitcoin_blkid_eq(&chain_hash, &chainparams->genesis_blockhash))
		return NULL;

	/* Immediately discard claims of ancient channels */
	if (short_channel_id_blocknum(scid) < chainparams->when_lightning_became_cool)
		return tal_fmt(ctx, "Unknown UTXO %s", fmt_short_channel_id(tmpctx, scid));

	/* If a prior txout lookup failed there is little point it trying
	 * again. Just drop the announcement and walk away whistling.
	 *
	 * Happens quite a lot in CI on just-closed channels.
	 */
	if (in_txout_failures(gm->txf, scid)) {
		return NULL;
	}

	/* Already known? */
	if (gossmap_find_chan(gossmap, &scid)
	    || map_get(&gm->pending_ann_map, scid)
	    || map_get(&gm->early_ann_map, scid))
		return NULL;

	/* dont expect to be more than 12 blocks behind! */
	if (!known_amount
	    && blockheight != 0
	    && short_channel_id_blocknum(scid) > blockheight + 12) {
		return tal_fmt(ctx,
			       "Bad gossip order: ignoring channel_announcement %s at blockheight %u",
			       fmt_short_channel_id(tmpctx, scid),
			       blockheight);
	}

	warn = sigcheck_channel_announcement(ctx, &node_id_1, &node_id_2,
					     &bitcoin_key_1, &bitcoin_key_2,
					     &node_signature_1, &node_signature_2,
					     &bitcoin_signature_1, &bitcoin_signature_2,
					     announce);
	if (warn)
		return warn;

	pca = tal(gm, struct pending_cannounce);
	pca->scriptpubkey = scriptpubkey_p2wsh(pca,
					       bitcoin_redeem_2of2(tmpctx,
								   &bitcoin_key_1,
								   &bitcoin_key_2));
	pca->channel_announcement = tal_dup_talarr(pca, u8, announce);
	pca->source_peer = tal_dup_or_null(pca, struct node_id, source_peer);
	pca->node_id[0] = node_id_1;
	pca->node_id[1] = node_id_2;

	/* Are we supposed to add immediately without checking with lightningd?
	 * Unless we already got it from a peer and we're processing now!
	 */
	if (known_amount) {
		/* Set with timestamp 0 (we will update once we have a channel_update) */
		gossip_store_add(gm->gs, announce, 0);
		gossip_store_add(gm->gs,
				 towire_gossip_store_channel_amount(tmpctx, *known_amount), 0);

		node_announcements_not_dying(gm, gossmap, pca);
		tal_free(pca);
		return NULL;
	}

	/* Don't know blockheight yet, or not yet deep enough?  Don't even ask */
	if (!is_scid_depth_announceable(scid, blockheight)) {
		if (!map_add(&gm->early_ann_map, scid, pca)) {
			/* Already pending?  Ignore */
			tal_free(pca);
			return NULL;
		}

		/* We will retry in gossip_manage_new_block */
		return NULL;
	}

	status_trace("channel_announcement: Adding %s to pending...",
		     fmt_short_channel_id(tmpctx, scid));
	if (!map_add(&gm->pending_ann_map, scid, pca)) {
		/* Already pending?  Ignore */
		tal_free(pca);
		return NULL;
	}

	/* Ask lightningd about this scid: see
	 * gossmap_manage_handle_get_txout_reply */
	daemon_conn_send(gm->daemon->master,
			 take(towire_gossipd_get_txout(NULL, scid)));
	return NULL;
}

/*~ We queue incoming channel_announcement pending confirmation from lightningd
 * that it really is an unspent output.  Here's its reply. */
void gossmap_manage_handle_get_txout_reply(struct gossmap_manage *gm, const u8 *msg)
{
	struct short_channel_id scid;
	u8 *outscript;
	struct amount_sat sat;
	struct pending_cannounce *pca;
	struct gossmap *gossmap;

	if (!fromwire_gossipd_get_txout_reply(msg, msg, &scid, &sat, &outscript))
		master_badmsg(WIRE_GOSSIPD_GET_TXOUT_REPLY, msg);

	status_trace("channel_announcement: got reply for %s...",
		     fmt_short_channel_id(tmpctx, scid));

	pca = map_del(&gm->pending_ann_map, scid);
	if (!pca) {
		/* If we were looking specifically for this, we no longer
		 * are (but don't penalize sender: we don't know if it was
		 * good or bad). */
		remove_unknown_scid(gm->daemon->seeker, &scid, true);
		/* Was it deleted because we saw channel close? */
		if (!in_txout_failures(gm->txf, scid))
			status_broken("get_txout_reply with unknown scid %s?",
				      fmt_short_channel_id(tmpctx, scid));
		return;
	}

	/* BOLT #7:
	 *
	 * The receiving node:
	 *...
	 *   - if the `short_channel_id`'s output... is spent:
	 *    - MUST ignore the message.
	 */
	if (tal_count(outscript) == 0) {
		/* Don't flood them: this happens with pre-25.12 CLN
		 * nodes, which lost their marbles about some old
		 * UTXOs. */
		static struct timemono prev;
		if (time_greater(timemono_since(prev), time_from_sec(1))) {
			/* Splices that happen soon after a channel open can result in
			 * the receiving of stale channel announcement (Splice spends
			 * the txout of the original channel).
			 *
			 * We used to treat this as a warning and reset the peer
			 * connection but the spec simply says "ignore the message". So
			 * Now we just ignore these stale channel announcements. */
			status_peer_trace(pca->source_peer,
				     "channel_announcement: no unspent txout %s",
				     fmt_short_channel_id(tmpctx, scid));
			prev = time_mono();
		}
		goto bad;
	}

	if (!tal_arr_eq(outscript, pca->scriptpubkey)) {
		peer_warning(gm, pca->source_peer,
			     "channel_announcement: txout %s expected %s, got %s",
			     fmt_short_channel_id(tmpctx, scid),
			     tal_hex(tmpctx, pca->scriptpubkey),
			     tal_hex(tmpctx, outscript));
		goto bad;
	}

	/* We have reports of doubled-up channel_announcements, hence this check! */
	struct gossmap_chan *chan;
	u64 before_length_processed, before_total_length;

	before_length_processed = gossmap_lengths(gm->raw_gossmap, &before_total_length);
	chan = gossmap_find_chan(gm->raw_gossmap, &scid);
	if (chan) {
		status_broken("Redundant channel_announce for scid %s at off %"PRIu64" (gossmap %"PRIu64"/%"PRIu64", store %"PRIu64")",
			      fmt_short_channel_id(tmpctx, scid), chan->cann_off,
			      before_length_processed, before_total_length,
			      gossip_store_len_written(gm->gs));
		goto out;
	} else {
		u64 after_length_processed, after_total_length;
		/* Good, now try refreshing in case it somehow slipped in! */
		gossmap = gossmap_manage_get_gossmap(gm);
		after_length_processed = gossmap_lengths(gm->raw_gossmap, &after_total_length);
		chan = gossmap_find_chan(gm->raw_gossmap, &scid);
		if (chan) {
			status_broken("Redundant channel_announce *AFTER REFRESH* for scid %s at off %"PRIu64" (gossmap was %"PRIu64"/%"PRIu64", now %"PRIu64"/%"PRIu64", store %"PRIu64")",
				      fmt_short_channel_id(tmpctx, scid), chan->cann_off,
				      before_length_processed, before_total_length,
				      after_length_processed, after_total_length,
				      gossip_store_len_written(gm->gs));
			goto out;
		}
	}

	/* Set with timestamp 0 (we will update once we have a channel_update) */
	gossip_store_add(gm->gs, pca->channel_announcement, 0);
	gossip_store_add(gm->gs,
			 towire_gossip_store_channel_amount(tmpctx, sat), 0);

	/* If we looking specifically for this, we no longer are. */
	remove_unknown_scid(gm->daemon->seeker, &scid, true);

	gossmap = gossmap_manage_get_gossmap(gm);

	/* If node_announcements were dying, they no longer are. */
	node_announcements_not_dying(gm, gossmap, pca);
	tal_free(pca);

	/* When all pending requests are done, we reconsider queued messages */
	reprocess_queued_msgs(gm);

	return;

bad:
	txout_failures_add(gm->txf, scid);
out:
	tal_free(pca);
	/* If we were looking specifically for this, we no longer are. */
	remove_unknown_scid(gm->daemon->seeker, &scid, false);
}

/* This is called both from when we receive the channel update, and if
 * we had to defer. */
static const char *process_channel_update(const tal_t *ctx,
					  struct gossmap_manage *gm,
					  struct short_channel_id scid,
					  const secp256k1_ecdsa_signature *signature,
					  u8 message_flags,
					  u8 channel_flags,
					  u16 cltv_expiry_delta,
					  struct amount_msat htlc_minimum_msat,
					  struct amount_msat htlc_maximum_msat,
					  u32 fee_base_msat,
					  u32 fee_proportional_millionths,
					  u32 timestamp,
					  const u8 *update,
 					  const struct node_id *source_peer)
{
	struct gossmap_chan *chan;
	struct node_id node_id, remote_id;
	const char *err;
	int dir = (channel_flags & ROUTING_FLAGS_DIRECTION);
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);
	u64 offset;

	chan = gossmap_find_chan(gossmap, &scid);
	if (!chan) {
		/* Did we explicitly reject announce?  Ignore completely. */
		if (in_txout_failures(gm->txf, scid)) {
			status_debug("Previously-rejected announce for %s",
				     fmt_short_channel_id(tmpctx, scid));
			return NULL;
		}

		/* Seeker may want to ask about this. */
		query_unknown_channel(gm->daemon, source_peer, scid);

		/* Don't send them warning, it can happen. */
		bad_gossip(source_peer,
			   tal_fmt(tmpctx, "Unknown channel %s",
				   fmt_short_channel_id(tmpctx, scid)));
		return NULL;
	}

	/* BOLT #7:
	 * - if the channel output has been spent:
	 *   - MUST ignore `channel_update`s, unless they have the `disable` bit set to 1.
	 */
	if (gossmap_chan_is_dying(gossmap, chan)
	    && !(channel_flags & ROUTING_FLAGS_DISABLED)) {
		status_peer_trace(source_peer,
				  "Ignoring enabled update for dying channel %s",
				  fmt_short_channel_id(tmpctx, scid));
		return NULL;
	}

	if (gossmap_chan_set(chan, dir)) {
		u32 prev_timestamp
			= gossip_store_get_timestamp(gm->gs, chan->cupdate_off[dir]);
		if (prev_timestamp >= timestamp) {
			if (timestamp < prev_timestamp)
				status_trace("Too-old update for %s",
					     fmt_short_channel_id(tmpctx, scid));
			return NULL;
		}
	}

	/* Now we know node, we can check signature. */
	gossmap_node_get_id(gossmap,
			    gossmap_nth_node(gossmap, chan, dir),
			    &node_id);

	err = sigcheck_channel_update(ctx, &node_id, signature, update);
	if (err)
		return err;

	/* Don't allow private updates on public channels! */
	if (message_flags & ROUTING_OPT_DONT_FORWARD) {
		return tal_fmt(ctx, "Do not set DONT_FORWARD on public channel_updates (%s)",
			       fmt_short_channel_id(tmpctx, scid));
	}

	/* Is this the first update in either direction?  If so,
	 * rewrite channel_announcement so timestamp is correct. */
	if (!gossmap_chan_set(chan, dir) && !gossmap_chan_set(chan, !dir))
		gossip_store_set_timestamp(gm->gs, chan->cann_off, timestamp);

	/* OK, apply the new one */
	offset = gossip_store_add(gm->gs, update, timestamp);

	/* If channel is dying, make sure update is also marked dying! */
	if (gossmap_chan_is_dying(gossmap, chan)) {
		gossip_store_set_flag(gm->gs,
				      offset,
				      GOSSIP_STORE_DYING_BIT,
				      WIRE_CHANNEL_UPDATE);
	}

	/* Now delete old */
	if (gossmap_chan_set(chan, dir))
		gossip_store_del(gm->gs, chan->cupdate_off[dir], WIRE_CHANNEL_UPDATE);

	/* Is this an update for an incoming channel?  If so, keep lightningd updated */
	gossmap_node_get_id(gossmap,
			    gossmap_nth_node(gossmap, chan, !dir),
			    &remote_id);
	if (node_id_eq(&remote_id, &gm->daemon->id)) {
		/* We can get public channel_updates from other than
		 * the direct peer, but we've checked the signature
		 * against the channel_announcement, so tell lightningd
		 * to trust us (NULL source). */
		tell_lightningd_peer_update(gm->daemon, NULL,
					    scid, fee_base_msat,
					    fee_proportional_millionths,
					    cltv_expiry_delta, htlc_minimum_msat,
					    htlc_maximum_msat);
	}

	/* Used to evaluate gossip peers' performance */
	peer_supplied_good_gossip(gm->daemon, source_peer, 1);

	status_peer_trace(source_peer,
			  "Received channel_update for channel %s/%d now %s",
			  fmt_short_channel_id(tmpctx, scid),
			  dir,
			  channel_flags & ROUTING_FLAGS_DISABLED ? "DISABLED" : "ACTIVE");

	/* We're off zero, at least! */
	gm->gossip_store_populated = true;

	return NULL;
}

/* We don't check this when loading from the gossip_store: that would break
 * our canned tests, and usually old gossip is better than no gossip */
static bool timestamp_reasonable(const struct daemon *daemon, u32 timestamp)
{
	u64 now = clock_time().ts.tv_sec;

	/* More than one day ahead? */
	if (timestamp > now + 24*60*60)
		return false;
	/* More than 2 weeks behind? */
	if (timestamp < now - GOSSIP_PRUNE_INTERVAL(daemon->dev_fast_gossip_prune))
		return false;
	return true;
}

const char *gossmap_manage_channel_update(const tal_t *ctx,
					  struct gossmap_manage *gm,
					  const u8 *update TAKES,
					  const struct node_id *source_peer TAKES)
{
	secp256k1_ecdsa_signature signature;
	struct short_channel_id scid;
	u32 timestamp;
	u8 message_flags, channel_flags;
	u16 cltv_expiry_delta;
	struct amount_msat htlc_minimum_msat, htlc_maximum_msat;
	u32 fee_base_msat;
	u32 fee_proportional_millionths;
	struct bitcoin_blkid chain_hash;
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);

	if (taken(update))
		tal_steal(tmpctx, update);

	if (taken(source_peer))
		tal_steal(tmpctx, source_peer);

	/* Ignore messages larger than any valid one. */
	if (is_oversized_gossip_msg(update)) {
		status_debug("Ignoring oversized channel_update (%zu bytes)",
			     tal_bytelen(update));
		return NULL;
	}

	if (!fromwire_channel_update(update, &signature,
				     &chain_hash, &scid,
				     &timestamp, &message_flags,
				     &channel_flags, &cltv_expiry_delta,
				     &htlc_minimum_msat, &fee_base_msat,
				     &fee_proportional_millionths,
				     &htlc_maximum_msat)) {
		return tal_fmt(ctx, "channel_update: malformed %s",
			       tal_hex(tmpctx, update));
	}

	/* BOLT #7:
	 * - if the specified `chain_hash` value is unknown (meaning it isn't active on
	 *   the specified chain):
	 *     - MUST ignore the channel update.
	 */
	if (!bitcoin_blkid_eq(&chain_hash, &chainparams->genesis_blockhash)) {
		status_debug("wrong chain for update %s", tal_hex(tmpctx, update));
		return NULL;
	}

	/* Don't accept ancient or far-future timestamps. */
	if (!timestamp_reasonable(gm->daemon, timestamp)) {
		status_debug("Unreasonable timestamp in %s", tal_hex(tmpctx, update));
		return NULL;
	}

	/* Still waiting? */
	if (map_get(&gm->pending_ann_map, scid)) {
		status_debug("Enqueueing update for announce %s",
			     tal_hex(tmpctx, update));
		enqueue_cupdate(&gm->pending_cupdates,
				scid,
				&signature,
				message_flags,
				channel_flags,
				cltv_expiry_delta,
				htlc_minimum_msat,
				htlc_maximum_msat,
				fee_base_msat,
				fee_proportional_millionths,
				timestamp,
				take(update),
				source_peer);
		return NULL;
	}

	/* Too early? */
	if (map_get(&gm->early_ann_map, scid)) {
		status_debug("Enqueueing update for too early %s",
			     tal_hex(tmpctx, update));
		enqueue_cupdate(&gm->early_cupdates,
				scid,
				&signature,
				message_flags,
				channel_flags,
				cltv_expiry_delta,
				htlc_minimum_msat,
				htlc_maximum_msat,
				fee_base_msat,
				fee_proportional_millionths,
				timestamp,
				take(update),
				source_peer);
		return NULL;
	}

	/* Private channel_updates are not always marked as such.  So check if it's an unknown
	 * channel, and signed by the peer itself. */
	if (!gossmap_find_chan(gossmap, &scid)
	    && source_peer
	    && sigcheck_channel_update(tmpctx, source_peer, &signature, update) == NULL) {
		tell_lightningd_peer_update(gm->daemon, source_peer,
					    scid, fee_base_msat,
					    fee_proportional_millionths,
					    cltv_expiry_delta, htlc_minimum_msat,
					    htlc_maximum_msat);
		return NULL;
	}

	return process_channel_update(ctx, gm, scid, &signature,
				      message_flags, channel_flags,
				      cltv_expiry_delta,
				      htlc_minimum_msat,
				      htlc_maximum_msat,
				      fee_base_msat,
				      fee_proportional_millionths,
				      timestamp, update, source_peer);
}

/* This is called both from when we receive the node announcement, and if we had to defer. */
static const char *process_node_announcement(const tal_t *ctx,
					     struct gossmap_manage *gm,
					     struct gossmap *gossmap,
					     const struct gossmap_node *node,
					     const secp256k1_ecdsa_signature *signature,
					     u32 timestamp,
					     const struct node_id *node_id,
					     const u8 *nannounce,
					     const struct node_id *source_peer)
{
	u64 offset;
	const char *err;

	/* Do we have a later one?  If so, ignore */
	if (gossmap_node_announced(node)) {
		u32 prev_timestamp
			= gossip_store_get_timestamp(gm->gs, node->nann_off);
		if (prev_timestamp >= timestamp) {
			/* Too old, ignore */
			return NULL;
		}
	}

	/* only now do the (expensive) signature check */
	err = sigcheck_node_announcement(ctx, node_id, signature, nannounce);
	if (err)
		return err;

	/* OK, apply the new one */
	offset = gossip_store_add(gm->gs, nannounce, timestamp);
	/* If all channels are dying, make sure this is marked too. */
	if (all_node_channels_dying(gossmap, node, NULL)) {
		gossip_store_set_flag(gm->gs, offset,
				      GOSSIP_STORE_DYING_BIT,
				      WIRE_NODE_ANNOUNCEMENT);
	}

	/* Now delete old */
	if (gossmap_node_announced(node))
		gossip_store_del(gm->gs, node->nann_off, WIRE_NODE_ANNOUNCEMENT);

	/* Used to evaluate gossip peers' performance */
	peer_supplied_good_gossip(gm->daemon, source_peer, 1);

	status_peer_trace(source_peer,
			  "Received node_announcement for node %s",
			  fmt_node_id(tmpctx, node_id));
	return NULL;
}

const char *gossmap_manage_node_announcement(const tal_t *ctx,
					     struct gossmap_manage *gm,
					     const u8 *nannounce TAKES,
					     const struct node_id *source_peer TAKES)
{
	secp256k1_ecdsa_signature signature;
	u32 timestamp;
	struct node_id node_id;
	u8 rgb_color[3];
	u8 alias[32];
	u8 *features, *addresses;
	struct wireaddr *wireaddrs;
	struct tlv_node_ann_tlvs *na_tlv;
	struct gossmap_node *node;
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);

	if (taken(nannounce))
		tal_steal(tmpctx, nannounce);

	if (taken(source_peer))
		tal_steal(tmpctx, source_peer);

	/* Ignore messages larger than any valid one. */
	if (is_oversized_gossip_msg(nannounce)) {
		status_debug("Ignoring oversized node_announcement (%zu bytes)",
			     tal_bytelen(nannounce));
		return NULL;
	}

	if (!fromwire_node_announcement(tmpctx, nannounce,
					&signature, &features, &timestamp,
					&node_id, rgb_color, alias,
					&addresses,
					&na_tlv)) {
		/* BOLT #7:
		 *
		 *   - if `node_id` is NOT a valid compressed public key:
		 *    - SHOULD send a `warning`.
		 *    - MAY close the connection.
		 *    - MUST NOT process the message further.
		 */
		return tal_fmt(ctx, "node_announcement: malformed %s",
			       tal_hex(tmpctx, nannounce));
	}

	if (features_nonminimal(features))
		return NULL;

	wireaddrs = fromwire_wireaddr_array(tmpctx, addresses);
	if (!wireaddrs) {
		/* BOLT #7:
		 *
		 * - if `addrlen` is insufficient to hold the address
		 *  descriptors of the known types:
		 *    - SHOULD send a `warning`.
		 *    - MAY close the connection.
		 */
		return tal_fmt(ctx,
			       "node_announcement: malformed wireaddrs %s in %s",
			       tal_hex(tmpctx, wireaddrs),
			       tal_hex(tmpctx, nannounce));
	}

	/* We check the signature in process_node_announcement, after cheaper checks for unknown node and stale timestamp. */
	node = gossmap_find_node(gossmap, &node_id);
	if (!node) {
		/* Still waiting for some channel_announcement? */
		if (!map_empty(&gm->pending_ann_map)
		    || !map_empty(&gm->early_ann_map)) {
			enqueue_nannounce(&gm->pending_nannounces,
					  &node_id,
					  &signature,
					  timestamp,
					  take(nannounce),
					  source_peer);
			return NULL;
		}

		/* Seeker may want to ask about this. */
		query_unknown_node(gm->daemon, source_peer, &node_id);

		/* Don't complain to them: this can happen. */
		bad_gossip(source_peer,
			   tal_fmt(tmpctx,
				   "node_announcement: unknown node %s",
				   fmt_node_id(tmpctx, &node_id)));
		return NULL;
	}

	return process_node_announcement(ctx, gm, gossmap, node, &signature,
					 timestamp, &node_id, nannounce,
					 source_peer);
}

static void process_pending_cupdate(struct gossmap_manage *gm,
				    struct pending_cupdate *pcu)
{
	const char *err;

	err = process_channel_update(tmpctx, gm,
				     pcu->scid,
				     &pcu->signature,
				     pcu->message_flags,
				     pcu->channel_flags,
				     pcu->cltv_expiry_delta,
				     pcu->htlc_minimum_msat,
				     pcu->htlc_maximum_msat,
				     pcu->fee_base_msat,
				     pcu->fee_proportional_millionths,
				     pcu->timestamp,
				     pcu->update,
				     pcu->source_peer);
	if (err)
		peer_warning(gm, pcu->source_peer,
			     "channel_update: %s", err);
}

/* No channel_announcement now pending, so process every update which was waiting. */
static void reprocess_pending_cupdates(struct gossmap_manage *gm)
{
	/* Grab current array and reset to empty */
	struct pending_cupdate **pcus = gm->pending_cupdates;

	gm->pending_cupdates = tal_arr(gm, struct pending_cupdate *, 0);

	/* Now we can canonically process any pending channel_updates */
	for (size_t i = 0; i < tal_count(pcus); i++)
		process_pending_cupdate(gm, pcus[i]);

	tal_free(pcus);
}

/* No channel_announcement are early, so process every update which was for those. */
static void reprocess_early_cupdates(struct gossmap_manage *gm)
{
	/* Grab current array and reset to empty */
	struct pending_cupdate **pcus = gm->early_cupdates;

	gm->early_cupdates = tal_arr(gm, struct pending_cupdate *, 0);

	for (size_t i = 0; i < tal_count(pcus); i++) {
		/* Is announcement now pending?  Add directly to pending queue. */
		if (map_get(&gm->pending_ann_map, pcus[i]->scid)) {
			tal_arr_expand(&gm->pending_cupdates,
				       tal_steal(gm->pending_cupdates, pcus[i]));
			continue;
		}

		process_pending_cupdate(gm, pcus[i]);
	}
	tal_free(pcus);
}

static void reprocess_queued_msgs(struct gossmap_manage *gm)
{
	bool pending_ann_empty, early_ann_empty;

	pending_ann_empty = map_empty(&gm->pending_ann_map);
	early_ann_empty = map_empty(&gm->early_ann_map);

	if (pending_ann_empty) {
		reprocess_pending_cupdates(gm);
		/* This should have been final! */
		assert(map_empty(&gm->pending_ann_map));
	}

	if (early_ann_empty) {
		/* reprocess_pending_cupdates should not have added any! */
		assert(map_empty(&gm->early_ann_map));
		reprocess_early_cupdates(gm);
		/* Won't add any more */
		assert(map_empty(&gm->early_ann_map));
	}

	/* Nothing at all outstanding?  All node_announcements can now be processed */
	if (early_ann_empty && pending_ann_empty) {
		struct pending_nannounce **pnas = gm->pending_nannounces;

		gm->pending_nannounces = tal_arr(gm, struct pending_nannounce *, 0);

		for (size_t i = 0; i < tal_count(pnas); i++) {
			struct gossmap_node *node;
			struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);
			const char *err;

			node = gossmap_find_node(gossmap, &pnas[i]->node_id);
			if (!node) {
				/* Seeker may want to ask about this. */
				query_unknown_node(gm->daemon,
						   pnas[i]->source_peer, &pnas[i]->node_id);

				/* Don't complain to them: this can happen. */
				bad_gossip(pnas[i]->source_peer,
					   tal_fmt(tmpctx,
						   "node_announcement: unknown node %s",
						   fmt_node_id(tmpctx, &pnas[i]->node_id)));
				continue;
			}

			err = process_node_announcement(tmpctx, gm, gossmap, node,
							&pnas[i]->signature,
							pnas[i]->timestamp,
							&pnas[i]->node_id,
							pnas[i]->nannounce,
							pnas[i]->source_peer);
			if (err)
				peer_warning(gm, pnas[i]->source_peer,
					     "node_announcement: %s", err);
		}

		/* Won't add any new ones */
		assert(map_empty(&gm->pending_ann_map));
		assert(map_empty(&gm->early_ann_map));

		tal_free(pnas);
	}
}

static void kill_spent_channel(struct gossmap_manage *gm,
			       struct gossmap *gossmap,
			       struct short_channel_id scid)
{
	struct gossmap_chan *chan;

	chan = gossmap_find_chan(gossmap, &scid);
	if (!chan) {
		status_broken("Dying channel %s already deleted?",
			      fmt_short_channel_id(tmpctx, scid));
		return;
	}

	status_debug("Deleting channel %s due to the funding outpoint being "
		     "spent",
		     fmt_short_channel_id(tmpctx, scid));

	remove_channel(gm, gossmap, chan, scid);
}

void gossmap_manage_new_block(struct gossmap_manage *gm, u32 new_blockheight)
{
	u64 idx;

	for (struct pending_cannounce *pca = uintmap_first(&gm->early_ann_map.map, &idx);
	     pca != NULL;
	     pca = uintmap_after(&gm->early_ann_map.map, &idx)) {
		struct short_channel_id scid;
		scid.u64 = idx;

		/* Stop when we are at unreachable heights */
		if (!is_scid_depth_announceable(scid, new_blockheight))
			break;

		map_del(&gm->early_ann_map, scid);

		if (!map_add(&gm->pending_ann_map, scid, pca)) {
			/* Already pending?  Ignore */
			tal_free(pca);
			continue;
		}

		status_debug("gossmap_manage: new block, adding %s to pending...",
			     fmt_short_channel_id(tmpctx, scid));

		/* Ask lightningd about this scid: see
		 * gossmap_manage_handle_get_txout_reply */
		daemon_conn_send(gm->daemon->master,
				 take(towire_gossipd_get_txout(NULL, scid)));
	}

	for (size_t i = 0; i < tal_count(gm->dying_channels); i++) {
		struct gossmap *gossmap;

		if (gm->dying_channels[i].deadline > new_blockheight)
			continue;

		/* Refresh gossmap each time in case we move things in the loop:
		 * in particular, we might move a node_announcement twice! */
		gossmap = gossmap_manage_get_gossmap(gm);
		kill_spent_channel(gm, gossmap, gm->dying_channels[i].scid);
		gossip_store_del(gm->gs,
				 gm->dying_channels[i].gossmap_offset,
				 WIRE_GOSSIP_STORE_CHAN_DYING);
		tal_arr_remove(&gm->dying_channels, i);
		/* Don't skip next one! */
		i--;
	}
}

void gossmap_manage_channel_spent(struct gossmap_manage *gm,
				  u32 blockheight,
				  struct short_channel_id scid)
{
	struct gossmap_chan *chan;
	const u8 *msg;
	struct chan_dying cd;
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);

	chan = gossmap_find_chan(gossmap, &scid);
	if (!chan)
		return;

	/* Is it already dying?  It's lightningd re-telling us */
	if (channel_already_dying(gm->dying_channels, scid))
		return;

	/* BOLT #7:
	 *   - once its funding output has been spent OR reorganized out:
	 *     - SHOULD forget a channel after a 72-block delay.
	 */
	cd.deadline = blockheight + 72;
	cd.scid = scid;

	/* Remember locally so we can kill it in 72 blocks */
	status_trace("channel %s closing soon due"
		     " to the funding outpoint being spent",
		     fmt_short_channel_id(tmpctx, scid));

	/* Save to gossip_store in case we restart */
	msg = towire_gossip_store_chan_dying(tmpctx, cd.scid, cd.deadline);
	cd.gossmap_offset = gossip_store_add(gm->gs, msg, 0);
	tal_arr_expand(&gm->dying_channels, cd);

	/* Mark it dying, so we don't gossip it */
	gossip_store_set_flag(gm->gs, chan->cann_off,
			      GOSSIP_STORE_DYING_BIT,
			      WIRE_CHANNEL_ANNOUNCEMENT);
	/* Channel updates too! */
	for (int dir = 0; dir < 2; dir++) {
		if (!gossmap_chan_set(chan, dir))
			continue;

		gossip_store_set_flag(gm->gs,
				      chan->cupdate_off[dir],
				      GOSSIP_STORE_DYING_BIT,
				      WIRE_CHANNEL_UPDATE);
	}

	/* If all channels associated with either node are dying, node_announcement is dying
	   too (so we don't broadcast) */
	for (int dir = 0; dir < 2; dir++) {
		struct gossmap_node *n = gossmap_nth_node(gossmap, chan, dir);

		if (!gossmap_node_announced(n))
			continue;

		/* Don't get confused if a node has a channel with self! */
		if (dir == 1 && n == gossmap_nth_node(gossmap, chan, 0))
			continue;

		/* Are all (other) channels dying? */
		if (all_node_channels_dying(gossmap, n, chan)) {
			gossip_store_set_flag(gm->gs,
					      n->nann_off,
					      GOSSIP_STORE_DYING_BIT,
					      WIRE_NODE_ANNOUNCEMENT);
		}
	}
}

/* Fetch the part of the gossmap we didn't process via read() */
static const u8 *fetch_tail_fd(const tal_t *ctx,
			       int gossmap_fd,
			       u64 map_used, u64 map_size)
{
	size_t len;
	ssize_t r;
	u8 *p;

	/* Shouldn't happen... */
	if (map_used > map_size)
		return NULL;
	len = map_size - map_used;
	p = tal_arrz(ctx, u8, len);
	r = pread(gossmap_fd, p, len, map_used);
	if (r != len)
		status_broken("Partial read on gossmap EOF (%zi vs %zu)",
			      r, len);
	return p;
}

struct gossmap *gossmap_manage_get_gossmap(struct gossmap_manage *gm)
{
	u64 map_used, map_size, written_len;
	bool has_mmap = gossmap_has_mmap(gm->raw_gossmap);

	gossmap_refresh(gm->raw_gossmap);

	/* Sanity check that we see everything we wrote. */
	map_used = gossmap_lengths(gm->raw_gossmap, &map_size);
	written_len = gossip_store_len_written(gm->gs);

	if (map_size != written_len) {
		status_broken("gossmap size %"PRIu64" != written size %"PRIu64
			      ": %s mmap!",
			      map_size, written_len,
			      has_mmap
			      ? "disabling": "ALREADY DISABLED");
		gossmap_disable_mmap(gm->raw_gossmap);
		gossmap_refresh(gm->raw_gossmap);

		/* Sanity check that we see everything we wrote. */
		map_used = gossmap_lengths(gm->raw_gossmap, &map_size);
		written_len = gossip_store_len_written(gm->gs);
		if (map_used != written_len || map_size != map_used)
			status_failed(STATUS_FAIL_INTERNAL_ERROR,
				      "gossmap read inconsistent even after sync"
				      " used=%"PRIu64" seen=%"PRIu64" written=%"PRIu64,
				      map_used, map_size, written_len);
	} else if (map_size != map_used) {
		const u8 *remainder_fd;

		remainder_fd = fetch_tail_fd(tmpctx,
					     gossmap_fd(gm->raw_gossmap),
					     map_used, map_size);
		status_broken("Gossmap failed to process entire gossip_store, %s mmap: "
			      "at %"PRIu64" of %"PRIu64" remaining_fd=%s",
			      has_mmap
			      ? "disabling": "ALREADY DISABLED",
			      map_used, map_size,
			      tal_hex(tmpctx, remainder_fd));
		gossmap_disable_mmap(gm->raw_gossmap);

		/* Try rewriting the last few records, syncing. */
		gossip_store_rewrite_end(gm->gs);
		gossmap_refresh(gm->raw_gossmap);

		map_used = gossmap_lengths(gm->raw_gossmap, &map_size);
		if (map_size != map_used) {
			status_failed(STATUS_FAIL_INTERNAL_ERROR,
				      "Gossmap map_used %"PRIu64" of %"PRIu64" with %"PRIu64" written",
				      map_used, map_size, written_len);
		}
	}

	/* Free up last_writes, since we've seen it on disk */
	gossip_store_writes_confirmed(gm->gs);
	return gm->raw_gossmap;
}

void gossmap_manage_tell_lightningd_locals(struct daemon *daemon,
					   struct gossmap_manage *gm)
{
	struct gossmap_node *me;
	const u8 *nannounce;
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);

	/* Find ourselves; if no channels, nothing to send */
	me = gossmap_find_node(gossmap, &gm->daemon->id);
	if (!me)
		return;

	for (size_t i = 0; i < me->num_chans; i++) {
		int dir;
		struct gossmap_chan *chan = gossmap_nth_chan(gossmap, me, i, &dir);
		struct short_channel_id scid;
		const u8 *cupdate;

		scid = gossmap_chan_scid(gossmap, chan);
		cupdate = gossmap_chan_get_update(tmpctx, gossmap, chan, dir);
		if (cupdate)
			daemon_conn_send(daemon->master,
					 take(towire_gossipd_init_cupdate(NULL,
									  scid,
									  cupdate)));
		cupdate = gossmap_chan_get_update(tmpctx, gossmap, chan, !dir);
		if (cupdate) {
			struct peer_update peer_update;
			secp256k1_ecdsa_signature signature;
			u32 timestamp;
			u8 message_flags, channel_flags;
			struct bitcoin_blkid chain_hash;
			if (!fromwire_channel_update(cupdate, &signature,
						     &chain_hash, &peer_update.scid,
						     &timestamp, &message_flags,
						     &channel_flags, &peer_update.cltv_delta,
						     &peer_update.htlc_minimum_msat,
						     &peer_update.fee_base,
						     &peer_update.fee_ppm,
						     &peer_update.htlc_maximum_msat)) {
				status_broken("Invalid remote cupdate in store: %s",
					      tal_hex(tmpctx, cupdate));
				continue;
			}
			daemon_conn_send(daemon->master,
					 take(towire_gossipd_remote_channel_update(NULL,
										   NULL,
										   &peer_update)));
		}
	}

	/* Tell lightningd about our current node_announcement, if any */
	nannounce = gossmap_node_get_announce(tmpctx, gossmap, me);
	if (nannounce)
		daemon_conn_send(daemon->master,
				 take(towire_gossipd_init_nannounce(NULL,
								    nannounce)));
}

bool gossmap_manage_populated(const struct gossmap_manage *gm)
{
	return gm->gossip_store_populated;
}

static void compactd_broken(const struct gossmap_manage *gm,
			    const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	status_vfmt(LOG_BROKEN, NULL, fmt, ap);
	va_end(ap);

	if (gm->compactd->dev_compact) {
		va_start(ap, fmt);
		daemon_conn_send(gm->daemon->master,
				 take(towire_gossipd_dev_compact_store_reply(NULL,
									     tal_vfmt(tmpctx, fmt, ap))));
		va_end(ap);
	}
}

static void compactd_done(struct io_conn *unused, struct gossmap_manage *gm)
{
	int status;
	struct stat st;

	if (waitpid(gm->compactd->pid, &status, 0) < 0)
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Waiting for %u: %s",
			      (unsigned int)gm->compactd->pid,
			      strerror(errno));

	if (!WIFEXITED(status)) {
		compactd_broken(gm, "compactd failed with signal %u",
				WTERMSIG(status));
		goto failed;
	}
	if (WEXITSTATUS(status) != 0) {
		compactd_broken(gm, "compactd exited with status %u",
			      WEXITSTATUS(status));
		goto failed;
	}

	if (stat(GOSSIP_STORE_COMPACT_FILENAME, &st) != 0) {
		compactd_broken(gm, "compactd did not create file? %s",
			      strerror(errno));
		goto failed;
	}

	status_debug("compaction done: %"PRIu64" -> %"PRIu64" bytes",
		     gm->compactd->old_size, (u64)st.st_size);

	/* We will reload dying_channels as we reopen */
	tal_free(gm->dying_channels);
	gm->dying_channels = tal_arr(gm, struct chan_dying, 0);

	/* Switch gossmap to new one, as a sanity check (rather than
	 * writing end marker and letting it reopen) */
	tal_free(gm->raw_gossmap);
	gm->raw_gossmap = gossmap_load_initial(gm, GOSSIP_STORE_COMPACT_FILENAME,
					       st.st_size,
					       gossmap_logcb,
					       gossmap_add_dying_chan,
					       gm);
	if (!gm->raw_gossmap)
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "compacted gossip_store is invalid");

	if (rename(GOSSIP_STORE_COMPACT_FILENAME, GOSSIP_STORE_FILENAME) != 0)
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Error renaming gossip store: %s",
			      strerror(errno));
	gm->compacted_len = st.st_size;

	/* Now append record to old one, so everyone will switch */
	gossip_store_add(gm->gs,
			 towire_gossip_store_ended(tmpctx, st.st_size, gm->compactd->uuid),
			 0);
	gossip_store_reopen(gm->gs);
	if (gm->compactd->dev_compact)
		daemon_conn_send(gm->daemon->master,
				 take(towire_gossipd_dev_compact_store_reply(NULL, "")));
	gm->compactd = tal_free(gm->compactd);
	return;

failed:
	/* Don't retry on every message: wait until it grows 5x again. */
	gm->compacted_len = gossip_store_len_written(gm->gs);
	gm->compactd = tal_free(gm->compactd);
}

/* When it's caught up to where we were, we wait. */
static struct io_plan *compactd_read_done(struct io_conn *conn,
					  struct gossmap_manage *gm)
{
	status_debug("compactd caught up, waiting for final bytes.");

	/* Make sure everything has hit storage in the current version. */
	gossip_store_fsync(gm->gs);
	gossmap_manage_get_gossmap(gm);

	/* Tell it to do the remainder, then we wait for it to exit in destructor. */
	write_all(gm->compactd->outfd, "", 1);
	return io_close(conn);
}

static struct io_plan *init_compactd_conn_in(struct io_conn *conn,
					     struct gossmap_manage *gm)
{
	return io_read(conn, &gm->compactd->ignored, sizeof(gm->compactd->ignored),
		       compactd_read_done, gm);
}
static void destroy_compactd(struct compactd *compactd)
{
	close(compactd->outfd);
}

/* Returns false if already running */
static bool gossmap_compact(struct gossmap_manage *gm, bool dev_compact)
{
	int childin[2], execfail[2], childout[2];
	int saved_errno;

	/* Only one at a time please! */
	if (gm->compactd)
		return false;

	/* This checks contents: we want to make sure compactd sees an
	 * up-to-date version. */
	gossmap_manage_get_gossmap(gm);

	gm->compactd = tal(gm, struct compactd);
	for (size_t i = 0; i < ARRAY_SIZE(gm->compactd->uuid); i++)
		gm->compactd->uuid[i] = pseudorand(256);

	gm->compactd->old_size = gossip_store_len_written(gm->gs);
	status_debug("Executing lightning_gossip_compactd %s %s %s %s",
		     GOSSIP_STORE_FILENAME,
		     GOSSIP_STORE_COMPACT_FILENAME,
		     tal_fmt(tmpctx, "%"PRIu64, gm->compactd->old_size),
		     tal_hexstr(tmpctx, gm->compactd->uuid, sizeof(gm->compactd->uuid)));

	if (pipe(childin) != 0 || pipe(childout) != 0 || pipe(execfail) != 0)
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Could not create pipes for compactd: %s",
			      strerror(errno));

	if (fcntl(execfail[1], F_SETFD, fcntl(execfail[1], F_GETFD)
		  | FD_CLOEXEC) < 0)
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Could not set cloexec on compactd fd: %s",
			      strerror(errno));

	gm->compactd->pid = fork();
	if (gm->compactd->pid < 0)
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Could not fork for compactd: %s",
			      strerror(errno));

	if (gm->compactd->pid == 0) {
		close(childin[0]);
		close(childout[1]);
		close(execfail[0]);

		/* In practice, low fds are all open, so we don't have
		 * to handle those horrible cases */
		assert(childin[1] > 2);
		assert(childout[0] > 2);
		if (dup2(childin[1], STDOUT_FILENO) == -1)
			err(1, "Failed to duplicate fd to stdout");
		close(childin[1]);
		if (dup2(childout[0], STDIN_FILENO) == -1)
			err(1, "Failed to duplicate fd to stdin");
		close(childout[0]);
		closefrom_limit(0);
		closefrom(3);
		/* Tell compactd helper what we read so far. */
		execlp(gm->daemon->compactd_helper,
		       gm->daemon->compactd_helper,
		       GOSSIP_STORE_FILENAME,
		       GOSSIP_STORE_COMPACT_FILENAME,
		       tal_fmt(tmpctx, "%"PRIu64, gm->compactd->old_size),
		       tal_hexstr(tmpctx, gm->compactd->uuid, sizeof(gm->compactd->uuid)),
		       NULL);
		saved_errno = errno;
		/* Gcc's warn-unused-result fail. */
		if (write(execfail[1], &saved_errno, sizeof(saved_errno))) {
			;
		}
		exit(127);
	}
	close(childin[1]);
	close(childout[0]);
	close(execfail[1]);

	/* Child will close this without writing on successful exec. */
	if (read(execfail[0], &saved_errno, sizeof(saved_errno)) == sizeof(saved_errno)) {
		close(execfail[0]);
		waitpid(gm->compactd->pid, NULL, 0);
		status_failed(STATUS_FAIL_INTERNAL_ERROR,
			      "Exec of %s failed: %s",
			      gm->daemon->compactd_helper, strerror(saved_errno));
	}
	close(execfail[0]);

	gm->compactd->dev_compact = dev_compact;
	gm->compactd->outfd = childout[1];
	tal_add_destructor(gm->compactd, destroy_compactd);
	gm->compactd->in_conn = io_new_conn(gm->compactd, childin[0],
					    init_compactd_conn_in, gm);
	io_set_finish(gm->compactd->in_conn, compactd_done, gm);
	return true;
}

void gossmap_manage_maybe_compact(struct gossmap_manage *gm)
{
	u64 num_live, num_dead;
	struct gossmap *gossmap = gossmap_manage_get_gossmap(gm);
	bool compact_started;

	gossmap_stats(gossmap, &num_live, &num_dead);

	/* Don't get out of bed for less that 10MB */
	if (gossip_store_len_written(gm->gs) < 10000000)
		return;

	/* Compact when the density would be 5x better.  Records vary in size
	 * (a node_announcement can be ten times a channel_update), so counting
	 * records alone lets large dead records pile up: also compact once the
	 * store is 5x its (roughly live) size after the last compaction. */
	if (num_dead < 4 * num_live
	    && gossip_store_len_written(gm->gs) < 5 * gm->compacted_len)
		return;

	compact_started = gossmap_compact(gm, false);
	status_debug("%s gossmap compaction:"
		     " %"PRIu64" with"
		     " %"PRIu64" live records and %"PRIu64" dead records",
		     compact_started ? "Beginning" : "Already running",
		     gossip_store_len_written(gm->gs),
		     num_live, num_dead);
}

void gossmap_manage_handle_dev_compact_store(struct gossmap_manage *gm, const u8 *msg)
{
	if (!fromwire_gossipd_dev_compact_store(msg))
		master_badmsg(WIRE_GOSSIPD_DEV_COMPACT_STORE, msg);

	if (!gossmap_compact(gm, true))
		daemon_conn_send(gm->daemon->master,
				 take(towire_gossipd_dev_compact_store_reply(NULL,
									     "Already compacting")));
}

