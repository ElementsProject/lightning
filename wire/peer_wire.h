#ifndef LIGHTNING_WIRE_PEER_WIRE_H
#define LIGHTNING_WIRE_PEER_WIRE_H
#include "config.h"

#include <bitcoin/feerate.h>
#include <wire/peer_wiregen.h>

/* Diagnostic only: a decoder returning false must not be used to accept
 * the message. */
struct peer_feerate_error {
	const char *field;
	u32 perkw;
};

static inline u32
fromwire_peer_feerate_checked(const u8 **cursor, size_t *max,
			      struct peer_feerate_error *error,
			      const char *field)
{
	u32 perkw = fromwire_u32(cursor, max);

	if (*cursor && (perkw == 0 || perkw > FEERATE_CEILING)) {
		if (!error)
			fromwire_fail(cursor, max);
		else if (!error->field) {
			/* Carry on checking the message framing, but never
			 * return the invalid value as a decoded feerate. */
			error->field = field;
			error->perkw = perkw;
		}
		return 0;
	}
	return perkw;
}

static inline u32 fromwire_peer_feerate(const u8 **cursor, size_t *max)
{
	return fromwire_peer_feerate_checked(cursor, max, NULL, NULL);
}

static inline void towire_peer_feerate(u8 **p, u32 perkw)
{
	towire_u32(p, perkw);
}

/* BOLT #1:
 *
 * A receiving node:
 *   - upon receiving a message of _odd_, unknown type:
 *     - MUST ignore the received message.
 *   - upon receiving a message of _even_, unknown type:
 *     - MUST close the connection.
 *     - MAY fail the channels.
 */

/* Return true if it's an unknown ODD message.  cursor is a tal ptr. */
bool is_unknown_msg_discardable(const u8 *cursor);
/* Return true if it's a message for gossipd. */
bool is_msg_for_gossipd(const u8 *cursor);

/* Generous upper bounds on a well-formed gossip message: real ones are a
 * few hundred bytes.  We ignore anything larger. */
#define MAX_CHANNEL_ANNOUNCEMENT_LEN 1024
#define MAX_CHANNEL_UPDATE_LEN 1024
#define MAX_NODE_ANNOUNCEMENT_LEN 2048

/* Return true if it's a gossip message larger than any valid one. */
bool is_oversized_gossip_msg(const u8 *msg);
/* Returns true if the message type should be treated as a custommsg */
bool peer_wire_is_internal(enum peer_wire type);
/* Extract channel_id from various packets, return true if possible. */
bool extract_channel_id(const u8 *in_pkt, struct channel_id *channel_id);

/* BOLT #2:
 *
 * Only the least-significant bit of `channel_flags` is currently
 * defined: `announce_channel`.  This indicates whether the initiator
 * of the funding flow wishes to advertise this channel publicly to
 * the network, as detailed within [BOLT #7]
 */
#define CHANNEL_FLAGS_ANNOUNCE_CHANNEL 1
#endif /* LIGHTNING_WIRE_PEER_WIRE_H */
