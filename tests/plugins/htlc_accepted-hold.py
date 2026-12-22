#!/usr/bin/env python3
"""Plugin which holds incoming HTLCs until `releasehtlc` is called.

By default, holds only the first incoming HTLC and fails every other one.
With `--htlc-hold-all`, holds all incoming HTLCs keyed by `payment_hash`.
"""

from pyln.client import Plugin


plugin = Plugin()
plugin.add_option(
    "htlc-hold-all",
    False,
    "Hold all incoming HTLCs instead of failing after the first",
    opt_type="bool",
)


@plugin.async_hook("htlc_accepted")
def on_htlc_accepted(htlc, onion, request, plugin, **kwargs):
    if plugin.hold_all or not plugin.held:
        plugin.held[htlc["payment_hash"]] = (request, onion)
        plugin.log("holding htlc {}".format(htlc["payment_hash"]))
        return

    plugin.log("failing htlc {}".format(htlc["payment_hash"]))
    request.set_result({"result": "fail", "failure_message": "2002"})


@plugin.method("listheldhtlcs")
def listheldhtlcs(plugin):
    """Return held HTLC onions keyed by payment_hash."""
    return {"htlcs": {h: onion for h, (_, onion) in plugin.held.items()}}


@plugin.method("releasehtlc")
def releasehtlc(
    plugin,
    preimage=None,
    payment_hash=None,
    result=None,
    forward_to=None,
    payload=None,
    failure_message=None,
):
    """Release a held HTLC (resolving with `preimage` if given, else `result`)."""
    if payment_hash is not None:
        request, _ = plugin.held.pop(payment_hash)
    else:
        _, (request, _) = plugin.held.popitem()

    if preimage is not None:
        res = {"result": "resolve", "payment_key": preimage}
    else:
        res = {"result": result or "continue"}
        if forward_to is not None:
            res["forward_to"] = forward_to
        if payload is not None:
            res["payload"] = payload
        if failure_message is not None:
            res["failure_message"] = failure_message

    request.set_result(res)
    return {}


@plugin.init()
def init(options, **kwargs):
    plugin.held = {}
    plugin.hold_all = options["htlc-hold-all"]


plugin.run()
