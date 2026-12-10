#!/usr/bin/env python3
"""Plugin which reorders askrene requests to simulate an asynchronous askrene.

It holds each `askrene-create-layer` for a non-persistent layer until either a
request which populates that layer arrives (which is then let through first),
or a timeout expires.  A caller which doesn't wait for the layer creation to
complete before populating it will thus get "Unknown layer" errors.
"""

from pyln.client import Plugin
from threading import Lock, Timer


plugin = Plugin()
lock = Lock()
held = {}

POPULATE_METHODS = ("askrene-create-channel", "askrene-update-channel")


def release(layer):
    with lock:
        request = held.pop(layer, None)
    if request is not None:
        plugin.log("releasing askrene-create-layer {}".format(layer))
        request.set_result({"result": "continue"})


def on_rpc_command(plugin, rpc_command, request, **kwargs):
    method = rpc_command["method"]
    params = rpc_command["params"]
    layer = params.get("layer") if isinstance(params, dict) else None

    if method == "askrene-create-layer":
        if layer is not None and not params.get("persistent", False):
            plugin.log("holding askrene-create-layer {}".format(layer))
            with lock:
                held[layer] = request
            Timer(plugin.timeout, release, args=[layer]).start()
            return
    elif method in POPULATE_METHODS:
        with lock:
            reorder = layer in held
        request.set_result({"result": "continue"})
        if reorder:
            plugin.log("{} for {} overtook its layer creation".format(method, layer))
            release(layer)
        return

    request.set_result({"result": "continue"})


# async_hook() doesn't take filters, so register it by hand.
plugin.add_hook(
    "rpc_command",
    on_rpc_command,
    background=True,
    filters=["askrene-create-layer"] + list(POPULATE_METHODS),
)


@plugin.init()
def init(options, **kwargs):
    plugin.timeout = float(options["askrene-reorder-timeout"])


plugin.add_option(
    "askrene-reorder-timeout",
    "1",
    "Seconds to hold askrene-create-layer before releasing it",
)

plugin.run()
