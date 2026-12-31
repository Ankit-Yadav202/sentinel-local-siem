"""Capability-aware dispatch; missing integrations fail before execution."""

from app.actions.endpoint.native import NativeEndpointAdapter, SUPPORTED as ENDPOINT_CODES
from app.actions.identity.managed import ManagedIdentityAdapter
from app.actions.internal import InternalAdapter
from app.actions.network.nftables import NftablesAdapter, SUPPORTED as NFT_CODES
from app.actions.plugin import PluginAdapter
from app.actions.simulation import SimulationAdapter
from app.errors import AdapterError
from app.models.action import CATALOGUE
from app.utils import digest


class Registry:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def adapter(self, action):
        code = action["code"]
        if CATALOGUE[code].adapter == "internal":
            return InternalAdapter(self.db, self.settings), digest({"provider": "internal", "v": 1})
        if action["mode"] == "simulation":
            return SimulationAdapter(self.db), digest({"provider": "simulation", "v": 1})
        plugin = self.settings["plugins"].get(code)
        if plugin:
            return PluginAdapter(plugin, self.settings["adapter_timeout_seconds"], self.db), digest(plugin)
        if code.startswith("IAM-") and self.settings["identity_provider"] == "managed":
            return ManagedIdentityAdapter(self.db, self.settings), digest({"provider": "managed_identity", "v": 1})
        if code in NFT_CODES and self.settings["network_provider"] == "nftables":
            return NftablesAdapter(self.settings), digest({"provider": "nftables", "binary": self.settings["nft_binary"]})
        if code in ENDPOINT_CODES and self.settings["endpoint_provider"] == "native":
            return NativeEndpointAdapter(self.settings, self.db), digest({"provider": "native_endpoint", "binary": self.settings["systemctl_binary"], "host_id": self.settings["local_host_id"]})
        raise AdapterError(f"No live adapter configured for {code}; configure a target-system JSON adapter")

    def capabilities(self):
        result = []
        for code, spec in CATALOGUE.items():
            try:
                adapter, _ = self.adapter({"code": code, "mode": "live"})
                provider = adapter.name
            except AdapterError:
                provider = "integration_required"
            result.append({"code": code, "name": spec.name, "live_provider": provider,
                           "simulation_available": True, "reversible": spec.reversible,
                           "target_entity": spec.target, "required_parameters": list(spec.parameters)})
        return result
