"""Native Linux enforcement in an explicitly initialized, dedicated nftables table."""

import copy
import ipaddress
import platform
from pathlib import Path

from app.actions.process_runner import run_bounded
from app.errors import AdapterError, ConflictError
from app.utils import canonical, digest, strict_json

TABLE = "siem_response"
SUPPORTED = {"NET-01", "NET-02", "NET-05", "NET-06"}


def subset(expected, actual):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(k in actual and subset(v, actual[k]) for k, v in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and all(any(subset(e, a) for a in actual) for e in expected)
    return expected == actual


class NftablesAdapter:
    name = "nftables"

    def __init__(self, settings):
        self.settings = settings

    def _call(self, args, input_text=""):
        path = self.settings["nft_binary"]
        if platform.system() != "Linux" or not Path(path).is_absolute():
            raise AdapterError("The nftables adapter requires Linux and an absolute nft executable path")
        return run_bounded([path, *args], input_text, self.settings["adapter_timeout_seconds"])

    def initialize(self):
        # create, not add: fail if another table already owns this name.
        script = "create table inet siem_response\n"
        for chain, hook in (("input", "input"), ("output", "output"), ("forward", "forward")):
            script += f"add chain inet siem_response {chain} {{ type filter hook {hook} priority -10; policy accept; }}\n"
        self._call(["-f", "-"], script)
        return {"table": TABLE, "initialized": True, "rules_added": 0}

    def _rules(self, prefix):
        response = strict_json(self._call(["-j", "-n", "list", "table", "inet", TABLE]), 262144)
        tables = [item["table"] for item in response["nftables"] if "table" in item]
        if len(tables) != 1 or "dormant" in tables[0].get("flags", []):
            raise AdapterError("Dedicated nftables table is missing or inactive")
        chains = [item["chain"] for item in response["nftables"] if "chain" in item]
        for name in ("input", "output", "forward"):
            if not any(chain.get("name") == name and chain.get("hook") == name and
                       chain.get("type") == "filter" and chain.get("prio") == -10 for chain in chains):
                raise AdapterError("Dedicated nftables base chains do not match the initialized configuration")
        rules = [item["rule"] for item in response["nftables"] if "rule" in item]
        for rule in rules:
            if not rule.get("comment", "").startswith("sr:") or rule.get("expr", [])[-1:] != [{"drop": None}]:
                raise AdapterError("Dedicated nftables table contains unmanaged rules; review its ownership")
        return [rule for rule in rules if rule.get("comment", "").startswith(prefix)]

    @staticmethod
    def _clean(rule):
        return {k: copy.deepcopy(v) for k, v in rule.items() if k not in {"handle", "index", "position"}}

    def prepare(self, action):
        if action["code"] not in SUPPORTED:
            raise AdapterError("This action requires a configured target-system plugin")
        prefix = "sr:" + digest(action["resource_key"])[:20] + ":"
        before = self._rules(prefix)
        after = []
        code, target, p = action["code"], action["target"], action["parameters"]
        if code != "NET-02":
            if code == "NET-05":
                matches = [(c, [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": p["protocol"]}},
                                 {"match": {"op": "==", "left": {"payload": {"protocol": p["protocol"], "field": "dport"}},
                                            "right": target}}]) for c in ("input", "output", "forward")]
            else:
                protocol = "ip" if ipaddress.ip_address(target).version == 4 else "ip6"
                matches = [(c, [{"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}},
                                           "right": target}}]) for c, field in
                           (("input", "saddr"), ("output", "daddr"), ("forward", "saddr"), ("forward", "daddr"))]
            for chain, expressions in matches:
                if code == "NET-06":
                    expressions.append({"limit": {"rate": p["packets_per_second"], "per": "second",
                                                   "burst": p["packets_per_second"], "inv": True}})
                expressions.append({"drop": None})
                after.append({"family": "inet", "table": TABLE, "chain": chain, "expr": expressions,
                              "comment": prefix + action["id"]})
        return {"prefix": prefix, "before": before, "after": after}

    def _replace(self, current, desired):
        batch = [{"delete": {"rule": {k: rule[k] for k in ("family", "table", "chain", "handle")}}} for rule in current]
        batch.extend({"add": {"rule": self._clean(rule)}} for rule in desired)
        if batch:
            self._call(["-j", "-f", "-"], canonical({"nftables": batch}))

    def apply(self, action, receipt):
        current = self._rules(receipt["prefix"])
        if canonical(current) != canonical(receipt["before"]):
            raise ConflictError("Firewall changed after preparation")
        self._replace(current, receipt["after"])
        return {"table": TABLE, "scope": "traffic traversing this Linux host only"}

    def verify(self, action, receipt, rollback=False):
        current = self._rules(receipt["prefix"])
        expected = receipt["before"] if rollback else receipt["after"]
        ok = len(current) == len(expected) and all(any(subset(self._clean(e), a) for a in current) for e in expected)
        return {"verified": ok, "owned_rules": len(current), "table": TABLE}

    def rollback(self, action, receipt):
        if not self.verify(action, receipt)["verified"]:
            raise ConflictError("Firewall state changed; rollback refused")
        self._replace(self._rules(receipt["prefix"]), receipt["before"])
        return {"restored": True}
