"""Deterministic authority: model text never overrides these checks."""

import ipaddress
from urllib.parse import urlsplit

from app.models.action import CATALOGUE


class PolicyEngine:
    def __init__(self, settings):
        self.settings = settings
        self.rules = settings.policy

    def _protected_ip(self, address):
        address = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
        return (address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local
                or any(address in ipaddress.ip_network(c) for c in self.rules["protected_cidrs"]))

    def evaluate(self, code, target, parameters, origin, confidence, mode):
        spec = CATALOGUE[code]
        if code in self.rules["disabled_actions"]:
            return "denied", "Action is disabled by configuration"
        if origin == "ai" and code in {"NET-02", "IAM-02", "INC-06", "INC-05", "NOT-03", "NOT-05"}:
            return "denied", "This action needs a human-selected target or removes containment"
        if spec.target == "username" and target.casefold() in {x.casefold() for x in self.rules["protected_users"]}:
            return "denied", "Protected account"
        if spec.target == "ip":
            address = ipaddress.ip_address(target)
            if self._protected_ip(address):
                return "denied", "Protected network address"
            if mode == "live" and spec.adapter != "internal" and not any(
                address in ipaddress.ip_network(c) for c in self.rules["allowed_live_cidrs"]
            ):
                return "denied", "Address is outside configured live scope"
        if spec.target in {"domain", "url"}:
            host = (target if spec.target == "domain" else urlsplit(target).hostname).rstrip(".").lower()
            if any(host == p or host.endswith("." + p) for p in self.rules["protected_domains"]):
                return "denied", "Protected domain"
            try:
                if self._protected_ip(ipaddress.ip_address(host)):
                    return "denied", "Protected address in hostname/URL"
            except ValueError:
                pass
        if spec.target == "port" and target in self.rules["protected_ports"]:
            return "denied", "Protected management port"
        if mode == "live" and spec.target == "host_id" and target not in self.rules["allowed_host_ids"]:
            return "denied", "Host is outside configured live scope"
        if mode == "live" and spec.target == "service" and target not in self.rules["allowed_services"]:
            return "denied", "Service is outside configured live scope"
        # External controls always require an administrator, including simulation.
        if spec.adapter != "internal":
            return "pending_approval", "Administrator approval is required for target-system actions"
        if code not in self.rules["auto_internal_actions"]:
            return "pending_approval", "Incident operation requires review"
        if origin == "ai" and confidence < self.rules["minimum_ai_confidence"] and code not in {"INC-01", "INC-07", "NOT-01", "NOT-03"}:
            return "pending_approval", "Low model self-confidence; human review required"
        return "ready", "Allowed local incident/notification operation"
