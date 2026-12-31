"""Rule loader and condition evaluator for the integrated IDS."""
from __future__ import annotations
import glob, math, os, re
from functools import lru_cache
from typing import Any, Dict
import yaml

RULE_TYPES = {"match", "threshold", "distinct_count", "sequence"}
SEVERITIES = ["low", "medium", "high", "critical"]

class RuleError(Exception):
    pass

@lru_cache(maxsize=512)
def _rx(pattern: str):
    return re.compile(pattern, re.IGNORECASE)

def _s(x: Any) -> str:
    return "" if x is None else str(x).lower()

def _num(x: Any):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None

def _cmp(a, b, fn):
    a, b = _num(a), _num(b)
    return a is not None and b is not None and fn(a, b)

OPS = {
    "eq": lambda a, b: _s(a) == _s(b),
    "ne": lambda a, b: _s(a) != _s(b),
    "in": lambda a, b: _s(a) in [_s(i) for i in b],
    "nin": lambda a, b: _s(a) not in [_s(i) for i in b],
    "contains": lambda a, b: _s(b) in _s(a),
    "contains_any": lambda a, b: any(_s(i) in _s(a) for i in b),
    "startswith": lambda a, b: _s(a).startswith(_s(b)),
    "endswith": lambda a, b: _s(a).endswith(_s(b)),
    "regex": lambda a, b: a is not None and _rx(str(b)).search(str(a)) is not None,
    "gt": lambda a, b: _cmp(a, b, lambda x, y: x > y),
    "gte": lambda a, b: _cmp(a, b, lambda x, y: x >= y),
    "lt": lambda a, b: _cmp(a, b, lambda x, y: x < y),
    "lte": lambda a, b: _cmp(a, b, lambda x, y: x <= y),
    "exists": lambda a, b: (a is not None) == bool(b),
}

def get_field(event: Dict[str, Any], name: str):
    if name in event:
        return event[name]
    cur: Any = event
    for part in name.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur

def match_conditions(event: Dict[str, Any], conditions):
    for key, expected in (conditions or {}).items():
        field, _, op = key.partition("|")
        if not op:
            op = "in" if isinstance(expected, list) else "eq"
        actual = get_field(event, field)
        try:
            if not OPS[op](actual, expected):
                return False
        except Exception:
            return False
    return True

def rule_matches(event, rule):
    allowed = rule.get("log_type")
    if allowed and event.get("log_type") not in (allowed if isinstance(allowed, list) else [allowed]):
        return False
    if not match_conditions(event, rule.get("conditions")):
        return False
    any_of = rule.get("any_of")
    return not any_of or any(match_conditions(event, group) for group in any_of)

def _validate_conditions(conditions, where):
    if conditions is None:
        return
    if not isinstance(conditions, dict):
        raise RuleError(f"{where} conditions must be a mapping")
    for key, expected in conditions.items():
        if not isinstance(key, str) or not key.strip():
            raise RuleError(f"{where} condition field must be non-empty text")
        field, separator, operator = key.partition("|")
        field = field.strip()
        if not field or (separator and (not operator or "|" in operator)):
            raise RuleError(f"{where} has an invalid condition key {key!r}")
        operator = operator or ("in" if isinstance(expected, list) else "eq")
        if operator not in OPS:
            raise RuleError(f"{where} unknown operator '{operator}'")
        if operator in {"in", "nin", "contains_any"} and not isinstance(expected, list):
            raise RuleError(f"{where} operator '{operator}' requires a list value")
        if operator == "exists" and type(expected) is not bool:
            raise RuleError(f"{where} operator 'exists' requires a boolean value")
        if operator == "regex":
            if not isinstance(expected, str):
                raise RuleError(f"{where} operator 'regex' requires a string pattern")
            try:
                re.compile(expected, re.IGNORECASE)
            except re.error as exc:
                raise RuleError(f"{where} contains an invalid regular expression: {exc}") from exc
        if operator in {"gt", "gte", "lt", "lte"}:
            if type(expected) not in {int, float} or not math.isfinite(expected):
                raise RuleError(f"{where} operator '{operator}' requires a finite numeric value")


def _validate(rule, src):
    if not isinstance(rule, dict):
        raise RuleError(f"{src}: every rule must be a mapping")
    where = f"{src}: rule '{rule.get('id', '?')}'"
    for key in ("id", "name", "severity", "type"):
        if not isinstance(rule.get(key), str) or not rule[key].strip():
            raise RuleError(f"{where} missing or invalid '{key}'")
    if rule["type"] not in RULE_TYPES:
        raise RuleError(f"{where} bad type '{rule['type']}'")
    if rule["severity"] not in SEVERITIES:
        raise RuleError(f"{where} bad severity '{rule['severity']}'")

    if "log_type" in rule:
        value = rule["log_type"]
        if not ((isinstance(value, str) and value.strip()) or
                (isinstance(value, list) and value and all(isinstance(x, str) and x.strip() for x in value))):
            raise RuleError(f"{where} log_type must be a non-empty string or list of strings")
    if "enabled" in rule and type(rule["enabled"]) is not bool:
        raise RuleError(f"{where} enabled must be a boolean")

    if rule["type"] in {"threshold", "distinct_count", "sequence"}:
        window = rule.get("window")
        if type(window) not in {int, float} or not math.isfinite(window) or window <= 0:
            raise RuleError(f"{where} window must be a positive finite number")
    if rule["type"] in {"threshold", "distinct_count"}:
        threshold = rule.get("threshold")
        if type(threshold) is not int or threshold <= 0:
            raise RuleError(f"{where} threshold must be a positive integer")
    if rule["type"] == "distinct_count" and (not isinstance(rule.get("field"), str) or not rule["field"].strip()):
        raise RuleError(f"{where} distinct_count rules need a non-empty field")
    if rule["type"] == "sequence":
        steps = rule.get("steps")
        if not isinstance(steps, list) or not steps:
            raise RuleError(f"{where} sequence rules need a non-empty steps list")
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                raise RuleError(f"{where} step {index + 1} must be a mapping")
            count = step.get("count", 1)
            if type(count) is not int or count <= 0:
                raise RuleError(f"{where} step {index + 1} count must be a positive integer")
            if "conditions" not in step or not isinstance(step["conditions"], dict) or not step["conditions"]:
                raise RuleError(f"{where} step {index + 1} needs non-empty conditions")

    group_by = rule.get("group_by")
    if group_by is not None and not ((isinstance(group_by, str) and group_by.strip()) or
            (isinstance(group_by, list) and all(isinstance(x, str) and x.strip() for x in group_by))):
        raise RuleError(f"{where} group_by must be a field name or list of field names")
    if isinstance(group_by, list) and not group_by:
        raise RuleError(f"{where} group_by must not be an empty list")

    _validate_conditions(rule.get("conditions"), where)
    any_of = rule.get("any_of")
    if any_of is not None:
        if not isinstance(any_of, list) or not any_of or not all(isinstance(group, dict) and group for group in any_of):
            raise RuleError(f"{where} any_of must be a non-empty list of condition mappings")
        for group in any_of:
            _validate_conditions(group, where)
    for index, step in enumerate(rule.get("steps") or []):
        _validate_conditions(step.get("conditions"), f"{where} step {index + 1}")

_LIST_REF = re.compile(r"\$lists\.([A-Za-z0-9_]+)$")

def _resolve(value, lists, where):
    if isinstance(value, str):
        m = _LIST_REF.fullmatch(value)
        if m:
            if m.group(1) not in lists:
                raise RuleError(f"{where} references undefined $lists.{m.group(1)}")
            return list(lists[m.group(1)])
    return value

def _resolve_rule(rule, lists, src):
    where = f"{src}: rule '{rule.get('id', '?')}'"
    groups = [rule.get("conditions")]
    any_of = rule.get("any_of")
    if isinstance(any_of, list):
        groups.extend(any_of)
    steps = rule.get("steps")
    if isinstance(steps, list):
        groups.extend(step.get("conditions") for step in steps if isinstance(step, dict))
    for conditions in groups:
        if not isinstance(conditions, dict):
            continue  # _validate emits the actionable shape error after resolution.
        for key in list(conditions):
            conditions[key] = _resolve(conditions[key], lists, where)
    if isinstance(rule.get("group_by"), str):
        rule["group_by"] = [rule["group_by"]]

def load_rules(rules_dir, lists=None):
    lists = lists or {}
    files = sorted(glob.glob(os.path.join(rules_dir, "*.yml")) + glob.glob(os.path.join(rules_dir, "*.yaml")))
    if not files:
        raise RuleError(f"No YAML rule files found in {rules_dir}")
    rules, seen = [], set()
    for fp in files:
        try:
            with open(fp, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
        except yaml.YAMLError as exc:
            raise RuleError(f"{os.path.basename(fp)} YAML error: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("rules", []), list):
            raise RuleError(f"{os.path.basename(fp)} must contain a rules list")
        for rule in doc["rules"]:
            if not isinstance(rule, dict):
                raise RuleError(f"{os.path.basename(fp)} contains a non-object rule")
            _resolve_rule(rule, lists, os.path.basename(fp))
            _validate(rule, os.path.basename(fp))
            if rule["id"] in seen:
                raise RuleError(f"Duplicate rule id {rule['id']}")
            seen.add(rule["id"])
            if rule.get("enabled", True):
                rule["_file"] = os.path.basename(fp)
                rules.append(rule)
    return rules
