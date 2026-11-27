"""Configuration load, validation and save for the router dashboard.

The config file is the single source of truth. Secrets are never sent to
the browser: ``sanitized()`` blanks them and adds ``*_set`` flags so the
settings form can show "stored" placeholders. Saving with a blank secret
keeps the existing value.
"""

import copy
import ipaddress
import json
import os
import tempfile
import threading

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEFAULTS = {
    "site": {"name": "My Network"},
    "router": {
        "name": "Router",
        "ip": "192.168.1.1",
        "port": 161,
        "snmp": {
            "version": "2c",
            "community_get": "public",
            "community_set": "",
            "v3": {
                "username": "",
                "level": "authPriv",
                "auth_protocol": "SHA",
                "auth_password": "",
                "priv_protocol": "AES",
                "priv_password": "",
                "context": "",
            },
            "timeout": 2,
            "retries": 1,
            "allow_set": False,
        },
        "wan_if": 0,
        "lan_if": 0,
        "wan_if_name": "",
        "lan_if_name": "",
    },
    "lan_cidr": "192.168.1.0/24",
    "aliases": {},
    "poll_interval": 5,
    "history_interval": 15,
    "retention_hours": 24,
    "dns": {
        "enabled": True,
        "mdns": True,
        "nbns": True,
        "servers": [],
        "fallback": ["1.1.1.1"],
        "timeout": 2.0,
        "cache_ttl": 900,
    },
    "traps": {"enabled": True, "listen_port": 1162},
    "thresholds": {
        "wan_mbps_warn": 50,
        "wan_mbps_crit": 100,
        "host_mbps_warn": 20,
        "host_mbps_crit": 50,
        "host_conns_warn": 200,
        "alert_cooldown_s": 300,
    },
    "ssh_flows": {
        "enabled": False,
        "port": 22,
        "username": "admin",
        "password": "",
    },
    "web": {"host": "0.0.0.0", "port": 7788, "refresh_ms": 3000},
    "ui": {"max_flows": 150, "max_hosts": 200},
}

AUTH_PROTOCOLS = ("MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512")
PRIV_PROTOCOLS = ("DES", "3DES", "AES", "AES192", "AES256")
LEVELS = ("noAuthNoPriv", "authNoPriv", "authPriv")
VERSIONS = ("1", "2c", "3")

SECRET_PATHS = (
    ("router", "snmp", "community_get"),
    ("router", "snmp", "community_set"),
    ("router", "snmp", "v3", "auth_password"),
    ("router", "snmp", "v3", "priv_password"),
    ("ssh_flows", "password"),
)


class ConfigError(Exception):
    pass


def deep_merge(base, override):
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _get(cfg, path, default=None):
    node = cfg
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return default
        node = node[key]
    return node


def _put(cfg, path, value):
    node = cfg
    for key in path[:-1]:
        node = node.setdefault(key, {})
    node[path[-1]] = value


def _text(value, limit=200):
    return str(value if value is not None else "").strip()[:limit]


def _bool(value):
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _number(value, low, high, default, cast=float):
    try:
        number = cast(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _dns_list(value, fallback):
    if isinstance(value, str):
        value = [part for part in value.replace(";", ",").split(",")]
    if not isinstance(value, list):
        return list(fallback)
    result = []
    for item in value:
        item = _text(item, 120)
        if item:
            result.append(item)
    return result


def _normalise_version(value):
    text = _text(value, 8).lower()
    if text in ("1", "v1"):
        return "1"
    if text in ("3", "v3"):
        return "3"
    return "2c"


class ConfigManager:
    def __init__(self, path=None):
        self.path = path or os.path.join(BASE_DIR, "config", "config.json")
        self._lock = threading.Lock()
        self.data = self._load()

    def _load(self):
        raw = {}
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as handle:
                try:
                    raw = json.load(handle) or {}
                except ValueError as ex:
                    raise ConfigError(f"config.json is not valid JSON: {ex}")
        if not isinstance(raw, dict):
            raise ConfigError("config.json must contain a JSON object")
        return deep_merge(DEFAULTS, raw)

    def current(self):
        with self._lock:
            return copy.deepcopy(self.data)

    def sanitized(self):
        with self._lock:
            data = copy.deepcopy(self.data)
        for path in SECRET_PATHS:
            _put(data, path, "")
        snmp = data["router"]["snmp"]
        snmp["community_get_set"] = bool(_get(self.data, ("router", "snmp", "community_get")))
        snmp["community_set_set"] = bool(_get(self.data, ("router", "snmp", "community_set")))
        v3 = snmp["v3"]
        v3["auth_password_set"] = bool(_get(self.data, ("router", "snmp", "v3", "auth_password")))
        v3["priv_password_set"] = bool(_get(self.data, ("router", "snmp", "v3", "priv_password")))
        data["ssh_flows"]["password_set"] = bool(_get(self.data, ("ssh_flows", "password")))
        return data

    def save(self, payload):
        if not isinstance(payload, dict):
            raise ConfigError("payload must be a JSON object")
        with self._lock:
            current = copy.deepcopy(self.data)
            # Blank secrets mean "keep the stored value".
            incoming = copy.deepcopy(payload)
            for path in SECRET_PATHS:
                value = _get(incoming, path)
                if value is None or _text(value, 500) == "":
                    _put(incoming, path, _get(current, path, ""))
            merged = deep_merge(DEFAULTS, incoming)
            merged = self._validate(merged, current)
            self._write(merged)
            self.data = merged
            return copy.deepcopy(merged)

    def _validate(self, cfg, current):
        router = cfg["router"]
        router["name"] = _text(router.get("name"), 80) or "Router"
        router["ip"] = _text(router.get("ip"), 120)
        if not router["ip"]:
            raise ConfigError("Router IP / hostname is required")
        if " " in router["ip"]:
            raise ConfigError("Router IP / hostname must not contain spaces")
        router["port"] = int(_number(router.get("port"), 1, 65535, 161, int))

        snmp = router["snmp"]
        snmp["version"] = _normalise_version(snmp.get("version"))
        snmp["community_get"] = _text(snmp.get("community_get"), 200)
        snmp["community_set"] = _text(snmp.get("community_set"), 200)
        snmp["timeout"] = round(_number(snmp.get("timeout"), 0.5, 30, 2.0), 1)
        snmp["retries"] = int(_number(snmp.get("retries"), 0, 5, 1, int))
        snmp["allow_set"] = _bool(snmp.get("allow_set"))

        v3 = snmp["v3"]
        v3["username"] = _text(v3.get("username"), 80)
        v3["level"] = _text(v3.get("level"), 20)
        if v3["level"] not in LEVELS:
            v3["level"] = "authPriv"
        v3["auth_protocol"] = _text(v3.get("auth_protocol"), 12).upper().replace("AES128", "AES")
        if v3["auth_protocol"] not in AUTH_PROTOCOLS:
            v3["auth_protocol"] = "SHA"
        v3["priv_protocol"] = _text(v3.get("priv_protocol"), 12).upper()
        if v3["priv_protocol"] not in PRIV_PROTOCOLS:
            v3["priv_protocol"] = "AES"
        v3["auth_password"] = _text(v3.get("auth_password"), 500)
        v3["priv_password"] = _text(v3.get("priv_password"), 500)
        v3["context"] = _text(v3.get("context"), 120)

        if snmp["version"] == "3":
            if not v3["username"]:
                raise ConfigError("SNMPv3 requires a username")
            if v3["level"] in ("authNoPriv", "authPriv") and not v3["auth_password"]:
                raise ConfigError("SNMPv3 auth password is required for this level")
            if v3["level"] == "authPriv" and not v3["priv_password"]:
                raise ConfigError("SNMPv3 privacy password is required for authPriv")
        else:
            if not snmp["community_get"]:
                raise ConfigError("SNMP community (get) is required for v1/v2c")
            if snmp["allow_set"] and not (
                snmp["community_set"] or snmp["community_get"]
            ):
                raise ConfigError("SNMP set is enabled but no set community is configured")

        router["wan_if"] = int(_number(router.get("wan_if"), 0, 100000, 0, int))
        router["lan_if"] = int(_number(router.get("lan_if"), 0, 100000, 0, int))
        router["wan_if_name"] = _text(router.get("wan_if_name"), 80)
        router["lan_if_name"] = _text(router.get("lan_if_name"), 80)

        cfg["site"]["name"] = _text(cfg["site"].get("name"), 80) or "My Network"

        try:
            network = ipaddress.ip_network(str(cfg.get("lan_cidr", "")), strict=False)
        except ValueError:
            raise ConfigError("LAN CIDR is not a valid network, e.g. 192.168.1.0/24")
        cfg["lan_cidr"] = str(network)

        aliases = cfg.get("aliases") or {}
        if not isinstance(aliases, dict):
            raise ConfigError("aliases must be an object of IP -> name")
        clean_aliases = {}
        for key, value in list(aliases.items())[:500]:
            key = _text(key, 120)
            value = _text(value, 120)
            if key and value:
                clean_aliases[key] = value
        cfg["aliases"] = clean_aliases

        cfg["poll_interval"] = int(_number(cfg.get("poll_interval"), 1, 120, 5, int))
        cfg["history_interval"] = int(
            _number(cfg.get("history_interval"), 5, 3600, 15, int)
        )
        cfg["retention_hours"] = int(
            _number(cfg.get("retention_hours"), 1, 8760, 24, int)
        )

        dns = cfg["dns"]
        dns["enabled"] = _bool(dns.get("enabled"))
        dns["mdns"] = _bool(dns.get("mdns"))
        dns["nbns"] = _bool(dns.get("nbns"))
        dns["servers"] = _dns_list(dns.get("servers"), [])
        dns["fallback"] = _dns_list(dns.get("fallback"), ["1.1.1.1"])
        dns["timeout"] = round(_number(dns.get("timeout"), 0.5, 15, 2.0), 1)
        dns["cache_ttl"] = int(_number(dns.get("cache_ttl"), 60, 86400, 900, int))

        traps = cfg["traps"]
        traps["enabled"] = _bool(traps.get("enabled"))
        traps["listen_port"] = int(
            _number(traps.get("listen_port"), 1, 65535, 1162, int)
        )

        thresholds = cfg["thresholds"]
        for key in ("wan_mbps_warn", "wan_mbps_crit", "host_mbps_warn",
                    "host_mbps_crit"):
            thresholds[key] = round(_number(thresholds.get(key), 0, 100000, 20), 1)
        thresholds["host_conns_warn"] = int(
            _number(thresholds.get("host_conns_warn"), 1, 100000, 200, int)
        )
        thresholds["alert_cooldown_s"] = int(
            _number(thresholds.get("alert_cooldown_s"), 30, 86400, 300, int)
        )

        ssh_flows = cfg["ssh_flows"]
        ssh_flows["enabled"] = _bool(ssh_flows.get("enabled"))
        ssh_flows["port"] = int(_number(ssh_flows.get("port"), 1, 65535, 22, int))
        ssh_flows["username"] = _text(ssh_flows.get("username"), 80)
        ssh_flows["password"] = _text(ssh_flows.get("password"), 500)
        if ssh_flows["enabled"]:
            if not ssh_flows["username"]:
                raise ConfigError("SSH flow collection requires a username")
            if not ssh_flows["password"]:
                raise ConfigError("SSH flow collection requires a password")

        cfg["web"]["refresh_ms"] = int(
            _number(cfg["web"].get("refresh_ms"), 1000, 30000, 3000, int)
        )
        cfg["web"]["port"] = int(_number(cfg["web"].get("port"), 1, 65535, 7788, int))
        cfg["web"]["host"] = _text(cfg["web"].get("host"), 120) or "0.0.0.0"
        cfg["ui"]["max_flows"] = int(_number(cfg["ui"].get("max_flows"), 10, 2000, 150, int))
        cfg["ui"]["max_hosts"] = int(_number(cfg["ui"].get("max_hosts"), 10, 5000, 200, int))
        return cfg

    def _write(self, cfg):
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        handle, tmp_path = tempfile.mkstemp(
            prefix="config.", suffix=".tmp", dir=folder
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                json.dump(cfg, out, indent=2)
                out.write("\n")
            os.replace(tmp_path, self.path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
