"""Generic router monitor: Flask API, settings and SNMP tools.

Runs a background SNMP/SSH poller plus a trap receiver, serves the
dashboard, and exposes a sanitized configuration API. Secrets never leave
the server: ``/api/config`` blanks them and only reports ``*_set`` flags.
SNMP SET stays disabled unless ``router.snmp.allow_set`` is true.
"""

import asyncio
import copy
import os
import re
import sys
import threading

from flask import Flask, jsonify, render_template, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from config.config import ConfigError, ConfigManager
from database.database import Store
from collectors.collector import Monitor
from collectors.traps import TrapReceiver
from snmp.snmp_client import SNMPClient, SNMPError

OID_RE = re.compile(r"^[0-9]+(\.[0-9]+)*$")

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.config["JSON_SORT_KEYS"] = False

manager = ConfigManager()
_initial = manager.current()
store = Store(
    os.path.join(BASE_DIR, "data", "router.db"),
    retention_hours=_initial["retention_hours"],
)

_state_lock = threading.Lock()
monitor = None
trap = None


# --------------------------------------------------------------- services
def _current_monitor():
    with _state_lock:
        return monitor


def _current_trap():
    with _state_lock:
        return trap


def _stop_services():
    global monitor, trap
    with _state_lock:
        old_monitor, old_trap = monitor, trap
        monitor = None
        trap = None
    if old_trap:
        old_trap.stop()
        old_trap.join(timeout=2)
    if old_monitor:
        old_monitor.stop()
        old_monitor.join(timeout=4)


def _start_services():
    global monitor, trap
    cfg = manager.current()
    store.retention = max(1, int(cfg["retention_hours"])) * 3600
    new_monitor = Monitor(cfg, store)
    new_trap = TrapReceiver(cfg["traps"], store)
    new_trap.start()
    new_monitor.start()
    with _state_lock:
        monitor = new_monitor
        trap = new_trap


def _restart_services():
    _stop_services()
    _start_services()


# ----------------------------------------------------------------- helpers
def _clean_text(value, limit=200):
    return str(value if value is not None else "").strip()[:limit]


def _clean_oid(value):
    oid = _clean_text(value, 200).lstrip(".")
    return oid if OID_RE.match(oid) else ""


def _probe_router(payload):
    """Merge non-secret overrides from the settings form onto stored config.

    Blank secrets keep the stored value; the browser never receives or
    resends the stored secret.
    """
    current = manager.current()["router"]
    ip = _clean_text(payload.get("ip"), 120) or current["ip"]
    try:
        port = int(payload.get("port") or current.get("port") or 161)
    except (TypeError, ValueError):
        port = 161
    if not 1 <= port <= 65535:
        port = 161

    snmp = copy.deepcopy(current["snmp"])
    incoming = payload.get("snmp") or {}
    if not isinstance(incoming, dict):
        incoming = {}
    for key in ("version", "community_get"):
        value = _clean_text(incoming.get(key))
        if value:
            snmp[key] = value
    for key in ("timeout", "retries"):
        if incoming.get(key) not in (None, ""):
            snmp[key] = incoming[key]
    v3_in = incoming.get("v3") or {}
    if isinstance(v3_in, dict):
        v3 = snmp.setdefault("v3", {})
        for key in ("username", "level", "auth_protocol",
                    "priv_protocol", "context"):
            value = _clean_text(v3_in.get(key))
            if value:
                v3[key] = value
        for key in ("auth_password", "priv_password"):
            value = str(v3_in.get(key) or "")
            if value:
                v3[key] = value
    return ip, port, snmp


def _probe_client(payload):
    ip, port, snmp = _probe_router(payload)
    return SNMPClient(ip, snmp, port)


@app.after_request
def _security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ------------------------------------------------------------------- pages
@app.route("/")
def index():
    return render_template("index.html")


# --------------------------------------------------------------------- api
@app.get("/api/status")
def api_status():
    current = _current_monitor()
    if current is None:
        return jsonify({"ok": False, "error": "monitor not running"}), 503
    snapshot = current.snapshot()
    snapshot["traps"] = store.recent_traps(30)
    snapshot.setdefault("alerts", store.recent_alerts(30))
    trap_runtime = _current_trap()
    snapshot.setdefault("sources", {})["traps"] = (
        trap_runtime.status() if trap_runtime else {"enabled": False}
    )
    snapshot["web"] = {"refresh_ms": manager.current()["web"]["refresh_ms"]}
    return jsonify(snapshot)


@app.get("/api/config")
def api_config_get():
    return jsonify({"ok": True, "config": manager.sanitized()})


@app.post("/api/config")
def api_config_post():
    payload = request.get_json(silent=True)
    before = manager.current()["web"]
    try:
        manager.save(payload or {})
    except ConfigError as ex:
        return jsonify({"ok": False, "error": str(ex)}), 400
    except Exception:
        return jsonify({"ok": False, "error": "could not save configuration"}), 500

    _restart_services()
    after = manager.current()["web"]
    note = ""
    if before.get("host") != after.get("host") or before.get("port") != after.get("port"):
        note = "Web host/port changed - restart app.py to rebind the server."
    return jsonify(
        {
            "ok": True,
            "config": manager.sanitized(),
            "restarted": True,
            "note": note,
        }
    )


@app.post("/api/snmp/test")
def api_snmp_test():
    payload = request.get_json(silent=True) or {}
    try:
        client = _probe_client(payload)
        info = asyncio.run(client.probe())
    except SNMPError as ex:
        return jsonify({"ok": False, "error": str(ex)[:300]})
    except Exception as ex:
        return jsonify({"ok": False, "error": f"{type(ex).__name__}: {ex}"[:300]})
    return jsonify({"ok": True, "info": info})


@app.post("/api/snmp/get")
def api_snmp_get():
    payload = request.get_json(silent=True) or {}
    oid = _clean_oid(payload.get("oid"))
    if not oid:
        return jsonify({"ok": False, "error": "Enter a numeric OID, e.g. 1.3.6.1.2.1.1.1.0"}), 400
    walk = bool(payload.get("walk"))
    try:
        max_rows = int(payload.get("max_rows") or 100)
    except (TypeError, ValueError):
        max_rows = 100
    max_rows = max(1, min(500, max_rows))

    try:
        client = _probe_client(payload)
        if walk:
            rows = asyncio.run(client.walk(oid, max_rows=max_rows))
            values = [{"oid": name, "value": value} for name, value in rows]
        else:
            value = asyncio.run(client.get(oid))
            values = [{"oid": oid, "value": value.prettyPrint()}]
    except SNMPError as ex:
        return jsonify({"ok": False, "error": str(ex)[:300]})
    except Exception as ex:
        return jsonify({"ok": False, "error": f"{type(ex).__name__}: {ex}"[:300]})
    return jsonify({"ok": True, "walk": walk, "rows": values})


@app.post("/api/snmp/set")
def api_snmp_set():
    stored = manager.current()["router"]
    snmp = stored["snmp"]
    if not snmp.get("allow_set"):
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "SNMP SET is disabled. Enable router.snmp.allow_set "
                    "in Settings first; writing to a live device is risky.",
                }
            ),
            403,
        )
    payload = request.get_json(silent=True) or {}
    oid = _clean_oid(payload.get("oid"))
    if not oid:
        return jsonify({"ok": False, "error": "Enter a numeric OID"}), 400
    value = payload.get("value")
    if value in (None, ""):
        return jsonify({"ok": False, "error": "A value is required"}), 400
    value_type = _clean_text(payload.get("type"), 20) or "string"

    try:
        client = SNMPClient(stored["ip"], snmp, stored.get("port", 161))
        result = asyncio.run(client.set(oid, value, value_type))
    except SNMPError as ex:
        return jsonify({"ok": False, "error": str(ex)[:300]})
    except Exception as ex:
        return jsonify({"ok": False, "error": f"{type(ex).__name__}: {ex}"[:300]})
    return jsonify({"ok": True, "rows": result})


@app.get("/api/host/<ip>/history")
def api_host_history(ip):
    try:
        minutes = int(request.args.get("minutes", 60))
    except (TypeError, ValueError):
        minutes = 60
    minutes = max(5, min(1440, minutes))
    samples = store.host_history(ip, minutes=minutes)
    return jsonify({"ok": True, "ip": ip, "minutes": minutes, "samples": samples})


@app.get("/api/events")
def api_events():
    try:
        limit = int(request.args.get("limit", 100))
    except (TypeError, ValueError):
        limit = 100
    limit = max(1, min(500, limit))
    return jsonify({"ok": True, "alerts": store.recent_alerts(limit)})


@app.get("/api/traps")
def api_traps():
    try:
        limit = int(request.args.get("limit", 100))
    except (TypeError, ValueError):
        limit = 100
    limit = max(1, min(500, limit))
    return jsonify({"ok": True, "traps": store.recent_traps(limit)})


@app.get("/api/health")
def api_health():
    current = _current_monitor()
    trap_runtime = _current_trap()
    monitor_status = {"running": bool(current and current.is_alive())}
    if current:
        snapshot = current.snapshot()
        monitor_status.update(
            {
                "ok": snapshot.get("ok"),
                "error": snapshot.get("error"),
                "stale_s": snapshot.get("stale_s"),
                "cycle": snapshot.get("cycle"),
            }
        )
    return jsonify(
        {
            "ok": bool(monitor_status.get("running")),
            "monitor": monitor_status,
            "traps": trap_runtime.status() if trap_runtime else None,
        }
    )


if __name__ == "__main__":
    cfg = manager.current()
    web = cfg["web"]
    _start_services()
    try:
        app.run(
            host=web.get("host") or "0.0.0.0",
            port=int(web.get("port") or 7788),
            threaded=True,
            use_reloader=False,
        )
    finally:
        _stop_services()
