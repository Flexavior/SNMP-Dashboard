"""SNMP trap receiver (SNMPv1 / v2c) on a configurable UDP port.

Listening for traps lets the router's link up/down and other notifications
show up on the dashboard alongside traffic. Stock ASUSWRT is sparse about
sending traps, but the receiver also accepts traps from any LAN device.
"""

import socket
import threading
import time

from pyasn1.codec.ber import decoder as ber_decoder
from pysnmp.proto import api as proto_api

TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"

STANDARD_TRAPS = {
    "1.3.6.1.6.3.1.1.5.1": "coldStart",
    "1.3.6.1.6.3.1.1.5.2": "warmStart",
    "1.3.6.1.6.3.1.1.5.3": "linkDown",
    "1.3.6.1.6.3.1.1.5.4": "linkUp",
    "1.3.6.1.6.3.1.1.5.5": "authenticationFailure",
    "1.3.6.1.6.3.1.1.5.6": "egpNeighborLoss",
}

V1_GENERIC = {
    0: "coldStart",
    1: "warmStart",
    2: "linkDown",
    3: "linkUp",
    4: "authenticationFailure",
    5: "egpNeighborLoss",
    6: "enterpriseSpecific",
}


def _call(objects, names, *args):
    for name in names:
        method = getattr(objects, name, None)
        if callable(method):
            try:
                return method(*args)
            except TypeError:
                continue
    return None


def _decode_message(module, data):
    message = module.Message()
    from_binary = getattr(message, "fromBinary", None)
    if callable(from_binary):
        from_binary(data)
        return message
    message, _ = ber_decoder.decode(data, asn1Spec=message)
    return message


def _component(pdu, name):
    try:
        return pdu.getComponentByName(name)
    except Exception:
        return None


def parse_trap(data):
    """Decode a raw SNMPv1/v2c trap datagram. Returns dict or None."""
    try:
        version = _call(proto_api, ("decodeMessageVersion",
                                    "decode_message_version"), data)
    except Exception:
        return None
    if version not in (0, 1):
        return None

    module = proto_api.v1 if version == 0 else proto_api.v2c
    try:
        message = _decode_message(module, data)
    except Exception:
        return None

    pdu = _call(module.apiMessage, ("get_pdu", "getPDU"), message)
    if pdu is None:
        return None

    varbinds = []
    try:
        raw_varbinds = _call(
            module.apiPDU, ("get_var_binds", "get_varbinds", "getVarBinds"), pdu
        ) or []
        for item in raw_varbinds:
            varbinds.append(
                {
                    "oid": item[0].prettyPrint(),
                    "value": item[1].prettyPrint(),
                }
            )
    except Exception:
        pass

    trap_oid = None
    uptime = None
    for item in varbinds:
        if item["oid"] == TRAP_OID:
            trap_oid = item["value"]
        elif item["oid"] == SYS_UPTIME:
            uptime = item["value"]

    if version == 0:
        try:
            generic = int(_component(pdu, "generic-trap"))
            specific = int(_component(pdu, "specific-trap"))
            enterprise = _component(pdu, "enterprise").prettyPrint()
            name = V1_GENERIC.get(generic, f"trap-{generic}")
            trap_oid = f"{enterprise}.0.{generic}.{specific}"
        except Exception:
            name = "SNMPv1 trap"
    else:
        name = STANDARD_TRAPS.get(trap_oid or "")

    if not name:
        name = "Enterprise-specific trap" if trap_oid else "SNMP trap"

    return {
        "ts": time.time(),
        "version": "1" if version == 0 else "2c",
        "oid": trap_oid,
        "message": name,
        "uptime": uptime,
        "varbinds": varbinds,
    }


class TrapReceiver(threading.Thread):
    def __init__(self, cfg, store, on_trap=None):
        super().__init__(daemon=True, name="trap-receiver")
        self.enabled = bool(cfg.get("enabled", True))
        self.port = int(cfg.get("listen_port", 162))
        self.store = store
        self.on_trap = on_trap
        self._stop = threading.Event()
        self._sock = None
        self.listening = False
        self.error = None if self.enabled else "disabled"
        self.count = 0
        self.last_ts = 0
        self.last_source = None

    def run(self):
        if not self.enabled:
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", self.port))
            sock.settimeout(1.0)
            self._sock = sock
            self.listening = True
            self.error = None
        except OSError as ex:
            self.listening = False
            self.error = f"cannot bind UDP {self.port}: {ex}"
            return

        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            event = parse_trap(data)
            if not event:
                continue
            event["src"] = addr[0]
            self.count += 1
            self.last_ts = event["ts"]
            self.last_source = addr[0]
            try:
                self.store.add_trap(event)
            except Exception:
                pass
            if self.on_trap:
                try:
                    self.on_trap(event)
                except Exception:
                    pass

        try:
            sock.close()
        except Exception:
            pass

    def stop(self):
        self._stop.set()

    def status(self):
        return {
            "enabled": self.enabled,
            "listening": self.listening,
            "port": self.port,
            "count": self.count,
            "last_ts": self.last_ts,
            "last_source": self.last_source,
            "error": self.error,
        }
