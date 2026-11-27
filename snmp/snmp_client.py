"""Async SNMP client supporting v1, v2c and v3 (auth/privacy).

Used both by the background poller and by the Settings / SNMP Tools
pages (connection test, GET, WALK and optional SET).
"""

import time

from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine,
    CommunityData,
    UsmUserData,
    ContextData,
    ObjectType,
    ObjectIdentity,
    UdpTransportTarget,
    get_cmd,
    set_cmd,
    walk_cmd,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmHMAC128SHA224AuthProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMAC256SHA384AuthProtocol,
    usmHMAC384SHA512AuthProtocol,
    usmDESPrivProtocol,
    usm3DESEDEPrivProtocol,
    usmAesCfb128Protocol,
    usmAesCfb192Protocol,
    usmAesCfb256Protocol,
)
from pysnmp.proto.rfc1902 import (
    Counter32,
    Counter64,
    Gauge32,
    Integer32,
    IpAddress,
    ObjectIdentifier,
    OctetString,
    TimeTicks,
    Unsigned32,
)

from snmp import oids

AUTH_PROTOCOLS = {
    "MD5": usmHMACMD5AuthProtocol,
    "SHA": usmHMACSHAAuthProtocol,
    "SHA224": usmHMAC128SHA224AuthProtocol,
    "SHA256": usmHMAC192SHA256AuthProtocol,
    "SHA384": usmHMAC256SHA384AuthProtocol,
    "SHA512": usmHMAC384SHA512AuthProtocol,
}

PRIV_PROTOCOLS = {
    "DES": usmDESPrivProtocol,
    "3DES": usm3DESEDEPrivProtocol,
    "AES": usmAesCfb128Protocol,
    "AES192": usmAesCfb192Protocol,
    "AES256": usmAesCfb256Protocol,
}

SET_TYPES = {
    "integer": Integer32,
    "string": OctetString,
    "oid": ObjectIdentifier,
    "ipaddress": IpAddress,
    "gauge": Gauge32,
    "timeticks": TimeTicks,
    "unsigned": Unsigned32,
    "counter32": Counter32,
    "counter64": Counter64,
}


class SNMPError(Exception):
    pass


def _build_auth(snmp_cfg, use_set=False):
    version = str(snmp_cfg.get("version", "2c")).lower()
    if version in ("3", "v3"):
        v3 = snmp_cfg.get("v3") or {}
        username = (v3.get("username") or "").strip()
        if not username:
            raise SNMPError("SNMPv3 selected but username is empty")
        level = v3.get("level") or "authPriv"
        auth_pass = v3.get("auth_password") or ""
        priv_pass = v3.get("priv_password") or ""
        auth_proto = AUTH_PROTOCOLS.get(
            str(v3.get("auth_protocol", "SHA")).upper(),
            usmHMACSHAAuthProtocol,
        )
        priv_proto = PRIV_PROTOCOLS.get(
            str(v3.get("priv_protocol", "AES")).upper(),
            usmAesCfb128Protocol,
        )
        if level == "authPriv" and auth_pass and priv_pass:
            return UsmUserData(
                username,
                auth_pass,
                priv_pass,
                authProtocol=auth_proto,
                privProtocol=priv_proto,
            )
        if level in ("authNoPriv", "authPriv") and auth_pass:
            return UsmUserData(
                username,
                auth_pass,
                authProtocol=auth_proto,
            )
        return UsmUserData(username)

    community = snmp_cfg.get("community_get") or "public"
    if use_set:
        community = snmp_cfg.get("community_set") or community
    mp_model = 0 if version in ("1", "v1") else 1
    return CommunityData(community, mpModel=mp_model)


class SNMPClient:
    def __init__(self, ip, cfg, port=161):
        self.ip = ip
        self.port = int(port or 161)
        self.cfg = dict(cfg or {})
        self.version = str(self.cfg.get("version", "2c")).lower()
        self.timeout = float(self.cfg.get("timeout", 2) or 2)
        self.retries = int(self.cfg.get("retries", 1) or 0)
        self.engine = SnmpEngine()
        self._target = None
        self.auth = _build_auth(self.cfg)
        self.auth_set = _build_auth(self.cfg, use_set=True)
        context = (self.cfg.get("v3") or {}).get("context") or ""
        self.context = ContextData(contextName=context) if context else ContextData()

    async def _get_target(self):
        if self._target is None:
            self._target = await UdpTransportTarget.create(
                (self.ip, self.port),
                timeout=self.timeout,
                retries=self.retries,
            )
        return self._target

    async def get(self, oid):
        target = await self._get_target()
        error_indication, error_status, _, var_binds = await get_cmd(
            self.engine,
            self.auth,
            target,
            self.context,
            ObjectType(ObjectIdentity(oid)),
        )
        if error_indication:
            raise SNMPError(str(error_indication))
        if error_status:
            raise SNMPError(error_status.prettyPrint())
        return var_binds[0][1]

    async def get_int(self, oid):
        return int((await self.get(oid)).prettyPrint())

    async def get_str(self, oid):
        return (await self.get(oid)).prettyPrint()

    async def walk(self, base_oid, max_rows=500):
        target = await self._get_target()
        rows = []
        try:
            async for (
                error_indication,
                error_status,
                _,
                var_binds,
            ) in walk_cmd(
                self.engine,
                self.auth,
                target,
                self.context,
                ObjectType(ObjectIdentity(base_oid)),
                lexicographicMode=False,
            ):
                if error_indication:
                    raise SNMPError(str(error_indication))
                if error_status:
                    raise SNMPError(error_status.prettyPrint())
                for name, value in var_binds:
                    rows.append((str(name), value.prettyPrint()))
                    if len(rows) >= max_rows:
                        return rows
        except SNMPError:
            raise
        except Exception as ex:
            raise SNMPError(str(ex)) from ex
        return rows

    async def set(self, oid, value, value_type="string"):
        kind = (value_type or "string").lower()
        cls = SET_TYPES.get(kind)
        if cls is None:
            raise SNMPError(f"Unsupported SET type: {value_type}")
        try:
            typed = cls(value)
        except Exception as ex:
            raise SNMPError(f"Invalid {kind} value: {ex}") from ex
        target = await self._get_target()
        error_indication, error_status, _, var_binds = await set_cmd(
            self.engine,
            self.auth_set,
            target,
            self.context,
            ObjectType(ObjectIdentity(oid), typed),
        )
        if error_indication:
            raise SNMPError(str(error_indication))
        if error_status:
            raise SNMPError(error_status.prettyPrint())
        return [
            {"oid": str(name), "value": value.prettyPrint()}
            for name, value in var_binds
        ]

    async def probe(self):
        started = time.time()
        info = {"ip": self.ip, "port": self.port, "version": self.version}
        info["sys_descr"] = await self.get_str(oids.SYS_DESCR)
        info["sys_name"] = await self.get_str(oids.SYS_NAME)
        info["sys_location"] = await self.get_str(oids.SYS_LOCATION)
        info["uptime_s"] = round(int(await self.get(oids.SYS_UPTIME)) / 100.0)
        info["ms"] = round((time.time() - started) * 1000)
        return info
