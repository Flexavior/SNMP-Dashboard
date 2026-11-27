"""Vendor-neutral router poller.

Polls any RFC 1213 / IF-MIB SNMP agent for system info, interfaces and the
ARP table, turns ARP entries into a live host list, resolves device names
(DHCP leases, DNS, mDNS, NetBIOS, manual aliases), and optionally reads
the connection table over SSH for per-connection visibility.

Everything is best-effort: optional tables and optional SSH are skipped
when the device does not offer them, and the dashboard keeps running.
"""

import asyncio
import copy
import ipaddress
import re
import threading
import time

from snmp import oids
from snmp.snmp_client import SNMPClient, SNMPError
from collectors.naming import DNSResolver
from collectors.apps import classify
from collectors.ssh_flows import ConntrackCollector

U32 = 1 << 32
U64 = 1 << 64

WAN_NEEDLES = ("wan", "pppoe", "internet", "wwan", "lte", "modem", "fiber")
LAN_NEEDLES = ("lan", "bridge", "br0", "switch")

MAC_RE = re.compile(r"[^0-9a-f]")


def _to_int(value, default=None):
    if value is None:
        return default
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def _norm_mac(value):
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    hexonly = MAC_RE.sub("", text)
    if len(hexonly) != 12:
        return None
    mac = ":".join(hexonly[i:i + 2] for i in range(0, 12, 2))
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return mac


def _delta(prev, cur, wrap):
    if prev is None or cur is None:
        return None
    if cur >= prev:
        return cur - prev
    if prev - cur > wrap // 2:
        return cur + wrap - prev
    return cur


def _rate_mbps(delta_bytes, dt):
    if delta_bytes is None or not dt or dt <= 0:
        return None
    return round(delta_bytes * 8 / dt / 1e6, 3)


class Monitor(threading.Thread):
    def __init__(self, cfg, store, on_event=None):
        super().__init__(daemon=True, name="snmp-monitor")
        self.cfg = cfg
        self.store = store
        self.on_event = on_event
        router = cfg["router"]
        self.router_name = router.get("name") or "Router"
        self.router_ip = str(router.get("ip") or "").strip()
        self.snmp_cfg = router.get("snmp") or {}
        self.client = SNMPClient(
            self.router_ip, self.snmp_cfg, router.get("port", 161)
        )

        dns_cfg = dict(cfg.get("dns") or {})
        dns_cfg["lan_cidr"] = cfg.get("lan_cidr", "")
        self.dns = DNSResolver(dns_cfg)
        self.aliases = dict(cfg.get("aliases") or {})
        for ip, name in self.aliases.items():
            self.dns.seed(ip, name)

        self.flows = ConntrackCollector(
            cfg.get("ssh_flows") or {}, self.router_ip
        )
        self.th = dict(cfg.get("thresholds") or {})
        self.poll_interval = max(1, int(cfg.get("poll_interval", 5)))
        self.history_interval = max(5, int(cfg.get("history_interval", 15)))
        ui = cfg.get("ui") or {}
        self.max_hosts = max(10, int(ui.get("max_hosts", 200)))
        self.max_flows = max(10, int(ui.get("max_flows", 150)))
        try:
            self.lan_net = ipaddress.ip_network(
                cfg.get("lan_cidr") or "192.168.0.0/16", strict=False
            )
        except ValueError:
            self.lan_net = ipaddress.ip_network("192.168.0.0/16")

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._snapshot = {"ok": False, "error": "starting", "ts": time.time()}
        self._recent_alerts = []

        self._if_prev = {}
        self._ipt_prev = {}
        self._known = set()
        self._new_ts = {}
        self._streaks = {}
        self._cooldown = {}
        self._ucd_ok = True
        self._cpu_prev = None
        self._cycle_no = 0
        self._last_history = 0
        self._last_ok = 0
        self._poll_ms = None

    # ------------------------------------------------------------- lifecycle
    def run(self):
        try:
            asyncio.run(self._loop())
        except Exception as ex:  # pragma: no cover - defensive
            self._set_error(f"poller stopped: {type(ex).__name__}: {ex}")

    async def _loop(self):
        while not self._stop.is_set():
            started = time.time()
            self._cycle_no += 1
            try:
                await self._cycle(started)
                self._last_ok = time.time()
                self._streaks["snmp_down"] = 0
            except asyncio.CancelledError:
                break
            except SNMPError as ex:
                self._set_error(f"SNMP: {ex}")
                self._maybe_report_down(time.time())
            except Exception as ex:
                self._set_error(f"{type(ex).__name__}: {ex}")
            self._poll_ms = round((time.time() - started) * 1000)
            elapsed = time.time() - started
            remaining = max(0.5, self.poll_interval - elapsed)
            while remaining > 0 and not self._stop.is_set():
                await asyncio.sleep(min(1.0, remaining))
                remaining -= 1.0
        await self.flows.close()

    def stop(self):
        self._stop.set()

    def snapshot(self):
        with self._lock:
            snap = copy.deepcopy(self._snapshot)
        if self._last_ok:
            snap["stale_s"] = round(time.time() - self._last_ok)
        return snap

    # -------------------------------------------------------------- one cycle
    async def _cycle(self, started):
        now = time.time()
        system = await self._poll_system()
        interfaces, wan, lan_rates = await self._poll_interfaces(now)
        arp_hosts = await self._poll_arp()
        flow_data, hosts, lease_names = await self._poll_flows(arp_hosts)
        await self._resolve_names(hosts, flow_data, lease_names)
        self._attach_host_names(hosts)
        self._attach_host_rates(
            hosts, flow_data.get("ipt") if flow_data else None, now
        )
        host_list = self._finish_hosts(hosts, now)
        flow_list = self._finish_flows(
            flow_data.get("rows") if flow_data else [], hosts
        )
        counters = {"uptime_s": system.get("uptime_s")}
        counters.update(await self._poll_ucd())

        totals = self._totals(host_list, wan, lan_rates)
        totals["flows"] = len(flow_list)
        self._check_alerts(now, wan, host_list)
        self._persist_hosts(host_list, now)
        self._persist_interfaces(interfaces, now)

        ms = round((time.time() - started) * 1000)
        snapshot = {
            "ok": True,
            "ts": now,
            "cycle": self._cycle_no,
            "site": self.cfg["site"]["name"],
            "router": {
                "name": self.router_name,
                "ip": self.router_ip,
                "port": self.client.port,
                "lan_cidr": self.cfg.get("lan_cidr", ""),
            },
            "snmp": {
                "version": self.client.version,
                "ok": True,
                "ms": ms,
                "allow_set": bool(self.snmp_cfg.get("allow_set")),
                "error": None,
            },
            "system": system,
            "interfaces": interfaces,
            "wan": wan,
            "hosts": host_list,
            "flows": flow_list,
            "totals": totals,
            "counters": counters,
            "alerts": self._recent(30),
            "traps": self.store.recent_traps(30),
            "sources": {
                "snmp": {
                    "ok": True,
                    "ms": ms,
                    "version": self.client.version,
                },
                "dns": self.dns.status(),
                "flows": self.flows.status(),
            },
            "poll_ms": ms,
            "stale_s": 0,
            "error": None,
        }
        with self._lock:
            self._snapshot = snapshot

    # ------------------------------------------------------------------- SNMP
    async def _walk_indexed(self, base):
        try:
            rows = await self.client.walk(base)
        except SNMPError:
            return {}
        prefix = base + "."
        out = {}
        for oid, value in rows:
            if not oid.startswith(prefix):
                continue
            suffix = oid[len(prefix):]
            if suffix.isdigit():
                out[int(suffix)] = value
        return out

    async def _walk_suffix(self, base):
        try:
            rows = await self.client.walk(base)
        except SNMPError:
            return {}
        prefix = base + "."
        out = {}
        for oid, value in rows:
            if oid.startswith(prefix):
                out[oid[len(prefix):]] = value
        return out

    async def _poll_system(self):
        descr = await self.client.get_str(oids.SYS_DESCR)
        name = await self.client.get_str(oids.SYS_NAME)
        location = await self.client.get_str(oids.SYS_LOCATION)
        uptime = _to_int(await self.client.get(oids.SYS_UPTIME), 0) or 0
        return {
            "descr": descr,
            "name": name,
            "location": location,
            "uptime_s": round(uptime / 100.0),
        }

    async def _poll_ucd(self):
        if not self._ucd_ok:
            return {}
        try:
            raw = {}
            for key, oid in oids.CPU_RAW.items():
                raw[key] = _to_int(await self.client.get(oid), 0) or 0
            mem_total = _to_int(await self.client.get(oids.MEM_TOTAL), 0) or 0
            mem_avail = _to_int(await self.client.get(oids.MEM_AVAIL), 0) or 0
        except (SNMPError, ValueError):
            self._ucd_ok = False
            return {}

        result = {}
        if self._cpu_prev:
            delta = {k: max(0, raw[k] - self._cpu_prev.get(k, 0)) for k in raw}
            busy = delta["user"] + delta["nice"] + delta["system"]
            total = busy + delta["idle"]
            if total > 0:
                result["cpu_pct"] = round(busy * 100 / total, 1)
        self._cpu_prev = raw
        if mem_total > 0:
            result["mem_used_pct"] = round(
                (mem_total - mem_avail) * 100 / mem_total, 1
            )
        return result

    async def _poll_interfaces(self, now):
        names = await self._walk_indexed(oids.IF_NAME)
        descrs = await self._walk_indexed(oids.IF_DESCR)
        types = await self._walk_indexed(oids.IF_TYPE)
        speeds = await self._walk_indexed(oids.IF_SPEED)
        opers = await self._walk_indexed(oids.IF_OPER_STATUS)
        aliases = await self._walk_indexed(oids.IF_ALIAS)
        hc_in = await self._walk_indexed(oids.IF_HC_IN_OCTETS)
        hc_out = await self._walk_indexed(oids.IF_HC_OUT_OCTETS)
        lo_in = await self._walk_indexed(oids.IF_IN_OCTETS)
        lo_out = await self._walk_indexed(oids.IF_OUT_OCTETS)

        indices = sorted(set(descrs) | set(names) | set(types) | set(opers))
        interfaces = []
        for idx in indices:
            name = names.get(idx) or descrs.get(idx) or f"if{idx}"
            descr = descrs.get(idx) or name
            itype = _to_int(types.get(idx), 0) or 0
            speed_bps = _to_int(speeds.get(idx), 0) or 0
            oper_code = _to_int(opers.get(idx), 0) or 0
            wrap = U64 if (idx in hc_in or idx in hc_out) else U32
            cur_in = _to_int(hc_in.get(idx))
            if cur_in is None:
                cur_in = _to_int(lo_in.get(idx))
            cur_out = _to_int(hc_out.get(idx))
            if cur_out is None:
                cur_out = _to_int(lo_out.get(idx))

            rx_rate = tx_rate = None
            prev = self._if_prev.get(idx)
            if prev and prev["in"] is not None and cur_in is not None:
                dt = now - prev["ts"]
                rx_rate = _rate_mbps(_delta(prev["in"], cur_in, wrap), dt)
                tx_rate = _rate_mbps(_delta(prev["out"], cur_out, wrap), dt)
            self._if_prev[idx] = {
                "ts": now,
                "in": cur_in,
                "out": cur_out,
                "wrap": wrap,
            }

            interfaces.append(
                {
                    "index": idx,
                    "name": str(name),
                    "descr": str(descr),
                    "type": itype,
                    "type_label": oids.IF_TYPES.get(itype, str(itype)),
                    "speed_mbps": round(speed_bps / 1e6, 1) if speed_bps else None,
                    "oper": oids.OPER_STATUS.get(oper_code, "unknown"),
                    "oper_code": oper_code,
                    "alias": str(aliases.get(idx) or ""),
                    "rx_mbps": rx_rate,
                    "tx_mbps": tx_rate,
                    "role": "",
                }
            )

        router_cfg = self.cfg["router"]
        wan_idx, wan_src = self._resolve_role(
            interfaces,
            router_cfg.get("wan_if") or 0,
            router_cfg.get("wan_if_name") or "",
            WAN_NEEDLES,
        )
        lan_idx, lan_src = self._resolve_role(
            interfaces,
            router_cfg.get("lan_if") or 0,
            router_cfg.get("lan_if_name") or "",
            LAN_NEEDLES,
        )
        if lan_idx is None:
            others = [
                iface
                for iface in interfaces
                if iface["index"] != wan_idx
                and iface["type"] in (6, 71, 135, 161)
                and iface["oper"] == "up"
            ]
            if len(others) == 1:
                lan_idx, lan_src = others[0]["index"], "auto"

        by_idx = {iface["index"]: iface for iface in interfaces}
        lan_rx = lan_tx = 0.0
        lan_seen = False
        for iface in interfaces:
            if iface["index"] == wan_idx:
                iface["role"] = "wan"
            elif iface["index"] == lan_idx:
                iface["role"] = "lan"
                if iface["oper"] == "up":
                    if iface["rx_mbps"] is not None:
                        lan_rx += iface["rx_mbps"]
                        lan_seen = True
                    if iface["tx_mbps"] is not None:
                        lan_tx += iface["tx_mbps"]
                        lan_seen = True
        lan_rates = {
            "rx_mbps": round(lan_rx, 3) if lan_seen else None,
            "tx_mbps": round(lan_tx, 3) if lan_seen else None,
        }

        wan = {
            "index": wan_idx,
            "name": "",
            "oper": None,
            "speed_mbps": None,
            "rx_mbps": None,
            "tx_mbps": None,
            "role_source": wan_src,
            "lan_index": lan_idx,
            "lan_role_source": lan_src,
        }
        if wan_idx in by_idx:
            iface = by_idx[wan_idx]
            wan.update(
                {
                    "name": iface["name"],
                    "oper": iface["oper"],
                    "speed_mbps": iface["speed_mbps"],
                    "rx_mbps": iface["rx_mbps"],
                    "tx_mbps": iface["tx_mbps"],
                }
            )
        return interfaces, wan, lan_rates

    @staticmethod
    def _resolve_role(interfaces, cfg_index, cfg_name, needles):
        if cfg_name:
            wanted = cfg_name.strip().lower()
            for iface in interfaces:
                if wanted in (iface["name"].lower(), iface["descr"].lower()):
                    return iface["index"], "config-name"
            for iface in interfaces:
                if wanted in iface["name"].lower() or wanted in iface["descr"].lower():
                    return iface["index"], "config-name"
        if cfg_index:
            for iface in interfaces:
                if iface["index"] == cfg_index:
                    return cfg_index, "config-index"
        for iface in interfaces:
            hay = f"{iface['name']} {iface['descr']} {iface['alias']}".lower()
            if any(n in hay for n in needles) and iface["oper"] == "up":
                return iface["index"], "auto"
        for iface in interfaces:
            hay = f"{iface['name']} {iface['descr']} {iface['alias']}".lower()
            if any(n in hay for n in needles):
                return iface["index"], "auto"
        return None, "none"

    async def _poll_arp(self):
        phys = await self._walk_suffix(oids.ARP_PHYS_ADDRESS)
        nets = await self._walk_suffix(oids.ARP_NET_ADDRESS)
        hosts = {}
        for suffix, ip_raw in nets.items():
            ip = str(ip_raw).strip()
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4 or addr not in self.lan_net:
                continue
            if ip == self.router_ip or addr.is_multicast:
                continue
            if addr == self.lan_net.network_address:
                continue
            if addr == self.lan_net.broadcast_address:
                continue
            mac = _norm_mac(phys.get(suffix))
            if not mac:
                continue
            hosts[ip] = {"ip": ip, "mac": mac}
        return hosts

    # ------------------------------------------------------------------ flows
    async def _poll_flows(self, arp_hosts):
        hosts = {
            ip: {
                "ip": ip,
                "mac": info["mac"],
                "lease": None,
                "conns": 0,
                "apps": {},
            }
            for ip, info in arp_hosts.items()
        }
        if not self.flows.enabled:
            return None, hosts, {}

        data = await self.flows.read()
        if not data:
            return None, hosts, {}

        lease_names = {}
        leases = data.get("leases") or {}
        by_ip = leases.get("by_ip") or {}
        by_mac = leases.get("by_mac") or {}
        for ip, entry in hosts.items():
            name = by_ip.get(ip) or (
                by_mac.get(entry["mac"]) if entry["mac"] else None
            )
            if name:
                entry["lease"] = name
                lease_names[ip] = name
                self.dns.seed(ip, name)

        rows = []
        for flow in data.get("flows") or []:
            src = flow.get("src")
            try:
                src_addr = ipaddress.ip_address(src)
            except (ValueError, TypeError):
                continue
            if src_addr not in self.lan_net or src == self.router_ip:
                continue
            entry = hosts.setdefault(
                src,
                {"ip": src, "mac": None, "lease": None, "conns": 0, "apps": {}},
            )
            entry["conns"] += 1
            rows.append(flow)

            label = classify(flow.get("proto"), flow.get("dport"), None)[0]
            bucket = entry["apps"].setdefault(label, {"conns": 0, "bytes": 0})
            bucket["conns"] += 1
            bucket["bytes"] += (flow.get("obytes") or 0) + (flow.get("rbytes") or 0)

        return {
            "rows": rows,
            "ipt": data.get("ipt") or {},
            "counters": bool(data.get("counters")),
        }, hosts, lease_names

    async def _resolve_names(self, hosts, flow_data, lease_names):
        wanted = set(hosts)
        if flow_data:
            for flow in flow_data.get("rows") or []:
                dst = flow.get("dst")
                try:
                    addr = ipaddress.ip_address(dst)
                except (ValueError, TypeError):
                    continue
                if addr.version == 4:
                    wanted.add(dst)
        wanted = {ip for ip in wanted if ip}
        if not wanted:
            return
        ordered = sorted(wanted, key=lambda ip: (ip not in hosts, ip))
        limited = ordered[:60]
        if limited:
            await self.dns.resolve_many(limited, timeout=2.5)

    def _attach_host_names(self, hosts):
        for ip, host in hosts.items():
            host["name"] = (
                self.aliases.get(ip)
                or host.get("lease")
                or self.dns.name(ip)
            )

    def _attach_host_rates(self, hosts, ipt, now):
        for ip, host in hosts.items():
            host["rx_mbps"] = None
            host["tx_mbps"] = None
            if not ipt:
                continue
            counters = ipt.get(ip)
            if not counters:
                continue
            rx, tx = counters.get("rx"), counters.get("tx")
            prev = self._ipt_prev.get(ip)
            if prev:
                dt = now - prev["ts"]
                host["rx_mbps"] = _rate_mbps(_delta(prev["rx"], rx, U64), dt)
                host["tx_mbps"] = _rate_mbps(_delta(prev["tx"], tx, U64), dt)
            self._ipt_prev[ip] = {"ts": now, "rx": rx, "tx": tx}

    def _finish_hosts(self, hosts, now):
        result = []
        for ip, host in hosts.items():
            first = self._new_ts.get(ip)
            if ip not in self._known:
                self._known.add(ip)
                if self._cycle_no > 1:
                    self._new_ts[ip] = now
                    first = now
                    self._raise(
                        now,
                        "info",
                        ip,
                        host.get("name"),
                        "new_device",
                        f"New device joined the network: {host.get('name') or ip}"
                        + (f" ({host['mac']})" if host.get("mac") else ""),
                    )
            apps = sorted(
                (
                    {"name": name, "conns": val["conns"], "bytes": val["bytes"]}
                    for name, val in host["apps"].items()
                ),
                key=lambda item: item["bytes"],
                reverse=True,
            )[:4]
            rx = host.get("rx_mbps")
            tx = host.get("tx_mbps")
            total = (rx or 0) + (tx or 0)
            result.append(
                {
                    "ip": ip,
                    "mac": host.get("mac"),
                    "name": host.get("name"),
                    "rx_mbps": rx,
                    "tx_mbps": tx,
                    "total_mbps": round(total, 3),
                    "conns": host.get("conns", 0),
                    "apps": apps,
                    "app": apps[0]["name"] if apps else None,
                    "new": bool(first and now - first < 600),
                    "first_seen": first,
                }
            )
        result.sort(key=lambda h: (h["total_mbps"], h["conns"]), reverse=True)
        return result[: self.max_hosts]

    def _finish_flows(self, rows, hosts):
        result = []
        for flow in rows:
            src = flow.get("src")
            dst = flow.get("dst")
            dst_name = self.dns.name(dst)
            app, category = classify(
                flow.get("proto"), flow.get("dport"), dst_name
            )
            obytes = flow.get("obytes")
            rbytes = flow.get("rbytes")
            total = None
            if obytes is not None or rbytes is not None:
                total = (obytes or 0) + (rbytes or 0)
            result.append(
                {
                    "src": src,
                    "src_name": (hosts.get(src) or {}).get("name"),
                    "dst": dst,
                    "dst_name": dst_name,
                    "proto": flow.get("proto"),
                    "sport": flow.get("sport"),
                    "dport": flow.get("dport"),
                    "state": flow.get("state"),
                    "age_s": flow.get("age_s"),
                    "bytes": total,
                    "app": app,
                    "category": category,
                }
            )
        result.sort(key=lambda f: f["bytes"] or 0, reverse=True)
        return result[: self.max_flows]

    def _totals(self, host_list, wan, lan_rates):
        named = sum(1 for host in host_list if host.get("name"))
        conns = sum(host.get("conns", 0) for host in host_list if host.get("conns"))
        host_rx = sum(host.get("rx_mbps") or 0 for host in host_list)
        host_tx = sum(host.get("tx_mbps") or 0 for host in host_list)
        lan_rx = lan_rates.get("rx_mbps")
        lan_tx = lan_rates.get("tx_mbps")
        return {
            "hosts": len(host_list),
            "named": named,
            "unnamed": len(host_list) - named,
            "conns": conns,
            "wan_rx_mbps": wan.get("rx_mbps"),
            "wan_tx_mbps": wan.get("tx_mbps"),
            "lan_rx_mbps": lan_rx if lan_rx is not None else round(host_rx, 3),
            "lan_tx_mbps": lan_tx if lan_tx is not None else round(host_tx, 3),
        }

    # ----------------------------------------------------------------- alerts
    def _sustained(self, key, condition, need=3):
        if condition:
            self._streaks[key] = self._streaks.get(key, 0) + 1
        else:
            self._streaks[key] = 0
        return self._streaks[key] >= need

    def _raise(self, now, severity, ip, name, reason, detail):
        key = f"{reason}:{ip or '-'}"
        cooldown = float(self.th.get("alert_cooldown_s", 300))
        if now - self._cooldown.get(key, 0) < cooldown:
            return
        self._cooldown[key] = now
        alert = {
            "ts": now,
            "severity": severity,
            "ip": ip,
            "name": name,
            "reason": reason,
            "detail": detail,
        }
        try:
            self.store.add_alert(alert)
        except Exception:
            pass
        with self._lock:
            self._recent_alerts.append(alert)
            self._recent_alerts = self._recent_alerts[-60:]
        if self.on_event:
            try:
                self.on_event(alert)
            except Exception:
                pass

    def _maybe_report_down(self, now):
        if self._sustained("snmp_down", True, need=3):
            self._raise(
                now,
                "critical",
                self.router_ip,
                self.router_name,
                "snmp_unreachable",
                "SNMP polling failed 3 times in a row; check router IP, "
                "SNMP version and credentials.",
            )

    def _check_alerts(self, now, wan, host_list):
        warn = float(self.th.get("wan_mbps_warn", 50))
        crit = float(self.th.get("wan_mbps_crit", 100))
        wan_rate = max(wan.get("rx_mbps") or 0, wan.get("tx_mbps") or 0)
        if self._sustained("wan_crit", crit > 0 and wan_rate >= crit):
            self._raise(
                now,
                "critical",
                None,
                None,
                "wan_saturation",
                f"WAN throughput {wan_rate:.1f} Mbps is above the "
                f"critical threshold ({crit:g} Mbps) for 3 polls.",
            )
        elif self._sustained("wan_warn", warn > 0 and wan_rate >= warn):
            self._raise(
                now,
                "warning",
                None,
                None,
                "wan_high",
                f"WAN throughput {wan_rate:.1f} Mbps is above the "
                f"warning threshold ({warn:g} Mbps) for 3 polls.",
            )

        host_warn = float(self.th.get("host_mbps_warn", 20))
        host_crit = float(self.th.get("host_mbps_crit", 50))
        conns_warn = int(self.th.get("host_conns_warn", 200))
        for host in host_list:
            rate = host["total_mbps"]
            label = host.get("name") or host["ip"]
            crit_hit = host_crit > 0 and rate >= host_crit
            warn_hit = host_warn > 0 and rate >= host_warn
            if self._sustained(f"host_crit:{host['ip']}", crit_hit):
                self._raise(
                    now,
                    "critical",
                    host["ip"],
                    host.get("name"),
                    "host_bandwidth",
                    f"{label} is using {rate:.1f} Mbps "
                    f"(critical {host_crit:g} Mbps) for 3 polls.",
                )
            elif self._sustained(f"host_warn:{host['ip']}", warn_hit):
                self._raise(
                    now,
                    "warning",
                    host["ip"],
                    host.get("name"),
                    "host_bandwidth",
                    f"{label} is using {rate:.1f} Mbps "
                    f"(warning {host_warn:g} Mbps) for 3 polls.",
                )
            if conns_warn > 0 and self._sustained(
                f"host_conns:{host['ip']}", host.get("conns", 0) >= conns_warn
            ):
                self._raise(
                    now,
                    "warning",
                    host["ip"],
                    host.get("name"),
                    "host_connections",
                    f"{label} has {host['conns']} open connections "
                    f"(threshold {conns_warn}).",
                )

    def _recent(self, limit):
        with self._lock:
            alerts = list(self._recent_alerts)
        return list(reversed(alerts[-limit:]))

    # -------------------------------------------------------------- history
    def _persist_hosts(self, host_list, now):
        if now - self._last_history < self.history_interval:
            return
        samples = [
            {
                "ts": now,
                "ip": host["ip"],
                "mac": host.get("mac"),
                "name": host.get("name"),
                "rx_mbps": host.get("rx_mbps"),
                "tx_mbps": host.get("tx_mbps"),
                "conns": host.get("conns"),
                "app": host.get("app"),
            }
            for host in host_list
        ]
        try:
            self.store.add_host_samples(samples)
        except Exception:
            pass

    def _persist_interfaces(self, interfaces, now):
        if now - self._last_history < self.history_interval:
            return
        self._last_history = now
        samples = [
            {
                "ts": now,
                "idx": iface["index"],
                "name": iface["name"],
                "rx_mbps": iface.get("rx_mbps"),
                "tx_mbps": iface.get("tx_mbps"),
            }
            for iface in interfaces
        ]
        try:
            self.store.add_interface_samples(samples)
        except Exception:
            pass
        try:
            self.store.prune()
        except Exception:
            pass

    def _set_error(self, message):
        with self._lock:
            snap = copy.deepcopy(self._snapshot)
        snap["ok"] = False
        snap["error"] = message
        snmp = snap.setdefault("snmp", {})
        snmp["ok"] = False
        snmp["error"] = message
        snmp.setdefault("version", self.client.version)
        snmp.setdefault("allow_set", bool(self.snmp_cfg.get("allow_set")))
        snap.setdefault("router", {
            "name": self.router_name,
            "ip": self.router_ip,
            "port": self.client.port,
            "lan_cidr": self.cfg.get("lan_cidr", ""),
        })
        snap["stale_s"] = (
            round(time.time() - self._last_ok) if self._last_ok else None
        )
        with self._lock:
            self._snapshot = snap
