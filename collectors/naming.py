"""DNS resolution for observed IPs, with cache and LAN name discovery.

PTR queries go to the router's dnsmasq first (which knows DHCP client
names for LAN hosts) and fall back to public resolvers for internet IPs.
LAN devices that never answer PTR (phones, Macs, Windows boxes) are
resolved with mDNS/Bonjour service browsing and a NetBIOS node-status
query instead.
"""

import asyncio
import ipaddress
import random
import re
import socket
import struct
import time

import dns.asyncresolver
import dns.message
import dns.name
import dns.rdatatype
import dns.reversename


MDNS_GROUP = ("224.0.0.251", 5353)
MDNS_SERVICES = (
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_companion-link._tcp.local",
    "_rdlink._tcp.local",
    "_googlecast._tcp.local",
    "_device-info._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_smb._tcp.local",
    "_workstation._tcp.local",
    "_homekit._tcp.local",
    "_hap._tcp.local",
    "_sleep-proxy._udp.local",
    "_spotify-connect._tcp.local",
)

MODEL_LABELS = (
    ("iphone", "iPhone"),
    ("ipad", "iPad"),
    ("macbook", "MacBook"),
    ("imac", "iMac"),
    ("macmini", "Mac mini"),
    ("macpro", "Mac Pro"),
    ("appletv", "Apple TV"),
    ("audioaccessory", "HomePod"),
    ("watch", "Apple Watch"),
    ("chromecast", "Chromecast"),
    ("googletv", "Google TV"),
    ("shield", "NVIDIA Shield"),
)


class DNSResolver:
    def __init__(self, cfg):
        self.enabled = bool(cfg.get("enabled", True))
        self.servers = list(cfg.get("servers") or [])
        self.fallback = list(cfg.get("fallback") or [])
        self.timeout = float(cfg.get("timeout", 2.0))
        self.ttl = float(cfg.get("cache_ttl", 900))
        self.negative_ttl = min(self.ttl, 120)
        self.nbns = bool(cfg.get("nbns", True))
        self.mdns = bool(cfg.get("mdns", True))
        try:
            self.lan_net = ipaddress.ip_network(
                cfg.get("lan_cidr", "192.168.1.0/24"), strict=False
            )
        except ValueError:
            self.lan_net = ipaddress.ip_network("192.168.0.0/16")
        self.cache = {}
        self._sem = asyncio.Semaphore(16)
        self._resolvers = {}
        self._nbns_tried = {}
        self._mdns_last = 0.0
        self._mdns_found = 0
        self._ok = True
        self._last_error = None

    # ---------------------------------------------------------------- cache
    @staticmethod
    def _clean_name(name):
        if not name:
            return None
        text = str(name).strip().rstrip(".")
        text = re.sub(r"[\x00-\x1f\x7f<>]+", "", text).strip(" .-_")
        text = re.sub(r"\s+", " ", text)
        if len(text) < 2 or text.replace(".", "").isdigit():
            return None
        return text[:120]

    def seed(self, ip, name):
        name = self._clean_name(name)
        if ip and name:
            self.cache[ip] = (name, time.time(), self.ttl)

    def name(self, ip):
        entry = self.cache.get(ip)
        if not entry:
            return None
        name, ts, ttl = entry
        if time.time() - ts > ttl:
            return None
        return name

    def cached_count(self):
        now = time.time()
        return sum(
            1
            for name, ts, ttl in self.cache.values()
            if name and now - ts <= ttl
        )

    def _store(self, ip, name):
        ttl = self.ttl if name else self.negative_ttl
        self.cache[ip] = (name, time.time(), ttl)
        return name

    def is_lan(self, ip):
        try:
            return ipaddress.ip_address(ip) in self.lan_net
        except ValueError:
            return False

    # -------------------------------------------------------------- queries
    def _resolver(self, servers):
        key = tuple(servers)
        if key not in self._resolvers:
            r = dns.asyncresolver.Resolver(configure=False)
            r.nameservers = list(servers)
            r.timeout = self.timeout
            r.lifetime = self.timeout * 1.5
            self._resolvers[key] = r
        return self._resolvers[key]

    async def _ptr(self, ip, servers):
        if not servers:
            return None
        resolver = self._resolver(servers)
        answer = await resolver.resolve(
            dns.reversename.from_address(ip), "PTR"
        )
        for rr in answer:
            target = rr.target.to_text().rstrip(".")
            if target:
                return target
        return None

    async def resolve(self, ip):
        if not self.enabled or not ip:
            return None
        entry = self.cache.get(ip)
        if entry:
            name, ts, ttl = entry
            if time.time() - ts <= ttl:
                return name
            del self.cache[ip]

        negative = ("NXDOMAIN", "NoAnswer", "YXDOMAIN")
        problem = None
        async with self._sem:
            name = None
            try:
                name = await self._ptr(ip, self.servers)
            except Exception as ex:
                if type(ex).__name__ not in negative:
                    problem = type(ex).__name__
            if not name and self.fallback and self.servers != self.fallback:
                try:
                    name = await self._ptr(ip, self.fallback)
                except Exception as ex:
                    if type(ex).__name__ not in negative:
                        problem = problem or type(ex).__name__

            if not name and self.is_lan(ip) and self.nbns:
                last = self._nbns_tried.get(ip, 0)
                if time.time() - last > 300:
                    self._nbns_tried[ip] = time.time()
                    try:
                        name = await asyncio.get_running_loop().run_in_executor(
                            None, self._nbns_lookup, ip
                        )
                    except Exception:
                        name = None

        name = self._clean_name(name)
        self._last_error = None if name else problem
        self._ok = True
        return self._store(ip, name)

    async def resolve_many(self, ips, timeout=2.5):
        if not self.enabled:
            return {}
        wanted = {ip for ip in ips if ip}
        pending_ips = [ip for ip in wanted if ip not in self.cache]
        if pending_ips:
            tasks = [asyncio.create_task(self.resolve(ip)) for ip in pending_ips[:60]]
            done, pending = await asyncio.wait(tasks, timeout=timeout)
            for task in pending:
                task.cancel()
        await self._mdns_sweep(wanted)
        return {ip: self.name(ip) for ip in wanted if self.name(ip)}

    async def _mdns_sweep(self, wanted):
        if not self.mdns:
            return
        missing = [ip for ip in wanted if self.is_lan(ip) and not self.name(ip)]
        if not missing or time.time() - self._mdns_last < 60:
            return
        self._mdns_last = time.time()
        try:
            found = await asyncio.get_running_loop().run_in_executor(
                None, self._mdns_scan, missing, 1.0
            )
        except Exception:
            return
        for ip, name in found.items():
            if not self.is_lan(ip) or not name:
                continue
            if ip in wanted or not self.name(ip):
                name = self._clean_name(name)
                if name:
                    self._store(ip, name)
                    self._mdns_found += 1
                    self._last_error = None

    # ----------------------------------------------------------------- NBNS
    def _nbns_lookup(self, ip):
        """NetBIOS node-status query; returns workstation name or None."""
        trans_id = random.randint(0, 0xFFFF)
        header = struct.pack(">HHHHHH", trans_id, 0x0000, 1, 0, 0, 0)
        qname = b"\x20CK" + b"A" * 30 + b"\x00"
        question = qname + struct.pack(">HH", 0x0021, 0x0001)
        packet = header + question

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.8)
        try:
            sock.sendto(packet, (ip, 137))
            data, _ = sock.recvfrom(2048)
        except OSError:
            return None
        finally:
            sock.close()

        try:
            offset = 12
            while data[offset] != 0:
                offset += data[offset] + 1
            offset += 5  # root label + qtype + qclass
            if data[offset] & 0xC0 == 0xC0:
                offset += 2
            else:
                while data[offset] != 0:
                    offset += data[offset] + 1
                offset += 1
            offset += 8  # type + class + ttl
            rdlength = struct.unpack(">H", data[offset:offset + 2])[0]
            offset += 2
            end = offset + rdlength
            count = data[offset]
            offset += 1
            best = None
            for _ in range(count):
                if offset + 18 > end:
                    break
                raw = data[offset:offset + 15]
                suffix = data[offset + 15]
                offset += 18
                name = raw.split(b"\x00")[0].decode("ascii", "ignore").strip()
                if not name:
                    continue
                if suffix == 0x00:
                    return name
                if best is None:
                    best = name
            return best
        except Exception:
            return None

    # ----------------------------------------------------------------- mDNS
    @staticmethod
    def _mdns_name(name):
        out = b""
        for label in name.rstrip(".").split("."):
            raw = label.encode("utf-8")
            if not raw:
                continue
            out += bytes([len(raw)]) + raw
        return out + b"\x00"

    @staticmethod
    def _instance_name(rr_name):
        try:
            text = rr_name.labels[0].decode("utf-8", "ignore")
        except Exception:
            text = rr_name.to_text().split("._", 1)[0]
        if "@" in text:
            text = text.split("@", 1)[1]
        return text.strip()

    @staticmethod
    def _txt_map(rr):
        result = {}
        for raw in rr.strings:
            text = raw.decode("utf-8", "ignore")
            if "=" in text:
                key, _, value = text.partition("=")
                result[key.strip().lower()] = value.strip()
        return result

    @staticmethod
    def _model_label(model):
        lowered = model.casefold()
        for needle, label in MODEL_LABELS:
            if needle in lowered:
                return label
        return None

    @staticmethod
    def _ip_from_reverse(name):
        try:
            labels = name[:-len(".in-addr.arpa")].split(".")
            return str(ipaddress.ip_address(".".join(reversed(labels))))
        except (ValueError, IndexError):
            return None

    @staticmethod
    def _looks_random(label):
        return bool(re.fullmatch(r"[0-9a-f-]{8,}", label))

    def _mdns_scan(self, ips, timeout=1.0):
        """One-shot mDNS browse: maps service instances to IPs.

        Macs, iPhones, Apple TVs, Chromecasts and printers advertise
        themselves over mDNS/Bonjour even when they never answer PTR,
        NetBIOS or DHCP-hostname lookups.
        """
        questions = list(MDNS_SERVICES)
        for ip in ips[:40]:
            try:
                questions.append(ipaddress.ip_address(ip).reverse_pointer)
            except ValueError:
                continue

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            mreq = socket.inet_aton(MDNS_GROUP[0]) + socket.inet_aton("0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass
        try:
            sock.bind(("", 0))
            sock.settimeout(0.2)
        except OSError:
            sock.close()
            return {}

        for question in questions:
            packet = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
            packet += self._mdns_name(question) + struct.pack(">HH", 12, 0x8001)
            try:
                sock.sendto(packet, MDNS_GROUP)
            except OSError:
                pass

        a_by_host = {}
        srv_entries = []
        txt_by_owner = {}
        reverse_targets = {}
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, _ = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                message = dns.message.from_wire(data)
            except Exception:
                continue
            question_name = ""
            if message.question:
                question_name = (
                    message.question[0].name.to_text().lower().rstrip(".")
                )
            for rrset in list(message.answer) + list(message.additional):
                owner = rrset.name.to_text().lower().rstrip(".")
                for rr in rrset:
                    if rr.rdtype == dns.rdatatype.A:
                        a_by_host.setdefault(owner, rr.address)
                    elif rr.rdtype == dns.rdatatype.SRV:
                        target = rr.target.to_text().lower().rstrip(".")
                        srv_entries.append(
                            (owner, self._instance_name(rrset.name), target)
                        )
                    elif rr.rdtype == dns.rdatatype.TXT:
                        txt_by_owner.setdefault(owner, {}).update(
                            self._txt_map(rr)
                        )
                    elif rr.rdtype == dns.rdatatype.PTR:
                        target = rr.target.to_text().lower().rstrip(".")
                        if question_name.endswith(".in-addr.arpa"):
                            ip = self._ip_from_reverse(question_name)
                            if ip:
                                reverse_targets[target] = ip
        sock.close()

        name_by_host = {}
        for owner, instance, target in srv_entries:
            txt = txt_by_owner.get(owner, {})
            name = txt.get("fn") or instance
            if not name:
                model = txt.get("model", "")
                name = self._model_label(model) or ""
            if name:
                name_by_host.setdefault(target, name)

        result = {}
        for host, ip in a_by_host.items():
            name = name_by_host.get(host)
            if not name and host.endswith(".local"):
                base = host[:-6]
                if base and not self._looks_random(base):
                    name = base
            if name:
                result[ip] = name
        for target, ip in reverse_targets.items():
            if ip not in result:
                base = target[:-6] if target.endswith(".local") else target
                if base and not self._looks_random(base):
                    result[ip] = base
        return result

    def status(self):
        return {
            "enabled": self.enabled,
            "ok": self._ok,
            "cached": self.cached_count(),
            "servers": self.servers,
            "mdns_found": self._mdns_found,
            "error": self._last_error,
        }
