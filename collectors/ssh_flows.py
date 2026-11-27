"""Flow collection from the router over SSH.

Stock ASUSWRT does not export NetFlow and its SNMP agent does not expose
per-connection data. When SSH is enabled on the router, this module reads
the kernel connection table, which gives the real source/destination,
ports, state and (on kernels that support it) per-flow byte counters.
"""

import asyncio
import re
import time

try:
    import asyncssh
except ImportError:  # optional dependency
    asyncssh = None

TUPLE_RE = re.compile(
    r"src=(\S+)\s+dst=(\S+)"
    r"(?:\s+sport=(\d+)\s+dport=(\d+))?"
    r"(?:\s+packets=(\d+)\s+bytes=(\d+))?"
)

STATES = [
    "ESTABLISHED",
    "TIME_WAIT",
    "CLOSE_WAIT",
    "FIN_WAIT",
    "SYN_SENT",
    "SYN_RECV",
    "LAST_ACK",
    "NEW",
    "UNREPLIED",
    "CLOSED",
]

READ_CMD = (
    "cat /proc/net/nf_conntrack 2>/dev/null "
    "|| cat /proc/net/ip_conntrack 2>/dev/null; "
    "echo '@@@IPT'; "
    'for f in /proc/net/ipt_account/*; do echo "@@@FILE $f"; '
    'cat "$f" 2>/dev/null; done; '
    "echo '@@@LEASES'; "
    "cat /var/lib/misc/dnsmasq.leases 2>/dev/null; "
    "cat /tmp/dnsmasq.leases 2>/dev/null"
)

SSH_OPTS = dict(
    known_hosts=None,
    connect_timeout=6,
    login_timeout=6,
    preferred_auth="password,keyboard-interactive",
    kex_algs=[
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group14-sha1",
    ],
    server_host_key_algs=[
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
    ],
    encrypt_algs=[
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-cbc",
        "aes256-cbc",
        "3des-cbc",
    ],
    mac_algs=["hmac-sha2-256", "hmac-sha1", "hmac-md5"],
)


def parse_conntrack(text, max_flows=4000):
    flows = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith(("ipv4 ", "ipv6 ")):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[2].lower()
        matches = list(TUPLE_RE.finditer(line))
        if not matches:
            continue
        orig = matches[0]
        reply = matches[1] if len(matches) > 1 else None
        sport = int(orig.group(3)) if orig.group(3) else 0
        dport = int(orig.group(4)) if orig.group(4) else 0
        obytes = int(orig.group(6)) if orig.group(6) else None
        rbytes = int(reply.group(6)) if reply and reply.group(6) else None
        opackets = int(orig.group(5)) if orig.group(5) else None
        rpackets = int(reply.group(5)) if reply and reply.group(5) else None

        state = "ACTIVE"
        for token in parts:
            clean = token.strip("[]").upper()
            if clean in STATES:
                state = clean
                if clean == "ESTABLISHED":
                    break

        age = None
        if parts[4].isdigit():
            age = int(parts[4])

        flows.append(
            {
                "proto": proto,
                "src": orig.group(1),
                "dst": orig.group(2),
                "sport": sport,
                "dport": dport,
                "state": state,
                "age_s": age,
                "obytes": obytes,
                "rbytes": rbytes,
                "opackets": opackets,
                "rpackets": rpackets,
            }
        )
        if len(flows) >= max_flows:
            break
    return flows


def parse_ipt_account(text):
    """Parse /proc/net/ipt_account files into {ip: {rx, tx, total}}.

    `src_bytes` counts traffic sourced by the client (upload) and
    `dst_bytes` counts traffic sent to it (download).
    """
    blocks = []
    current = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("@@@"):
            current = None
            continue
        match = re.match(r"ip\s*=\s*(\d+\.\d+\.\d+\.\d+)", stripped)
        if match:
            current = {"ip": match.group(1), "src": 0, "dst": 0, "total": 0}
            blocks.append(current)
            continue
        if not current:
            continue
        if "=" not in stripped:
            continue
        key, _, raw = stripped.partition("=")
        key = key.strip()
        raw = raw.strip()
        if not raw.isdigit():
            continue
        value = int(raw)
        if key == "src_bytes":
            current["src"] = value
        elif key == "dst_bytes":
            current["dst"] = value
        elif key == "bytes":
            current["total"] = value

    result = {}
    for block in blocks:
        ip = block["ip"]
        entry = result.setdefault(ip, {"rx": 0, "tx": 0, "total": 0})
        # Files can overlap between chains; max avoids double counting.
        entry["tx"] = max(entry["tx"], block["src"])
        entry["rx"] = max(entry["rx"], block["dst"])
        entry["total"] = max(entry["total"], block["total"])
    return result


def parse_leases(text, max_rows=500):
    """Parse dnsmasq.leases lines into {by_ip, by_mac} hostname maps.

    Lease format: <expiry> <mac> <ip> <hostname> <client-id>
    Clients that sent no hostname appear as '*'.
    """
    by_ip = {}
    by_mac = {}
    for line in text.splitlines()[:max_rows]:
        parts = line.split()
        if len(parts) < 4:
            continue
        mac = parts[1].lower().replace("-", ":")
        ip = parts[2]
        hostname = parts[3].strip()
        if hostname in ("", "*") or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
            continue
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            continue
        by_ip[ip] = hostname
        by_mac[mac] = hostname
    return {"by_ip": by_ip, "by_mac": by_mac}


class ConntrackCollector:
    def __init__(self, cfg, host):
        self.enabled = bool(cfg.get("enabled", False))
        self.host = host
        self.port = int(cfg.get("port", 22))
        self.username = cfg.get("username") or "admin"
        self.password = cfg.get("password") or ""
        self._conn = None
        self._lock = asyncio.Lock()
        self._ok = False
        self._error = None
        self._last_ts = 0
        self._counters = False
        self._flow_count = 0
        self._last_attempt = 0

    async def _connect(self):
        if asyncssh is None:
            raise RuntimeError("asyncssh not installed (pip install asyncssh)")
        if not self.password:
            raise RuntimeError("SSH password not configured (router.ssh.password)")

        async with self._lock:
            if self._conn is not None and not self._conn.is_closed():
                return self._conn
            self._last_attempt = time.time()
            self._conn = await asyncssh.connect(
                self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                **SSH_OPTS,
            )
            return self._conn

    async def read(self):
        if not self.enabled:
            return None
        started = time.time()
        try:
            conn = await self._connect()
            result = await conn.run(READ_CMD, check=False)
            raw = result.stdout or ""
            ct_text, _, rest = raw.partition("@@@IPT")
            ipt_text, _, lease_text = rest.partition("@@@LEASES")
            flows = parse_conntrack(ct_text)
            ipt = parse_ipt_account(ipt_text)
            leases = parse_leases(lease_text)
            self._counters = any(f["obytes"] is not None for f in flows)
            self._flow_count = len(flows)
            self._ok = True
            self._error = None
            self._last_ts = time.time()
            return {
                "flows": flows,
                "ipt": ipt,
                "leases": leases,
                "counters": self._counters,
            }
        except Exception as ex:
            self._ok = False
            self._error = self._describe(ex)
            self._last_ts = time.time()
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
            return None
        finally:
            self._lookup_ms = round((time.time() - started) * 1000)

    def _describe(self, ex):
        text = str(ex).strip() or type(ex).__name__
        # Never surface credentials; asyncssh errors only mention host/auth.
        if "Permission denied" in text or "authentication" in text.lower():
            return "SSH authentication failed (check router.ssh credentials)"
        if "Connection refused" in text:
            return "SSH refused (enable SSH: Administration > System > Enable SSH)"
        if "timed out" in text.lower() or "Timeout" in text:
            return "SSH connection timed out"
        return text[:200]

    async def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def status(self):
        return {
            "enabled": self.enabled,
            "ok": self._ok,
            "host": self.host,
            "error": self._error,
            "last_ts": self._last_ts,
            "flows": self._flow_count,
            "per_flow_counters": self._counters,
        }
