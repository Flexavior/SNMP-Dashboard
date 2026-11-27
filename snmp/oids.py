"""MIB-II / IF-MIB object identifiers used by the poller.

Everything here is standard SNMP (RFC 1213 / RFC 2863), so it works on
any router or switch that runs a stock SNMP agent.
"""

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

IF_TABLE = "1.3.6.1.2.1.2.2.1"
IF_INDEX = IF_TABLE + ".1"
IF_DESCR = IF_TABLE + ".2"
IF_TYPE = IF_TABLE + ".3"
IF_SPEED = IF_TABLE + ".5"
IF_PHYS_ADDRESS = IF_TABLE + ".6"
IF_ADMIN_STATUS = IF_TABLE + ".7"
IF_OPER_STATUS = IF_TABLE + ".8"
IF_IN_OCTETS = IF_TABLE + ".10"
IF_OUT_OCTETS = IF_TABLE + ".16"

IF_X_TABLE = "1.3.6.1.2.1.31.1.1.1"
IF_NAME = IF_X_TABLE + ".1"
IF_HC_IN_OCTETS = IF_X_TABLE + ".6"
IF_HC_OUT_OCTETS = IF_X_TABLE + ".10"
IF_ALIAS = IF_X_TABLE + ".18"

IP_ADDR_TABLE = "1.3.6.1.2.1.4.20.1"
IP_ADDR = IP_ADDR_TABLE + ".1"
IP_NET_MASK = IP_ADDR_TABLE + ".3"

ARP_TABLE = "1.3.6.1.2.1.4.22.1"
ARP_IF_INDEX = ARP_TABLE + ".1"
ARP_PHYS_ADDRESS = ARP_TABLE + ".2"
ARP_NET_ADDRESS = ARP_TABLE + ".3"

# UCD-SNMP host resources (optional; used only when the agent exposes it)
CPU_RAW = {
    "user": "1.3.6.1.4.1.2021.11.50.0",
    "nice": "1.3.6.1.4.1.2021.11.51.0",
    "system": "1.3.6.1.4.1.2021.11.52.0",
    "idle": "1.3.6.1.4.1.2021.11.53.0",
}
MEM_TOTAL = "1.3.6.1.4.1.2021.4.5.0"
MEM_AVAIL = "1.3.6.1.4.1.2021.4.6.0"

OPER_STATUS = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

IF_TYPES = {
    6: "ethernetCsmacd",
    24: "softwareLoopback",
    71: "ieee80211",
    131: "tunnel",
    135: "l2vlan",
    136: "l3ipvlan",
    137: "l3ipvlan",
    161: "ieee80211",
}
