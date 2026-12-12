#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netmap-snmp：用 SNMP 掃描網路設備，產生 RackTrace（機房線路對應圖）可匯入的 JSON。
https://coloplay1.github.io/netmap/

讀取（唯讀，不會修改設備設定）：
  SNMPv2-MIB    系統名稱、描述、位置
  IF-MIB        埠名稱、速率、狀態、描述
  ENTITY-MIB    型號、序號
  LLDP-MIB      相鄰設備與對接的埠（畫線的核心）
  CISCO-CDP-MIB Cisco 相鄰設備
  BRIDGE / Q-BRIDGE-MIB   MAC 表、VLAN（PVID、Trunk）
  POWER-ETHERNET-MIB      PoE
  IEEE8023-LAG-MIB        LACP
  IP-MIB        ARP 表（推斷終端設備 IP）

SNMP v1 / v2c 只用 Python 標準函式庫；SNMP v3 需要 `pip install pysnmp`。
"""
import argparse, concurrent.futures as cf, datetime as dt, html, ipaddress, json, os, random, re, socket, ssl, struct, sys, time

VERSION = "1.2.0"
# 主控台不是 UTF-8 時（英文版 Windows、輸出導到檔案）也不要因為中文訊息當掉
for _st in (sys.stdout, sys.stderr):
    try: _st.reconfigure(errors="replace")
    except Exception: pass

APP_URL = "https://coloplay1.github.io/netmap/"

# ───────────────────────── BER / SNMP v1, v2c ─────────────────────────
class Raw:  # typed value that keeps its ASN.1 tag
    __slots__ = ("tag", "val")
    def __init__(s, tag, val): s.tag, s.val = tag, val
    def __repr__(s): return f"Raw({s.tag:#x},{s.val!r})"

NO_SUCH = {0x80, 0x81, 0x82}

def _len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def _tlv(tag, body): return bytes([tag]) + _len(len(body)) + body

def _int(v):
    n = (v.bit_length() + 8) // 8 or 1
    return _tlv(0x02, v.to_bytes(n, "big", signed=True))

def _oid(o):
    p = [int(x) for x in o.strip(".").split(".")]
    out = bytearray([p[0] * 40 + p[1]])
    for x in p[2:]:
        enc = [x & 0x7F]; x >>= 7
        while x: enc.insert(0, 0x80 | (x & 0x7F)); x >>= 7
        out += bytes(enc)
    return _tlv(0x06, bytes(out))

def _dec(buf, i):
    tag = buf[i]; i += 1; ln = buf[i]; i += 1
    if ln & 0x80:
        k = ln & 0x7F; ln = int.from_bytes(buf[i:i + k], "big"); i += k
    return tag, buf[i:i + ln], i + ln

def _seq(buf):
    out, i = [], 0
    while i < len(buf):
        t, v, i = _dec(buf, i); out.append((t, v))
    return out

def _oid_str(b):
    first = b[0]; parts = [first // 40, first % 40]; n = 0
    for c in b[1:]:
        n = (n << 7) | (c & 0x7F)
        if not c & 0x80: parts.append(n); n = 0
    return ".".join(map(str, parts))

def _val(tag, v):
    if tag == 0x02: return int.from_bytes(v, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46): return int.from_bytes(v, "big", signed=False)
    if tag == 0x04: return v
    if tag == 0x06: return _oid_str(v)
    if tag == 0x40: return ".".join(str(x) for x in v)
    if tag == 0x05: return None
    return Raw(tag, v)

class SnmpError(Exception): pass

class V2Client:
    """Minimal SNMP v1/v2c client (GET, GETNEXT, GETBULK, walk)."""
    def __init__(s, host, community="public", version="2c", port=161, timeout=1.5, retries=1):
        s.host, s.port, s.comm = host, port, community.encode()
        s.ver = 0 if version == "1" else 1
        s.timeout, s.retries = timeout, retries
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sock.settimeout(timeout)

    def close(s): s.sock.close()

    def _req(s, pdu_tag, oids, a=0, b=0):
        rid = random.randint(1, 0x7FFFFFFF)
        vbs = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
        pdu = _tlv(pdu_tag, _int(rid) + _int(a) + _int(b) + _tlv(0x30, vbs))
        msg = _tlv(0x30, _int(s.ver) + _tlv(0x04, s.comm) + pdu)
        for _ in range(s.retries + 1):
            try:
                s.sock.sendto(msg, (s.host, s.port))
                while True:
                    data, _addr = s.sock.recvfrom(65535)
                    t, body, _ = _dec(data, 0)
                    top = _seq(body)
                    if len(top) < 3: continue
                    pt, pbody = top[2]
                    f = _seq(pbody)
                    if int.from_bytes(f[0][1], "big", signed=True) != rid: continue
                    err = int.from_bytes(f[1][1], "big")
                    if err and pdu_tag != 0xA5: raise SnmpError(f"error-status {err}")
                    res = []
                    for _t, vb in _seq(f[3][1]):
                        (ot, ov), (vt, vv) = _seq(vb)
                        res.append((_oid_str(ov), vt, _val(vt, vv)))
                    return res
            except socket.timeout:
                continue
        raise SnmpError("timeout")

    def get(s, oids):
        out = {}
        for o, t, v in s._req(0xA0, oids):
            if t not in NO_SUCH: out[o] = v
        return out

    def walk(s, base, max_rows=20000):
        base = base.strip("."); pre = base + "."; cur = base; out = {}
        while len(out) < max_rows:
            if s.ver == 0: rows = s._req(0xA1, [cur])
            else: rows = s._req(0xA5, [cur], 0, 30)
            if not rows: break
            done = False
            for o, t, v in rows:
                if t in NO_SUCH or not o.startswith(pre): done = True; break
                if o in out: done = True; break
                out[o] = v; cur = o
            if done: break
        return out

class V3Client:
    """SNMP v3 via pysnmp (optional dependency)."""
    def __init__(s, host, user, auth_proto, auth_key, priv_proto, priv_key, port=161, timeout=2, retries=1, context=""):
        try:
            import asyncio
            from pysnmp.hlapi.v3arch import asyncio as h
        except Exception as e:
            raise SnmpError("SNMP v3 需要 pysnmp：請先執行 pip install pysnmp") from e
        s.h, s.asyncio = h, asyncio
        ap = {"MD5": h.usmHMACMD5AuthProtocol, "SHA": h.usmHMACSHAAuthProtocol, "SHA256": h.usmHMAC192SHA256AuthProtocol,
              "SHA512": h.usmHMAC384SHA512AuthProtocol, None: h.usmNoAuthProtocol}
        pp = {"DES": h.usmDESPrivProtocol, "AES": h.usmAesCfb128Protocol, "AES256": h.usmAesCfb256Protocol, None: h.usmNoPrivProtocol}
        s.user = h.UsmUserData(user, auth_key or None, priv_key or None,
                               authProtocol=ap.get(auth_proto, h.usmHMACSHAAuthProtocol) if auth_key else h.usmNoAuthProtocol,
                               privProtocol=pp.get(priv_proto, h.usmAesCfb128Protocol) if priv_key else h.usmNoPrivProtocol)
        s.host, s.port, s.timeout, s.retries = host, port, timeout, retries
        s.ctx = h.ContextData(contextName=context) if context else h.ContextData()
        s.engine = h.SnmpEngine(); s.loop = asyncio.new_event_loop()

    def close(s):
        try: s.engine.close_dispatcher()
        except Exception: pass
        try:
            pend = [t for t in s.asyncio.all_tasks(s.loop) if not t.done()]
            for t in pend: t.cancel()
            if pend: s.loop.run_until_complete(s.asyncio.gather(*pend, return_exceptions=True))
            s.loop.close()
        except Exception: pass

    def _conv(s, v):
        cls = v.__class__.__name__
        if cls in ("NoSuchObject", "NoSuchInstance", "EndOfMibView"): return None
        if cls == "OctetString": return bytes(v.asOctets())
        if cls == "ObjectIdentifier": return str(v)
        if cls == "IpAddress": return ".".join(str(x) for x in v.asNumbers())
        try: return int(v)
        except Exception: return str(v)

    async def _target(s): return await s.h.UdpTransportTarget.create((s.host, s.port), timeout=s.timeout, retries=s.retries)

    def get(s, oids):
        h = s.h
        async def run():
            ei, es, _ix, vbs = await h.get_cmd(s.engine, s.user, await s._target(), s.ctx, *[h.ObjectType(h.ObjectIdentity(o)) for o in oids])
            if ei: raise SnmpError(str(ei))
            return {str(o): s._conv(v) for o, v in vbs if s._conv(v) is not None}
        return s.loop.run_until_complete(run())

    def walk(s, base, max_rows=20000):
        h = s.h
        async def run():
            out = {}
            async for ei, es, _ix, vbs in h.bulk_walk_cmd(s.engine, s.user, await s._target(), s.ctx, 0, 25,
                                                          h.ObjectType(h.ObjectIdentity(base)), lexicographicMode=False):
                if ei: raise SnmpError(str(ei))
                for o, v in vbs:
                    c = s._conv(v)
                    if c is not None: out[str(o)] = c
                if len(out) >= max_rows: break
            return out
        return s.loop.run_until_complete(run())

# ───────────────────────── OIDs ─────────────────────────
SYS = {"descr": "1.3.6.1.2.1.1.1.0", "oid": "1.3.6.1.2.1.1.2.0", "name": "1.3.6.1.2.1.1.5.0", "loc": "1.3.6.1.2.1.1.6.0"}
IF_DESCR, IF_TYPE, IF_SPEED, IF_MAC, IF_OPER = ("1.3.6.1.2.1.2.2.1." + x for x in ("2", "3", "5", "6", "8"))
IF_NAME, IF_HSPEED, IF_ALIAS = ("1.3.6.1.2.1.31.1.1.1." + x for x in ("1", "15", "18"))
IP_ADDR_IF = "1.3.6.1.2.1.4.20.1.2"
ARP = "1.3.6.1.2.1.4.22.1.2"
ARP_PHYS = "1.3.6.1.2.1.4.35.1.4"   # IP-MIB ipNetToPhysicalPhysAddress（新版 Cisco IOS-XE / FortiOS / Linux 常用）
ENT_CLASS, ENT_SERIAL, ENT_MFG, ENT_MODEL = ("1.3.6.1.2.1.47.1.1.1.1." + x for x in ("5", "11", "12", "13"))
LLDP_LOC_PORTID, LLDP_LOC_PORTDESC = "1.0.8802.1.1.2.1.3.7.1.3", "1.0.8802.1.1.2.1.3.7.1.4"
LLDP_LOC_CAP = "1.0.8802.1.1.2.1.3.6.0"
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
LLDP_REM_MAN = "1.0.8802.1.1.2.1.4.2.1.3"
CDP = "1.3.6.1.4.1.9.9.23.1.2.1.1"
BASE_PORT_IF = "1.3.6.1.2.1.17.1.4.1.2"
FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
QFDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
VLAN_EGRESS, VLAN_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.2.1.4", "1.3.6.1.2.1.17.7.1.4.2.1.5"
POE_ADMIN = "1.3.6.1.2.1.105.1.1.1.3"
LAG_ATTACHED = "1.2.840.10006.300.43.1.2.1.1.13"
IF_STACK = "1.3.6.1.2.1.31.1.2.1.3"   # ifStackStatus：上層介面.下層介面（Port-channel → 成員埠）

ENTERPRISE = {9: "Cisco", 12356: "Fortinet", 25461: "Palo Alto Networks", 8741: "SonicWall", 2636: "Juniper", 14823: "Aruba (HPE)",
              41112: "Ubiquiti", 11863: "TP-Link", 171: "D-Link", 4526: "Netgear", 890: "Zyxel", 14988: "MikroTik", 2011: "Huawei",
              25506: "H3C", 1916: "Extreme Networks", 30065: "Arista", 674: "Dell", 6574: "Synology", 24681: "QNAP", 2620: "Check Point",
              11: "HP", 8072: "", 29671: "Cisco Meraki", 25053: "Ruckus", 8691: "Moxa", 10297: "Advantech"}
DESCR_BRANDS = [("fortigate", "Fortinet"), ("fortiswitch", "Fortinet"), ("fortinet", "Fortinet"), ("pan-os", "Palo Alto Networks"), ("palo alto", "Palo Alto Networks"),
                ("sonicwall", "SonicWall"), ("sonicos", "SonicWall"), ("sophos", "Sophos"), ("watchguard", "WatchGuard"), ("check point", "Check Point"),
                ("meraki", "Cisco Meraki"), ("cisco", "Cisco"), ("junos", "Juniper"), ("juniper", "Juniper"), ("aruba", "Aruba (HPE)"), ("procurve", "Aruba (HPE)"),
                ("unifi", "Ubiquiti"), ("ubiquiti", "Ubiquiti"), ("edgeos", "Ubiquiti"), ("tp-link", "TP-Link"), ("omada", "TP-Link"), ("d-link", "D-Link"),
                ("netgear", "Netgear"), ("zyxel", "Zyxel"), ("routeros", "MikroTik"), ("mikrotik", "MikroTik"), ("huawei", "Huawei"), ("h3c", "H3C"),
                ("comware", "H3C"), ("draytek", "DrayTek"), ("vigor", "DrayTek"), ("ruckus", "Ruckus"), ("extreme", "Extreme Networks"), ("arista", "Arista"),
                ("moxa", "Moxa"), ("synology", "Synology"), ("qnap", "QNAP"), ("hikvision", "Hikvision"), ("vivotek", "VIVOTEK"), ("dahua", "Dahua"),
                ("axis", "Axis"), ("yealink", "Yealink"), ("grandstream", "Grandstream"), ("brother", "Brother"), ("epson", "Epson"), ("canon", "Canon"),
                ("hp ", "HP"), ("jetdirect", "HP"), ("lexmark", "Lexmark"), ("ricoh", "Ricoh"), ("kyocera", "Kyocera"), ("windows", "Microsoft"), ("linux", "")]
FW_BRANDS = {"Fortinet", "Palo Alto Networks", "SonicWall", "Sophos", "WatchGuard", "Check Point"}

def s_(v):
    if isinstance(v, bytes):
        try: t = v.decode("utf-8")
        except UnicodeDecodeError: t = v.decode("latin-1")
        return t.replace("\x00", "").strip()
    return "" if v is None else str(v).strip()

def mac_of(v):
    if isinstance(v, bytes) and len(v) == 6: return ":".join(f"{x:02X}" for x in v)
    t = s_(v)
    m = re.sub(r"[^0-9A-Fa-f]", "", t)
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)).upper() if len(m) == 12 else ""

def ip_of(v):
    if isinstance(v, bytes) and len(v) == 4: return ".".join(str(x) for x in v)
    t = s_(v); return t if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t) else ""

def idx(oid, base): return oid[len(base) + 1:]
def by_index(table, base): return {idx(o, base): v for o, v in table.items()}

SHORT = [(r"^TenGigabitEthernet", "Te"), (r"^TwentyFiveGigE", "Twe"), (r"^FortyGigabitEthernet", "Fo"), (r"^HundredGigE", "Hu"),
         (r"^GigabitEthernet", "Gi"), (r"^FastEthernet", "Fa"), (r"^Ethernet", "Eth"), (r"^ethernet", "eth"), (r"^Port ", "")]
def short_if(n):
    for a, b in SHORT: n = re.sub(a, b, n)
    return n.strip()

def bits_ports(octets):  # PortList bitmap → set of bridge port numbers
    out = set()
    if not isinstance(octets, (bytes, bytearray)): return out
    for i, byte in enumerate(octets):
        for b in range(8):
            if byte & (0x80 >> b): out.add(i * 8 + b + 1)
    return out

# ───────────────────────── collect one device ─────────────────────────
def collect(cli, host, want_fdb=True, log=print):
    d = {"host": host}
    sysv = cli.get(list(SYS.values()))
    if not sysv: raise SnmpError("no response")
    d["sysDescr"] = s_(sysv.get(SYS["descr"])); d["sysName"] = s_(sysv.get(SYS["name"])) or host
    d["sysOid"] = s_(sysv.get(SYS["oid"])); d["sysLoc"] = s_(sysv.get(SYS["loc"]))
    def W(base):
        try: return by_index(cli.walk(base), base)
        except SnmpError: return {}
    names, descr, types = W(IF_NAME), W(IF_DESCR), W(IF_TYPE)
    hs, sp, oper, alias, macs = W(IF_HSPEED), W(IF_SPEED), W(IF_OPER), W(IF_ALIAS), W(IF_MAC)
    ifs = {}
    for i in set(descr) | set(names):
        nm = s_(names.get(i)) or s_(descr.get(i))
        speed = (hs.get(i) or 0) * 1_000_000 or (sp.get(i) or 0)
        ifs[i] = {"name": nm, "descr": s_(descr.get(i)), "type": types.get(i, 0), "speed": speed, "up": oper.get(i) == 1,
                  "alias": s_(alias.get(i)), "mac": mac_of(macs.get(i))}
    d["ifs"] = ifs
    ipif = W(IP_ADDR_IF); d["ips"] = {k: str(v) for k, v in ipif.items()}
    ent_class, ent_model, ent_mfg, ent_ser = W(ENT_CLASS), W(ENT_MODEL), W(ENT_MFG), W(ENT_SERIAL)
    chassis = sorted([k for k, v in ent_class.items() if v == 3], key=lambda x: int(x.split(".")[0]))
    pick = chassis[0] if chassis else (sorted(ent_model, key=lambda x: int(x.split(".")[0]))[0] if ent_model else None)
    d["model"] = s_(ent_model.get(pick)) if pick else ""; d["mfg"] = s_(ent_mfg.get(pick)) if pick else ""; d["serial"] = s_(ent_ser.get(pick)) if pick else ""
    try: cap = cli.get([LLDP_LOC_CAP]).get(LLDP_LOC_CAP)
    except SnmpError: cap = None
    d["caps"] = cap if isinstance(cap, (bytes, bytearray)) else b""
    # LLDP
    loc_id, loc_desc = W(LLDP_LOC_PORTID), W(LLDP_LOC_PORTDESC)
    rem = W(LLDP_REM); man = W(LLDP_REM_MAN)
    nbr = {}
    for k, v in rem.items():
        col, rest = k.split(".", 1)
        tm, lport, ridx = rest.split(".", 2)
        e = nbr.setdefault((lport, ridx), {"lport": lport})
        e[{"4": "chSub", "5": "chId", "6": "pSub", "7": "pId", "8": "pDesc", "9": "sysName", "10": "sysDesc", "12": "caps"}.get(col, "c" + col)] = v
    for k in man:  # index: timeMark.localPort.remIndex.addrSubtype.addrLen.addr...
        p = k.split(".")
        if len(p) >= 9 and p[3] == "1" and p[4] == "4":
            e = nbr.get((p[1], p[2]))
            if e is not None: e["mgmt"] = ".".join(p[5:9])
    lldp = []
    for (lport, _r), e in nbr.items():
        lid, ldesc = s_(loc_id.get(lport)), s_(loc_desc.get(lport))
        lldp.append({"lport": lport, "lportId": lid, "lportDesc": ldesc,
                     "chId": mac_of(e.get("chId")) if e.get("chSub") == 4 else s_(e.get("chId")),
                     "pId": mac_of(e.get("pId")) if e.get("pSub") == 3 else s_(e.get("pId")),
                     "pDesc": s_(e.get("pDesc")), "sysName": s_(e.get("sysName")), "sysDesc": s_(e.get("sysDesc")),
                     "caps": e.get("caps") if isinstance(e.get("caps"), (bytes, bytearray)) else b"", "mgmt": e.get("mgmt", "")})
    d["lldp"] = lldp
    # CDP (Cisco)
    cdp_rows = W(CDP); cdp = {}
    for k, v in cdp_rows.items():
        col, ifi, di = k.split(".", 2)
        e = cdp.setdefault((ifi, di), {"ifIndex": ifi})
        if col == "4" and isinstance(v, bytes) and len(v) == 4: e["mgmt"] = ".".join(str(x) for x in v)
        elif col == "6": e["devId"] = s_(v)
        elif col == "7": e["port"] = s_(v)
        elif col == "8": e["platform"] = s_(v)
    d["cdp"] = list(cdp.values())
    # VLAN / PoE / LAG
    base_if = {k: str(v) for k, v in W(BASE_PORT_IF).items()}
    d["bridge_if"] = base_if
    d["pvid"] = {k: v for k, v in W(PVID).items()}
    eg, ut = W(VLAN_EGRESS), W(VLAN_UNTAGGED)
    tagged = {}
    for k, v in eg.items():
        vid = k.split(".")[-1]
        unt = bits_ports(ut.get(k, b""))
        for bp in bits_ports(v) - unt: tagged.setdefault(str(bp), []).append(vid)
    d["tagged"] = tagged
    d["poe"] = {k: v for k, v in W(POE_ADMIN).items()}
    d["lag"] = {k: str(v) for k, v in W(LAG_ATTACHED).items() if v}
    try: d["ifstack"] = [k for k, v in W(IF_STACK).items() if v in (1, None) or v == b"\x01"]
    except Exception: d["ifstack"] = []
    # FDB + ARP
    d["fdb"] = {}
    if want_fdb:
        q = W(QFDB_PORT)
        rows = {}
        for k, v in q.items():
            p = k.split(".")
            if len(p) >= 7: rows[":".join(f"{int(x):02X}" for x in p[-6:])] = str(v)
        if not rows:
            for k, v in W(FDB_PORT).items():
                p = k.split(".")
                if len(p) == 6: rows[":".join(f"{int(x):02X}" for x in p)] = str(v)
        d["fdb"] = rows
    arp = {}; arp_if = {}
    for k, v in W(ARP).items():
        p = k.split(".")
        if len(p) >= 5:
            m = mac_of(v)
            ip_s = ".".join(p[-4:])
            if m and not ip_s.startswith(("224.", "239.", "255.")) and not ip_s.endswith(".255"):
                arp[m] = ip_s; arp_if[m] = p[0]
    p_arp, p_if = parse_arp_phys(W(ARP_PHYS))
    for m, ip_s in p_arp.items():
        arp.setdefault(m, ip_s)
        if m in p_if: arp_if.setdefault(m, p_if[m])
    d["arp"] = arp; d["arp_if"] = arp_if
    return d

def parse_arp_phys(rows):
    """解析 RFC 4293 ipNetToPhysicalPhysAddress（索引為 <ifIndex>.1.4.<a.b.c.d> 或 <ifIndex>.1.<a.b.c.d>）。"""
    arp, arp_if = {}, {}
    for k, v in (rows or {}).items():
        p = k.split(".")
        if len(p) == 7 and p[1] == "1" and p[2] == "4":
            octs = p[3:7]
        elif len(p) == 6 and p[1] == "1":
            octs = p[2:6]
        else:
            continue
        if not all(x.isdigit() and 0 <= int(x) <= 255 for x in octs): continue
        ip_s = ".".join(octs)
        if ip_s in ("0.0.0.0", "255.255.255.255") or ip_s.startswith(("224.", "239.", "255.")) or ip_s.endswith(".255"): continue
        m = mac_of(v)
        if m: arp[m] = ip_s; arp_if[m] = p[0]
    return arp, arp_if

# ───────────────────────── build netmap project ─────────────────────────
_ids = 0
def nid(p):
    global _ids; _ids += 1; return f"{p}{_ids:05d}s"

def brand_of(dv):
    m = re.match(r"1\.3\.6\.1\.4\.1\.(\d+)", dv.get("sysOid", ""))
    b = ENTERPRISE.get(int(m.group(1)), "") if m else ""
    if not b:
        t = (dv.get("sysDescr", "") + " " + dv.get("mfg", "")).lower()
        for kw, name in DESCR_BRANDS:
            if kw in t: b = name; break
    return b

def caps_set(b):
    names = ["other", "repeater", "bridge", "wlanAP", "router", "telephone", "docsis", "station"]
    out = set()
    if isinstance(b, (bytes, bytearray)) and b:
        for i, n in enumerate(names):
            if b[0] & (0x80 >> i): out.add(n)
    return out

def classify(descr, brand, caps, model=""):
    t = (descr + " " + model).lower()
    if brand in FW_BRANDS or re.search(r"firewall|fortigate|pan-os|sonicos|utm", t): return "fw", None
    if "wlanAP" in caps or re.search(r"\baccess point\b|\bap\d|wireless|\bu6|\bu7|\beap\d|airengine|instant on ap|\bmr\d", t): return "ap", None
    if "telephone" in caps or re.search(r"\bsip-|ip phone|\bgxp|\bgrp\d|\bt\d\dw?\b", t): return "end", "IP Phone"
    if re.search(r"camera|ipc|network video|ds-2cd|\bip cam", t): return "end", "IP Cam"
    if re.search(r"nvr|ds-7\d", t): return "end", "NVR 錄影主機"
    if re.search(r"printer|laserjet|jetdirect|imageclass|imagerunner|bizhub|ecosys|apeos|mfc-|hl-l", t): return "end", "印表機"
    if re.search(r"synology|qnap|diskstation|nas\b", t): return "end", "NAS"
    if "router" in caps and "bridge" not in caps: return "router", None
    if re.search(r"\brouter\b|routeros|isr\d|vigor|edgeos|\ber\d{3}", t) and "bridge" not in caps: return "router", None
    if "bridge" in caps or re.search(r"switch|catalyst|nexus|procurve|aruba.*cx|ex\d{4}|\busw|\bsg\d|\bgs\d|dgs-|crs\d|s57\d\d|icx", t): return "sw", None
    if "station" in caps or re.search(r"windows|linux|darwin|macos", t): return "end", "伺服器" if re.search(r"server", t) else "PC 桌機"
    return "sw", None

PHYS_TYPES = {6, 62, 69, 117}
def is_phys(i):
    n = i["name"].lower()
    if re.match(r"^(vlan|vl\d|lo|loopback|null|tunnel|port-channel|po\d|bond|br|bridge|ae\d|lag|trk|mgmt0?$|cpu|stack|vif|wlan|ssid|dummy|docker|veth|virbr)", n): return False
    return i["type"] in PHYS_TYPES or i["type"] == 0

def port_kind(i):
    n = (i["name"] + " " + i["descr"]).lower()
    if re.search(r"sfp|te\d|tengig|twe|fo\d|hu\d|xe-|et-|xg|qsfp|fiber|10g|25g|40g|100g", n) or i["speed"] >= 10_000_000_000: return "sfp"
    return "rj45"

def port_label(name):
    """Gi1/0/7 → 7, Te1/1/1 → Te1, SFP2 → SFP2, port 12 → 12（埠圖示只放得下短標籤）"""
    n = short_if(name)
    if len(n) <= 6: return n
    m = re.match(r"^([A-Za-z]*)[^\d]*(?:[\d]+[/:.-])*(\d+)$", n)
    if not m: return n[:6]
    pre, num = m.group(1), m.group(2)
    if pre.lower() in ("", "gi", "fa", "eth", "ge", "port", "p", "lan", "e"): return num
    if pre.lower().startswith("internal"): return "LAN" + num
    return (pre[:4] + num)[:7]

def speed_txt(bps):
    if not bps: return ""
    g = bps / 1e9
    for v, t in ((100, "100G"), (40, "40G"), (25, "25G"), (10, "10G"), (5, "5G"), (2.5, "2.5G"), (1, "1G")):
        if g >= v * 0.99: return t
    return "100M" if bps >= 99e6 else ""

LAG_NAME_RE = re.compile(r"^(port-?channel|po\d|ae\d|bond|agg|aggregate|lag|trk|team|be\d|bundle-ether|eth-trunk|link-?agg)", re.I)

def lag_short(n):
    m = re.match(r"^(port-?channel|bundle-ether|eth-trunk|aggregate|link-?agg|bond|team|trk|ae|po|be|agg|lag)\s*-?(\d+)$", (n or "").strip(), re.I)
    if not m: return short_if(n or "")
    pre = {"port-channel": "Po", "portchannel": "Po", "bundle-ether": "BE", "eth-trunk": "Eth-Trunk", "aggregate": "agg", "linkagg": "agg", "link-agg": "agg"}.get(m.group(1).lower(), m.group(1))
    return f"{pre}{m.group(2)}"

def stack_lags(dv):
    """IEEE8023-LAG-MIB 沒有資料的設備（很多 Cisco、FortiGate、Linux bond）改從 IF-MIB 的介面堆疊表找聚合成員。"""
    out = {}
    ifs = dv.get("ifs", {})
    for k in dv.get("ifstack", []):
        hi, _, lo = str(k).partition(".")
        if hi in ("0", "") or lo in ("0", "") or hi not in ifs or lo not in ifs: continue
        H, L = ifs[hi], ifs[lo]
        if (H.get("type") == 161 or LAG_NAME_RE.match(H.get("name") or "")) and is_phys(L):
            out[lo] = lag_short(H["name"]) or f"Po{hi}"
    return out

def infer_lags(project, infra=("fw", "router", "sw", "hub", "ap")):
    """同一對設備之間有 2 條以上的線：
       一端已知是聚合、另一端不知道 → 另一端照對端的群組名稱標上（LACP 兩端都要設，才會通）；
       兩端都不知道 → 只標「可能是聚合」（也可能是 STP 備援線），讓使用者確認。回傳 (補上的埠數, 待確認的組數)。"""
    owner, port = {}, {}
    for d in project["devices"]:
        for p in d.get("ports", []): owner[p["id"]] = d; port[p["id"]] = p
    groups = {}
    for c in project["cables"]:
        a, b = owner.get(c["a"]), owner.get(c["b"])
        if not a or not b or a is b or a.get("type") not in infra or b.get("type") not in infra: continue
        if a["id"] > b["id"]: a, b, pa, pb = b, a, c["b"], c["a"]
        else: pa, pb = c["a"], c["b"]
        groups.setdefault((a["id"], b["id"]), []).append((port[pa], port[pb]))
    filled = hinted = 0; n = 0
    for (aid, bid), links in groups.items():
        if len(links) < 2: continue
        for x, y in links:   # 一端在聚合群組裡、另一端沒標：照對端補上
            for k, q in ((x, y), (y, x)):
                if k["lag"] and not q["lag"] and sum(1 for a2, b2 in links if (a2 if k is x else b2)["lag"] == k["lag"]) >= 2:
                    q["lag"] = k["lag"]; q["note"] = (q.get("note", "") + " 聚合群組依對端推測").strip(); filled += 1
        un = [(x, y) for x, y in links if not x["lag"] and not y["lag"]]
        if len(un) >= 2:
            n += 1; hinted += 1
            for x, y in un: x["lagHint"] = y["lagHint"] = f"H{n}"
    return filled, hinted

_GENERIC_HOST_RE = re.compile(
    r"^(localhost|localdomain|default|unknown|unassigned|router|gateway|switch|admin|login|sign\s*in|welcome|index(\s+of)?|home|dashboard|web\s*(ui|admin|management|interface)|40[0-9]|403|404|50[0-9]|error|redirect(ing)?|untitled|document|nginx|apache|iis|self[- ]?signed|ca|root\s*ca)$",
    re.I,
)

def _valid_host_label(s):
    """清理並驗證候選主機名稱（排除 IP、純數字、通用網頁標題、控制字元）。"""
    s = html.unescape(str(s or "")).strip()
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s).strip(" ._-:/\\")
    if not s or len(s) < 2 or len(s) > 40: return ""
    if s.startswith("*.") or re.fullmatch(r"[\d.\-:]+", s): return ""
    if _GENERIC_HOST_RE.fullmatch(s): return ""
    return s

def _skip_dns_name(buf, off):
    n = len(buf); steps = 0
    while off < n and steps < 64:
        ln = buf[off]; steps += 1
        if ln == 0: return off + 1
        if (ln & 0xC0) == 0xC0: return off + 2 if off + 2 <= n else n
        off += 1 + ln
    return n

def _decode_dns_name(buf, off):
    labels, n, cur, jumped, end_off, steps = [], len(buf), off, False, off, 0
    while cur < n and steps < 64:
        ln = buf[cur]; steps += 1
        if ln == 0:
            if not jumped: end_off = cur + 1
            break
        if (ln & 0xC0) == 0xC0:
            if cur + 2 > n: return "", n
            if not jumped: end_off = cur + 2
            cur = ((ln & 0x3F) << 8) | buf[cur + 1]; jumped = True; continue
        cur += 1
        if cur + ln > n: return "", n
        labels.append(buf[cur:cur + ln].decode("utf-8", "ignore"))
        cur += ln
        if not jumped: end_off = cur
    return ".".join(labels), end_off

def _parse_nbstat(data):
    """解析 NetBIOS Node Status (UDP 137 NBSTAT) 回應，優先取唯一工作站名稱 (<00>) 或檔案伺服器 (<20>)。"""
    if not data or len(data) < 57: return ""
    qd, an = struct.unpack("!HH", data[4:8])
    if an < 1: return ""
    off = 12
    for _ in range(qd):
        off = _skip_dns_name(data, off) + 4
    off = _skip_dns_name(data, off)
    if off + 11 > len(data): return ""
    rtype, _rcls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
    off += 10
    if rtype != 0x0021 or off >= len(data): return ""
    num = data[off]; off += 1
    best00, best20 = "", ""
    for _ in range(num):
        if off + 18 > len(data): break
        raw_name = data[off:off + 15].decode("latin1", "ignore").strip()
        suffix = data[off + 15]
        flags = struct.unpack("!H", data[off + 16:off + 18])[0]
        off += 18
        if flags & 0x8000: continue   # 跳過群組名稱（Workgroup / Domain）
        if raw_name.startswith(("__MSBROWSE__", "IS~")): continue
        cand = _valid_host_label(raw_name)
        if not cand: continue
        if suffix == 0x00 and not best00: best00 = cand
        elif suffix == 0x20 and not best20: best20 = cand
    return best00 or best20

def netbios_name(ip, timeout=0.55):
    """向目標 UDP 137 送出 NetBIOS NBSTAT 查詢（Windows / 印表機 / Samba / NAS 常用）。"""
    tx = random.randint(1, 65534)
    pkt = struct.pack("!HHHHHH", tx, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack("!HH", 0x0021, 0x0001)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(2048)
        if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == tx:
            return _parse_nbstat(data)
    except Exception: pass
    finally: s.close()
    return ""

def _parse_mdns_ptr(data):
    """解析 mDNS (UDP 5353) 單播反查 PTR 回應，回傳去除 .local 後的主機名稱。"""
    if not data or len(data) < 12: return ""
    qd, an = struct.unpack("!HH", data[4:8])
    if an < 1: return ""
    off = 12
    for _ in range(qd):
        off = _skip_dns_name(data, off) + 4
    for _ in range(an):
        off = _skip_dns_name(data, off)
        if off + 10 > len(data): break
        rtype, _rcls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data): break
        if rtype == 12:   # PTR
            nm, _ = _decode_dns_name(data, off)
            short = re.sub(r"\.local\.?$", "", nm.rstrip("."), flags=re.I).split(".")[0]
            cand = _valid_host_label(short)
            if cand: return cand
        off += rdlen
    return ""

def mdns_name(ip, timeout=0.55):
    """向目標 UDP 5353 送出單播 mDNS PTR 反查（Mac / iOS / AirPrint / Linux Avahi / NAS 常用）。"""
    parts = ip.split(".")
    if len(parts) != 4: return ""
    qname = b"".join(bytes([len(x)]) + x.encode("ascii") for x in (*reversed(parts), "in-addr", "arpa")) + b"\x00"
    pkt = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + qname + struct.pack("!HH", 12, 0x8001)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(pkt, (ip, 5353))
        data, _ = s.recvfrom(2048)
        return _parse_mdns_ptr(data)
    except Exception: pass
    finally: s.close()
    return ""

def _extract_cert_cn(der):
    """從 X.509 DER 憑證擷取 Subject CN（略過前面 CA Issuer CN），純標準函式庫實作。"""
    if not der: return ""
    oid = b"\x06\x03\x55\x04\x03"   # id-at-commonName (2.5.4.3)
    cns, pos = [], 0
    while True:
        i = der.find(oid, pos)
        if i < 0: break
        pos = i + len(oid)
        if pos + 2 > len(der): break
        tag = der[pos]
        if tag not in (0x0C, 0x13, 0x16, 0x14): continue
        ln = der[pos + 1]; vstart = pos + 2
        if ln & 0x80:
            nb = ln & 0x7F
            if nb == 0 or nb > 2 or vstart + nb > len(der): continue
            ln = int.from_bytes(der[vstart:vstart + nb], "big"); vstart += nb
        if vstart + ln > len(der): continue
        raw = der[vstart:vstart + ln].decode("utf-8", "ignore").split(".")[0]
        cand = _valid_host_label(raw)
        if cand: cns.append(cand)
    return cns[-1] if cns else ""

def _parse_http_title(raw_bytes):
    if not raw_bytes: return ""
    txt = raw_bytes.decode("utf-8", "ignore")
    m = re.search(r"<title[^>]*>([^<]{2,80})</title>", txt, re.I)
    if not m: return ""
    t = re.sub(r"\s+", " ", m.group(1)).strip()
    t = re.sub(r"\s*[-|–—:]\s*(login|sign\s*in|web\s*management|admin|home|dashboard).*$", "", t, flags=re.I).strip()
    return _valid_host_label(t)

def tls_http_name(ip, ports=None, timeout=0.6):
    """最後備援：從 HTTPS 憑證 Subject CN 或 HTTP <title> 抓取設備名稱／型號。"""
    https_ports = [p for p in (ports if ports is not None else (443, 8443, 5001)) if p in (443, 8443, 5001)]
    for port in https_ports[:2]:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout) as raw_s:
                raw_s.settimeout(timeout)
                with ctx.wrap_socket(raw_s, server_hostname=ip) as ss:
                    cn = _extract_cert_cn(ss.getpeercert(binary_form=True))
                    if cn: return cn, "TLS"
        except Exception: pass
    http_ports = [p for p in (ports if ports is not None else (80, 8080)) if p in (80, 8080)]
    for port in http_ports[:1]:
        try:
            with socket.create_connection((ip, port), timeout=timeout) as raw_s:
                raw_s.settimeout(timeout)
                raw_s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: RackTrace\r\nConnection: close\r\n\r\n".encode("ascii"))
                buf = raw_s.recv(4096)
                t = _parse_http_title(buf)
                if t: return t, "HTTP"
        except Exception: pass
    return "", ""

def resolve_names(ips, timeout=6.0, ports_map=None):
    """多協定主機名稱解析管線：DNS（正反一致）→ NetBIOS (UDP 137) → mDNS (UDP 5353) → DNS PTR → TLS/HTTP。
    回傳 {ip: (短名稱, 來源標籤)}。"""
    ips = [i for i in dict.fromkeys(ips) if i]
    out = {}
    if not ips: return out
    def one(ip):
        ptr_short = ""
        try:
            n = socket.gethostbyaddr(ip)[0]
            short = _valid_host_label(n.split(".")[0])
            if short:
                try: back = socket.gethostbyname_ex(n)[2]
                except Exception: back = []
                if ip in back: return ip, short, "DNS"
                ptr_short = short
        except Exception: pass
        nb = netbios_name(ip)
        if nb: return ip, nb, "NetBIOS"
        md = mdns_name(ip)
        if md: return ip, md, "mDNS"
        if ptr_short: return ip, ptr_short, "DNS-PTR"
        p_hint = ports_map.get(ip) if ports_map is not None else None
        if ports_map is None or p_hint:
            bn, src = tls_http_name(ip, ports=p_hint)
            if bn: return ip, bn, src
        return ip, "", ""
    ex = cf.ThreadPoolExecutor(32)
    futs = [ex.submit(one, ip) for ip in ips]
    done, _ = cf.wait(futs, timeout=timeout)
    for f in done:
        try:
            ip, nm, src = f.result()
            if nm: out[ip] = (nm, src)
        except Exception: pass
    ex.shutdown(wait=False)
    return out

def dns_confirm(ips, timeout=6.0):
    """反向 DNS 查名稱、再正向查回來確認：IP → 名稱 → 同一個 IP 才算「DNS 與 IP 一致」。回傳 {ip: 短名稱}。"""
    ips = [i for i in dict.fromkeys(ips) if i]
    out = {}
    if not ips: return out
    def one(ip):
        try:
            n = socket.gethostbyaddr(ip)[0]
        except Exception: return ip, ""
        try:
            back = socket.gethostbyname_ex(n)[2]
        except Exception: back = []
        short = n.split(".")[0]
        if not short or re.fullmatch(r"[\d\-]+", short) or ip not in back: return ip, ""
        return ip, short
    ex = cf.ThreadPoolExecutor(32)
    futs = [ex.submit(one, ip) for ip in ips]
    done, _ = cf.wait(futs, timeout=timeout)
    for f in done:
        try:
            ip, n = f.result()
            if n: out[ip] = n
        except Exception: pass
    ex.shutdown(wait=False)
    return out

def build(devs, extra_lldp=True, fdb=True, max_macs_per_port=4, resolve=True, resolver=None):
    project = {"app": "netmap", "version": 3, "source": f"netmap-snmp {VERSION}", "savedAt": dt.datetime.now().isoformat(timespec="seconds"),
               "layout": "auto", "devices": [], "cables": [], "racks": [], "faults": []}
    D = project["devices"]; C = project["cables"]
    node = {}           # host → device dict
    portmap = {}        # (host, ifIndex) → port id
    used = set()        # port ids already cabled
    names = {}          # lower sysName / chassis MAC / IPs → host
    def add_cable(pa, pb, label=None, ctype="Cat6", speed=""):
        if not pa or not pb or pa == pb or pa in used or pb in used: return False
        used.add(pa); used.add(pb)
        C.append({"id": nid("c"), "a": pa, "b": pb, "label": label or f"S-{len(C) + 1:03d}", "type": ctype, "speed": speed,
                  "color": "#2C6FB7", "len": "", "dir": "none", "wps": []})
        return True
    # 1) scanned devices
    for dv in devs:
        brand = brand_of(dv); caps = caps_set(dv.get("caps"))
        typ, kind = classify(dv["sysDescr"], brand, caps, dv.get("model", ""))
        model = dv.get("model", "")
        if not model:
            m = re.search(r"(?:Cisco IOS.*?,\s*)?([A-Z]{1,6}[- ]?\d{2,5}[A-Z0-9\-+/]*)", dv["sysDescr"])
            model = m.group(1) if m and brand else ""
        ip = dv["host"].split(":")[0]
        dev = {"id": nid("d"), "type": typ, "name": dv["sysName"].split(".")[0][:40] or ip, "brand": brand, "model": model, "ip": ip, "mac": "",
               "gw": "", "loc": dv.get("sysLoc", ""), "note": f"SNMP 掃描 {dt.date.today().isoformat()}" + (f"・序號 {dv['serial']}" if dv.get("serial") else ""),
               "rack": "", "u": "", "uh": "", "x": 0, "y": 0, "ports": [], "snmp": {"host": dv["host"]}}
        if typ == "sw": dev["variant"] = "l3" if "router" in caps or len(dv.get("ips", {})) > 2 else "l2m"
        if typ == "end": dev["kind"] = kind or "其他"
        bif = {v: k for k, v in dv.get("bridge_if", {}).items()}  # ifIndex → bridge port
        lagname = {}
        for ifi, agg in dv.get("lag", {}).items():
            if agg != ifi and agg in dv["ifs"]: lagname[ifi] = lag_short(dv["ifs"][agg]["name"]) or f"Po{agg}"
        lagname.update({k: v for k, v in stack_lags(dv).items() if k not in lagname})
        phys = sorted([(k, v) for k, v in dv["ifs"].items() if is_phys(v)], key=lambda kv: int(kv[0]))
        poe_on = {k.split(".")[-1] for k, v in dv.get("poe", {}).items() if v == 1}
        for ifi, i in phys:
            bp = bif.get(ifi, ifi)
            pv = dv.get("pvid", {}).get(bp)
            tg = dv.get("tagged", {}).get(bp, [])
            p = {"id": nid("p"), "label": port_label(i["name"]) or ifi, "kind": port_kind(i), "poe": (bp in poe_on or ifi in poe_on),
                 "mode": "trunk" if tg else "access", "vlan": str(pv) if pv and not tg else "", "tagged": ",".join(sorted(set(tg), key=int)) if tg else "",
                 "lag": lagname.get(ifi, ""), "note": " ".join(x for x in [short_if(i["name"]) if port_label(i["name"]) != short_if(i["name"]) else "", i["alias"], "" if i["up"] else "（離線）", speed_txt(i["speed"])] if x)}
            if dv.get("pvid") and tg and pv: p["vlan"] = str(pv)
            p["ifIndex"] = int(ifi) if str(ifi).isdigit() else ifi
            dev["ports"].append(p); portmap[(dv["host"], ifi)] = p["id"]
        if not dev["ports"]:
            p = {"id": nid("p"), "label": "LAN", "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}
            dev["ports"].append(p)
        D.append(dev); node[dv["host"]] = dev
        names[dv["sysName"].lower()] = dv["host"]; names[dv["sysName"].split(".")[0].lower()] = dv["host"]
        for addr in dv.get("ips", {}): names[addr] = dv["host"]
        names[ip] = dv["host"]
        for i in dv["ifs"].values():
            if i["mac"]: names[i["mac"]] = dv["host"]
    def find_port(host, ident, desc=""):
        dv = next((x for x in devs if x["host"] == host), None)
        if not dv: return None
        cand = [ident, desc]
        for c in cand:
            if not c: continue
            cl = c.lower(); cs = short_if(c).lower()
            for ifi, i in dv["ifs"].items():
                if (host, ifi) not in portmap: continue
                if cl in (i["name"].lower(), i["descr"].lower(), i["alias"].lower(), short_if(i["name"]).lower()) or cs == short_if(i["name"]).lower() or (i["mac"] and cl == i["mac"].lower()):
                    return portmap[(host, ifi)]
            if c.isdigit() and (host, c) in portmap: return portmap[(host, c)]
        return None
    def local_port(dv, lport, lid, ldesc):
        if (dv["host"], lport) in portmap and (not lid or True):
            i = dv["ifs"].get(lport)
            if i and (not lid or lid.lower() in (i["name"].lower(), i["descr"].lower(), short_if(i["name"]).lower()) or lid.isdigit()): return portmap[(dv["host"], lport)]
        return find_port(dv["host"], lid, ldesc) or portmap.get((dv["host"], lport))
    ghosts = {}
    def any_mac(x):
        """LLDP 的機箱／埠 ID 有時是 0x88d7f653c977、88-d7-…、88d7.f653.c977 等寫法，統一成 AA:BB:…"""
        h = re.sub(r"^0x", "", str(x or "").strip(), flags=re.I)
        if not re.fullmatch(r"[0-9A-Fa-f]{2}([:\-\s]?[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}(\.[0-9A-Fa-f]{4}){2}", h): return ""
        h = re.sub(r"[^0-9A-Fa-f]", "", h).upper()
        return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else ""

    def ghost(name, desc, caps, mgmt, pname, chid="", pid_mac=""):
        # LLDP 回報的管理位址是 127.x／0.0.0.0／169.254.x 時沒有意義（多半是 Linux 主機的 lldpd），不要當成 IP
        if mgmt and re.match(r"^(127\.|0\.0\.0\.0$|169\.254\.)", mgmt): mgmt = ""
        chmac = any_mac(chid) or any_mac(pid_mac)
        # 沒名稱、沒描述的鄰居各自獨立（用機箱 MAC 區分），不要全部併成同一台「LLDP 鄰居」
        key = (name or mgmt or chid or desc or "?").lower()
        if key in ghosts: g = ghosts[key]
        else:
            brand = ""
            for kw, b in DESCR_BRANDS:
                if kw in (desc or "").lower(): brand = b; break
            if not (set(caps) & {"bridge", "router", "wlanAP"}) and (not desc or re.match(r"^(eth|ens|enp|eno|em)\d", str(pname or ""))):
                typ, kind = "end", None      # 只送出機箱 MAC 的鄰居：多半是電腦、IP 電話、伺服器的網卡
            else:
                typ, kind = classify(desc or "", brand, caps)
            g = {"id": nid("d"), "type": typ, "name": (name or mgmt or chmac or "LLDP 鄰居")[:40], "brand": brand, "model": "", "ip": mgmt or "", "mac": chmac, "gw": "",
                 "loc": "", "note": "由 LLDP / CDP 鄰居資訊建立（未直接掃描）", "rack": "", "u": "", "uh": "", "x": 0, "y": 0, "ports": []}
            if typ == "sw": g["variant"] = "l2m"
            if typ == "end": g["kind"] = kind or "其他"
            ghosts[key] = g; D.append(g)
        lab = "LAN" if g["type"] == "end" else (short_if(pname or "")[:12] or f"P{len(g['ports']) + 1}")
        p = next((x for x in g["ports"] if x["label"] == lab), None)
        if not p:
            p = {"id": nid("p"), "label": lab, "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}
            g["ports"].append(p)
        return p["id"]
    # 2) LLDP / CDP links
    linked_if = set()
    for dv in devs:
        for n in dv.get("lldp", []):
            lp = local_port(dv, n["lport"], n["lportId"], n["lportDesc"])
            if not lp: continue
            rh = names.get(n["sysName"].lower()) or names.get(n["sysName"].split(".")[0].lower()) or names.get(n["mgmt"]) or names.get(n["chId"].lower() if n["chId"] else "")
            rh = rh or names.get(n["chId"]) if n["chId"] else rh
            rp = find_port(rh, n["pId"], n["pDesc"]) if rh else None
            if not rp:
                if not extra_lldp or rh: continue
                rp = ghost(n["sysName"], n["sysDesc"], caps_set(n["caps"]), n["mgmt"], n["pDesc"] or n["pId"], n.get("chId") or "", n.get("pId") or "")
            ok = add_cable(lp, rp, speed=speed_txt(dv["ifs"].get(n["lport"], {}).get("speed", 0)))
            linked_if.add(lp)
            if not ok: linked_if.add(rp)
        for n in dv.get("cdp", []):
            lp = portmap.get((dv["host"], n["ifIndex"]))
            if not lp: continue
            dev_id = n.get("devId", "")
            rh = names.get(dev_id.lower()) or names.get(dev_id.split(".")[0].lower()) or names.get(n.get("mgmt", ""))
            rp = find_port(rh, n.get("port", "")) if rh else None
            if not rp:
                if not extra_lldp or rh: continue
                rp = ghost(dev_id.split("(")[0], n.get("platform", ""), set(), n.get("mgmt", ""), n.get("port", ""))
            add_cable(lp, rp, speed=speed_txt(dv["ifs"].get(n["ifIndex"], {}).get("speed", 0)))
            linked_if.add(lp)
    # 2b) 聚合（LACP）：一端已知就補另一端；兩端都不知道的平行線標成「可能是聚合」
    project["lagInfer"] = infer_lags(project)
    # 2.5) 沒送 LLDP 的防火牆／路由器／交換器（例如 SonicWall 預設只收不送）：
    #      看哪台交換器的哪個埠學到它網卡的 MAC，而且那個埠學到的 MAC 最少 → 就是直接接在那裡
    if fdb:
        perport = {}   # (host, ifIndex) → [MAC…]
        for sdv in devs:
            if node[sdv["host"]]["type"] not in ("sw", "hub"): continue
            bif = sdv.get("bridge_if", {})
            for mac, bp in sdv.get("fdb", {}).items():
                perport.setdefault((sdv["host"], bif.get(bp, bp)), []).append(mac)
        for rdv in devs:
            R = node[rdv["host"]]
            if R["type"] not in ("fw", "router", "sw"): continue
            rmacs = {}
            for ifi, i in rdv["ifs"].items():
                if i["mac"] and (rdv["host"], ifi) in portmap: rmacs.setdefault(i["mac"].upper(), ifi)
            for mac, rifi in rmacs.items():
                rpid = portmap[(rdv["host"], rifi)]
                if rpid in used: continue
                best = None
                for (h, ifi), ms in perport.items():
                    if h == rdv["host"] or mac not in ms: continue
                    pid = portmap.get((h, ifi))
                    if not pid or pid in used: continue
                    if best is None or len(ms) < best[0]: best = (len(ms), pid)
                if best and best[0] <= 8:
                    add_cable(best[1], rpid)
    # 3) MAC table → end devices on access ports（合併本機 ARP 並一次批次多協定解析主機名稱）
    if fdb:
        arp = {}
        for dv in devs:
            for mk, ip_v in (dv.get("arp") or {}).items():
                if mk and ip_v: arp[mk.upper()] = ip_v
        if resolve and resolver is None:
            try:
                for ip_l, m_l in arp_table().items(): arp.setdefault(m_l.upper(), ip_l)
            except Exception: pass
        known_macs = {m.upper() for m in names if re.fullmatch(r"[0-9A-Fa-f:]{17}", m)}
        # 先蒐集所有將建入的終端 IP，統一做一次平行多協定解析（含單埠與未管理交換器後方設備）
        cand_ips = set()
        sw_jobs = []
        for dv in devs:
            dev = node[dv["host"]]
            if dev["type"] not in ("sw", "hub"): continue
            bif = dv.get("bridge_if", {})
            per = {}
            for mac, bp in dv.get("fdb", {}).items():
                ifi = bif.get(bp, bp)
                pid = portmap.get((dv["host"], ifi))
                if pid: per.setdefault(pid, []).append(mac.upper())
            for pid, ms in per.items():
                if pid in used: continue
                p = next(x for x in dev["ports"] if x["id"] == pid)
                if p["mode"] == "trunk" or p["lag"]: continue
                ms = list(dict.fromkeys(m for m in ms if m not in known_macs))
                if not ms: continue
                sw_jobs.append((dev, p, pid, ms))
                for m in ms[:24]:
                    if arp.get(m): cand_ips.add(arp[m])
        seen_fdb = set(known_macs)
        for dv in devs: seen_fdb |= {m.upper() for m in dv.get("fdb", {})}
        for e in D:
            if e.get("mac"): seen_fdb.add(e["mac"].upper())
        fw_jobs = []
        for rdv in devs:
            R = node[rdv["host"]]
            if R["type"] not in ("fw", "router") or not rdv.get("arp_if"): continue
            r_arp = {mk.upper(): ip_v for mk, ip_v in (rdv.get("arp") or {}).items() if mk and ip_v}
            groups = {}
            for mac, ifi in rdv["arp_if"].items():
                mu = mac.upper()
                if mu in seen_fdb: continue
                pid = portmap.get((rdv["host"], ifi))
                if not pid:   # VLAN 子介面（X0:V10、eth1.20）→ 對到實體埠
                    nm = rdv["ifs"].get(ifi, {}).get("name", "")
                    base = re.split(r"[:.\s]", nm)[0].lower() if nm else ""
                    pid = next((portmap[(rdv["host"], k)] for k, i in rdv["ifs"].items() if base and i["name"].lower() == base and (rdv["host"], k) in portmap), None)
                if pid and pid not in used: groups.setdefault(pid, []).append(mu)
            for pid, ms in groups.items():
                p = next(x for x in R["ports"] if x["id"] == pid)
                ms = sorted(set(ms))[:48]
                fw_jobs.append((R, r_arp, p, pid, ms))
                for m in ms:
                    ip_v = r_arp.get(m) or arp.get(m, "")
                    if ip_v: cand_ips.add(ip_v)

        res_fn = resolver or (resolve_names if resolve else (lambda _ips: {}))
        resolved = res_fn(sorted(cand_ips)) if cand_ips else {}
        SRC_LBL = {"DNS": "DNS 正反一致", "NetBIOS": "NetBIOS", "mDNS": "mDNS", "DNS-PTR": "DNS 反查", "TLS": "TLS 憑證", "HTTP": "網頁標題"}

        def make_endpoint(mac, ip, vlan, origin_note, behind_hub=None):
            nm_info = resolved.get(ip) if ip else None
            host_nm, nm_src = (nm_info[0], nm_info[1]) if isinstance(nm_info, tuple) else ((nm_info or ""), ("DNS" if nm_info else ""))
            vendor = oui_vendor(mac)
            brand = brand_from_vendor(vendor) if vendor and vendor != "隨機 MAC" else ""
            etyp, ekind = guess_kind([], brand, vendor, False, host_nm)
            if etyp not in ("end", "ap"): etyp, ekind = "end", "其他"
            label = host_nm or (f"{ekind} {ip}" if ekind and ekind != "其他" and ip else (f"{brand} {ip}" if brand and ip else (ip or mac)))
            notes = [origin_note]
            if nm_src: notes.append(f"名稱來源：{SRC_LBL.get(nm_src, nm_src)}")
            elif ip: notes.append("僅由 ARP 取得 IP（無主機名稱）")
            if vendor and vendor != "隨機 MAC": notes.append(f"MAC 廠商：{vendor}")
            e = {"id": nid("d"), "type": etyp, "name": label[:40], "brand": brand, "model": "", "ip": ip, "mac": mac, "gw": "", "loc": "",
                 "note": "；".join(notes), "rack": "", "u": "", "uh": "", "x": 0, "y": 0,
                 "ports": [{"id": nid("p"), "label": "ETH1" if etyp == "ap" else "LAN", "kind": "rj45", "poe": False, "mode": "access", "vlan": vlan, "tagged": "", "lag": "", "note": ""}]}
            if etyp == "end": e["kind"] = ekind or "其他"
            if behind_hub is not None: e["behind"] = behind_hub["id"]
            return e

        VM_MAC_PREFIXES = ("00:50:56", "00:0C:29", "00:05:69", "00:15:5D", "52:54:00", "08:00:27", "00:16:3E", "02:42:")

        def peek_kind(mac):
            ip = arp.get(mac, "")
            nm_info = resolved.get(ip) if ip else None
            host_nm = nm_info[0] if isinstance(nm_info, tuple) else (nm_info or "")
            vendor = oui_vendor(mac)
            brand = brand_from_vendor(vendor) if vendor and vendor != "隨機 MAC" else ""
            etyp, ekind = guess_kind([], brand, vendor, False, host_nm)
            if etyp not in ("end", "ap"): etyp, ekind = "end", "其他"
            return ip, host_nm, etyp, ekind

        for dev, p, pid, ms in sw_jobs:
            # 3.1) 排除常見多 MAC 誤判成 HUB 的三種情境：IP 電話串接 PC、AP 底下無線用戶端、虛擬化主機（VM）
            if len(ms) == 2:
                k0, k1 = peek_kind(ms[0]), peek_kind(ms[1])
                if (k0[3] == "IP Phone") != (k1[3] == "IP Phone"):
                    ph_m, ph_k = (ms[0], k0) if k0[3] == "IP Phone" else (ms[1], k1)
                    pc_m, pc_k = (ms[1], k1) if k0[3] == "IP Phone" else (ms[0], k0)
                    phone = make_endpoint(ph_m, ph_k[0], p["vlan"], "由 MAC 表推斷（IP 電話串接電腦）")
                    pc_port = {"id": nid("p"), "label": "PC", "kind": "rj45", "poe": False, "mode": "access", "vlan": p["vlan"], "tagged": "", "lag": "", "note": "IP 電話後方 PC 串接埠"}
                    phone["ports"].append(pc_port)
                    D.append(phone); add_cable(pid, phone["ports"][0]["id"])
                    pc_dev = make_endpoint(pc_m, pc_k[0], p["vlan"], f"串接在 {phone['name']} 後方（非未管理交換器）")
                    D.append(pc_dev); add_cable(pc_port["id"], pc_dev["ports"][0]["id"])
                    continue
            if len(ms) > 1:
                ap_macs = [m for m in ms if peek_kind(m)[2] == "ap"]
                if len(ap_macs) == 1:
                    ap_m = ap_macs[0]
                    ap_dev = make_endpoint(ap_m, arp.get(ap_m, ""), p["vlan"], f"由 MAC 表推斷（無線基地台，埠上另有 {len(ms) - 1} 個無線用戶端 MAC）")
                    D.append(ap_dev); add_cable(pid, ap_dev["ports"][0]["id"])
                    w_skipped = 0
                    for wm in [m for m in ms if m != ap_m][:24]:
                        wip = arp.get(wm, "")
                        if not wip: w_skipped += 1; continue
                        we = make_endpoint(wm, wip, p["vlan"], f"由 {dev['name']} {p['label']} MAC 表推斷為無線用戶端（連至 {ap_dev['name']}）")
                        we["wifi"] = {"ap": ap_dev["id"], "band": "", "auto": True}
                        D.append(we)
                    if w_skipped:
                        ap_dev["note"] += f"；另有 {w_skipped} 個查無 IP 的無線 MAC 未建節點"
                    continue
                vm_macs = [m for m in ms if m.startswith(VM_MAC_PREFIXES)]
                if vm_macs and len(vm_macs) >= len(ms) - 1:
                    phys = [m for m in ms if m not in vm_macs]
                    host_m = phys[0] if phys else ms[0]
                    host_ip = arp.get(host_m, "")
                    guests = [f"{peek_kind(m)[1] or arp.get(m, m)}" for m in ms if m != host_m][:12]
                    note_vm = f"由 MAC 表推斷為虛擬化主機（{dev['name']} {p['label']} 含 {len(vm_macs)} 個 VM MAC，非未管理交換器）"
                    if guests:
                        note_vm += "；虛擬機：" + "、".join(guests) + ("…" if len(ms) - 1 > 12 else "")
                    host_dev = make_endpoint(host_m, host_ip, p["vlan"], note_vm)
                    host_dev["type"] = "end"; host_dev["kind"] = "伺服器"
                    if not host_ip and host_dev["name"] == host_m:
                        host_dev["name"] = f"虛擬化主機（{dev['name']} {p['label']}）"[:40]
                    D.append(host_dev); add_cable(pid, host_dev["ports"][0]["id"])
                    continue

            if len(ms) > max_macs_per_port:
                hub = {"id": nid("d"), "type": "hub", "name": f"未管理交換器（{dev['name']} {p['label']}）", "brand": "", "model": "", "ip": "", "mac": "", "gw": "",
                       "loc": "", "note": f"這個埠學到 {len(ms)} 個 MAC，推測接了一台未管理交換器或 Hub", "rack": "", "u": "", "uh": "", "x": 0, "y": 0,
                       "ports": [{"id": nid("p"), "label": str(i + 1), "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""} for i in range(min(len(ms), 24) + 1)]}
                D.append(hub); add_cable(pid, hub["ports"][0]["id"])
                targets = list(zip(hub["ports"][1:], ms[:24]))
            else:
                targets = [(None, m) for m in ms[:1]] if len(ms) == 1 else [(None, m) for m in ms]
                if len(ms) > 1:
                    hub = {"id": nid("d"), "type": "hub", "name": f"小型交換器（{dev['name']} {p['label']}）", "brand": "", "model": "", "ip": "", "mac": "", "gw": "",
                           "loc": "", "note": f"這個埠學到 {len(ms)} 個 MAC", "rack": "", "u": "", "uh": "", "x": 0, "y": 0,
                           "ports": [{"id": nid("p"), "label": str(i + 1), "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""} for i in range(len(ms) + 1)]}
                    D.append(hub); add_cable(pid, hub["ports"][0]["id"])
                    targets = list(zip(hub["ports"][1:], ms))
            # 一個埠後面有多個 MAC＝未管理交換器／Hub：無法遠端得知孔位，因此將所有查得到 IP 的設備以「待接線」掛在它旁邊，
            # 並透過多協定（DNS / NetBIOS / mDNS / TLS / HTTP）補上真實名稱；完全查無 IP 的純 MAC 則留在備註。
            hub_d = D[-1] if targets and targets[0][0] is not None else None
            skipped = []
            for hp, mac in targets:
                ip = arp.get(mac, "")
                if hub_d is not None and not ip: skipped.append(mac); continue
                onote = "由 MAC 表推斷" if hub_d is None else f"在 {hub_d['name']} 後面（MAC 來自 {dev['name']} {p['label']}），接在哪個孔請現場確認後拉線"
                e = make_endpoint(mac, ip, p["vlan"], onote, behind_hub=hub_d)
                D.append(e)
                if hub_d is None: add_cable(hp["id"] if hp else pid, e["ports"][0]["id"])
            if hub_d is not None and skipped:
                hub_d["note"] += f"；另有 {len(skipped)} 個查不到 IP（ARP 無紀錄）的 MAC 未放入圖中：" + "、".join(skipped[:30]) + ("…" if len(skipped) > 30 else "")

        # 3.5) 防火牆／路由器的空埠後面接了無網管交換器（例如 D-Link 直接接防火牆）
        for R, r_arp, p, pid, ms in fw_jobs:
            if len(ms) > 1:
                hub = {"id": nid("d"), "type": "hub", "name": f"未管理交換器（{R['name']} {p['label']}）", "brand": "", "model": "", "ip": "", "mac": "", "gw": "",
                       "loc": "", "note": f"{R['name']} 的 {p['label']} 介面 ARP 表有 {len(ms)} 台設備、交換器 MAC 表都沒看到，推測接了一台無網管交換器", "rack": "", "u": "", "uh": "", "x": 0, "y": 0,
                       "ports": [{"id": nid("p"), "label": str(i + 1), "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""} for i in range(len(ms) + 1)]}
                D.append(hub); add_cable(pid, hub["ports"][0]["id"]); targets = list(zip(hub["ports"][1:], ms))
            else:
                targets = [(None, ms[0])]
            hub_d = D[-1] if targets and targets[0][0] is not None else None
            skipped = []
            for hp, mac in targets:
                ip = r_arp.get(mac) or arp.get(mac, "")
                if hub_d is not None and not ip: skipped.append(mac); continue
                onote = f"由 {R['name']} 的 ARP 表推斷" + ("，接在哪個孔請現場確認後拉線" if hub_d is not None else "")
                e = make_endpoint(mac, ip, "", onote, behind_hub=hub_d)
                D.append(e)
                if hub_d is None: add_cable(hp["id"] if hp else pid, e["ports"][0]["id"])
            if hub_d is not None and skipped:
                hub_d["note"] += f"；另有 {len(skipped)} 個查不到 IP 的 MAC 未放入圖中：" + "、".join(skipped[:30]) + ("…" if len(skipped) > 30 else "")
    for device in project.get("devices", []):
        if device.get("type") == "end": device.setdefault("monitorPolicy", {"mode": "auto"})
    return project

# ───────────────────────── driver ─────────────────────────
def expand(targets):
    out = []
    for t in targets:
        t = t.strip()
        if not t: continue
        host, _, port = t.partition(":")
        try:
            net = ipaddress.ip_network(host, strict=False)
            hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
            out += [f"{h}:{port}" if port else str(h) for h in hosts]
        except ValueError:
            m = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", host)
            if m: out += [f"{m.group(1)}{i}" + (f":{port}" if port else "") for i in range(int(m.group(2)), int(m.group(3)) + 1)]
            else: out.append(t)
    return list(dict.fromkeys(out))

def make_client(a, target, quick=False):
    host, _, port = target.partition(":")
    port = int(port or a.port)
    try: host = socket.gethostbyname(host)
    except OSError: pass
    to = min(a.timeout, 0.8) if quick else a.timeout
    if a.version == "3":
        return V3Client(host, a.user, a.auth_proto, a.auth_key, a.priv_proto, a.priv_key, port=port, timeout=to, retries=0 if quick else a.retries, context=a.context)
    return V2Client(host, a.community, a.version, port=port, timeout=to, retries=0 if quick else a.retries)

def probe(a, t):
    try:
        c = make_client(a, t, quick=True)
        try: return t if c.get([SYS["descr"]]) else None
        finally: c.close()
    except Exception:
        return None

# ───────────────────────── 網段探索（不需要 SNMP）＋ 診斷 ─────────────────────────
import subprocess
_NOWIN = 0x08000000 if os.name == "nt" else 0   # CREATE_NO_WINDOW：視窗版不要跳出黑色主控台

def _run(cmd, timeout=5):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=_NOWIN)
        out = r.stdout or b""
        for enc in ("utf-8", "cp950", "mbcs" if os.name == "nt" else "latin-1"):
            try: return r.returncode, out.decode(enc)
            except (UnicodeDecodeError, LookupError): pass
        return r.returncode, out.decode("latin-1", "ignore")
    except Exception:
        return -1, ""

_WIN_ICMP = None
def _icmp_win_once(ip, timeout):
    """Windows 原生 IcmpSendEcho（iphlpapi），不開 ping.exe 子程序，避免 64 執行緒同時掃描漏包。"""
    global _WIN_ICMP
    import ctypes
    from ctypes import wintypes
    if _WIN_ICMP is None:
        lib = ctypes.windll.iphlpapi
        lib.IcmpCreateFile.restype = wintypes.HANDLE
        lib.IcmpSendEcho.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.WORD, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
        lib.IcmpSendEcho.restype = wintypes.DWORD
        lib.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
        _WIN_ICMP = lib
    h = _WIN_ICMP.IcmpCreateFile()
    if not h or h == ctypes.c_void_p(-1).value: raise OSError("IcmpCreateFile failed")
    try:
        addr = struct.unpack("<I", socket.inet_aton(ip))[0]
        data = ctypes.create_string_buffer(b"netmap-ping", 11)
        buf = ctypes.create_string_buffer(256)
        n = _WIN_ICMP.IcmpSendEcho(h, addr, data, 11, None, buf, 256, max(100, int(timeout * 1000)))
        if not n: return False
        status = struct.unpack_from("<I", buf.raw, 4)[0]
        return status == 0
    finally:
        _WIN_ICMP.IcmpCloseHandle(h)

def ping_host(ip, timeout=0.9, tries=2):
    """回傳 True 表示有收到這台的回覆。預設試 2 次，避免初次 ARP 解析或跨網段首包遺失造成漏抓。"""
    tries = max(1, int(tries))
    if os.name == "nt":
        try:
            socket.inet_aton(ip)
            for i in range(tries):
                if _icmp_win_once(ip, timeout + (0.2 if i else 0.0)): return True
            return False
        except Exception:
            pass
        code, out = _run(["ping", "-n", str(tries), "-w", str(int(timeout * 1000)), ip], timeout * tries + 3)
        return "ttl=" in out.lower()
    code, out = _run(["ping", "-c", str(tries), "-W", str(max(1, round(timeout))), ip], timeout * tries + 3)
    return "ttl=" in out.lower()

PROBE_PORTS = [80, 443, 22, 23, 445, 139, 3389, 53, 88, 389, 636, 3268, 9100, 631, 554, 5060, 8080, 8443, 5000, 5001, 8009, 62078, 548]
def tcp_probe(ip, ports=PROBE_PORTS, timeout=0.35):
    """回傳 (alive, open_ports)。對方回 RST（連線被拒）也代表這台在線。"""
    alive, opened = False, []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(timeout)
        try:
            r = s.connect_ex((ip, p))
            if r == 0: alive = True; opened.append(p)
            elif r in (111, 10061): alive = True          # ECONNREFUSED / WSAECONNREFUSED
        except OSError: pass
        finally: s.close()
    return alive, opened

def parse_arp(text):
    """解析 Windows `arp -a`（中英文版）或 Linux /proc/net/arp、`ip neigh`。回傳 {ip: MAC}。"""
    out = {}
    for line in text.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\D[^\n]*?((?:[0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2})", line)
        if not m: continue
        ip, mac = m.group(1), m.group(2).replace("-", ":").upper()
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E") or mac.startswith("33:33"): continue
        if ip.endswith(".255") or ip.startswith(("224.", "239.", "255.")): continue
        out[ip] = mac
    return out

def arp_table():
    if os.name == "nt": return parse_arp(_run(["arp", "-a"])[1])
    try:
        with open("/proc/net/arp", encoding="utf-8", errors="ignore") as f: txt = f.read()
    except OSError: txt = ""
    return parse_arp(txt + "\n" + _run(["ip", "neigh"])[1])

def parse_gateway(text):
    m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", text, re.M) or re.search(r"default via (\d+\.\d+\.\d+\.\d+)", text)
    return m.group(1) if m else ""

def default_gateway():
    return parse_gateway(_run(["route", "print", "-4", "0.0.0.0"])[1] if os.name == "nt" else _run(["ip", "route", "show", "default"])[1])

def local_ipv4():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception: return ""

def local_subnet():
    ip = local_ipv4()
    return str(ipaddress.ip_network(ip + "/24", strict=False)) if ip else ""

_OUI = None
def oui_vendor(mac):
    """MAC 前 3 碼查廠牌（打包的 IEEE OUI 資料表；沒有資料表時回空字串）。"""
    global _OUI
    if not mac: return ""
    if int(mac[1], 16) & 2: return "隨機 MAC"
    if _OUI is None:
        _OUI = {}
        for d in ([getattr(sys, "_MEIPASS", "")] + [os.path.dirname(os.path.abspath(__file__))]):
            p = os.path.join(d, "oui.json.gz")
            if d and os.path.exists(p):
                import gzip
                try:
                    with gzip.open(p, "rt", encoding="utf-8") as gf: _OUI = json.load(gf)
                    break
                except Exception: _OUI = {}
    return _OUI.get(mac.replace(":", "")[:6].upper(), "")

VENDOR_BRANDS = [("asustek", "ASUS"), ("asus", "ASUS"), ("tp-link", "TP-Link"), ("tplink", "TP-Link"), ("apple", "Apple"), ("samsung", "Samsung"),
                 ("hikvision", "Hikvision"), ("dahua", "Dahua"), ("vivotek", "VIVOTEK"), ("axis", "Axis"), ("synology", "Synology"), ("qnap", "QNAP"),
                 ("ubiquiti", "Ubiquiti"), ("cisco meraki", "Cisco Meraki"), ("cisco", "Cisco"), ("fortinet", "Fortinet"), ("zyxel", "Zyxel"),
                 ("d-link", "D-Link"), ("netgear", "Netgear"), ("mikrotik", "MikroTik"), ("routerboard", "MikroTik"), ("draytek", "DrayTek"),
                 ("huawei", "Huawei"), ("xiaomi", "Xiaomi"), ("google", "Google"), ("amazon", "Amazon"), ("sony", "Sony"), ("lg electronics", "LG"),
                 ("brother", "Brother"), ("seiko epson", "Epson"), ("epson", "Epson"), ("canon", "Canon"), ("ricoh", "Ricoh"), ("kyocera", "Kyocera"),
                 ("fuji", "FUJIFILM"), ("hewlett packard enterprise", "HPE"), ("hp inc", "HP"), ("hewlett", "HP"), ("dell", "Dell"), ("lenovo", "Lenovo"),
                 ("intel", "Intel"), ("realtek", "Realtek"), ("microsoft", "Microsoft"), ("raspberry", "Raspberry Pi"), ("yealink", "Yealink"),
                 ("grandstream", "Grandstream"), ("aruba", "Aruba (HPE)"), ("ruckus", "Ruckus"), ("espressif", "Espressif"), ("nintendo", "Nintendo")]
# 這些廠商做的是「網路卡／Wi-Fi 模組」，裝在別家的筆電、電腦、家電裡，不能拿來當設備品牌
NIC_MAKERS = ("cloud network technology", "azurewave", "hon hai", "foxconn", "liteon", "lite-on", "universal global scientific", "murata",
              "wistron neweb", "gemtek", "askey", "sercomm", "chicony", "rivet networks", "qualcomm", "atheros", "mediatek", "broadcom",
              "intel corporate", "realtek", "ralink", "espressif", "quectel", "fn-link", "shenzhen bilian", "tenda")
WIFI_MODULE_MAKERS = ("cloud network technology", "azurewave", "universal global scientific", "murata", "espressif", "fn-link", "shenzhen bilian", "rivet networks")
def nic_maker(v):
    t = (v or "").lower()
    return any(k in t for k in NIC_MAKERS)

def brand_from_vendor(v):
    if nic_maker(v): return ""
    t = (v or "").lower()
    for k, b in VENDOR_BRANDS:
        if k in t: return b
    v = re.sub(r"[,.]?\s*(inc|co|ltd|corp|corporation|limited|gmbh|technologies|technology|electronics|computer)\b.*$", "", v or "", flags=re.I).strip(" ,.")
    return v[:24]

def is_ad_dc(ports):
    pset = set(ports)
    return bool({88, 3268} & pset) or bool({389, 636} & pset and {53, 445, 3389} & pset)

def guess_kind(ports, brand, vendor, is_gw, name=""):
    t = f"{brand} {vendor} {name}".lower()
    nm = (name or "").strip().lower()
    vnd = f"{brand} {vendor}".lower()
    pset = set(ports)
    if is_gw: return "router", None
    if {9100, 631} & pset or brand in ("Brother", "Epson", "Canon", "Ricoh", "Kyocera", "FUJIFILM") or re.search(r"godex|fujifilm|fuji xerox|xerox|epson|canon|brother|ricoh|kyocera|konica|zebra|\btsc\b|lexmark|sharp|oki data|pantum|laserjet|officejet|deskjet|\bprt[-_\d]|^prt\d|\bmfp\b|print", t): return "end", "印表機"
    if re.search(r"\bnvr\b|^nvr[-_\d]|\bdvr\b|^dvr[-_\d]|cctv[-_ ]?rec", nm): return "end", "NVR 錄影主機"
    if 554 in pset or brand in ("Hikvision", "Dahua", "VIVOTEK", "Axis") or re.search(r"hikvision|dahua|vivotek|axis comm|hanwha|uniview|reolink|ezviz|imou|tapo|ip[-_ ]?cam|\bipc[-_\d]|^cam[-_\d]", t): return "end", "IP Cam"
    if 5060 in pset or brand in ("Yealink", "Grandstream", "Poly", "Polycom", "Avaya", "Snom", "Mitel") or re.search(r"(^|[-_ ])(sep[0-9a-f]{6,}|ip[-_ ]?phone|voip|yealink|polycom|grandstream|avaya|snom|mitel|fanvil|^(tel|ext)[-_]?\d)", t): return "end", "IP Phone"
    if brand in ("Synology", "QNAP") or ({5000, 5001} <= pset) or re.search(r"synology|qnap|asustor|terramaster|diskstation|rackstation|\bnas\b|^nas[-_\d]", t): return "end", "NAS"
    if is_ad_dc(pset) or re.search(r"super\s?micro|vmware|proxmox|nutanix|inspur", vnd) or re.search(r"\b(srv|svr|server)\b|^(srv|svr|dc|ad|esxi|pve|proxmox|sql|db|mail|exch|web|app|file|fs|bak|backup|vmh|hv|k8s|docker|gitlab|jenkins|zabbix|nagios)[-_]?\d|ubuntu|centos|debian|redhat|rhel|rocky|alma|linux", nm): return "end", "伺服器"
    if re.search(r"siemens|mitsubishi|omron|rockwell|allen-bradley|schneider|delta elec|keyence|beckhoff|moxa|advantech", vnd) or re.search(r"\bplc[-_\d]|^plc\d|scada|modbus", nm): return "end", "PLC 控制器"
    if re.search(r"ipad|galaxy[-_ ]?tab|\btab[-_\d]|tablet|kindle|\bhmi[-_\d]", nm): return "end", "平板 / HMI"
    if 62078 in pset or re.search(r"iphone|android|galaxy(?!.*tab)|pixel|redmi|xiaomi|oppo|vivo|realme|huawei|honor|oneplus|xperia|zenfone|rog[-_ ]?phone|\bpoco\b", nm): return "end", "手機"
    if re.search(r"macbook|laptop|notebook|\bnb[-_\d]|^nb\d|thinkpad|zenbook|vivobook|ideapad|elitebook|probook|latitude|precision|\bxps[-_\d]|surface|swift\d|ultrabook", nm): return "end", "筆電"
    if (brand in ("Ubiquiti", "Aruba (HPE)", "Ruckus") and (22 in pset or not pset)) or re.search(r"(^|[-_ ])(ap[-_\d]|ap$|u6[-_]|uap[-_]|eap[-_\d]|air[-_]|wap[-_\d]|unifi[-_ ]?ap|aruba[-_ ]?ap|ruckus)", t): return "ap", None
    if 3389 in pset or {445, 139} & pset: return "end", "PC 桌機"
    if re.search(r"desktop|win[-_ ]?[a-z0-9]|\bpc[-_\d]?|^pc\d|\bws[-_\d]|^ws\d|wkst|workstation|imac|mac[-_ ]?mini|optiplex|thinkcentre|prodesk|elitedesk|vostro|inspiron|\bnuc[-_\d]|^(business|office|lab|cp|pj|rd|qa|hr|acc|fin|mis|it|eng|dev|pm|adm|admin|sales|mkt|ops|staff|user|emp|mgr|sec|desk|room|conf|meet|test|train|work|cad|art|design|media|studio)[-_ ]?\d+$", nm): return "end", "PC 桌機"
    if re.search(r"asustek|\basus\b|micro-?star|\bmsi\b|giga-?byte|asrock|\bdell\b|hewlett|hp inc|lenovo|\bacer\b|intel corp|realtek|elitegroup|shuttle|fujitsu|pegatron|quanta|compal|wistron|lcfc|biostar|zotac|beelink|minisforum|azurewave|foxconn|hon hai|lite-?on|universal global|cloud network|rivet|broadcom|qualcomm|mediatek|marvell|aquantia", vnd): return "end", "PC 桌機"
    if nm and re.fullmatch(r"[a-z][a-z0-9._-]{1,31}", nm) and not re.fullmatch(r"(end|host|dev|device|unknown|lldp|cdp|port|lan|eth|wan|dhcp|client|node)[-_ ]?\d*", nm): return "end", "PC 桌機"
    return "end", "其他"

def reverse_name(ip, timeout=1.5):
    res = [""]
    def f():
        try: res[0] = socket.gethostbyaddr(ip)[0]
        except Exception: pass
    th = __import__("threading").Thread(target=f, daemon=True); th.start(); th.join(timeout)
    n = res[0].split(".")[0] if res[0] and not re.fullmatch(r"[\d.]+", res[0]) else ""
    return n

def diagnose(target, log=print):
    """SNMP 沒回應時，判斷是「設備在線但沒開 SNMP」還是「整台連不到」。"""
    host = target.split(":")[0]
    try: ip = socket.gethostbyname(host)
    except OSError: log(f"  ？ {host}：找不到這個主機名稱"); return "noname"
    alive, opened = tcp_probe(ip, [80, 443, 8080, 8443, 22, 23], 0.6)
    pong = ping_host(ip)
    web = [p for p in opened if p in (80, 443, 8080, 8443)]
    if web:
        u = f"{'https' if web[0] in (443, 8443) else 'http'}://{ip}" + ("" if web[0] in (80, 443) else f":{web[0]}")
        log(f"  ● {ip}：設備在線（管理網頁 {', '.join(map(str, web))} 埠有回應），但 SNMP 沒有回應。")
        log(f"     → 多半是沒開 SNMP、community 不同，或設備只允許特定 IP 查詢。請登入 {u} 找 SNMP 設定。")
        return "online"
    if alive or pong:
        log(f"  ● {ip}：設備在線（{'ping' if pong else '連線'}有回應），但 SNMP 沒有回應。")
        log("     → 請確認設備有開 SNMP、community／帳密正確，並允許這台電腦的 IP 查詢。")
        return "online"
    log(f"  ✕ {ip}：連不到這台設備（ping 與常見埠都沒有回應）。請確認 IP 正確、這台電腦和設備在同一個網路。")
    return "down"

def _link_discovered_wired(project, gwdev, others, direct_limit=4):
    """將探索到的有線設備接到閘道路由器；若超過常見路由器 LAN 埠數（預設 4 台），自動插入一台「未管理交換器（推斷）」。"""
    if not gwdev or not others: return False
    if len(others) <= direct_limit:
        for i, d in enumerate(others):
            p = {"id": nid("p"), "label": f"LAN{i + 1}", "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}
            gwdev["ports"].append(p)
            project["cables"].append({"id": nid("c"), "a": p["id"], "b": d["ports"][0]["id"], "label": f"N-{i + 1:03d}", "type": "Cat6", "speed": "",
                                      "color": "#7D8794", "len": "", "dir": "none", "wps": []})
        return False
    # 超過 4 台有線設備：在路由器後方自動建立一台「推斷的未管理交換器」，比硬塞 20 個 LAN 埠在路由器更貼近實際架構
    lan1 = {"id": nid("p"), "label": "LAN1", "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}
    gwdev["ports"].append(lan1)
    nports = min(max(len(others) + 1, 8), 48)
    sw_unm = {
        "id": nid("d"), "type": "hub", "name": "未管理交換器（推斷）", "brand": "", "model": "", "ip": "", "mac": "", "gw": "", "loc": "",
        "note": f"網段探索發現 {len(others)} 台有線設備，推測路由器後方接有未管理交換器；若現場有多台交換器，可在線上按右鍵「在中間插入傻瓜交換器」再拆分。",
        "rack": "", "u": "", "uh": "", "x": 0, "y": 0,
        "ports": [{"id": nid("p"), "label": str(i + 1), "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""} for i in range(nports)],
    }
    project["devices"].append(sw_unm)
    project["cables"].append({"id": nid("c"), "a": lan1["id"], "b": sw_unm["ports"][0]["id"], "label": "UP-01", "type": "Cat6", "speed": "",
                              "color": "#2C6FB7", "len": "", "dir": "none", "wps": []})
    for i, d in enumerate(others):
        if i + 1 < len(sw_unm["ports"]):
            project["cables"].append({"id": nid("c"), "a": sw_unm["ports"][i + 1]["id"], "b": d["ports"][0]["id"], "label": f"N-{i + 1:03d}", "type": "Cat6", "speed": "",
                                      "color": "#7D8794", "len": "", "dir": "none", "wps": []})
        else:
            d["behind"] = sw_unm["id"]
    return True

def discover(targets, log=print, progress=None, stop=lambda: False, link_gateway=True, workers=64, keep_probe_flag=False):
    """不需要 SNMP：找出網段裡在線的設備，回傳可匯入的專案。"""
    targets = targets or [local_subnet()]
    raw_hosts = [t.split(":")[0] for t in expand(targets)]
    hosts = []
    for h in raw_hosts:
        try:
            socket.inet_aton(h); hosts.append(h)
        except OSError:
            try: hosts.append(socket.gethostbyname(h))
            except OSError: pass
    hosts = list(dict.fromkeys(hosts))
    me, gw = local_ipv4(), default_gateway()
    log(f"網段探索：{len(hosts)} 個位址（本機 {me or '?'}，預設閘道 {gw or '?'}）")
    found = {}
    def check(ip):
        if stop(): return ip, False, []
        # 先用原生 ICMP Ping（最多試 2 次，與 CMD ping 行為一致，避免首包 ARP／跨網段逾時漏抓），沒回應才補試 TCP
        if ping_host(ip, 0.85, tries=2):
            return ip, True, []
        alive, opened = tcp_probe(ip, [80, 443, 445, 389, 88, 22, 62078, 554, 9100], 0.3)
        return ip, alive, opened
    done = 0
    with cf.ThreadPoolExecutor(max_workers=min(workers, max(8, len(hosts)))) as ex:
        for ip, alive, opened in ex.map(check, hosts):
            done += 1
            if progress and done % 4 == 0: progress(done, len(hosts), "probe")
            if alive: found[ip] = {"ports": opened, "probed": True}
    arp = arp_table()
    hostset = set(hosts)
    for ip in arp:
        if ip in hostset and ip not in found: found[ip] = {"ports": [], "probed": False}
    if me in hostset: found.setdefault(me, {"ports": [], "probed": True})
    log(f"在線設備：{len(found)} 台，讀取服務與多協定名稱（DNS／NetBIOS／mDNS／TLS）…")
    ports_map = {}
    def probe_detail(ip):
        _alive, opened = tcp_probe(ip, PROBE_PORTS, 0.3)
        return ip, sorted(set(found[ip]["ports"]) | set(opened))
    with cf.ThreadPoolExecutor(max_workers=32) as ex:
        for i, (ip, ports) in enumerate(ex.map(probe_detail, list(found))):
            ports_map[ip] = ports
            if progress: progress(i + 1, len(found) * 2, "detail")
    name_map = resolve_names(list(found), timeout=min(10.0, max(4.0, len(found) * 0.25)), ports_map=ports_map)
    if progress: progress(len(found) * 2, len(found) * 2, "detail")
    SRC_LBL = {"DNS": "DNS", "NetBIOS": "NetBIOS", "mDNS": "mDNS", "DNS-PTR": "DNS 反查", "TLS": "TLS 憑證", "HTTP": "網頁標題"}
    project = {"app": "netmap", "version": 3, "source": f"netmap-discover {VERSION}", "savedAt": dt.datetime.now().isoformat(timespec="seconds"),
               "layout": "auto", "devices": [], "cables": [], "racks": [], "faults": []}
    D = project["devices"]; gwdev = None
    def _ip_key(x):
        try: return tuple(int(p) for p in x.split("."))
        except ValueError: return (999, 999, 999, 999)
    for ip in sorted(found, key=_ip_key):
        ports = ports_map.get(ip, [])
        name, nm_src = name_map.get(ip, ("", ""))
        mac = arp.get(ip, "")
        vendor = oui_vendor(mac); brand = brand_from_vendor(vendor) if vendor != "隨機 MAC" else ""
        wifi_guess = vendor == "隨機 MAC" or any(k in vendor.lower() for k in WIFI_MODULE_MAKERS)
        dc = is_ad_dc(ports)
        typ, kind = guess_kind(ports, brand, vendor, ip == gw, name)
        if typ == "end" and kind == "其他" and vendor == "隨機 MAC": kind = "手機"   # 手機、平板預設用隨機 MAC 連 Wi-Fi
        svc = {80: "網頁", 443: "HTTPS", 22: "SSH", 23: "Telnet", 445: "檔案分享", 3389: "遠端桌面",
               53: "DNS", 88: "Kerberos", 389: "LDAP", 636: "LDAPS", 3268: "AD 全域目錄",
               9100: "列印", 631: "列印", 554: "影像串流",
               5060: "SIP", 5000: "NAS", 5001: "NAS", 8009: "投放", 62078: "iOS", 548: "AFP", 8080: "網頁", 8443: "HTTPS"}
        label = name or ("這台電腦" if ip == me else ("路由器" if ip == gw else (f"{kind} {ip}" if kind and kind != "其他" else (f"{brand} {ip}" if brand else ip))))
        d = {"id": nid("d"), "type": typ, "name": label[:40], "brand": brand if brand in ("ASUS", "TP-Link", "Apple", "Hikvision", "Dahua", "VIVOTEK", "Axis", "Synology", "QNAP",
             "Ubiquiti", "Cisco", "Fortinet", "Zyxel", "D-Link", "Netgear", "MikroTik", "DrayTek", "Huawei", "Brother", "Epson", "Canon", "Ricoh", "Kyocera",
             "FUJIFILM", "HP", "Dell", "Lenovo", "Samsung", "Yealink", "Grandstream", "Aruba (HPE)", "Ruckus") else "", "model": "",
             "ip": ip, "mac": mac, "gw": gw if ip != gw else "", "loc": "",
             "note": " · ".join(x for x in [
                 "網域控制站（AD）" if dc else "",
                 f"名稱來源：{SRC_LBL.get(nm_src, nm_src)}" if nm_src else "",
                 (("網卡廠商：" + vendor + "（做網路卡的廠商，不是設備品牌）") if nic_maker(vendor) else ("MAC 廠商：" + vendor)) if vendor and vendor != "隨機 MAC" else ("隨機 MAC（手機、筆電用 Wi-Fi 時常見）" if vendor else ""),
                 "開放：" + "、".join(dict.fromkeys(svc[p] for p in ports if p in svc)) if ports else "",
                 "這台電腦" if ip == me and name else "",
                 "由網段探索建立，接法請自行確認",
             ] if x),
             "rack": "", "u": "", "uh": "", "x": 0, "y": 0, "ports": []}
        d["monitor"] = False   # 網段探索找到的設備多半沒有 SNMP，預設不讓監控服務去輪詢
        if keep_probe_flag and found[ip].get("probed"): d["_probed"] = True
        if dc: d["track"] = "ip"                                     # AD 伺服器預設以固定 IP 追蹤
        elif not mac:
            if nm_src == "DNS" and name:
                d["track"] = "dns"; d["dnsname"] = name              # 跨網段無 MAC 但有 AD DNS 正反一致名稱 → 用 DNS 追 DHCP 新 IP
            else:
                d["track"] = "ip"                                    # 跨網段無 MAC 也無 DNS 才先以固定 IP 追蹤
        if wifi_guess and ip != gw: d["_wifi"] = True
        if typ == "router":
            d["ports"] = [{"id": nid("p"), "label": "WAN", "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}]
            gwdev = d
        elif typ == "ap":
            d["ports"] = [{"id": nid("p"), "label": "ETH1", "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}]
        else:
            d["kind"] = kind or "其他"
            d["ports"] = [{"id": nid("p"), "label": "LAN", "kind": "rj45", "poe": False, "mode": "access", "vlan": "", "tagged": "", "lag": "", "note": ""}]
        D.append(d)
    nwifi = 0
    if gwdev:
        for d in D:
            if d.pop("_wifi", False) and d is not gwdev:
                d["wifi"] = {"ap": gwdev["id"], "band": "", "guess": True}; nwifi += 1
    inferred_hub = False
    if link_gateway and gwdev:
        others = [d for d in D if d is not gwdev and not d.get("wifi")]
        inferred_hub = _link_discovered_wired(project, gwdev, others)
    if progress: progress(1, 1, "done")
    for d in D: d.pop("_wifi", None)
    link_msg = (
        "，其餘有線設備已集中掛在「未管理交換器（推斷）」下（可用右鍵細拆多台交換器）" if inferred_hub
        else ("，其他先接到路由器（實際接法請確認；有路由器 SSH 時會自動修正）" if link_gateway and gwdev else "")
    )
    log(f"完成：{len(D)} 台設備" + (f"，{nwifi} 台看起來是 Wi‑Fi（隨機 MAC 或 Wi‑Fi 網卡）" if nwifi else "") + link_msg)
    for device in project.get("devices", []):
        if device.get("type") == "end": device.setdefault("monitorPolicy", {"mode": "auto"})
    return project

DEFAULTS = dict(community="public", version="2c", user=None, auth_proto="SHA", auth_key=None, priv_proto="AES", priv_key=None, context="",
                port=161, timeout=2.0, retries=1, workers=48, max_devices=300, no_follow=False, no_fdb=False, no_neighbors=False)

def opts(**kw):
    o = argparse.Namespace(**DEFAULTS); o.__dict__.update({k: v for k, v in kw.items() if v is not None}); return o

def _scannable(ip):
    """鄰居回報的管理位址有些是 127.0.1.1（Linux 系統的主機名稱位址）、169.254.x.x 或 0.0.0.0，那不是真的可以連的設備，不要去掃。"""
    try:
        x = ipaddress.ip_address(ip.partition(":")[0] if ip.count(":") == 1 else ip)
        return not (x.is_loopback or x.is_link_local or x.is_unspecified or x.is_multicast)
    except ValueError:
        return True

def run_scan(a, targets, log=print, progress=None, stop=lambda: False, on_device=None):
    """掃描並建立專案。log(text)、progress(done, total, phase)、stop() 回傳 True 即中止。回傳 (project, devs, failed)。"""
    targets = expand(targets)
    log(f"探測 {len(targets)} 個位址…")
    alive, done = [], 0
    with cf.ThreadPoolExecutor(max_workers=max(1, min(a.workers, len(targets) or 1))) as ex:
        futs = {ex.submit(probe, a, t): t for t in targets}
        for fu in cf.as_completed(futs):
            done += 1
            if fu.result(): alive.append(fu.result())
            if progress: progress(done, len(targets), "probe")
            if stop():
                for x in futs: x.cancel()
                break
    alive.sort(key=lambda t: [int(x) if x.isdigit() else 0 for x in re.split(r"[.:]", t)])
    log(f"有回應的設備：{len(alive)} 台")
    if not alive and not stop():
        if len(targets) <= 8:
            log("\n檢查為什麼沒有回應…")
            for t in targets: diagnose(t, log)
        else:
            log("\n整個範圍都沒有設備回應 SNMP。家用路由器、電腦、手機通常不支援 SNMP；只想列出在線的設備，可改用「網段探索」（--discover）。")
    seen, queue, devs, failed = set(), list(alive), [], []
    while queue and len(devs) < a.max_devices and not stop():
        t = queue.pop(0)
        host = t.split(":")[0]
        if host in seen: continue
        seen.add(host)
        if progress: progress(len(devs), len(devs) + len(queue) + 1, "collect")
        try:
            c = make_client(a, t)
            try:
                dv = collect(c, t, want_fdb=not a.no_fdb)
            finally:
                c.close()
        except Exception as e:
            failed.append((t, str(e))); log(f"  ✕ {t}：" + ("沒有回應（可能沒開 SNMP，或 community／帳密不同）" if "timeout" in str(e) else str(e))); continue
        devs.append(dv)
        if on_device: on_device(dv)
        for x in dv.get("ips", {}): seen.add(x)
        log(f"  ✓ {t:<21} {dv['sysName'][:28]:<28} 埠 {sum(1 for i in dv['ifs'].values() if is_phys(i)):>3}  LLDP {len(dv['lldp']):>2}  CDP {len(dv['cdp']):>2}  MAC {len(dv['fdb']):>4}")
        if not a.no_follow:
            port = t.partition(":")[2]
            for n in dv["lldp"] + dv["cdp"]:
                m = n.get("mgmt")
                if m and m not in seen and _scannable(m) and not any(q.partition(":")[0] == m for q in queue): queue.append(m + (f":{port}" if port else ""))
    if progress: progress(1, 1, "done")
    proj = build(devs, extra_lldp=not a.no_neighbors, fdb=not a.no_fdb) if devs else None
    if proj:
        proj["snmpAuth"] = {"version": a.version, "port": a.port}
    return proj, devs, failed

def main(argv=None):
    ap = argparse.ArgumentParser(prog="netmap-snmp", description="用 SNMP 掃描網路設備，輸出 RackTrace 可匯入的 JSON。")
    ap.add_argument("targets", nargs="*", help="IP、網段或範圍，例如 192.168.1.1  192.168.1.0/24  10.0.0.1-50  host:1161")
    ap.add_argument("-c", "--community", default="public", help="SNMP community（v1/v2c，預設 public）")
    ap.add_argument("-v", "--version", default="2c", choices=["1", "2c", "3"], help="SNMP 版本（預設 2c）")
    ap.add_argument("-u", "--user", help="SNMPv3 使用者")
    ap.add_argument("-a", "--auth-proto", default="SHA", choices=["MD5", "SHA", "SHA256", "SHA512"])
    ap.add_argument("-A", "--auth-key", help="SNMPv3 認證密碼")
    ap.add_argument("-x", "--priv-proto", default="AES", choices=["DES", "AES", "AES256"])
    ap.add_argument("-X", "--priv-key", help="SNMPv3 加密密碼")
    ap.add_argument("-n", "--context", default="", help="SNMPv3 context name（多數設備留空）")
    ap.add_argument("-p", "--port", type=int, default=161)
    ap.add_argument("-t", "--timeout", type=float, default=2.0)
    ap.add_argument("-r", "--retries", type=int, default=1)
    ap.add_argument("-w", "--workers", type=int, default=48, help="同時探測的數量（掃網段用）")
    ap.add_argument("-o", "--output", help="輸出檔名（預設 netmap-scan-日期時間.json）")
    ap.add_argument("--no-follow", action="store_true", help="不要自動掃描 LLDP/CDP 鄰居的管理 IP")
    ap.add_argument("--max-devices", type=int, default=300)
    ap.add_argument("--no-fdb", action="store_true", help="不讀 MAC 表（不推斷終端設備）")
    ap.add_argument("--no-neighbors", action="store_true", help="不為沒掃到的 LLDP/CDP 鄰居建立設備")
    ap.add_argument("--raw", help="另存原始資料（除錯用）")
    ap.add_argument("--discover", action="store_true", help="網段探索：不需要 SNMP，用 ping／ARP 列出在線設備（不填目標＝本機網段）")
    ap.add_argument("--no-link", action="store_true", help="網段探索時不要把設備先接到預設閘道")
    ap.add_argument("--version-info", action="version", version=f"netmap-snmp {VERSION}")
    a = ap.parse_args(argv)
    interactive = not a.targets and not a.discover
    if interactive:
        print(f"netmap-snmp {VERSION}  —  RackTrace SNMP 掃描\n")
        print("輸入要掃描的設備 IP 或網段（可多個，用空白分隔），例如：192.168.1.1 192.168.1.0/24")
        a.targets = input("掃描目標：").split()
        if not a.targets: print("沒有輸入目標。"); return 1
        v = input("SNMP 版本 [2c]（輸入 3 使用 SNMPv3）：").strip() or "2c"
        a.version = v if v in ("1", "2c", "3") else "2c"
        if a.version == "3":
            a.user = input("SNMPv3 使用者：").strip()
            a.auth_key = input("認證密碼（沒有就留空）：").strip() or None
            if a.auth_key: a.auth_proto = (input("認證演算法 [SHA]（MD5/SHA/SHA256/SHA512）：").strip().upper() or "SHA")
            a.priv_key = input("加密密碼（沒有就留空）：").strip() or None
            if a.priv_key: a.priv_proto = (input("加密演算法 [AES]（DES/AES/AES256）：").strip().upper() or "AES")
        else:
            a.community = input("Community [public]：").strip() or "public"
    if a.version == "3" and not a.user: print("SNMPv3 需要 -u 使用者"); return 2
    t0 = time.time()
    print()
    if a.discover:
        proj = discover(a.targets, link_gateway=not a.no_link)
        out = a.output or f"netmap-discover-{dt.datetime.now():%Y%m%d-%H%M}.json"
        with open(out, "w", encoding="utf-8") as f: json.dump(proj, f, ensure_ascii=False, indent=1)
        print(f"→ {os.path.abspath(out)}\n下一步：打開 {APP_URL} ，選「匯入 ▸ 開啟專案檔」。"); return 0
    proj, devs, failed = run_scan(a, a.targets)
    if not proj:
        print("\n沒有收集到任何設備。請確認：IP 正確、設備已開啟 SNMP、community / 帳密正確、防火牆允許 UDP 161。")
        return 3
    out = a.output or f"netmap-scan-{dt.datetime.now():%Y%m%d-%H%M}.json"
    with open(out, "w", encoding="utf-8") as f: json.dump(proj, f, ensure_ascii=False, indent=1)
    if a.raw:
        with open(a.raw, "w", encoding="utf-8") as f:
            json.dump(devs, f, ensure_ascii=False, indent=1, default=lambda o: o.hex() if isinstance(o, (bytes, bytearray)) else str(o))
    nd, nc = len(proj["devices"]), len(proj["cables"])
    print(f"\n完成（{time.time() - t0:.1f} 秒）：{nd} 台設備、{nc} 條線 → {os.path.abspath(out)}")
    lf, lh = proj.get("lagInfer") or (0, 0)
    if lf or lh: print(f"聚合（LACP）：依對端補上 {lf} 個埠" + (f"；{lh} 組平行線可能是聚合（也可能是備援線），請在網頁點那條線確認" if lh else "") + "。")
    print(f"下一步：打開 {APP_URL} ，在首頁選「匯入 ▸ JSON 專案檔」，選這個檔案。")
    if failed: print(f"有 {len(failed)} 台沒讀到完整資料，可加上 -t 5 延長逾時後重試。")
    if interactive and os.name == "nt":
        try: os.startfile(os.path.dirname(os.path.abspath(out)))
        except Exception: pass
    return 0

if __name__ == "__main__":
    code = 0
    try: code = main()
    except KeyboardInterrupt: print("\n已取消。"); code = 130
    if len(sys.argv) == 1 and os.name == "nt" and getattr(sys, "frozen", False):
        try: input("\n按 Enter 關閉視窗…")
        except Exception: pass
    sys.exit(code)
