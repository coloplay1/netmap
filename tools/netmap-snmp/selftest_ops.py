# -*- coding: utf-8 -*-
"""CI 自我測試：Ping、告警訊息格式、歷史版本、權限（管理密碼、檢視連結）、網路上的設備。"""
import json, tempfile, time, urllib.request, urllib.error
import netmap_alert as na, netmap_server as S

rtt = na.ping("127.0.0.1", 1.0)
print("ping 127.0.0.1", rtt, na.ping_method()); assert rtt is not None
for t in ("telegram", "discord", "slack", "teams", "line", "webhook"):
    u, h, b = na.build_request({"type": t, "token": "T", "url": "https://example.invalid/x", "chat": "1", "to": "U"}, "標題", "內文", [{"kind": "test", "name": "n"}])
    json.loads(b)
print(na.compose([{"kind": "down", "name": "SW", "ip": "10.0.0.2", "ts": 0}, {"kind": "port_down", "name": "FW", "port_name": "埠 1", "ts": 0}]))

st = S.Store(tempfile.mkdtemp()); st.settings["port"] = 18766
proj = {"devices": [{"id": "d1", "type": "sw", "name": "SW", "ip": "127.0.0.1", "ports": [{"id": "p1", "label": "1"}]}], "cables": []}
st.set_project(proj, None, "ci"); st.REV_MERGE_SECS = 0
st.set_project({**proj, "devices": proj["devices"] + [{"id": "d2", "type": "ap", "name": "AP", "ports": []}]}, None, "ci2")
sv = S.Service(st, log=print); sv.start(); time.sleep(1)
B = "http://127.0.0.1:18766"
def call(path, body=None, method=None):
    r = urllib.request.Request(B + path, data=json.dumps(body).encode() if body is not None else None, method=method or ("POST" if body is not None else "GET"),
                               headers={"Content-Type": "application/json", "X-Netmap": "1"})
    return json.load(urllib.request.urlopen(r))
revs = call("/api/revs")["revs"]; print([(r["rev"], r["summary"]) for r in revs]); assert len(revs) == 2 and "AP" in revs[0]["summary"]
assert call("/api/revs/restore", {"rev": 1})["rev"] == 3
assert call("/api/status")["storm"]["threshold"] == 1000
assert "incidents" in call("/api/status")
assert "stats" in call("/api/incidents?pid=default&days=1")
for uri, req, code in [("/api/incidents?pid=wrong",None,409),("/api/incidents?pid=default&days=2",None,400),
                       ("/api/incidents",{"pid":"wrong","id":1,"rev":0},409)]:
    try:
        call(uri,req)
        raise AssertionError(uri)
    except urllib.error.HTTPError as e: assert e.code==code
from unittest.mock import patch
with patch.object(S.Handler, "can_edit", return_value=False):
    try:
        call("/api/incidents",{"pid":"default","id":1,"rev":0})
        raise AssertionError("read-only incident edit")
    except urllib.error.HTTPError as e: assert e.code==403
assert call("/api/settings", {"storm_pps": 2500}, "PUT")["storm_pps"] == 2500
check = call("/api/storm/check", {})
assert check["requested"] == call("/api/storm/check", {})["requested"]
assert not call("/api/settings", {"storm_enabled":False}, "PUT")["storm_enabled"]
try:
    call("/api/storm/check", {})
    raise AssertionError("disabled storm monitoring")
except urllib.error.HTTPError as e:
    assert e.code == 409
assert not call("/api/status")["localStorm"]["enabled"]
assert call("/api/storm/local")["localStorm"]["config"]["pps"] == 1000
from unittest.mock import patch
import netmap_localstorm as nl
with patch.object(sv.localstorm,"supported",True), patch.object(sv.localstorm,"read",return_value={}):
    assert call("/api/storm/local",{"enabled":True})["localStorm"]["enabled"]
    local_check=call("/api/storm/check",{})
    assert local_check["requested"]==0 and local_check["localRequested"]>0
    try:
        call("/api/storm/local",{"enabled":True,"detail":True})
        raise AssertionError("missing adapter")
    except urllib.error.HTTPError as e: assert e.code==400
    assert not call("/api/storm/local",{"enabled":False})["localStorm"]["enabled"]
# 慢的 CI（特別是 Windows）第一次 Ping 偶爾逾時：最多重試三輪再判斷
for _ in range(3):
    sv.pinger.cycle(); time.sleep(0.2)
    s = call("/api/status")
    if (s["ping"].get("d1") or {}).get("rtt") is not None: break
print("ping", s["ping"]); assert s["ping"]["d1"]["rtt"] is not None
r = call("/api/settings", {"password": {"new": "abcdef12"}, "view_required": True}, "PUT"); assert r["auth"]["has_password"] and r["auth"]["view_links"]
try:
    urllib.request.urlopen(urllib.request.Request(B + "/api/project", data=b"{}", method="PUT")); raise SystemExit("CSRF header not enforced")
except urllib.error.HTTPError as e: assert e.code == 403
print(st.seen_update([{"mac": "00:11:22:33:44:55", "ip": "10.0.0.9"}], "ci"))

# 連線來源檢查（防 DNS rebinding）：陌生網域一律擋，IP、本機名稱、設定過的名稱放行
def raw(path, host=None, body=None, method=None, cookie=None):
    h = {"Content-Type": "application/json", "X-Netmap": "1"}
    if host is not None: h["Host"] = host
    if cookie: h["Cookie"] = cookie
    q = urllib.request.Request(B + path, data=json.dumps(body).encode() if body is not None else None, headers=h, method=method)
    try:
        with urllib.request.build_opener(type("NoRedir", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *a: None})()).open(q) as x: return x.status, x.read().decode("utf-8"), x.headers
    except urllib.error.HTTPError as e: return e.code, e.read().decode("utf-8"), e.headers
import socket as _so
for bad in ("evil.example", "evil.example:18766", "127.0.0.1.evil.example", "localhost.evil.example", _so.gethostname() + ".evil.example"):
    for path, body, m in (("/", None, None), ("/api/ping", None, None), ("/api/project", None, None), ("/api/projects", {"action": "rename", "id": "default", "name": "X"}, None), ("/api/settings", {"view_required": False}, "PUT"), ("/api/ping", None, "OPTIONS")):
        c, t, _ = raw(path, bad, body, m); assert c == 403 and "192.168" not in t, (bad, path, c)
assert st.settings["view_required"] and st.projects()["list"][0]["name"] != "X"
for good in ("127.0.0.1:18766", "localhost", "LOCALHOST:18766", "192.168.1.20:18766", "[::1]:18766", _so.gethostname(), _so.gethostname().upper() + ":18766"):
    assert raw("/api/ping", good)[0] == 200, good
r = call("/api/settings", {"allowed_hosts": "https://RackTrace.corp.example:18766/, rt"}, "PUT"); assert r["auth"]["allowed_hosts"] == ["racktrace.corp.example", "rt"], r["auth"]
assert raw("/api/ping", "racktrace.corp.example:18766")[0] == 200 and raw("/api/ping", "x.racktrace.corp.example")[0] == 403
assert raw("/api/settings", None, {"allowed_hosts": "ok.example, bad!name"}, "PUT")[0] == 400 and st.settings["allowed_hosts"] == ["racktrace.corp.example", "rt"]
print("host check OK")
# 檢視權限：全新安裝要連結才能看；已經在用的不變；停用連結不會變成公開
with patch.object(S.Handler, "_local", return_value=False):
    tok = st.settings["view_token"]
    c, t, _ = raw("/"); assert c == 401 and "登入" in t and "NETMAP_SERVER" not in t
    assert raw("/api/project")[0] == 401 and raw("/?t=wrong")[0] == 403
    c, _t, h = raw("/?t=" + tok); assert c == 302 and h["Location"] == "/"
    assert raw("/api/project", cookie=h["Set-Cookie"].split(";")[0])[0] == 200
    assert raw("/api/project", body={}, method="PUT", cookie=h["Set-Cookie"].split(";")[0])[0] == 403
assert all(tok in u for u in sv.share_urls()) and not any(tok in u for u in sv.urls())
call("/api/settings", {"clear_token": True}, "PUT"); assert st.settings["view_required"] and not st.settings["view_token"]
with patch.object(S.Handler, "_local", return_value=False): assert raw("/api/project")[0] == 401
import os as _os
_d = tempfile.mkdtemp(); a1 = S.Store(_d); assert a1.settings["view_required"] and a1.settings["view_token"]
a1.db.close(); a2 = S.Store(_d); assert a2.settings["view_required"] and a2.settings["view_token"] == a1.settings["view_token"]; a2.db.close()
_d = tempfile.mkdtemp(); S._write_json_atomic(_os.path.join(_d, "settings.json"), {"port": 18080, "view_required": False}); a3 = S.Store(_d); assert not a3.settings["view_required"]; a3.db.close()
_d = tempfile.mkdtemp(); S._write_json_atomic(_os.path.join(_d, "project.json"), {"rev": 1, "project": {"devices": [], "cables": []}}); a4 = S.Store(_d); assert not a4.settings["view_required"]; a4.db.close()
_d = tempfile.mkdtemp()
with open(_os.path.join(_d, "settings.json"), "w") as f: f.write("{broken")
a5 = S.Store(_d); assert a5.settings["view_required"]; a5.db.close()
print("view permission defaults OK")
sv.stop(); print("ops self-test OK")
c = S.probe_candidates({"devices": [{"id": "a", "type": "sw", "ip": "10.0.0.2", "monitor": False}, {"id": "b", "type": "sw", "ip": "10.0.0.3"},
                                    {"id": "c", "type": "end", "kind": "NAS", "ip": "10.0.0.4"}, {"id": "d", "type": "end", "kind": "PC 桌機", "ip": "10.0.0.5"}]}, set())
assert [d["id"] for d in c] == ["a", "c"], c; print("probe candidates OK")
import netmap_snmp as ns
assert ns.stack_lags({"ifs": {"1": {"name": "Gi1/0/1", "type": 6}, "2": {"name": "Gi1/0/2", "type": 6}, "60": {"name": "Port-channel1", "type": 53}}, "ifstack": ["60.1", "60.2"]}) == {"1": "Po1", "2": "Po1"}
P = lambda i, l="": {"id": i, "label": i, "lag": l, "note": ""}
pj = {"devices": [{"id": "A", "type": "sw", "ports": [P("a1", "Po1"), P("a2", "Po1"), P("a3"), P("a4")]}, {"id": "B", "type": "sw", "ports": [P("b1"), P("b2")]}, {"id": "C", "type": "sw", "ports": [P("c1"), P("c2")]}],
      "cables": [{"a": "a1", "b": "b1"}, {"a": "b2", "b": "a2"}, {"a": "a3", "b": "c1"}, {"a": "a4", "b": "c2"}]}
assert ns.infer_lags(pj) == (2, 1); print("lag inference OK")
import netmap_audit as nau
IF = lambda n, up=True: {"name": n, "descr": n, "alias": "", "type": 6, "speed": 0, "up": up, "mac": ""}
pj = {"devices": [{"id": "A", "type": "sw", "name": "CORE", "ports": [{"id": "a1", "label": "1", "ifIndex": 1}, {"id": "a2", "label": "2", "ifIndex": 2}, {"id": "a3", "label": "3", "ifIndex": 3}]},
                  {"id": "B", "type": "sw", "name": "ACC", "ports": [{"id": "b1", "label": "1"}, {"id": "b9", "label": "9"}]},
                  {"id": "E", "type": "end", "name": "PC", "mac": "aa:bb:cc:00:00:01", "ports": [{"id": "e1", "label": "LAN"}]}],
      "cables": [{"id": "c1", "a": "a1", "b": "b1"}, {"id": "c2", "a": "a2", "b": "e1"}]}
col = {"A": {"sysName": "CORE", "ifs": {"1": IF("Gi1"), "2": IF("Gi2"), "3": IF("Gi3")}, "ips": {}, "bridge_if": {"1": "1", "2": "2", "3": "3"},
             "lldp": [{"lport": "1", "lportId": "Gi1", "sysName": "ACC", "mgmt": "", "chId": "", "pId": "9", "pDesc": ""}], "cdp": [], "fdb": {"AA:BB:CC:00:00:01": "3"}}}
f, v = nau.audit(pj, col); kinds = sorted(x["kind"] for x in f); print(kinds, v); assert kinds == ["moved", "port"], kinds
print("audit OK")

# 測試平面圖底圖資產去重、歷史版本還原、備份數量上限與 rev 衝突防護
import os
st2 = S.Store(tempfile.mkdtemp()); st2.REV_MERGE_SECS = 0; st2.BACKUP_KEEP = 3
fake_bg = "data:image/jpeg;base64," + ("A" * 12000)
p_bg = {"devices": [{"id": "d1", "type": "sw", "name": "SW1", "ports": []}], "cables": [], "plans": [{"id": "pl1", "name": "1F", "bg": fake_bg}]}
assert st2.set_project(p_bg, None, "t1")
assert not st2.set_project(p_bg, base_rev=999, who="t1")  # rev 衝突必須拒絕
assert st2.set_project({**p_bg, "devices": p_bg["devices"] + [{"id": "d2", "type": "ap", "name": "AP1", "ports": []}]}, base_rev=1, who="t2")
adir = os.path.join(st2.dir, "assets")
assert os.path.isdir(adir) and len(os.listdir(adir)) == 1, os.listdir(adir)  # 同張底圖只存一份
raw_blob = st2.db.execute("SELECT data FROM revs WHERE rev=2").fetchone()[0]
assert len(raw_blob) < 2000, f"expected slim rev blob, got {len(raw_blob)}"
restored, _ = st2.rev_project(2)
assert restored["plans"][0]["bg"] == fake_bg and "bgAsset" not in restored["plans"][0]
bk = os.path.join(st2.dir, "backup"); os.makedirs(bk, exist_ok=True)
for i in range(6):
    S._write_json_atomic(os.path.join(bk, f"project-20260101-00000{i}-{i}.json"), {})
st2._prune_backups(bk)
assert len([x for x in os.listdir(bk) if x.startswith("project-")]) == 3
print("assets dedup & backup pruning OK")

# 測試新版 ARP OID、多協定名稱解析封包解碼、單埠與未管理交換器推斷、無網管探索拓樸
import struct
p_arp, p_if = ns.parse_arp_phys({
    "12.1.4.192.168.10.25": b"\xaa\xbb\xcc\x11\x22\x33",
    "12.1.4.224.0.0.22": b"\x01\x00\x5e\x00\x00\x16",     # multicast 應略過
    "12.2.16." + ".".join(["0"] * 16): b"\xaa\xbb\xcc\x11\x22\x44",  # IPv6 應略過
})
assert p_arp == {"AA:BB:CC:11:22:33": "192.168.10.25"} and p_if == {"AA:BB:CC:11:22:33": "12"}, (p_arp, p_if)

# NetBIOS NBSTAT 解碼（略過群組名稱 WORKGROUP，取出唯一工作站名稱 PC-FIN-01）
nb_entries = (
    b"WORKGROUP      " + b"\x00" + struct.pack("!H", 0x8400) +
    b"PC-FIN-01      " + b"\x00" + struct.pack("!H", 0x0400)
)
nb_pkt = struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack("!HHIH", 0x0021, 0x0001, 0, 1 + len(nb_entries)) + bytes([2]) + nb_entries
assert ns._parse_nbstat(nb_pkt) == "PC-FIN-01", ns._parse_nbstat(nb_pkt)

# mDNS PTR 解碼（含壓縮指標與 .local 去除）
ptr_target = b"\x0aMacBookPro\x05local\x00"
qname = b"\x0225\x0210\x03168\x03192\x07in-addr\x04arpa\x00"
mdns_pkt = struct.pack("!HHHHHH", 0, 0x8400, 1, 1, 0, 0) + qname + struct.pack("!HH", 12, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 120, len(ptr_target)) + ptr_target
assert ns._parse_mdns_ptr(mdns_pkt) == "MacBookPro", ns._parse_mdns_ptr(mdns_pkt)

# TLS Subject CN（跳過前面的 CA Issuer CN）與 HTTP <title> 過濾
fake_der = b"\x30\x20\x06\x03\x55\x04\x03\x13\x07Root CA\x30\x20\x06\x03\x55\x04\x03\x0c\x11NAS-HQ.corp.local"
assert ns._extract_cert_cn(fake_der) == "NAS-HQ", ns._extract_cert_cn(fake_der)
assert ns._parse_http_title(b"<html><head><title>HP LaserJet M479 - Login</title></head></html>") == "HP LaserJet M479"
assert ns._parse_http_title(b"<html><head><title>Login</title></head></html>") == ""

# build()：單埠終端補查名稱 + 未管理交換器後方保留 NetBIOS/mDNS/純 ARP 設備
fake_sw = {
    "host": "10.0.0.2", "sysDescr": "Cisco Catalyst 2960", "sysName": "SW-EDGE", "sysOid": "1.3.6.1.4.1.9.1.1", "sysLoc": "2F",
    "model": "C2960", "serial": "", "caps": b"\x20", "ips": {"10.0.0.2": "1"},
    "ifs": {
        "1": {"name": "Gi0/1", "descr": "Gi0/1", "type": 6, "speed": 1_000_000_000, "up": True, "alias": "", "mac": "00:11:22:33:44:01"},
        "2": {"name": "Gi0/2", "descr": "Gi0/2", "type": 6, "speed": 1_000_000_000, "up": True, "alias": "", "mac": "00:11:22:33:44:02"},
    },
    "lldp": [], "cdp": [], "bridge_if": {"1": "1", "2": "2"}, "pvid": {"1": 10, "2": 10}, "tagged": {}, "poe": {}, "lag": {}, "ifstack": [],
    "fdb": {
        "AA:AA:AA:00:00:01": "1",  # 單埠直連電腦
        "BB:BB:BB:00:00:01": "2",  # 未管理交換器後方（NetBIOS 有名）
        "BB:BB:BB:00:00:02": "2",  # 未管理交換器後方（僅有 ARP IP，無 DNS）
        "BB:BB:BB:00:00:03": "2",  # 未管理交換器後方（無 IP → 進備註）
    },
    "arp": {"AA:AA:AA:00:00:01": "10.0.0.51", "BB:BB:BB:00:00:01": "10.0.0.61", "BB:BB:BB:00:00:02": "10.0.0.62"},
    "arp_if": {},
}
fake_res = lambda ips: {"10.0.0.51": ("PC-SINGLE", "NetBIOS"), "10.0.0.61": ("MAC-BOOK", "mDNS")}
pj_b = ns.build([fake_sw], resolver=fake_res)
by_ip = {d["ip"]: d for d in pj_b["devices"] if d.get("ip")}
assert by_ip["10.0.0.51"]["name"] == "PC-SINGLE" and "NetBIOS" in by_ip["10.0.0.51"]["note"], by_ip["10.0.0.51"]
assert by_ip["10.0.0.61"]["name"] == "MAC-BOOK" and by_ip["10.0.0.61"].get("behind"), by_ip["10.0.0.61"]
assert "10.0.0.62" in by_ip and by_ip["10.0.0.62"].get("behind"), by_ip["10.0.0.62"]  # 沒有反向 DNS 也不再被丟掉
hub_u = next(d for d in pj_b["devices"] if d["type"] == "hub")
assert "BB:BB:BB:00:00:03" in hub_u["note"]

# discover() 無網管拓樸推斷：>4 台有線設備自動建立「未管理交換器（推斷）」
pj_d = {"devices": [], "cables": []}
gw_d = {"id": "gw1", "type": "router", "name": "GW", "ports": [{"id": "gw_wan", "label": "WAN"}]}
pj_d["devices"].append(gw_d)
wired = [{"id": f"e{i}", "type": "end", "name": f"PC-{i}", "ports": [{"id": f"ep{i}", "label": "LAN"}]} for i in range(7)]
pj_d["devices"].extend(wired)
assert ns._link_discovered_wired(pj_d, gw_d, wired) is True
assert len(gw_d["ports"]) == 2  # WAN + LAN1（不再硬塞 7 個 LAN 埠）
assert any(d["type"] == "hub" and "未管理交換器" in d["name"] for d in pj_d["devices"])
assert len(pj_d["cables"]) == 8  # 1 條上行 + 7 條終端
print("SNMP multi-protocol naming & unmanaged topology OK")

# 測試現場拔插認線（LinkWatch）狀態機：up → dropped → replugged、down → appeared、ack、stop
sim_alive = {"10.0.0.11": 0.002, "10.0.0.12": None}
lw = S.LinkWatch(ping_fn=lambda ip: sim_alive.get(ip))
ok_lw, _ = lw.start([{"id": "d11", "name": "PC-11", "ip": "10.0.0.11"}, {"id": "d12", "name": "PC-12", "ip": "10.0.0.12"}, {"id": "bad", "name": "X", "ip": "999.1.1.1"}])
assert ok_lw
lw.stop_ev.set()  # 手動步進 probe_once，確保測試精準無時間競爭
with lw.lock: lw.running = True
lw.probe_once()
st_m = {x["id"]: x["state"] for x in lw.status()["items"]}
assert st_m == {"d11": "up", "d12": "down"}, st_m
sim_alive["10.0.0.11"] = None   # 模擬拔線
sim_alive["10.0.0.12"] = 0.003  # 模擬插上線
lw.probe_once()
st_m = {x["id"]: x["state"] for x in lw.status()["items"]}
assert st_m == {"d11": "dropped", "d12": "appeared"}, st_m
sim_alive["10.0.0.11"] = 0.002  # 模擬插回
lw.probe_once()
rows = lw.status()["items"]
assert rows[0]["id"] == "d11" and rows[0]["state"] == "replugged", rows
lw.ack("d11")
assert [x["id"] for x in lw.status()["items"]] == ["d12"]
lw.stop()
print("LinkWatch state machine OK")

# 測試心跳歷史同斷同復（co_outage_groups）推斷未管理 HUB：正常群組、過濾全域斷線、排除已接同 HUB
st3 = S.Store(tempfile.mkdtemp())
st3.set_project({
    "devices": [
        {"id": "fw1", "type": "fw", "name": "FW", "ip": "10.0.0.1", "ports": [{"id": "fwp1", "label": "LAN"}]},
        {"id": "h0", "type": "hub", "name": "HUB-OLD", "ports": [{"id": "hp1", "label": "1"}, {"id": "hp2", "label": "2"}]},
        {"id": "a1", "type": "end", "name": "PC-A1", "ip": "10.0.0.11", "ports": [{"id": "a1p", "label": "LAN"}]},
        {"id": "a2", "type": "end", "name": "PC-A2", "ip": "10.0.0.12", "ports": [{"id": "a2p", "label": "LAN"}]},
        {"id": "a3", "type": "end", "name": "PC-A3", "ip": "10.0.0.13", "ports": [{"id": "a3p", "label": "LAN"}]},
        {"id": "b1", "type": "end", "name": "PC-B1", "ip": "10.0.0.21", "ports": [{"id": "b1p", "label": "LAN"}]},
        {"id": "b2", "type": "end", "name": "PC-B2", "ip": "10.0.0.22", "ports": [{"id": "b2p", "label": "LAN"}]},
        {"id": "c1", "type": "end", "name": "PC-C1", "ip": "10.0.0.31", "ports": [{"id": "c1p", "label": "LAN"}]},
        {"id": "c2", "type": "end", "name": "PC-C2", "ip": "10.0.0.32", "ports": [{"id": "c2p", "label": "LAN"}]},
    ],
    "cables": [
        {"id": "cb1", "a": "hp1", "b": "b1p"},
        {"id": "cb2", "a": "hp2", "b": "b2p"},
    ],
}, None, "ci")
t_now = int(time.time())
# 波次 1 與波次 2：a1, a2, a3 兩次同斷同復（應被偵測為一組）
for base in (t_now - 7200, t_now - 3600):
    for i, did in enumerate(("a1", "a2", "a3")):
        st3.add_event({"ts": base + i * 5, "kind": "down", "dev": did, "name": did})
        st3.add_event({"ts": base + 90 + i * 4, "kind": "up", "dev": did, "name": did})
# 波次 3：b1, b2 已接在同一台 HUB-OLD 上（應略過不重複建議）
for i, did in enumerate(("b1", "b2")):
    st3.add_event({"ts": t_now - 2400 + i * 3, "kind": "down", "dev": did, "name": did})
    st3.add_event({"ts": t_now - 2350 + i * 3, "kind": "up", "dev": did, "name": did})
# 波次 4：含防火牆 fw1 的全域斷線（應略過）
for i, did in enumerate(("fw1", "c1", "c2")):
    st3.add_event({"ts": t_now - 1200 + i * 2, "kind": "down", "dev": did, "name": did})
grps = st3.co_outage_groups()
assert len(grps) == 1, grps
assert [d["id"] for d in grps[0]["devices"]] == ["a1", "a2", "a3"], grps[0]
assert grps[0]["count"] == 2 and grps[0]["paired"] == 2 and grps[0]["unwired_cnt"] == 3, grps[0]
# 測試既有 HUB 補接與子集合去重：b3 未接線，與 HUB-OLD 底下的 b1/b2 分別出現 (b2,b3) 與 (b1,b2,b3) 兩次不同子集合波次，應合併為同一組且指向 HUB-OLD
st3.project["devices"].append({"id": "b3", "type": "end", "name": "PC-B3", "ip": "10.0.0.23", "ports": [{"id": "b3p", "label": "LAN"}]})
for base in (t_now - 900, t_now - 600):
    for i, did in enumerate(("b2", "b3")):
        st3.add_event({"ts": base + i * 3, "kind": "down", "dev": did, "name": did})
        st3.add_event({"ts": base + 50 + i * 3, "kind": "up", "dev": did, "name": did})
for i, did in enumerate(("b1", "b2", "b3")):
    st3.add_event({"ts": t_now - 300 + i * 3, "kind": "down", "dev": did, "name": did})
    st3.add_event({"ts": t_now - 250 + i * 3, "kind": "up", "dev": did, "name": did})
grps2 = st3.co_outage_groups()
hub_grps = [g for g in grps2 if g.get("target_hub") and g["target_hub"]["id"] == "h0"]
assert len(hub_grps) == 1, grps2
assert hub_grps[0]["unwired_cnt"] == 1 and hub_grps[0]["count"] == 4 and hub_grps[0]["paired"] == 4 and hub_grps[0]["confidence"] == "high", hub_grps[0]

# 防誤判測試：1) 單次未同復 2) 隔夜 12 小時關機 3) Wi-Fi 設備 4) 偶發路人剔除 5) 頻繁獨立開關機低共現率
st3.project["devices"].extend([
    {"id": "ap1", "type": "ap", "name": "AP-1", "ip": "10.0.0.5", "ports": [{"id": "ap1p", "label": "ETH1"}]},
    {"id": "w1", "type": "end", "name": "NB-W1", "ip": "10.0.0.41", "wifi": {"ap": "ap1"}, "ports": [{"id": "w1p", "label": "LAN"}]},
    {"id": "w2", "type": "end", "name": "NB-W2", "ip": "10.0.0.42", "wifi": {"ap": "ap1"}, "ports": [{"id": "w2p", "label": "LAN"}]},
    {"id": "ov1", "type": "end", "name": "PC-OV1", "ip": "10.0.0.43", "ports": [{"id": "ov1p", "label": "LAN"}]},
    {"id": "ov2", "type": "end", "name": "PC-OV2", "ip": "10.0.0.44", "ports": [{"id": "ov2p", "label": "LAN"}]},
    {"id": "by1", "type": "end", "name": "PC-BYST", "ip": "10.0.0.45", "ports": [{"id": "by1p", "label": "LAN"}]},
    {"id": "nz1", "type": "end", "name": "PC-NOISY1", "ip": "10.0.0.46", "ports": [{"id": "nz1p", "label": "LAN"}]},
    {"id": "nz2", "type": "end", "name": "PC-NOISY2", "ip": "10.0.0.47", "ports": [{"id": "nz2p", "label": "LAN"}]},
])
# 1) 單次未同復：c1, c2 只同時 down 一次且不同步恢復
st3.add_event({"ts": t_now - 80000, "kind": "down", "dev": "c1", "name": "c1"})
st3.add_event({"ts": t_now - 79995, "kind": "down", "dev": "c2", "name": "c2"})
# 2) 隔夜 12 小時關機（43200s > 7200s）：ov1, ov2 連續兩晚同斷同開
for base in (t_now - 170000, t_now - 85000):
    for i, did in enumerate(("ov1", "ov2")):
        st3.add_event({"ts": base + i * 4, "kind": "down", "dev": did, "name": did})
        st3.add_event({"ts": base + 43200 + i * 4, "kind": "up", "dev": did, "name": did})
# 3) Wi-Fi 設備 3 次短時間同斷同復
for base in (t_now - 20000, t_now - 19000, t_now - 18000):
    for i, did in enumerate(("w1", "w2")):
        st3.add_event({"ts": base + i * 3, "kind": "down", "dev": did, "name": did})
        st3.add_event({"ts": base + 60 + i * 3, "kind": "up", "dev": did, "name": did})
# 4) 路人 by1 僅在 a1,a2,a3 第 3 波次湊巧一起斷線 1 次（1/3 < 60%，應被剔除）
for i, did in enumerate(("a1", "a2", "a3", "by1")):
    st3.add_event({"ts": t_now - 15000 + i * 3, "kind": "down", "dev": did, "name": did})
    st3.add_event({"ts": t_now - 14940 + i * 3, "kind": "up", "dev": did, "name": did})
# 5) 頻繁獨立開關機（nz1, nz2 各自獨立斷 20 次，僅巧合重疊 2 次 → affinity < 12% → low）
for k in range(20):
    st3.add_event({"ts": t_now - 500000 + k * 2000, "kind": "down", "dev": "nz1", "name": "nz1"})
    st3.add_event({"ts": t_now - 500000 + k * 2000 + 300, "kind": "up", "dev": "nz1", "name": "nz1"})
    st3.add_event({"ts": t_now - 499000 + k * 2000, "kind": "down", "dev": "nz2", "name": "nz2"})
    st3.add_event({"ts": t_now - 499000 + k * 2000 + 300, "kind": "up", "dev": "nz2", "name": "nz2"})
for base in (t_now - 12000, t_now - 10000):
    for i, did in enumerate(("nz1", "nz2")):
        st3.add_event({"ts": base + i * 3, "kind": "down", "dev": did, "name": did})
        st3.add_event({"ts": base + 80 + i * 3, "kind": "up", "dev": did, "name": did})

grps_strict = st3.co_outage_groups(mode="strict")
strict_sets = [{d["id"] for d in g["devices"]} for g in grps_strict]
assert not any("w1" in s or "w2" in s for s in strict_sets), f"Wi-Fi should be excluded: {grps_strict}"
assert not any("ov1" in s for s in strict_sets), f"Overnight shutdown should be excluded: {grps_strict}"
assert not any("c1" in s for s in strict_sets), f"Single unpaired drop should be excluded: {grps_strict}"
assert not any("nz1" in s for s in strict_sets), f"Noisy low-affinity PCs should be excluded: {grps_strict}"
a_grp = next(g for g in grps_strict if any(d["id"] == "a1" for d in g["devices"]))
assert {d["id"] for d in a_grp["devices"]} == {"a1", "a2", "a3"}, f"Bystander by1 should be pruned: {a_grp}"
grps_all = st3.co_outage_groups(mode="all")
assert any(any(d["id"] == "nz1" for d in g["devices"]) and g["confidence"] == "low" for g in grps_all), grps_all
print("Co-outage HUB clustering & anti-false-positive OK")

# SNMP 多 MAC 防誤判 HUB：IP 電話串接電腦、AP 底下無線用戶端、VM 虛擬化主機都不應誤建 HUB
fake_sw2 = {
    "host": "10.0.0.3", "sysDescr": "Cisco Catalyst 2960", "sysName": "SW-FP", "sysOid": "1.3.6.1.4.1.9.1.1", "sysLoc": "3F",
    "model": "C2960", "serial": "", "caps": b"\x20", "ips": {"10.0.0.3": "1"},
    "ifs": {
        "1": {"name": "Gi0/1", "descr": "Gi0/1", "type": 6, "speed": 1_000_000_000, "up": True, "alias": "", "mac": "00:11:22:33:45:01"},
        "2": {"name": "Gi0/2", "descr": "Gi0/2", "type": 6, "speed": 1_000_000_000, "up": True, "alias": "", "mac": "00:11:22:33:45:02"},
        "3": {"name": "Gi0/3", "descr": "Gi0/3", "type": 6, "speed": 1_000_000_000, "up": True, "alias": "", "mac": "00:11:22:33:45:03"},
    },
    "lldp": [], "cdp": [], "bridge_if": {"1": "1", "2": "2", "3": "3"}, "pvid": {"1": 10, "2": 10, "3": 10}, "tagged": {}, "poe": {}, "lag": {}, "ifstack": [],
    "fdb": {
        "CC:00:00:00:00:01": "1", "CC:00:00:00:00:02": "1",  # IP Phone + PC
        "DD:00:00:00:00:01": "2", "DD:00:00:00:00:02": "2", "DD:00:00:00:00:03": "2",  # AP + 2 wireless clients
        "EE:00:00:00:00:01": "3", "00:50:56:AA:00:01": "3", "00:50:56:AA:00:02": "3",  # ESXi host + 2 VMware VMs
    },
    "arp": {
        "CC:00:00:00:00:01": "10.0.1.11", "CC:00:00:00:00:02": "10.0.1.12",
        "DD:00:00:00:00:01": "10.0.1.21", "DD:00:00:00:00:02": "10.0.1.22", "DD:00:00:00:00:03": "10.0.1.23",
        "EE:00:00:00:00:01": "10.0.1.31", "00:50:56:AA:00:01": "10.0.1.32", "00:50:56:AA:00:02": "10.0.1.33",
    },
    "arp_if": {},
}
fake_res2 = lambda ips: {
    "10.0.1.11": ("SEP0011223344", "DNS"), "10.0.1.12": ("PC-DESK01", "DNS"),
    "10.0.1.21": ("AP-3F-01", "DNS"), "10.0.1.22": ("NB-USER1", "DNS"), "10.0.1.23": ("NB-USER2", "DNS"),
    "10.0.1.31": ("ESXI-01", "DNS"), "10.0.1.32": ("VM-WEB", "DNS"), "10.0.1.33": ("VM-DB", "DNS"),
}
pj_fp = ns.build([fake_sw2], resolver=fake_res2)
assert not any(d["type"] == "hub" for d in pj_fp["devices"]), [d for d in pj_fp["devices"] if d["type"] == "hub"]
ph_dev = next(d for d in pj_fp["devices"] if d["ip"] == "10.0.1.11")
assert ph_dev["kind"] == "IP Phone" and len(ph_dev["ports"]) == 2, ph_dev
ap_dev = next(d for d in pj_fp["devices"] if d["ip"] == "10.0.1.21")
assert ap_dev["type"] == "ap"
w_cli = [d for d in pj_fp["devices"] if d.get("wifi", {}).get("ap") == ap_dev["id"]]
assert len(w_cli) == 2, w_cli
vm_host = next(d for d in pj_fp["devices"] if d["ip"] == "10.0.1.31")
assert vm_host["kind"] == "伺服器" and "VM-WEB" in vm_host["note"], vm_host
print("SNMP anti-false-HUB (IP Phone / AP / VM Host) OK")

# Active Directory / Domain Controller 自動偵測與分類
assert ns.is_ad_dc([53, 88, 389, 445, 3268]) is True
assert ns.is_ad_dc([389, 445]) is True
assert ns.is_ad_dc([445, 3389]) is False
assert ns.guess_kind([53, 88, 389, 445, 3389], "", "", False, "AD01") == ("end", "伺服器")
assert ns.guess_kind([445, 3389], "", "", False, "PC-01") == ("end", "PC 桌機")
assert all(p in ns.PROBE_PORTS for p in (53, 88, 389, 636, 3268))
print("AD/DC detection OK")

# Server project persistence for 2.5D isoProps / isoFloor / mode / coIgnore
import netmap_server as _nmsrv
# Windows 上 sqlite（metrics.db）還開著時刪不掉暫存資料夾：先關掉連線，並忽略清理錯誤
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td_iso:
    st_iso = _nmsrv.Store(td_iso)
    sample_prop = {"id": "ip_1", "scene": "auto", "kind": "sofa", "name": "沙發", "gx": 5.5, "gy": 4.0, "rot": 1, "sc": 1.2}
    assert st_iso.set_project({"devices": [], "cables": [], "racks": [], "isoProps": [sample_prop], "coIgnore": ["k1"], "mode": "home", "isoFloor": "walnut"})
    st_iso2 = _nmsrv.Store(td_iso)
    assert st_iso2.project.get("isoProps") == [sample_prop], st_iso2.project
    assert st_iso2.project.get("coIgnore") == ["k1"]
    assert st_iso2.project.get("mode") == "home"
    assert st_iso2.project.get("isoFloor") == "walnut"
    for _st in (st_iso, st_iso2):
        try:
            _st.db.close()
        except Exception:
            pass
print("Server isoProps/isoFloor/mode persistence OK")

# Floor plan PPTX embedded image extraction test
import io as _io, zipfile as _zf
_buf = _io.BytesIO()
with _zf.ZipFile(_buf, "w", _zf.ZIP_DEFLATED) as _z:
    _z.writestr("ppt/media/image1.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 2048)
_pages, _hint = _nmsrv.convert_plan_file("office_plan.pptx", _buf.getvalue())
assert len(_pages) == 1 and _pages[0]["data"].startswith("data:image/png;base64,"), (_pages, _hint)
print("Plan PPTX conversion OK")

# merge_snmp：交換器埠已被佔用（如後方已有 Hub／其他設備）或無線用戶端的新電腦不該被靜默略過
_proj_m = {
    "devices": [
        {"id": "sw1", "type": "sw", "name": "SW-1", "ip": "192.168.2.10", "ports": [{"id": "p1", "label": "1", "ifIndex": 1}]},
        {"id": "old_pc", "type": "end", "name": "OLD-PC", "ip": "192.168.2.50", "mac": "AA:BB:CC:00:00:01", "ports": [{"id": "op1", "label": "LAN"}]},
    ],
    "cables": [{"id": "c1", "a": "p1", "b": "op1", "label": "C1"}],
}
_scan_m = {
    "devices": [
        {"id": "ssw1", "type": "sw", "name": "SW-1", "ip": "192.168.2.10", "snmp": {"host": "192.168.2.10"}, "ports": [{"id": "sp1", "label": "1", "ifIndex": 1}]},
        {"id": "spc_new", "type": "end", "name": "NEW-PC", "ip": "192.168.3.88", "mac": "AA:BB:CC:00:00:99", "ports": [{"id": "np1", "label": "LAN"}]},
        {"id": "spc_dup", "type": "end", "name": "OLD-PC", "ip": "192.168.2.50", "mac": "AA:BB:CC:00:00:01", "ports": [{"id": "dp1", "label": "LAN"}]},
    ],
    "cables": [{"id": "sc1", "a": "sp1", "b": "np1", "label": "S-001"}],
}
_nd, _npt, _added, _ncab = _nmsrv.merge_snmp(_proj_m, _scan_m, add_new=True)
assert _added == 1, (_nd, _npt, _added, _ncab)
assert any(d.get("ip") == "192.168.3.88" for d in _proj_m["devices"]), _proj_m["devices"]
assert sum(1 for d in _proj_m["devices"] if d.get("ip") == "192.168.2.50") == 1, _proj_m["devices"]

# drop_stale：剛才實際 Ping/TCP 回應的設備 (_probed=True) 絕不被路由器舊離線快取誤刪；僅靠舊 ARP 殘留才略過
_svc_dummy = type("DummySvc", (), {
    "poller": type("P", (), {"clients": {"ssh://r": (time.time(), [
        {"ip": "192.168.2.61", "mac": "aa:bb:cc:11:11:11", "online": False},
        {"ip": "192.168.2.62", "mac": "aa:bb:cc:22:22:22", "online": False},
    ])}})()
})()
_pj_st = {"devices": [
    {"id": "d1", "type": "end", "name": "LIVE-PC", "ip": "192.168.2.61", "mac": "AA:BB:CC:11:11:11", "_probed": True, "ports": [{"id": "q1"}]},
    {"id": "d2", "type": "end", "name": "ARP-GHOST", "ip": "192.168.2.62", "mac": "AA:BB:CC:22:22:22", "ports": [{"id": "q2"}]},
], "cables": []}
_gone = _nmsrv.Service.drop_stale(_svc_dummy, _pj_st)
assert len(_gone) == 1 and _gone[0][1] == "192.168.2.62", _gone
assert [d["id"] for d in _pj_st["devices"]] == ["d1"], _pj_st["devices"]
print("merge_snmp busy-port retention & drop_stale live-probe protection OK")

# backfill_mac_from_seen：跨網段 Ping 探索無本機 MAC 時，自動從防火牆／L3 交換器 ARP 表回填 MAC 並切回 auto（AD DC 維持 ip）
_pj_bf = {"devices": [
    {"id": "pc1", "type": "end", "name": "PJ55", "ip": "192.168.3.88", "mac": "", "track": "ip", "note": "由網段探索建立"},
    {"id": "dc1", "type": "end", "name": "AD01", "ip": "192.168.3.10", "mac": "", "track": "ip", "note": "網域控制站（AD）"},
]}
_seen_bf = [
    {"mac": "aa:bb:cc:33:44:55", "ip": "192.168.3.88", "last": time.time(), "gone": False, "ips": []},
    {"mac": "aa:bb:cc:99:99:99", "ip": "192.168.3.10", "last": time.time(), "gone": False, "ips": []},
]
assert _nmsrv.backfill_mac_from_seen(_pj_bf, _seen_bf) == 2
assert _pj_bf["devices"][0]["mac"] == "AA:BB:CC:33:44:55" and "track" not in _pj_bf["devices"][0], _pj_bf["devices"][0]
assert _pj_bf["devices"][1]["mac"] == "AA:BB:CC:99:99:99" and _pj_bf["devices"][1]["track"] == "ip", _pj_bf["devices"][1]
print("backfill_mac_from_seen cross-subnet DHCP tracking OK")

# audit_mark('ignored') 三層持久化：即使 audit 表清空／重跑 audit_save 也不會再變成 open，直到明確改回 open
_ad_dir = tempfile.mkdtemp()
_ad_st = S.Store(_ad_dir)
_ad_f = [{"key": "moved|pc1|p12", "kind": "moved", "level": "warn", "dev": "pc1", "port": "p1", "cable": "c1", "text": "PC1 moved", "fix": None}]
_ad_st.audit_save(_ad_f, {}, {"devices": 1, "ok": 1, "fail": [], "findings": 1, "verified": 0})
assert _ad_st.audit_open() == 1
_ad_st.audit_mark("moved|pc1|p12", "ignored")
assert _ad_st.audit_open() == 0
assert "moved|pc1|p12" in (_ad_st.settings.get("audit_ignore") or [])
# 模擬 metrics.db 重建（audit 表被清空）後重新跑 audit_save，已略過項目仍應維持 ignored
_ad_st.db.execute("DELETE FROM audit"); _ad_st.db.commit()
_new_after = _ad_st.audit_save(_ad_f, {}, {"devices": 1, "ok": 1, "fail": [], "findings": 1, "verified": 0})
assert _new_after == [] and _ad_st.audit_open() == 0, (_new_after, _ad_st.audit_open())
assert _ad_st.audit_list()["findings"][0]["status"] == "ignored", _ad_st.audit_list()
# 明確改回待處理（open）後即恢復為 open
_ad_st.audit_mark("moved|pc1|p12", "open")
assert _ad_st.audit_open() == 1 and "moved|pc1|p12" not in (_ad_st.settings.get("audit_ignore") or [])
print("audit_ignore durable persistence OK")

# LinkWatch.snapshot：驗證即時快照 2 次重試可排除單封包抖動，且能精準抓出拔線設備
_snap_calls = {"10.0.0.51": 0, "10.0.0.52": 0}
def _flaky_ping(ip):
    _snap_calls[ip] = _snap_calls.get(ip, 0) + 1
    if ip == "10.0.0.51": return None if _snap_calls[ip] == 1 else 0.002  # 第 1 包抖動，第 2 包正常
    return None  # 真的拔線了
_lw_snap = S.LinkWatch(ping_fn=_flaky_ping)
_ok_s, _res_s = _lw_snap.snapshot([{"id": "d51", "name": "PC-51", "ip": "10.0.0.51"}, {"id": "d52", "name": "PC-52", "ip": "10.0.0.52"}], tries=2)
assert _ok_s and _res_s["ok"], _res_s
_up_map = {x["id"]: x["up"] for x in _res_s["items"]}
assert _up_map == {"d51": True, "d52": False}, _up_map
print("LinkWatch.snapshot 2-try verification OK")


# 監控策略：模擬時間與狀態，完全不依賴現場設備或通知管道。
def test_monitor_policy():
    from unittest.mock import patch
    import netmap_alert as na
    import netmap_server as server
    import time, tempfile
    def end(k, id="nb"):
        return {"id": id, "name": id, "type": "end", "kind": k, "ip": "192.0.2.10",
                "ports": [{"id": id+"p"}], "monitorPolicy": {"mode": "auto"}}
    def when(day, hour):
        return int(time.mktime((2026, 12, day, hour, 0, 0, 0, 0, -1)))
    nb = end("筆電")
    old = dict(nb); del old["monitorPolicy"]
    assert na.policy_reason(old, 100) == "record"
    legacy_pc = dict(old, kind="PC 桌機")
    morning = when(7, 9)
    assert na.policy_reason(legacy_pc, morning-1) == "schedule"
    assert not na.policy_reason(legacy_pc, morning)
    assert not na.policy_reason(legacy_pc, when(7, 18)-1)
    assert na.policy_reason(legacy_pc, when(7, 18)) == "schedule"
    assert na.policy_reason(legacy_pc, when(12, 10)) == "schedule"
    assert na.policy_reason(dict(legacy_pc, ping=False), morning) == "disabled"
    for item in (legacy_pc, old):
        assert not na.policy_reason(dict(item, monitorPolicy={"mode":"always"}), morning-1)
        assert na.policy_reason(dict(item, maintenance=True), morning) == "maintenance"
    for item in (dict(old, type="sw"), dict(old, kind="伺服器"), dict(old, kind="NAS"), dict(old, kind="其他")):
        assert not na.policy_reason(item, morning-1, morning-2)
    assert server.policy_gate({"type":"sw"}, legacy_pc, morning-1)
    assert not server.policy_gate({"type":"sw"}, legacy_pc, morning)
    office = na.Monitor()
    events = []
    for ts in [morning-1, morning, morning+60, when(7, 18)]:
        office.update("ping", {"nb":legacy_pc}, {"nb":{"st":"down"}}, {}, {}, ts, 2, events.append)
        assert office.decisions["nb"]["reason"] == ("schedule" if ts < morning or ts >= when(7,18) else "")
    assert [(x["kind"],x["ts"]) for x in events] == [("offline",morning-1), ("down",morning)]
    assert "monitorPolicy" not in legacy_pc
    assert na.policy_reason(nb, 100) == na.policy_reason(end("平板 / HMI"), 100) == "record"
    assert na.policy_reason(end("NAS"), 399, 100) == "delay" and not na.policy_reason(end("NAS"), 400, 100)
    printer = dict(old, kind="印表機")
    for device in (printer, end("印表機")):
        assert na.policy_reason(device, 399, 100) == "delay"
        assert not na.policy_reason(device, 400, 100)
        for src in ("ping", "snmp"):
            monitor, history = na.Monitor(), []
            def sample(ts, start=None):
                ping = {"nb":{"st":"down" if start else "up","firstFail":start}}
                snmp = {"nb":{"up":not start,"downSince":start,"misses":3}}
                monitor.update(src, {"nb":device}, ping if src=="ping" else {},
                               snmp if src=="snmp" else {}, {}, ts, 2, history.append)
            sample(90)
            sample(130,100)
            sample(166)
            sample(230,200)
            sample(499,200)
            assert monitor.decisions["nb"]["reason"] == "delay"
            assert [e["kind"] for e in history] == ["offline","online","offline"]
            sample(500,200)
            sample(560,200)
            sample(600)
            sample(650,620)
            sample(920,620)
            prefix = "snmp_" if src=="snmp" else ""
            assert [(e["ts"],e["kind"]) for e in history[3:]] == [
                (500,prefix+"down"), (600,prefix+"up"), (650,"offline"), (920,prefix+"down")]
    assert "monitorPolicy" not in printer
    custom = dict(printer, monitorPolicy=dict(mode="delay", minutes=30))
    assert na.policy_reason(custom,1899,100) == "delay" and not na.policy_reason(custom,1900,100)
    assert not na.policy_reason(dict(printer, monitorPolicy=dict(mode="always")),101,100)
    assert na.policy_reason(dict(printer, monitorPolicy=dict(mode="record")),2000,100) == "record"
    pc = end("PC 桌機")
    assert not na.policy_reason(pc, when(7, 9)) and na.policy_reason(pc, when(7, 18)) == "schedule"
    assert na.policy_reason(pc, when(12, 10)) == "schedule"
    pc["monitorPolicy"] = dict(mode="schedule", days=[0], start=1320, end=360)
    assert not na.policy_reason(pc, when(8, 5)) and na.policy_reason(pc, when(8, 6)) == "schedule"
    st = server.Store(tempfile.mkdtemp())
    st.settings["ping_fails"] = 2
    st.set_project({"devices": [nb], "cables": []})
    sv = server.Service(st, log=lambda msg: None)
    pushed = []
    sv.notifier.push = lambda ev: pushed.append(ev["kind"])
    def tick(t, reply=None):
        with patch.object(time, "time", return_value=t):
            sv.pinger._probe = lambda d, ip, tmo: (reply, None, ip)
            sv.pinger.cycle()
    tick(90, 2)
    tick(100)
    assert sv.pinger.snapshot()["nb"]["st"] == "up"
    tick(130)
    assert sv.monitor.decisions["nb"]["reason"] == "record" and not pushed
    assert sv.pinger.snapshot()["nb"]["lastReply"] == 90
    tick(150, 3)
    assert [e["kind"] for e in st.events()][:2] == ["online", "offline"] and not pushed
    d = st.project["devices"][0]
    d["monitorPolicy"] = {"mode":"delay", "minutes":5}
    tick(200); tick(230); tick(499)
    assert not pushed and sv.monitor.decisions["nb"]["reason"] == "delay"
    tick(500); tick(530); tick(560, 1)
    assert pushed == ["down", "up"], pushed
    d.update(monitorPolicy={"mode":"always"}, muteUntil=700)
    tick(600); tick(630); tick(699)
    assert len(pushed) == 2
    tick(700); tick(730, 1)
    assert pushed == ["down", "up"] * 2
    d["maintenance"] = True
    tick(800); tick(830); tick(860, 3)
    assert len(pushed) == 4
    d["maintenance"] = False
    d["monitorPolicy"] = {"mode":"disabled"}
    assert not sv.pinger.targets()
    d["monitorPolicy"] = {"mode":"always"}
    sw = dict(id="sw", type="sw", name="SW", ports=[{"id":"swp"}])
    project = {"devices":[d,sw], "cables":[{"a":"swp","b":"nbp"}]}
    parents = server.monitor_parents(project)
    assert parents == {"nb":"sw"}
    mon = na.Monitor()
    events = []
    def update(pg, snmp=None, src="ping"):
        mon.update(src, {"nb":d, "sw":sw}, pg, snmp or {}, parents, 900, 2, events.append)
    down, up = {"st":"down"}, {"st":"up"}
    update({"sw":down,"nb":down})
    assert mon.decisions["nb"]["root"] == "sw"
    assert [e["dev"] for e in events if e["kind"]=="down"] == ["sw"]
    update({"sw":up,"nb":down})
    assert not mon.decisions["nb"]["reason"] and len([e for e in events if e["kind"]=="down"]) == 2
    update({"sw":up,"nb":up})
    update({}, {"nb":{"up":False,"misses":1}}, "snmp")
    assert mon.decisions["nb"]["reason"] == "confirm"
    update({}, {"nb":{"up":False,"misses":2}}, "snmp")
    assert events[-1]["kind"] == "snmp_down"
    d["monitorPolicy"] = {"mode":"record"}
    update({}, {"nb":{"up":True}}, "snmp")
    assert events[-1]["kind"] == "online"
    print("Monitor policy / history / confirmation / delay / schedule / upstream OK")

test_monitor_policy()

def test_office_routine():
    from datetime import datetime
    import sqlite3, json
    import netmap_alert as na
    from netmap_incidents import Journal
    def at(day,hour,minute=0,second=0):
        return int(datetime(2026,12,day,hour,minute,second).timestamp())
    fri, early, mon = at(11,16,30), at(14,7,30), at(14,10)
    for start,finish,expected in [
        (fri,early,True),(fri-1,early,False),(fri,early-1,False),
        (fri,mon,True),(fri,mon+1,False),(fri,at(15,8),False),
        (fri,at(11,17),False),(fri,at(12,9),False),(at(14,22),at(15,8),True),
        (at(14,9),at(14,9,30),False)]:
        assert na.office_return(start,finish) is expected
    desk=dict(id="pc",type="end",kind="PC 桌機",name="Office demo")
    for item in [dict(desk,kind="伺服器"),dict(desk,kind="筆電"),dict(desk,type="sw"),
                 dict(desk,monitorPolicy=dict(mode="always")),dict(desk,monitorPolicy=dict(mode="schedule")),
                 dict(desk,ping=False)]:
        assert not na.office_desktop(item)
    assert na.office_desktop(desk) and na.office_desktop(dict(desk,monitorPolicy=dict(mode="auto")))
    db=sqlite3.connect(":memory:")
    db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,ts,kind,data)")
    project={"devices":[desk],"cables":[]}
    journal=Journal(db)
    def sync(legacy=False):
        journal.sync(project,lambda p:{},legacy)
    def add(e):
        db.execute("INSERT INTO events(ts,kind,data) VALUES(?,?,?)",(e["ts"],e["kind"],json.dumps(e)))
    def raw(t,k):
        add(dict(ts=t,kind=k,dev="pc",source="ping"))
    def report():
        return journal.report(mon,7)
    raw(at(11,17,15),"down")
    raw(at(14,9,15),"up")
    sync(True)
    item=report()["items"][0]
    assert item["legacy"] and item["routine"] and item["duration"]==230400
    assert report()["stats"]["count"]==report()["stats"]["seconds"]==0
    assert not report()["stats"]["repeated"] and not journal.summary(mon)["devices"]
    assert not journal.summary(mon)["pending"] and not journal.report(mon,1)["items"]
    journal.edit(dict(id=1,rev=0,routine=False))
    assert journal.summary(mon)["pending"]==1 and report()["stats"]["seconds"]==230400
    journal.edit(dict(id=1,rev=1,routine=True))
    assert not journal.summary(mon)["pending"] and db.execute("SELECT count(*) FROM events").fetchone()[0]==2
    journal.use_project(dict(project,repairs=[dict(incidentId=1)]))
    assert not report()["items"][0]["canClassify"] and journal.summary(mon)["pending"]==1
    journal.use_project(project)
    db.execute("DELETE FROM events")
    db.execute("DELETE FROM inc_signals")
    db.execute("DELETE FROM incidents")
    db.execute("UPDATE inc_cursor SET last=0")
    events=[]
    def emit(ev):
        add(ev);sync();events.append(ev["kind"])
    def tick(t,since=None):
        sample=dict(st="up") if not since else dict(st="down",firstFail=since)
        monitor.update("ping",{"pc":desk},{"pc":sample},{},{},t,2,emit)
    monitor=na.Monitor()
    tick(fri+30,fri)
    tick(at(12,12),fri)
    assert not report()["items"] and events==["offline"]
    monitor=na.Monitor(journal.office_waits())
    tick(at(14,9,10),at(14,9))
    tick(mon)
    assert events==["offline","online"] and report()["items"][0]["routine"]
    assert not journal.office_waits()
    start=at(14,16,30)
    tick(start+40,start)
    tick(at(15,10),start)
    tick(at(15,10,0,1),start)
    tick(at(15,10,10),start)
    tick(at(15,10,11))
    assert events[-3:]==["offline","down","up"]
    assert journal.summary(at(15,11))["pending"]==1
    assert not report()["items"][0]["routine"]
    tick(at(16,9,30),at(16,9,29))
    assert events[-1]=="offline" and monitor.decisions["pc"]["reason"]=="pcGrace"
    tick(at(16,9,33,59),at(16,9,29))
    assert events[-1]=="offline"
    tick(at(16,9,34),at(16,9,29))
    assert events[-1]=="down"
    tick(at(16,9,34,36))
    assert not report()["items"][0]["short"]  # total loss was 336 seconds
    tick(at(16,11,0,30),at(16,11))
    tick(at(16,11,1,6))
    assert events[-2:]==["offline","online"] and report()["items"][0]["short"]
    assert report()["items"][0]["duration"]==66
    tick(at(16,17,1),at(16,17))
    tick(at(16,17,5))
    assert report()["items"][0]["duration"]==300 and not report()["items"][0]["routine"]
    assert report()["items"][0]["short"] and journal.summary(at(16,18))["pending"]==2
    db.close()
    print("Office shutdown / weekend / history / override / late and new failures OK")

test_office_routine()

def test_desktop_short_history():
    import json,sqlite3
    from datetime import datetime
    import netmap_alert as na
    from netmap_incidents import Journal
    db=sqlite3.connect(":memory:")
    db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,ts,kind,data)")
    desk=dict(id="pc",type="end",kind="PC 桌機",name="Test PC")
    project=dict(devices=[desk])
    j=Journal(db)
    start=int(datetime(2026,12,8,11).timestamp())
    def emit(k,t,dev="pc",**opts):
        return db.execute("INSERT INTO events(ts,kind,data) VALUES(?,?,?)",
                          (t,k,json.dumps(dict(dev=dev,**opts)))).lastrowid
    def sync():
        j.sync(project,lambda p:{"pc":"sw"},legacy=True)
    def report():
        return j.report(start+6000,7)
    for i,span in enumerate([36,300,301,400]):
        t=start+1000*i
        emit("down",t);emit("up",t+span)
    sync()
    r=report()
    assert r["stats"]["short"]==2 and r["stats"]["count"]==2 and r["stats"]["seconds"]==701
    assert j.summary(start)["reviews"]["pc"]==dict(count=2,id=7)
    j.edit(dict(id=7,rev=0,routine=True))
    assert j.summary(start)["reviews"]["pc"]==dict(count=1,id=5)
    j.edit(dict(id=5,rev=0,routine=True))
    assert not j.summary(start)["reviews"] and not j.summary(start)["pending"]
    j.edit(dict(id=1,rev=0,routine=False))
    assert not report()["items"][-1]["short"] and j.summary(start)["pending"]==1
    j.use_project(dict(devices=[dict(desk,monitorPolicy={"mode":"always"})]))
    assert j.summary(start)["pending"]==2 and report()["items"][0]["routine"]
    j.use_project(dict(project,repairs=[dict(incidentId=3)]))
    assert not report()["items"][-2]["short"] and j.summary(start)["pending"]==2
    j.use_project(project)
    raw_count=db.execute("SELECT count(*) FROM events").fetchone()[0]
    assert raw_count==8
    j.edit(dict(id=1,rev=1,who="IT",action="inspect",cause="cable"))
    assert not report()["items"][-1]["canClassify"]
    project["devices"].append(dict(id="sw",type="sw",ports=[dict(id="p1")]))
    emit("port_down",start+5000,"sw",port="p1")
    emit("down",start+5001)
    emit("port_up",start+5036,"sw",port="p1")
    emit("up",start+5037)
    sync()
    assert all(not x["short"] for x in report()["items"] if x["start"]>=start+5000)
    m=na.Monitor()
    def alerts(d):
        events=[]
        na.Monitor().update("ping",{"pc":d},{"pc":{"st":"down","firstFail":start}}, {},{},start+30,2,events.append)
        return events[0]["kind"]
    assert alerts(dict(desk,kind="伺服器"))==alerts(dict(desk,monitorPolicy=dict(mode="always")))=="down"
    assert alerts(dict(desk,monitorPolicy=dict(mode="schedule")))=="down"
    assert alerts(desk)=="offline"
    m.update("ping",{"pc":desk,"sw":{"type":"sw"}},{"pc":{"st":"down","firstFail":start},"sw":{"st":"down"}}, {},{"pc":"sw"},start+30,2,lambda e:None)
    assert m.decisions["pc"]["root"]=="sw"
    db.close()
    print("Desktop short history / exceptions / remaining reviews / manual override OK")

test_desktop_short_history()

def test_quiet_device_incidents():
    import json, sqlite3
    from datetime import datetime
    import netmap_alert as na
    from netmap_incidents import Journal

    phone = dict(id="ph1", type="end", kind="手機", name="Demo Phone")
    laptop = dict(id="nb1", type="end", kind="筆電", name="Demo Laptop")
    disabled = dict(id="dis1", type="end", kind="其他", name="Muted Node", monitorPolicy=dict(mode="disabled"))
    vip_phone = dict(id="ph_vip", type="end", kind="手機", name="VIP Phone", monitorPolicy=dict(mode="always"))
    unknown = dict(id="ph_new", type="end", kind="其他", name="New Phone")
    sw = dict(id="sw", type="sw", name="SW", ports=[dict(id="p1")])

    for d in (phone, laptop, dict(id="tab", type="end", kind="平板 / HMI", monitorPolicy=dict(mode="auto")),
              dict(id="rec", type="end", kind="其他", monitorPolicy=dict(mode="record")),
              disabled, dict(id="nop", type="end", kind="其他", ping=False),
              dict(id="off1", type="end", kind="其他", off=True)):
        assert na.quiet_device(d), d
    for d in (vip_phone, unknown, dict(id="hmi_old", type="end", kind="平板 / HMI"),
              dict(id="pc", type="end", kind="PC 桌機"), dict(id="srv", type="end", kind="伺服器"), sw):
        assert not na.quiet_device(d), d

    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,ts,kind,data)")
    project = dict(devices=[phone, laptop, disabled, vip_phone, unknown, sw], cables=[])
    j = Journal(db)
    start = int(datetime(2026, 12, 10, 10, 0).timestamp())

    def emit(k, t, dev, **opts):
        return db.execute("INSERT INTO events(ts,kind,data) VALUES(?,?,?)",
                          (t, k, json.dumps(dict(dev=dev, **opts)))).lastrowid

    def sync():
        j.sync(project, lambda p: {"ph1": "sw", "nb1": "sw"}, legacy=True)

    def report():
        return j.report(start + 7200, 7)

    # 1. 手機一般遺留事故（finish 正常）
    id_ph1 = emit("down", start, "ph1"); emit("up", start + 600, "ph1")
    # 2. 筆電未配對恢復（reconcile -> approx=1）
    id_nb1 = emit("down", start + 1000, "nb1")
    # 3. 停用監控設備未恢復遺留事故（finish=None）
    id_dis1 = emit("down", start + 1500, "dis1")
    # 4. 手動改「一律告警」的手機 -> 應保留待確認與統計
    id_vip = emit("down", start + 2000, "ph_vip"); emit("up", start + 2600, "ph_vip")
    # 5. 尚未標成手機的設備 -> 先列入待確認，之後改 kind="手機" 應立刻消失
    id_new = emit("down", start + 3000, "ph_new"); emit("up", start + 3600, "ph_new")
    sync()
    j.reconcile("ping", {"nb1": {"st": "up"}}, start + 1300)

    sm = j.summary(start + 4000)
    assert sm["quietFiltered"] is True
    assert sm["pending"] == 2 and set(sm["reviews"]) == {"ph_vip", "ph_new"}, sm
    assert "ph1" not in sm["devices"] and "nb1" not in sm["devices"] and "dis1" not in sm["devices"], sm
    assert sm["today"] == 2, sm
    r = report()
    by_id = {x["id"]: x for x in r["items"]}
    assert by_id[id_ph1]["quiet"] and by_id[id_nb1]["quiet"] and by_id[id_nb1]["approx"] == 1
    assert by_id[id_dis1]["quiet"] and by_id[id_dis1]["finish"] is None
    assert not by_id[id_vip]["quiet"] and not by_id[id_new]["quiet"]
    assert r["stats"]["quiet"] == 3 and r["stats"]["count"] == 2 and r["stats"]["seconds"] == 1200

    # 將 ph_new 的類型改為手機後，待確認與統計應立即更新且保留原始事件
    raw_before = db.execute("SELECT count(*) FROM events").fetchone()[0]
    project = dict(project, devices=[phone, laptop, disabled, vip_phone, dict(unknown, kind="手機"), sw])
    j.use_project(project)
    sm2 = j.summary(start + 4000)
    assert sm2["pending"] == 1 and set(sm2["reviews"]) == {"ph_vip"}, sm2
    assert report()["stats"]["quiet"] == 4 and db.execute("SELECT count(*) FROM events").fetchone()[0] == raw_before

    # 人工改列為異常事故 -> 恢復待確認與統計；再改回一般離線 -> 回到 quiet
    j.edit(dict(id=id_ph1, rev=0, routine=False))
    sm3 = j.summary(start + 4000)
    assert sm3["pending"] == 2 and "ph1" in sm3["reviews"], sm3
    assert not {x["id"]: x for x in report()["items"]}[id_ph1]["quiet"]
    j.edit(dict(id=id_ph1, rev=1, routine=True))
    assert "ph1" not in j.summary(start + 4000)["reviews"]
    assert {x["id"]: x for x in report()["items"]}[id_ph1]["quiet"]

    # 關聯維修單的手機事故不受靜音排除，且不可切換分類
    j.use_project(dict(project, repairs=[dict(incidentId=id_ph1)]))
    item_rep = {x["id"]: x for x in report()["items"]}[id_ph1]
    assert not item_rep["quiet"] and not item_rep["canClassify"] and "ph1" in j.summary(start + 4000)["reviews"]
    j.use_project(project)

    # 人工改列異常並寫入處理紀錄後，不再自動靜音
    j.edit(dict(id=id_ph1, rev=2, routine=False))
    j.edit(dict(id=id_ph1, rev=3, who="IT", cause="AP reset", action="checked"))
    item_noted = {x["id"]: x for x in report()["items"]}[id_ph1]
    assert not item_noted["quiet"] and not item_noted["canClassify"]

    # 上游交換器埠同時離線時，手機事故不應歸類為 quiet（附掛上游事故或同時段主幹事故皆保留）
    emit("port_down", start + 5000, "sw", port="p1")
    emit("down", start + 5002, "ph1")
    emit("port_up", start + 5100, "sw", port="p1")
    emit("up", start + 5102, "ph1")
    sync()
    up_items = [x for x in report()["items"] if x["start"] >= start + 5000]
    assert up_items and all(not x["quiet"] for x in up_items), up_items
    assert any(s["dev"] == "ph1" for x in up_items for s in x["signals"])

    db.close()
    print("Quiet device (phone/laptop/disabled) history / override / exceptions OK")

test_quiet_device_incidents()

def test_incident_journal():
    import tempfile, time, json
    import netmap_server as server

    root = tempfile.mkdtemp()
    st = server.Store(root)
    def dev(kind, ident, *ports):
        return {"id":ident, "name":ident.upper(), "type":kind, "ports":[{"id":p,"label":p} for p in ports]}
    fw = dev("fw","fw","f1","f2")
    sw = dev("sw","sw","s1","s2")
    pc = dev("end","pc","pc1")
    pp = dev("patch","pp","a","b")
    pp["ports"][0]["pair"]="b"
    pp["ports"][1]["pair"]="a"
    cables = [dict(id=a+b,label=label,a=a,b=b) for a,b,label in [("f1","a","UP-01"),("b","s1","P-01"),("s2","pc1","DESK")]]
    st.set_project({"devices":[fw,sw,pc,pp],"cables":cables})
    now = int(time.time())
    start = now-600
    def event(kind,sec,d="sw",p=None,**opts):
        return st.add_event(dict(kind=kind,ts=start+sec,dev=d,name=d.upper(),port=p,**opts))
    def report():
        return st.journal.report(now,7)
    event("offline",0,"pc",source="ping")
    event("online",1,"pc",source="ping")
    event("port_up",2,"sw","s1")
    assert not report()["items"]
    event("down",5,"sw")
    event("offline",6,"pc",source="ping",root="sw")
    alarm = event("port_down",10,"sw","s1")
    event("port_down",11,"sw","s1")
    event("port_down",12,"fw","f1")
    assert len(report()["items"])==1,report()
    assert st.incident_summary()["wires"]["f1a"]["id"]==alarm
    assert len(report()["items"][0]["signals"])==4
    assert not report()["items"][0]["finish"]
    body=dict(id=alarm,who="IT",cause="線路調整",action="接回",close=True,rev=0)
    try:
        st.journal.edit(body)
        raise AssertionError("open alarm closed")
    except ValueError: pass
    event("port_up",35,"sw","s1")
    event("port_up",36,"fw","f1")
    event("up",37)
    event("online",38,"pc",source="ping")
    st.journal.sample(st.project, server.monitor_parents, {"s1":{"up":False},"f1":{"up":True},"s2":{"up":False}},now-15)
    r=report()
    assert r["stats"]["availability"]==50 and r["stats"]["samples"]==2
    assert r["items"][0]["duration"]==30 and r["stats"]["mttr"]==30
    assert r["items"][0]["info"]["lines"][1]["label"]=="UP-01"
    assert st.incident_summary()["pending"]==1
    with st.db: st.journal.edit(dict(body,close=False))
    try:
        st.journal.edit(body)
        raise AssertionError("lost edit")
    except ValueError: pass
    with st.db: st.journal.edit(dict(body,rev=1))
    assert not st.incident_summary()["wires"]
    event("port_down",50,"sw","s1")
    event("port_up",60,"sw","s1")
    event("down",55,"fw")
    event("up",65,"fw")
    assert report()["stats"]["seconds"]==45
    device, trunk = report()["items"][:2]
    for a, b in [(device,trunk),(trunk,device)]:
        assert a["coincidentCount"] == 1 and a["coincident"][0]["id"] == b["id"]
        assert st.journal.report(now,7,a["id"])["items"][0]["coincident"] == a["coincident"]
    assert not report()["items"][-1].get("coincident")
    event("down",56,"independent")
    event("up",65,"independent")
    assert not report()["items"][0].get("coincident")  # start differs by 6 seconds
    event("down",54,"other")
    event("up",66,"other")
    assert st.journal.report(now,7,trunk["id"])["items"][0]["coincidentCount"] == 1
    event("snmp_down",70)
    event("up",74)
    assert report()["items"][0]["finish"] is None
    event("snmp_up",75)
    # Simulate upgrading an older journal whose final two raw records were never indexed.
    with st.db:
        for kind,sec in [("port_down",100),("port_up",120),("port_down",130)]:
            ev=dict(kind=kind,dev="sw",port="s1",name="SW",ts=start+sec)
            st.db.execute("INSERT INTO events(ts,kind,dev,port,data) VALUES(?,?,?,?,?)",
                          (ev["ts"],kind,"sw","s1",json.dumps(ev)))
    st.db.close()
    st = server.Store(root)
    assert report()["items"][1]["legacy"] and report()["items"][1]["duration"]==20
    assert report()["items"][0]["finish"] is None
    with st.db:
        st.journal.reconcile("port", {},now)
        assert report()["items"][0]["finish"] is None
        st.journal.reconcile("port", {"s1":{"up":True}},now)
    assert report()["items"][0]["approx"] and report()["items"][0]["duration"] is None
    assert report()["items"][-1]["notes"]["cause"]=="線路調整" and report()["items"][-1]["closed"]
    size=len(report()["items"])
    st.sync_incidents(True)
    assert len(report()["items"])==size
    pid, err = st.project_new("Other")
    assert not err and st.project_switch(pid)
    assert not report()["items"]
    assert st.project_switch("default") and len(report()["items"])==size
    # Real port transition path, including a disabled alert and an unrelated endpoint.
    po = server.Poller(st, log=lambda m:None, emit=st.add_event)
    def snap(t,up):
        return dict(ts=t,devices={},ports={"f1":{"up":up},"s2":{"up":up}})
    po.transitions(snap(now-18,True), snap(now-15,False))
    po.transitions(snap(now-15,False), snap(now-12,True))
    assert len(report()["items"])==size+1 and report()["items"][0]["duration"]==3
    assert report()["items"][0]["info"]["infra"]
    st.project["devices"][0]["ports"][0]["alert"]=False
    po.transitions(snap(now-12,True),snap(now-10,False))
    assert len(report()["items"])==size+1
    with st.db: st.journal.purge(now+1)
    assert not report()["items"] and not st.incident_summary()["pending"]
    st.db.close()
    print("Incident journal / grouping / recovery / history / restart / project isolation OK")

test_incident_journal()

def test_storm():
    import netmap_storm as mod
    from unittest.mock import patch
    from types import SimpleNamespace
    d = dict(id="d", name="SW", type="sw", ports=[dict(id="a", label="18", ifIndex=7), dict(id="b", label="19", ifIndex=8)])
    idx = {"a":"7", "b":"8"}
    events, model = [], mod.Detector()
    def tick(t, count, bridge="7", changes=0, uptime=None, reset=0, state=5, fdb="1"):
        snap = dict(t=t, uptime=t if uptime is None else uptime, limited=False, changes=changes,
                    states={"7":state}, mac={fdb+".0.1.2.3.4.5":bridge} if bridge else {},
                    counts={"7": (count, mod.HC, reset)} if count is not None else {})
        readings = {"a":dict(up=True, speed=10**9, **{"in":990000000}), "b":dict(up=True)}
        summary = model.analyse(d,"sw",idx,readings,snap,60,1000,events.append)
        return readings["a"]["storm"], summary
    assert tick(10,0)[0]["pps"] is None
    assert tick(20,100)[0]["risk"] == ""  # fast download, low broadcast rate
    assert tick(30,10100)[0]["risk"] == "watch" and not events
    assert tick(40,20100,changes=2)[1]["changes"] == 2
    tick(50,40100)
    assert [e["kind"] for e in events] == ["storm"]
    assert tick(60,None)[0]["risk"] == "unknown"
    tick(70,0)
    assert tick(80,100)[0]["risk"] == "cooling"
    tick(90,200)
    assert [e["kind"] for e in events] == ["storm","storm_clear"]
    assert tick(100,9999999,uptime=1)[0]["pps"] is None
    assert tick(110,100)[0]["pps"] is None
    assert tick(120,999999,reset=2)[0]["pps"] is None
    assert tick(1000,9999999)[0]["pps"] is None
    assert tick(1010,10100000)[0]["risk"] == "storm"
    model, events = mod.Detector(), []
    for i,port in enumerate("7878"):
        info, _ = tick(1+i*30,20,port)
    assert info["moves"] == 3 and info["peer"] == "b"
    assert len(events) == 2 and all(e["kind"] == "mac_flap" for e in events)
    for i in range(1,9):
        tick(91+i*60,30,"8")
    assert [e["kind"] for e in events].count("storm_clear") == 2
    for lag in (False,True):
        model, events = mod.Detector(), []
        for p in d["ports"]: p["lag"] = "Po1" if lag else ""
        for i,port in enumerate("787878"):
            tick(i*30,20,port,fdb="1" if lag else port)
        assert not events
    class Fake:
        def get(self, oids):
            data = {mod.BASIC+".7":15, mod.HC+".7":25,mod.BASIC+".8":55,mod.STP_CHANGES:12,
                    S.UPTIME:10000,S.OPER+".7":1,S.HC_IN+".7":500,S.HC_OUT+".7":600}
            return {k:data[k] for k in oids if k in data}
        def walk(self, base, max_rows):
            return {ns.BASE_PORT_IF:{base+".1":7},ns.QFDB_PORT:{base+".1.0.1.2.3.4.5":1},mod.STP_STATE:{base+".1":2}}.get(base,{})
        def close(self): pass
    raw = mod.read(Fake(),{"7","8"},10000)
    assert raw["counts"]["7"][0]==25 and raw["counts"]["8"][0]==55 and raw["states"]["7"]==2
    assert list(raw["mac"].values()) == ["7"]
    po = S.Poller(SimpleNamespace(settings={"inv_enabled":False}))
    with patch.object(ns,"make_client",return_value=Fake()):
        report = po.poll_device(d,"sw",None)
        assert report["dev"]["up"] and report["storm_raw"][1]["changes"]==12
        with patch.object(mod,"read",side_effect=RuntimeError("optional counters missing")):
            result = po.poll_device(d,"sw",None)
            assert result["dev"]["up"] and "a" in result["ports"] and not result["dev"]["err"]
        po.store.settings["storm_enabled"]=False
        assert "storm_raw" not in po.poll_device(d,"sw",None)
    po.reset()
    assert not po.detector.ports
    cfg = {"enabled":True,"on":{}}
    notifier = na.Notifier(lambda:cfg,lambda x:x)
    assert not notifier.wants("storm")
    cfg["on"]["storm"]=True
    assert all(notifier.wants(k) for k in ("storm","mac_flap","storm_clear"))
    cfg["on"]["recover"]=False
    assert not notifier.wants("storm_clear")
    print("Storm monitoring / counters / FDB / STP / recovery / notifications OK")

test_storm()

def test_local_storm():
    import os
    import threading
    import netmap_localstorm as lm
    from unittest.mock import patch

    ident = "20261213-0000-1111-2222-123456789abc"
    mac = "02:00:00:00:00:11"
    for invalid in ({"nic":"invalid"}, {"pps":1}, {"arp":True}, {"detail":True}, {"enabled":"true"}):
        try:
            lm.options(invalid)
        except ValueError:
            continue
        raise AssertionError("invalid monitor config")
    cfg = lm.options(dict(enabled=True, nic=ident, detail=True))
    assert not lm.DEFAULT["enabled"] and cfg["arp"] == 200
    raw = [{"id":"{"+ident.upper()+"}", "name":"測試網卡", "mac":mac.replace(":","-"), "count":2**40}]
    adapters = lm.normalize(raw)
    assert adapters[ident]["count"] == 2**40 and adapters[ident]["mac"] == mac
    rows = lambda count: {ident:dict(adapters[ident], count=count)}
    events = []
    mon = lm.Monitor(events.append, supported=True)
    mon.cfg = cfg
    mon.sample(rows(9000), 100)
    assert mon.rows[0]["pps"] is None
    mon.sample(rows(20000), 110)
    assert mon.rows[0]["risk"] == "watch"
    mon.sample(rows(31000), 120)
    mon.sample(rows(42000), 130)
    assert [x["kind"] for x in events] == ["local_storm"]
    mon.sample(rows(0), 140)
    assert mon.rows[0]["pps"] is None
    mon.sample({}, 150)
    assert not mon.rows and mon.error
    mon.sample(rows(123), 160)
    mon.sample(rows(124), 170)
    assert mon.rows[0]["risk"] == "cooling" and len(events)==1
    mon.sample(rows(125), 180)
    assert events[-1]["kind"] == "local_clear" and mon.rows[0]["risk"] == "ok"
    mon.sample(rows(1000125), 280)
    assert mon.rows[0]["pps"] is None
    mon.sample(rows(None), 290)
    assert not mon.rows[0]["counter"]
    mon.sample(rows(0), 300)
    mon.sample(rows(120000), 310)
    assert events[-1]["kind"] == "local_storm" and len(events)==3

    frame = b"\xff"*6+bytes.fromhex("020000000055")
    arp = b"\x08\x06"+bytes(28)
    win = lm.Sample()
    for ignored in (b"", b"\xff"*10, bytes(42), b"\x01"+bytes(41)):
        win.add(ignored,64)
    assert not win.total
    for header in (arp,b"\x81\x00\x00\x64"+arp,b"\x88\xa8\x00\x01\x81\x00\x00\x02"+arp):
        for _ in range(500):
            win.add(frame+header,64)
    metrics=win.rates(5)
    assert metrics["arp"]==300 and metrics["repeat"]==299.4 and metrics["top"]=="02:00:00:00:00:55"
    win.add(frame+b"\x08\x00"+bytes(28),64)
    assert win.arp==1500
    events.clear()
    mon.detail_sample("test",metrics)
    mon.detail_sample("test",metrics)
    assert len(events)==2 and not any(metrics["top"] in str(row) for row in events)
    assert "top" not in mon.snapshot()["detail"] and "choices" not in mon.snapshot()
    assert mon.snapshot(True)["detail"]["top"] == metrics["top"]
    for _ in range(3):
        mon.detail_sample("test",dict(lm.Sample().rates(5),partial=True))
    assert len(events)==2  # never clear on a dropped window
    for _ in range(2):
        mon.detail_sample("test",lm.Sample().rates(5))
    assert [ev["kind"] for ev in events]==["local_storm"]*2+["local_clear"]*2
    for i in range(5000):
        win.add(frame+b"\x08\x00"+i.to_bytes(4,"big")+bytes(24),64)
    assert win.partial and len(win.seen)==4096

    # Synthetic Npcap interface exercises the same C ABI bindings without opening a NIC.
    class Fn:
        def __init__(self, fn): self.fn = fn
        def __call__(self,*args): return self.fn(*args)
    class Stub:
        def __init__(self):
            self.closed=False
            self.pcap_close=Fn(lambda h:setattr(self,"closed",True))
            self.pcap_next_ex=Fn(lambda *args:0)
            self.pcap_stats=Fn(lambda *args:0)
            self.pcap_open_live=Fn(self.open)
            self.pcap_datalink=Fn(lambda h:1)
            self.pcap_freecode=Fn(lambda *args:None)
            self.pcap_compile=Fn(self.compile)
            self.pcap_setfilter=Fn(lambda *args:0)
            self.pcap_setnonblock=Fn(lambda *args:0)
        def open(self, device, length, promisc, timeout, error):
            assert device==("\\Device\\NPF_{"+ident.upper()+"}").encode() and length==50 and not promisc
            return 1
        def compile(self, h, prog, expr, *args):
            assert expr==("ether broadcast and not ether src "+mac).encode()
            return 0
    stub=Stub()
    with patch.object(lm,"npcap_path",return_value="test"), patch.object(lm.C,"CDLL",return_value=stub):
        reader=lm.Reader(ident,mac)
        assert not reader.batch(lm.Sample()) and reader.drops()==0
        reader.close()
        assert stub.closed
        stub.closed=False
        stub.pcap_setfilter=Fn(lambda *args:-1)
        try:
            lm.Reader(ident,mac)
            raise AssertionError("must stop on filter failure")
        except OSError:
            assert stub.closed
    failed=threading.Event()
    def missing(*args):
        failed.set()
        raise OSError("unavailable")
    runner=lm.Monitor(events.append, read=lambda:rows(1), reader=missing, supported=True)
    runner.configure(cfg)
    assert failed.wait(3)
    deadline=time.time()+5   # 用期限而不是固定次數：慢的機器背景執行緒要久一點才回報
    while time.time()<deadline:
        if runner.snapshot()["detail"].get("error"): break
        time.sleep(.01)
    assert runner.snapshot()["detail"]["error"] and runner.rows[0]["counter"]
    assert runner.request()==runner.request()
    runner.configure(lm.DEFAULT)
    assert not runner.rows and not runner.snapshot()["enabled"] and runner.request()==0
    runner.close()
    if os.name=="nt" and os.getenv("GITHUB_ACTIONS"):
        real=lm.read_counters()
        assert any(a["count"] is not None for a in real.values()), "Windows broadcast counters not readable"
        print("Windows native adapter counters OK")
    print("Local storm counters / ARP / VLAN / header matching / capture failure / privacy / recovery OK")

test_local_storm()
