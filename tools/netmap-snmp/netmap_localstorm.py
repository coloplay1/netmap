"""Local, passive Windows broadcast monitoring. No change to NIC or switch settings."""
import ctypes as C
import json
import os
import re
import subprocess
import threading
import time
import uuid

WINDOWS = os.name == "nt"
INTERVAL = 10
WINDOW = 5
DEFAULT = {"enabled": False, "nic": "", "detail": False, "pps": 1000, "arp": 200}
GUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def options(raw):
    if not isinstance(raw, dict):
        raise ValueError("本機監測設定格式錯誤")
    cfg = {k: raw.get(k, v) for k, v in DEFAULT.items()}
    if not isinstance(cfg["enabled"], bool) or not isinstance(cfg["detail"], bool):
        raise ValueError("請確認監測開關")
    if not isinstance(cfg["nic"], str) or (cfg["nic"] and not GUID.fullmatch(cfg["nic"])):
        raise ValueError("請選擇有效網卡")
    for k in ("pps", "arp"):
        if type(cfg[k]) is not int or not 10 <= cfg[k] <= 10000000:
            raise ValueError("門檻須為 10 至 10,000,000 的整數")
    if cfg["detail"] and (not cfg["nic"] or not cfg["enabled"]):
        raise ValueError("進階分析須啟用監測並指定一張網卡")
    return cfg


# No values from the project or HTTP request are interpolated in this command.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$counts = @{}
Get-NetAdapterStatistics | ForEach-Object { $counts[$_.InterfaceDescription] = $_.ReceivedBroadcastPackets }
$rows = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
    [pscustomobject]@{id=[string]$_.InterfaceGuid; name=$_.Name; mac=$_.MacAddress;
        count=$counts[$_.InterfaceDescription]}
})
ConvertTo-Json -Compress -InputObject $rows
"""


def normalize(rows):
    out = {}
    for row in rows:
        try:
            key = str(uuid.UUID(str(row["id"])))
        except (ValueError, KeyError):
            continue
        count = row.get("count")
        mac = str(row.get("mac") or "").replace("-", ":").lower()
        out[key] = dict(name=str(row.get("name") or "網卡")[:128],
                        count=count if type(count) is int and count >= 0 else None,
                        mac=mac if MAC.fullmatch(mac) else "")
    return out


def system_directory():
    buf = C.create_unicode_buffer(1024)
    dll = C.WinDLL("kernel32")
    if not 0 < dll.GetSystemDirectoryW(buf, len(buf)) < len(buf):
        raise OSError("Windows system directory unavailable")
    return buf.value


def read_counters():
    exe = os.path.join(system_directory(), "WindowsPowerShell", "v1.0", "powershell.exe")
    result = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", _QUERY],
                            stdin=subprocess.DEVNULL, capture_output=True, check=True,
                            timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
    return normalize(json.loads(result.stdout.decode("utf-8-sig")))


class Gate:
    """Debounce each metric separately. A missing window cannot clear a warning."""
    def __init__(self):
        self.high = self.low = 0
        self.active = False

    def update(self, value, threshold, valid=True):
        if value is None:
            self.high = self.low = 0
            return "unknown", None
        self.high = self.high+1 if value >= threshold else 0
        self.low = self.low+1 if valid and value < threshold*.7 else 0
        if not self.active and (self.high >= 2 or value >= 10*threshold):
            self.active = True
            return "alert", "local_storm"
        if self.active and self.low >= 2:
            self.active = False
            return "ok", "local_clear"
        if self.active:
            if self.low:
                return "cooling", None
            return ("alert" if valid or self.high else "unknown"), None
        return ("watch" if self.high else "ok" if valid else "unknown"), None


class Sample:
    """Only Ethernet broadcasts, bounded per-window header fingerprints; no packet log."""
    def __init__(self):
        self.total = self.arp = self.repeated = 0
        self.seen = set()
        self.sources = {}
        self.partial = False

    def add(self, data, length):
        if len(data) < 14 or data[:6] != b"\xff"*6:
            return
        off = 14
        kind = data[12:14]
        while kind in (b"\x81\x00", b"\x88\xa8") and off < 22:
            if len(data) < off+4:
                return
            kind = data[off+2:off+4]
            off += 4
        self.total += 1
        if kind == b"\x08\x06" and len(data) >= off+28:
            self.arp += 1
        # Python's process-randomized hash is used only for equality in this window.
        key = hash((length, data[:off+28]))
        if key in self.seen:
            self.repeated += 1
        elif len(self.seen) < 4096:
            self.seen.add(key)
        else:
            self.partial = True
        src = data[6:12]
        if src in self.sources or len(self.sources) < 256:
            self.sources[src] = self.sources.get(src, 0)+1
        else:
            self.partial = True

    def rates(self, elapsed):
        top = max(self.sources, key=self.sources.get, default=None)
        return dict(arp=round(self.arp/elapsed, 1), repeat=round(self.repeated/elapsed, 1),
                    ratio=round(100*self.repeated/max(1, self.total), 1),
                    top=top.hex(":").upper() if top and self.sources[top] >= 10 else "",
                    partial=self.partial)


class Header(C.Structure):
    # Npcap Windows timeval has two 32-bit fields, including in 64-bit processes.
    _fields_ = [(key, C.c_uint32) for key in ("sec", "usec", "caplen", "length")]


class Program(C.Structure):
    _fields_ = [("size", C.c_uint), ("insns", C.c_void_p)]


class Stats(C.Structure):
    _fields_ = [(key, C.c_uint32) for key in ("received", "dropped", "ifdrop", "captured")]


def npcap_path():
    return os.path.join(system_directory(), "Npcap", "wpcap.dll")


class Reader:
    """Opt-in single-interface, non-promiscuous broadcast filter."""
    def __init__(self, nic, mac):
        if not GUID.fullmatch(nic) or not MAC.fullmatch(mac):
            raise ValueError("adapter")
        dll = self.dll = C.CDLL(npcap_path())
        ptr, num, string = C.c_void_p, C.c_int, C.c_char_p

        def bind(name, restype, *args):
            fn = getattr(dll, "pcap_"+name)
            fn.argtypes, fn.restype = list(args), restype
            return fn

        self.release = bind("close", None, ptr)
        self.next = bind("next_ex", num, ptr, C.POINTER(C.POINTER(Header)), C.POINTER(ptr))
        self.stats = bind("stats", num, ptr, C.POINTER(Stats))
        error = C.create_string_buffer(256)
        device = ("\\Device\\NPF_{"+nic.upper()+"}").encode("ascii")
        self.handle = h = bind("open_live", ptr, string, num, num, num, string)(device, 50, 0, 100, error)
        if not h:
            raise OSError("Npcap open")
        try:
            if bind("datalink", num, ptr)(h) != 1:
                raise OSError("Ethernet required")
            prog = Program()
            free = bind("freecode", None, C.POINTER(Program))
            expr = ("ether broadcast and not ether src "+mac).encode("ascii")
            if bind("compile", num, ptr, C.POINTER(Program), string, num, C.c_uint32)(h, C.byref(prog), expr, 1, 0xffffffff):
                raise OSError("filter")
            try:
                if bind("setfilter", num, ptr, C.POINTER(Program))(h, C.byref(prog)):
                    raise OSError("filter")
            finally:
                free(C.byref(prog))
            if bind("setnonblock", num, ptr, num, string)(h, 1, error):
                raise OSError("nonblocking")
        except Exception:
            self.close()
            raise

    def close(self):
        if self.handle:
            self.release(self.handle)
            self.handle = None

    def drops(self):
        stats = Stats()
        if self.stats(self.handle, C.byref(stats)) != 0:
            return None
        return stats.dropped+stats.ifdrop

    def batch(self, sample):
        header, data = C.POINTER(Header)(), C.c_void_p()
        for _ in range(256):
            rc = self.next(self.handle, C.byref(header), C.byref(data))
            if rc < 0:
                raise OSError("read")
            if not rc:
                return False
            hdr = header.contents
            if data.value and 14 <= hdr.caplen <= 50:
                sample.add(C.string_at(data, hdr.caplen), hdr.length)
        return True


class Monitor:
    def __init__(self, emit, read=read_counters, reader=Reader, supported=WINDOWS):
        self.emit, self.read, self.reader = emit, read, reader
        self.supported = supported
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.requested = 0
        self.cfg = dict(DEFAULT)
        self._clear()

    def _clear(self):
        self.prev, self.gates, self.rows = {}, {}, []
        self.start_time = self.ts = 0
        self.detail = {}
        self.open_failed = False
        self.error = ""
        self.adapters = {}

    def configure(self, cfg):
        with self.lock:
            self.stop.set()
            self.wake.set()
            self._clear()
            self.cfg, self.stop, self.wake = dict(cfg), threading.Event(), threading.Event()
            self.requested = 0
            if self.supported and cfg["enabled"]:
                threading.Thread(target=self._run, args=(self.stop, self.wake), daemon=True, name="broadcast").start()

    def close(self):
        with self.lock:
            self.stop.set()
            self.wake.set()

    def request(self):
        with self.lock:
            if self.supported and self.cfg["enabled"] and time.time()-self.requested >= 5:
                self.requested = time.time()
                self.wake.set()
            return self.requested

    def snapshot(self, admin=False):
        with self.lock:
            data = dict(supported=self.supported, enabled=self.cfg["enabled"], threshold=self.cfg["pps"],
                        ts=self.ts, start=self.start_time, error=self.error, rows=self.rows,
                        detail={k:v for k,v in self.detail.items() if admin or k != "top"})
            if admin:
                data["config"] = dict(self.cfg)
                data["choices"] = [dict(id=k, name=v["name"]) for k,v in self.adapters.items()]
            return data

    def _level(self, key, name, label, rate, threshold, valid=True, eligible=True):
        level, kind = self.gates.setdefault(key, Gate()).update(rate if eligible else 0, threshold, valid)
        if kind:
            self.emit(dict(kind=kind, name=name, detail=f"{label} {rate:g} pps", ts=int(time.time())))
        return level

    def sample(self, adapters, now):
        cfg = self.cfg
        rows = []
        for nic, a in adapters.items():
            if cfg["nic"] and nic != cfg["nic"]:
                continue
            count = a["count"]
            t, old = self.prev.get(nic, (0, None))
            self.prev[nic] = (now, count)
            rate = None
            if old is not None and count is not None and count >= old and 1 <= now-t <= 35:
                rate = round((count-old)/(now-t), 1)
            risk = self._level(nic, a["name"], "入站廣播", rate, cfg["pps"])
            rows.append(dict(name=a["name"], pps=rate, risk=risk, counter=count is not None))
        for nic in list(self.prev):
            if nic not in adapters:
                del self.prev[nic]
                self.gates[nic].update(None, 1)
        self.rows, self.adapters = rows, adapters
        self.error = "" if rows else "指定網卡目前未連線" if cfg["nic"] else "找不到已連線網卡"

    def _run(self, stop, wake):
        capture = None
        while not stop.is_set():
            wake.clear()
            started = time.time()
            try:
                adapters = self.read()
            except Exception:
                adapters = None
            with self.lock:
                if stop.is_set():
                    return
                self.sample(adapters or {}, time.monotonic())
                self.start_time, self.ts = started, int(time.time())
                if adapters is None:
                    self.error = "Windows 網卡計數讀取失敗，請確認 NetAdapter 模組及權限"
                cfg = self.cfg
                if cfg["detail"]:
                    selected = self.adapters.get(cfg["nic"])
                    if selected and not self.open_failed and (not capture or not capture.is_alive()):
                        capture = threading.Thread(target=self._capture, args=(stop, cfg["nic"], selected.copy()),
                                                   daemon=True, name="broadcast-arp")
                        capture.start()
            wake.wait(INTERVAL)

    def _capture(self, stop, nic, adapter):
        reader = None
        try:
            reader = self.reader(nic, adapter["mac"])
            start, drops, win = time.monotonic(), reader.drops(), Sample()
            while not stop.is_set():
                more = reader.batch(win)
                now = time.monotonic()
                if now-start >= WINDOW:
                    new_drops = reader.drops()
                    with self.lock:
                        if stop.is_set():
                            return
                        if self.adapters.get(nic, {}).get("mac") != adapter["mac"] or now-start > WINDOW*3:
                            raise OSError("adapter changed")
                        win.partial |= drops is None or new_drops != drops
                        self.detail_sample(adapter["name"], win.rates(now-start))
                    start, drops, win = now, new_drops, Sample()
                stop.wait(.003 if more else .04)
        except Exception:
            with self.lock:
                if not stop.is_set():
                    # Avoid recurring driver permission prompts. Explicit re-save retries the open.
                    self.open_failed = reader is None
                    self.detail = {"error": "無法分析廣播表頭，請確認 Npcap、權限及指定網卡後重新儲存。"}
                    for key in ("arp", "repeat"):
                        self.gates.setdefault(key, Gate()).update(None, 1)
        finally:
            if reader:
                reader.close()

    def detail_sample(self, name, data):
        valid = not data["partial"]
        arp = self._level("arp", name, "ARP 廣播", data["arp"], self.cfg["arp"], valid)
        repeated = self._level("repeat", name, "相似廣播表頭", data["repeat"], 100, valid, data["ratio"] >= 50)
        self.detail = dict(data, name=name, ts=int(time.time()), arpRisk=arp, repeatRisk=repeated)
