"""Project-local incident journal. Caller holds the Store lock and owns the transaction."""
import json
import time
from collections import Counter
from netmap_alert import DESKTOP_GRACE, office_desktop, office_return, quiet_device

WINDOW = 120
INFRA = {"fw", "router", "sw", "ap", "hub"}
KINDS = {"port_down", "port_up", "down", "up", "online", "offline", "snmp_down", "snmp_up"}
LEVEL = {"fw": 1, "router": 1, "sw": 2, "hub": 3, "ap": 3, "end": 4}


def encode(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"))


def midnight(now):
    t = time.localtime(now)
    return int(time.mktime((*t[:3], 0, 0, 0, 0, 0, -1)))


class Layout:
    """Snapshot names and physical paths, including passive patch pairs."""
    def __init__(self, project, parents):
        self.devices = {d["id"]: d for d in project.get("devices", [])}
        self.ports = {p["id"]: (d, p) for d in self.devices.values() for p in d.get("ports", [])}
        self.lines = {c[k]: c for c in project.get("cables", []) for k in ("a","b") if c.get(k)}
        self.parents = parents

    def describe(self, ev, source):
        did, pid = ev.get("dev"), ev.get("port")
        d = self.devices.get(did, {})
        name = str(ev.get("name") or d.get("name") or did)
        info = dict(dev=did, name=name, source=source, infra=d.get("type") in INFRA,
                    parent=ev.get("root") or self.parents.get(did), lines=[], ports=[], targets=[did])
        if source != "port":
            info["title"] = name
            return info
        cur, seen = pid, set()
        start = self.ports.get(pid, ({}, {}))
        first = name + " · " + str(start[1].get("label") or pid)
        info.update(ports=[pid], title=ev.get("port_name") or first)
        if start[0].get("id") != did:
            return info
        while cur in self.lines and cur not in seen:
            seen.add(cur)
            cable = self.lines[cur]
            nxt = cable["b"] if cable["a"] == cur else cable["a"]
            if nxt in seen or nxt not in self.ports:
                break
            seen.add(nxt)
            info["lines"].append(dict(id=cable.get("id"), label=cable.get("label") or "未編號"))
            peer, port = self.ports[nxt]
            if peer.get("type") in ("patch", "seat") and port.get("pair"):
                cur = port["pair"]
                continue
            info["ports"].append(nxt)
            info["title"] = first + " ↔ " + str(peer.get("name") or peer["id"]) + " · " + str(port.get("label") or nxt)
            a, b = LEVEL.get(d.get("type"), 0), LEVEL.get(peer.get("type"), 0)
            info["targets"] = [peer["id"]] if b > a else [did] if a > b else [did, peer["id"]]
            info["infra"] = info["infra"] and peer.get("type") in INFRA
            break
        return info


def related(root, item):
    if item["source"] == "port":
        return root["source"] == "port" and sorted(root["ports"]) == sorted(item["ports"])
    if root["source"] == "port" or root["infra"]:
        return item["dev"] in root["targets"] or item["parent"] in root["targets"]
    return item["dev"] == root["dev"]


def rank(item):
    return 4 if item["source"] == "port" else (2 if item["infra"] else 0) + int(item["source"] == "ping")


class Journal:
    def __init__(self, db):
        self.db = db
        self.cache = None
        self.project = {}
        db.execute("CREATE TABLE IF NOT EXISTS inc_office(dev TEXT PRIMARY KEY, eid INTEGER, since INTEGER, info TEXT)")
        self._summary = None
        db.execute("""CREATE TABLE IF NOT EXISTS incidents(
            id INTEGER PRIMARY KEY, anchor INTEGER, start INTEGER, finish INTEGER,
            uncertain INTEGER, legacy INTEGER, info TEXT, notes TEXT, rev INTEGER, closed INTEGER)""")
        db.execute("CREATE INDEX IF NOT EXISTS inc_time ON incidents(start)")
        db.execute("""CREATE TABLE IF NOT EXISTS inc_signals(
            id INTEGER PRIMARY KEY, incident INTEGER, key TEXT, start INTEGER,
            finish INTEGER, info TEXT, approx INTEGER DEFAULT 0)""")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS inc_open ON inc_signals(key) WHERE finish IS NULL")
        db.execute("CREATE INDEX IF NOT EXISTS inc_members ON inc_signals(incident)")
        db.execute("CREATE TABLE IF NOT EXISTS inc_health(bucket INTEGER PRIMARY KEY,good INTEGER,n INTEGER)")
        db.execute("CREATE TABLE IF NOT EXISTS inc_cursor(id INTEGER PRIMARY KEY, last INTEGER)")
        db.execute("INSERT OR IGNORE INTO inc_cursor VALUES(1,0)")

    def use_project(self, project):
        if self.project is not project:
            self.project = project
            self._summary = None

    def office_waits(self):
        return dict(self.db.execute("SELECT dev,since FROM inc_office"))

    def office_context(self):
        devs = self.project.get("devices", [])
        devices = {d["id"] for d in devs if office_desktop(d)}
        quiet = {d["id"] for d in devs if quiet_device(d)}
        repairs = {r.get("incidentId") for r in self.project.get("repairs") or []}
        return devices, quiet, repairs

    def classify(self, ctx, cid, start, finish, info, notes, closed, approx):
        """Return the record-only category (or None) and whether manual correction is allowed."""
        devices, quiet_devs, repairs = ctx
        if (closed or cid in repairs or info.get("dependent")
                or info["source"] != "ping" or info["infra"] or notes.get("updated")):
            return None, False
        is_quiet = info["dev"] in quiet_devs
        if not is_quiet and (not finish or approx):
            return None, False
        # A later change of monitoring policy must not revoke a human decision.
        if "routine" not in notes and not is_quiet and (info["dev"] not in devices or info.get("officeEligible") is False):
            return None, False
        if self.db.execute("SELECT 1 FROM inc_signals WHERE incident=? LIMIT 1 OFFSET 1", (cid,)).fetchone():
            return None, False
        if "routine" in notes:
            if notes["routine"]:
                return ("quiet" if is_quiet else "routine"), True
            return None, True
        if is_quiet:
            category = "quiet"
        else:
            # New alarms may have been emitted minutes after the first failure. Never judge
            # them by the final few seconds between notification and recovery alone.
            if info.get("desktopConfirmed"):
                return None, True
            if 0 <= finish-start <= DESKTOP_GRACE:
                category = "short"
            elif office_return(start, finish):
                category = "routine"
            else:
                return None, True
        for raw, t, f in self.db.execute("""SELECT info,start,finish FROM incidents
                WHERE start BETWEEN ? AND ? AND (finish IS NULL OR finish>?) AND id!=?""",
                (start-WINDOW,start+WINDOW,start,cid)):
            upstream = json.loads(raw)
            if not (upstream["source"] == "port" or upstream["infra"]):
                continue
            if related(upstream, info) or (upstream["source"] == "port" and upstream["infra"]
                    and f and finish and abs(t-start)<=5 and abs(f-finish)<=5):
                return None, True
        return category, True

    def layout(self, project, parents):
        if not self.cache or self.cache[0] is not project:
            self.cache = (project, Layout(project, parents(project)))
        return self.cache[1]

    def sync(self, project, parents, legacy=False):
        db = self.db
        self._summary = None
        self.use_project(project)
        last = db.execute("SELECT last FROM inc_cursor WHERE id=1").fetchone()[0]
        for eid, ts, kind, raw in db.execute("SELECT id,ts,kind,data FROM events WHERE id>? ORDER BY id", (last,)):
            last = eid
            if kind not in KINDS:
                continue
            try:
                ev = json.loads(raw)
            except (ValueError, TypeError):
                continue
            if not isinstance(ev, dict) or not isinstance(ev.get("dev"), str) or not ev["dev"] or not ts:
                continue
            src = "port" if kind.startswith("port_") else "snmp" if kind.startswith("snmp_") else ev.get("source","ping")
            if src not in ("ping", "snmp", "port"):
                continue
            key = encode([src, ev["dev"], ev.get("port") if src == "port" else None])
            # Keep pending desktop transitions separate until recovery or confirmation.
            if src == "ping" and ev.get("detail") != "設備清單":
                did = ev["dev"]
                if kind == "offline" and ev.get("officeSince") and not ev.get("root"):
                    info = self.layout(project, parents).describe(ev, src)
                    db.execute("INSERT OR REPLACE INTO inc_office VALUES(?,?,?,?)",
                               (did, eid, ev["officeSince"], encode(info)))
                else:
                    wait = db.execute("SELECT eid,since,info FROM inc_office WHERE dev=?", (did,)).fetchone()
                    if wait:
                        db.execute("DELETE FROM inc_office WHERE dev=?", (did,))
                        # Retain completed episodes for the history view, including brief ones.
                        if (kind == "online" and (0 <= ts-wait[1] <= DESKTOP_GRACE or office_return(wait[1], ts) or
                                (midnight(ts) == midnight(wait[1]) and time.localtime(wait[1]).tm_hour < 18))
                                and office_desktop(self.layout(project, parents).devices.get(did, {}))
                                and not db.execute("SELECT 1 FROM inc_signals WHERE key=? AND finish IS NULL", (key,)).fetchone()):
                            self.start(wait[0], key, wait[1], json.loads(wait[2]), legacy, project)
            if kind in ("port_up", "up", "online", "snmp_up"):
                self.restore(key, ts)
                continue
            # Ordinary shutdowns, schedules and maintenance never open cases.
            if kind == "offline" and not ev.get("root"):
                continue
            if src == "port" and not isinstance(ev.get("port"), str):
                continue
            active = db.execute("SELECT id,info FROM inc_signals WHERE key=? AND finish IS NULL", (key,)).fetchone()
            if active:
                # A suppressed endpoint that stays down after its parent returns becomes its own alert.
                if kind != "offline" and json.loads(active[1]).get("dependent"):
                    db.execute("UPDATE inc_signals SET finish=?,approx=2 WHERE id=?", (ts,active[0]))
                else:
                    continue
            info = self.layout(project, parents).describe(ev, src)
            if src == "ping" and ev.get("desktopConfirmed"):
                info["desktopConfirmed"] = True
            if src == "ping" and not legacy:
                info["officeEligible"] = office_desktop(self.layout(project, parents).devices.get(ev["dev"], {}))
            if kind == "offline":
                info["dependent"] = True
            self.start(eid, key, ts, info, legacy, project)
        db.execute("UPDATE inc_cursor SET last=? WHERE id=1", (last,))

    def start(self, eid, key, ts, info, legacy, project):
        db = self.db
        # Only group overlapping observations tied to the same mapped path.
        # Never move annotated or closed incidents into another ticket.
        higher, lower = [], []
        for cid, raw, rev in db.execute("""SELECT id,info,rev FROM incidents
                WHERE start BETWEEN ? AND ? AND finish IS NULL AND closed IS NULL""", (ts-WINDOW, ts+WINDOW)):
            other = json.loads(raw)
            if rank(other) >= rank(info) and related(other, info) and not other.get("dependent"):
                higher.append((rank(other), cid))
            elif not rev and rank(other) < rank(info) and related(info, other):
                if not any(t.get("incidentId")==cid for t in project.get("repairs") or []):
                    lower.append(cid)
        candidates = [cid for r,cid in higher if r == max(higher)[0]]
        if len(candidates) == 1:
            cid = candidates[0]
            db.execute("UPDATE incidents SET start=min(start,?) WHERE id=?", (ts, cid))
        else:
            cid = eid
            db.execute("INSERT INTO incidents VALUES(?,?,?,NULL,0,?,?,?,0,NULL)",
                       (cid, eid, ts, int(legacy), encode(info), "{}"))
        db.execute("INSERT INTO inc_signals(id,incident,key,start,info) VALUES(?,?,?,?,?)",
                   (eid, cid, key, ts, encode(info)))
        for old in lower:
            db.execute("UPDATE incidents SET start=min(start,(SELECT start FROM incidents WHERE id=?)) WHERE id=?", (old,cid))
            db.execute("UPDATE inc_signals SET incident=? WHERE incident=?", (cid,old))
            db.execute("DELETE FROM incidents WHERE id=?", (old,))

    def restore(self, key, ts, approx=False):
        row = self.db.execute("SELECT id,incident,start FROM inc_signals WHERE key=? AND finish IS NULL", (key,)).fetchone()
        if not row or ts < row[2]:
            return
        self._summary = None
        sid,cid,_ = row
        self.db.execute("UPDATE inc_signals SET finish=?,approx=? WHERE id=?", (ts,int(approx),sid))
        # The primary alarm defines restoration. Later child events stay on its timeline.
        self.db.execute("UPDATE incidents SET finish=?,uncertain=? WHERE id=? AND anchor=?", (ts,int(approx),cid,sid))

    def reconcile(self, source, samples, ts):
        # After a restart a first good sample only proves service has returned by now.
        for key, in list(self.db.execute("SELECT key FROM inc_signals WHERE finish IS NULL")):
            src,dev,port = json.loads(key)
            if src != source:
                continue
            sample = samples.get(port or dev) or {}
            if (src == "ping" and sample.get("st") in ("up","slow")) or (src != "ping" and sample.get("up") is True):
                self.restore(key, ts, True)

    def purge(self, cutoff):
        self._summary = None
        self.db.execute("DELETE FROM inc_health WHERE bucket<?",(cutoff,))
        self.db.execute("DELETE FROM inc_office WHERE since<?", (cutoff,))
        self.db.execute("DELETE FROM inc_signals WHERE incident IN (SELECT id FROM incidents WHERE finish<?)", (cutoff,))
        self.db.execute("DELETE FROM incidents WHERE finish<?", (cutoff,))

    def edit(self, body):
        cid = body.get("id")
        if type(cid) is not int or type(body.get("rev")) is not int:
            raise ValueError("事故編號或版本無效")
        row = self.db.execute("SELECT rev,finish,notes,closed,start,info,uncertain FROM incidents WHERE id=?", (cid,)).fetchone()
        if not row or row[0] != body["rev"] or row[3] is not None:
            raise ValueError("紀錄已更新或結案，請重新開啟")
        notes = json.loads(row[2])
        category, editable = self.classify(self.office_context(), cid, row[4], row[1], json.loads(row[5]), notes, row[3], row[6])
        if "routine" in body:
            if not editable or type(body["routine"]) is not bool:
                raise ValueError("這筆事故無法調整關機分類")
            notes.update(routine=body["routine"], classifiedAt=int(time.time()))
            self.db.execute("UPDATE incidents SET rev=rev+1,notes=? WHERE id=?", (encode(notes),cid))
            self._summary = None
            return
        if category:
            raise ValueError("請先改列為異常事故")
        for key,limit in (("who",40),("cause",200),("action",500)):
            v = body.get(key,"")
            if not isinstance(v,str) or len(v)>limit:
                raise ValueError("處理欄位格式錯誤或過長")
            notes[key] = v.strip()
        now = int(time.time())
        close = body.get("close") is True
        if close and (not row[1] or not all(notes[k] for k in ("who","cause","action"))):
            raise ValueError("請先確認恢復並填寫處理人、原因與處理方式")
        self._summary = None
        notes["updated"] = now
        self.db.execute("UPDATE incidents SET rev=rev+1,notes=?,closed=? WHERE id=?",
                        (encode(notes),now if close else None,cid))

    def summary(self, now):
        # Only send counts and identifiers to the live canvas.
        today = midnight(now)
        if self._summary and self._summary[0] == today:
            return self._summary[1]
        count = self.db.execute("SELECT count(*) FROM incidents WHERE start>=? AND info NOT LIKE ?", (today, '%"dependent":true%')).fetchone()[0]
        pending, wires, devices, reviews = 0, {}, {}, {}
        ctx = self.office_context()
        for cid,finish,raw,start,notes,approx in self.db.execute(
                "SELECT id,finish,info,start,notes,uncertain FROM incidents WHERE closed IS NULL ORDER BY start,id"):
            info = json.loads(raw)
            if info.get("dependent"):
                continue
            if self.classify(ctx, cid, start, finish, info, json.loads(notes), None, approx)[0]:
                count -= int(start >= today)
                continue
            if finish:
                pending += 1
                if not info["lines"]:
                    entry = reviews.setdefault(info["dev"], {"count":0})
                    entry.update(count=entry["count"]+1, id=cid)
            tag = {"id":cid,"finish":finish}
            for line in info["lines"]:
                if line["id"]:
                    wires[line["id"]] = tag
            if not info["lines"]:
                devices[info["dev"]] = tag
        result = dict(today=count,pending=pending,wires=wires,devices=devices,reviews=reviews,quietFiltered=True)
        self._summary = (today, result)
        return result

    def link_coincident(self, items, detail):
        """Time hints only. Keep the original cases, signals and totals independent."""
        by_id = {x["id"]: x for x in items}

        def category(info):
            if info["source"] == "ping":
                return "ping"
            if info["source"] == "port" and info["infra"] and len(info["ports"]) == 2:
                return "trunk"

        def hint(item, other_id, info):
            links = item.setdefault("coincident", [])
            if len(links) < 5:
                links.append(dict(id=other_id, title=info["title"], lines=info["lines"]))
            item["coincidentCount"] = item.get("coincidentCount", 0) + 1

        # In the list, only query from trunks and add the reverse hint in memory.
        # A device detail opened directly also needs to find its matching trunks.
        for item in items:
            kind = category(item["info"])
            if not kind or (kind == "ping" and not detail) or not item["duration"]:
                continue
            start, finish = item["start"], item["finish"]
            for ident, raw in self.db.execute("""
                    SELECT id,info FROM incidents WHERE start BETWEEN ? AND ?
                    AND finish BETWEEN ? AND ? AND start < ? AND finish > ?
                    AND uncertain=0 AND finish>start ORDER BY start DESC,id DESC""",
                    (start-5, start+5, finish-5, finish+5, finish, start)):
                info = json.loads(raw)
                if info.get("dependent") or category(info) != ("ping" if kind=="trunk" else "trunk"):
                    continue
                hint(item, ident, info)
                if ident in by_id:
                    hint(by_id[ident], item["id"], item["info"])

    def report(self, now, days, cid=None, cable=None):
        since = midnight(now) if days == 1 else now-days*86400
        where, params = ("id=?", (cid,)) if cid else ("(start>=? OR finish IS NULL OR closed IS NULL)", (since,))
        items, outages, lengths = [], [], []
        ctx = self.office_context()
        targets, ports = Counter(), Counter()
        rows = self.db.execute("SELECT id,start,finish,uncertain,legacy,info,notes,rev,closed FROM incidents WHERE "+where+" ORDER BY start DESC,id DESC",params)
        for ident, start, finish, approx, legacy, raw, notes, rev, closed in rows:
            info = json.loads(raw)
            if info.get("dependent") or (cable and not any(x["id"]==cable for x in info["lines"])):
                continue
            length = finish-start if finish and not approx else None
            inside = bool(cid or start>=since)
            notes = json.loads(notes)
            category, editable = self.classify(ctx, ident, start, finish, info, notes, closed, approx)
            if category and not inside:
                continue
            if inside and not category and info["source"] != "snmp":
                targets[info["title"]] += 1
                if info["ports"]:
                    ports[info["name"]] += 1
                if length is not None:
                    outages.append((start,finish))
                    lengths.append(length)
            signals = []
            for t,f,meta,est in self.db.execute("SELECT start,finish,info,approx FROM inc_signals WHERE incident=? ORDER BY start,id", (ident,)):
                m = json.loads(meta)
                signals.append(dict(start=t,finish=f,approx=est,dev=m["dev"],label=m["title"],source=m["source"]))
            items.append(dict(id=ident,start=start,finish=finish,approx=approx,legacy=legacy,
                              info=info,notes=notes,closed=closed,rev=rev,duration=length,
                              routine=category=="routine",short=category=="short",quiet=category=="quiet",
                              canClassify=editable,signals=signals,inPeriod=inside))
        self.link_coincident(items, cid)
        total = end = 0
        for a,b in sorted(outages):
            total += max(0,b-max(a,end))
            end = max(end,b)
        good, n = self.db.execute("SELECT sum(good),sum(n) FROM inc_health WHERE bucket>=?", (since,)).fetchone()
        return dict(now=now, since=since, items=items, stats=dict(
            availability=round(100*good/n,3) if n else None, samples=n or 0,
            count=sum(x["inPeriod"] and not x["routine"] and not x["short"] and not x["quiet"] for x in items),
            short=sum(x["short"] for x in items),
            routine=sum(x["routine"] for x in items),
            quiet=sum(x["quiet"] for x in items), completed=len(lengths), seconds=total,
            mttr=round(sum(lengths)/len(lengths)) if lengths else None,
            repeated=targets.most_common(5), equipment=ports.most_common(5)))

    def sample(self, project, parents, ports, ts):
        if not ports:
            return
        layout = self.layout(project, parents)
        if not hasattr(layout, "backbone"):
            layout.backbone = set()
            for pid, (d, _) in layout.ports.items():
                if d.get("type") not in INFRA or pid not in layout.lines:
                    continue
                path = layout.describe({"dev":d["id"], "port":pid}, "port")
                if len(path["ports"])==2 and path["infra"]:
                    layout.backbone.add(pid)
        known = [ports[p]["up"] for p in layout.backbone if isinstance(ports.get(p,{}).get("up"),bool)]
        if known:
            self.db.execute("""INSERT INTO inc_health VALUES (?,?,?) ON CONFLICT(bucket) DO UPDATE SET
                good=good+excluded.good,n=n+excluded.n""",(ts//300*300,sum(known),len(known)))
