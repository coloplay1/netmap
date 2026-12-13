"""Read-only monitoring of known switch interfaces. Never transmit test traffic."""
import time
import netmap_snmp as ns

IFX = "1.3.6.1.2.1.31.1.1.1."
HC, BASIC, RESET = IFX+"9", IFX+"3", IFX+"19"
STP_CHANGES = "1.3.6.1.2.1.17.2.4.0"
STP_STATE = "1.3.6.1.2.1.17.2.15.1.3"
LIMIT = 512


def _number(value):
    return value if isinstance(value, int) and value >= 0 else None


def _read(cli, oids):
    values = {}
    for i in range(0, len(oids), 24):
        try:
            values.update(cli.get(oids[i:i+24]))
        except Exception:
            break  # Optional counters must not mark an otherwise healthy switch down.
    return values


def _table(cli, oid):
    try:
        return {k[len(oid)+1:]: v for k, v in cli.walk(oid, max_rows=LIMIT+1).items()
                if k.startswith(oid+".")}
    except Exception:
        return {}


def read(cli, indices, uptime):
    """Read the ingress counters independently from the normal traffic query."""
    v1 = getattr(cli, "ver", None) == 0
    cols = (BASIC,) if v1 else (HC, BASIC, RESET)
    values = _read(cli, [c+"."+i for i in indices for c in cols])
    counts = {}
    for i in indices:
        for c in (HC, BASIC):
            v = _number(values.get(c+"."+i))
            if v is not None:
                counts[i] = (v, c, _number(values.get(RESET+"."+i)))
                break
    sample = dict(t=time.time(), uptime=_number(uptime), counts=counts, states={}, mac={},
                  changes=None, limited=False)
    if v1:
        return sample  # Do not walk a large table one row per request.
    sample["changes"] = _number(_read(cli, [STP_CHANGES]).get(STP_CHANGES))
    bridge = {k: str(v) for k, v in _table(cli, ns.BASE_PORT_IF).items() if str(v) in indices}
    if not bridge:
        return sample
    sample["states"] = {bridge[k]: v for k, v in _table(cli, STP_STATE).items()
                        if k in bridge and v in (1, 2, 3, 4, 5, 6)}
    fdb = _table(cli, ns.QFDB_PORT)
    if not fdb:
        fdb = _table(cli, ns.FDB_PORT)
    sample["limited"] = len(fdb) > LIMIT
    for key, port in list(fdb.items())[:LIMIT]:
        parts = key.split(".")
        if len(parts) in (6, 7) and str(port) in bridge and parts[-6].isdigit() and not int(parts[-6]) % 2:
            sample["mac"][key] = bridge[str(port)]  # include FDB ID, never mix VLANs
    return sample


class Detector:
    def __init__(self):
        self.prev = {}
        self.moves = {}
        self.ports = {}

    def analyse(self, d, host, pidx, readings, sample, interval, threshold, emit):
        key = (d["id"], host)
        t = sample["t"]
        before = self.prev.get(key)
        self.prev[key] = sample
        dt = t-before["t"] if before else 0
        valid = bool(before and .5 <= dt <= max(90, 2.5*interval) and
                     (sample["uptime"] is None or before["uptime"] is None or
                      sample["uptime"] >= before["uptime"]))
        changes = None
        if valid and sample["changes"] is not None and before["changes"] is not None:
            changes = max(0, sample["changes"]-before["changes"])
        ports = {str(pidx[p["id"]]): p for p in d.get("ports", []) if p["id"] in pidx}
        moves = self.moves.setdefault(key, {})
        if not valid:
            moves.clear()
        # Require repeated motion of one address between the same pair in five minutes.
        # Different addresses moving together once (e.g. failover) are not enough.
        for ident in list(moves):
            if t-moves[ident][-1] > 300 or ident[0] not in sample["mac"]:
                del moves[ident]
        pairs = {}
        if valid:
            for mac, ix in sample["mac"].items():
                old = before["mac"].get(mac)
                if old and old != ix and old in ports and ix in ports:
                    a, b = sorted([old, ix])
                    if ports[a].get("lag") and ports[a]["lag"] == ports[b].get("lag"):
                        continue
                    ident = (mac, a, b)
                    moves[ident] = [x for x in moves.get(ident, []) if t-x <= 300]+[t]
            for (mac, a, b), times in moves.items():
                if a not in ports or b not in ports or (ports[a].get("lag") and ports[a]["lag"] == ports[b].get("lag")):
                    continue
                n = sum(t-x <= 300 for x in times)
                for i, peer in ((a, b), (b, a)):
                    if n > pairs.get(i, (0, None))[0]:
                        pairs[i] = (n, ports[peer]["id"])
        summary = dict(counters=len(sample["counts"]), measured=0, mapped=len(ports),
                       changes=changes, fdb=len(sample["mac"]), limited=sample["limited"],
                       states=len(sample["states"]), ts=int(t))
        for ix, p in ports.items():
            pid = p["id"]
            reading = readings.get(pid)
            if reading is None:
                continue
            st = self.ports.setdefault((key, ix, pid), dict(high=0, calm=0, active=False))
            new = sample["counts"].get(ix)
            old = before["counts"].get(ix) if valid else None
            pps = None
            if new and old and new[1:] == old[1:] and new[0] >= old[0] and reading.get("up") is not False:
                rate = (new[0]-old[0])/dt
                speed = reading.get("speed") or 0
                if not speed or rate*64*8 <= speed*1.1:
                    pps = round(rate, 1)
                    summary["measured"] += 1
            n, peer = pairs.get(ix, (0, None))
            blocked = sample["states"].get(ix) in (1, 2, 3, 4, 6)
            high = pps is not None and pps >= threshold
            st["high"] = (st["high"] if valid else 0)+1 if high else 0
            flap = n >= 3 and not blocked and reading.get("up") is not False
            storm = st["high"] >= 2 or (high and (pps >= threshold*10 or flap))
            risk = "storm" if storm else "flap" if flap else "watch" if high else ""
            if storm or flap:
                if not st["active"] or (storm and st["active"] != "storm"):
                    if not st["active"]:
                        st["since"] = int(t)
                    st["active"] = "storm" if storm else "flap"
                    desc = (f"入站廣播 {pps:g} pps" if storm else "疑似迴路")
                    if flap:
                        desc += f"，同一 MAC 在兩埠間移動 {n} 次／5 分鐘"
                    emit(dict(kind="storm" if storm else "mac_flap", dev=key[0], name=d.get("name", ""),
                              port=pid, port_name="埠 "+str(p.get("label") or ix), detail=desc, ts=int(t)))
                st["calm"] = 0
            elif st["active"]:
                # Loss of telemetry must never be reported as recovery.
                known = (pps is not None and pps < threshold*.7 if st["active"] == "storm"
                         else valid and bool(sample["mac"]) and bool(before["mac"]) and not sample["limited"])
                st["calm"] = st["calm"]+1 if known and not high and not flap else 0
                if st["calm"] >= 2:
                    emit(dict(kind="storm_clear", dev=key[0], name=d.get("name", ""), port=pid,
                              port_name="埠 "+str(p.get("label") or ix), ts=int(t)))
                    st["active"] = False
                elif not risk:
                    risk = "cooling" if st["calm"] else "unknown" if not known else "watch"
            reading["storm"] = dict(pps=pps, stp=sample["states"].get(ix), moves=n, peer=peer,
                                    risk=risk, since=st.get("since") if st["active"] else None)
        return summary

    def prune(self, keys):
        for table in (self.prev, self.moves, self.ports):
            for key in list(table):
                if (key[0] if table is self.ports else key) not in keys:
                    del table[key]

