"""Rolling record of what changed: connections and listening ports opening and closing, devices joining
and leaving, and network throughput. Sampled in the background every few seconds so views can show a
timeline even when nobody had the page open."""
import collections
import random
import threading
import time

import psutil

SAMPLE_SECONDS = 3
SERIES_LEN = 1200          # one hour at 3 s
EVENTS_LEN = 5000


class History:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = collections.deque(maxlen=EVENTS_LEN)
        self.series = collections.deque(maxlen=SERIES_LEN)
        self._conns = None
        self._listen = None
        self._io = None
        self._seq = 0

    def add(self, type_, text, **fields):
        with self.lock:
            self._seq += 1
            self.events.append({"id": self._seq, "t": time.time(), "type": type_, "text": text, **fields})

    def since(self, t):
        with self.lock:
            return ([e for e in self.events if e["t"] > t], [s for s in self.series if s["t"] > t])

    def sample(self, socks, io=None):
        """Diff this sample against the previous one. The first call only sets the baseline."""
        now = time.time()
        conns = {}
        for c in socks["connections"]:
            if c["scope"] == "loopback" or c["status"] != "ESTABLISHED":
                continue
            conns[(c["process"], c["lport"], c["rip"], c["rport"])] = c
        listen = {(l["proto"], l["port"], l["process"]): l for l in socks["listening"]}
        if self._conns is not None:
            for k in conns.keys() - self._conns.keys():
                c = conns[k]
                self.add("conn_open", f'{c["process"]} connected to {c.get("rhost") or c["rip"]}:{c["rport"]}',
                         process=c["process"], ip=c["rip"], port=c["rport"], lport=c["lport"], host=c.get("rhost") or "", scope=c["scope"])
            for k in self._conns.keys() - conns.keys():
                c = self._conns[k]
                self.add("conn_close", f'{c["process"]} closed {c.get("rhost") or c["rip"]}:{c["rport"]}',
                         process=c["process"], ip=c["rip"], port=c["rport"], lport=c["lport"], host=c.get("rhost") or "", scope=c["scope"])
            for k in listen.keys() - self._listen.keys():
                l = listen[k]
                self.add("listen_open", f'{l["process"]} started listening on {l["proto"].upper()} {l["ip"]}:{l["port"]}',
                         process=l["process"], port=l["port"], proto=l["proto"], exposed=l["exposed"])
            for k in self._listen.keys() - listen.keys():
                l = self._listen[k]
                self.add("listen_close", f'{l["process"]} stopped listening on {l["proto"].upper()} port {l["port"]}',
                         process=l["process"], port=l["port"], proto=l["proto"], exposed=l["exposed"])
        self._conns, self._listen = conns, listen

        if io is None:
            try:
                c = psutil.net_io_counters()
                io = (c.bytes_sent, c.bytes_recv)
            except Exception:
                io = (0, 0)
        sent = recv = 0
        if self._io:
            dt = max(0.5, now - self._io[0])
            sent, recv = max(0, (io[0] - self._io[1]) / dt), max(0, (io[1] - self._io[2]) / dt)
        self._io = (now, io[0], io[1])
        with self.lock:
            self.series.append({"t": now, "sent_bps": round(sent), "recv_bps": round(recv),
                                "conns": len(conns), "listening": len(listen),
                                "remotes": len({c["rip"] for c in conns.values() if c["scope"] == "public"})})


class DemoTraffic:
    """Makes the demo network feel alive: connections come and go, DNS queries arrive."""
    def __init__(self, demo_data):
        self.d = demo_data
        self.r = random.Random(11)
        self.base = list(demo_data["sockets"]["connections"])
        self.bytes = [8_200_000_000, 41_700_000_000]

    def step(self):
        conns = self.d["sockets"]["connections"]
        for _ in range(self.r.randint(0, 3)):
            c = dict(self.r.choice(self.base))
            c["lport"] = self.r.randint(50000, 65000)
            c["status"] = "ESTABLISHED"
            conns.append(c)
        # Removal grows with the count so the demo hovers around 25 connections.
        for _ in range(self.r.randint(0, 3) + (2 if len(conns) > 30 else 0)):
            if len(conns) > 14:
                conns.pop(self.r.randrange(len(conns)))
        self.bytes[0] += self.r.randint(20_000, 400_000)
        self.bytes[1] += self.r.randint(80_000, 3_000_000) * (5 if self.r.random() < .08 else 1)
        p = self.d["pihole"]
        if p and p["queries"] and self.r.random() < .8:
            q = dict(self.r.choice(p["queries"][50:]))
            q["time"] = time.time()
            p["queries"].insert(0, q)
            del p["queries"][400:]
            p["summary"]["total"] += 1
            p["summary"]["blocked"] += 1 if q["blocked"] else 0
        return tuple(self.bytes)
