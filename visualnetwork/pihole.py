"""Pi-hole client. Supports the v6 REST API (/api/...) and falls back to the v5 api.php."""
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class PiHole:
    def __init__(self, url, password):
        self.base = url.rstrip("/")
        if not self.base.startswith("http"):
            self.base = "http://" + self.base
        self.base = self.base.removesuffix("/admin")
        self.password = password or ""
        self.sid = None
        self.version = None

    def _get(self, path, headers=None, data=None, method=None, timeout=6):
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace") or "{}")

    def _v6_auth(self):
        body = json.dumps({"password": self.password}).encode()
        res = self._get("/api/auth", {"Content-Type": "application/json"}, body, "POST")
        sess = res.get("session", {})
        if not sess.get("valid"):
            raise PermissionError(sess.get("message") or "Pi-hole rejected the password")
        self.sid = sess.get("sid")  # None when Pi-hole has no password set

    def _v6(self, path):
        if self.sid is None:
            self._v6_auth()
        try:
            return self._get(path, {"X-FTL-SID": self.sid} if self.sid else {})
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self._v6_auth()
                return self._get(path, {"X-FTL-SID": self.sid} if self.sid else {})
            raise

    def detect(self):
        if self.version:
            return self.version
        try:
            self._get("/api/info/login")
            self.version = 6
        except urllib.error.HTTPError as e:
            self.version = 6 if e.code in (401, 403) else 5
        except Exception:
            self.version = 5
        return self.version

    def snapshot(self):
        v = self.detect()
        return self._snap_v6() if v == 6 else self._snap_v5()

    def _snap_v6(self):
        s = self._v6("/api/stats/summary")
        clients = self._v6("/api/stats/top_clients?count=100").get("clients", [])
        top = self._v6("/api/stats/top_domains?count=25").get("domains", [])
        blocked = self._v6("/api/stats/top_domains?blocked=true&count=25").get("domains", [])
        queries = self._v6("/api/queries?length=400").get("queries", [])
        try:
            devices = self._v6("/api/network/devices?max_devices=200").get("devices", [])
        except Exception:
            devices = []
        q = s.get("queries", {})
        return {
            "ok": True, "version": 6, "fetched": time.time(),
            "summary": {"total": q.get("total", 0), "blocked": q.get("blocked", 0),
                        "percent_blocked": round(q.get("percent_blocked", 0), 1),
                        "clients": s.get("clients", {}).get("active", 0),
                        "gravity": s.get("gravity", {}).get("domains_being_blocked", 0)},
            "clients": [{"ip": c.get("ip"), "name": c.get("name") or "", "count": c.get("count", 0)} for c in clients],
            "top_domains": [{"domain": d.get("domain"), "count": d.get("count", 0)} for d in top],
            "top_blocked": [{"domain": d.get("domain"), "count": d.get("count", 0)} for d in blocked],
            "queries": [{"time": x.get("time"), "type": x.get("type"), "domain": x.get("domain"),
                         "client": (x.get("client") or {}).get("ip"), "client_name": (x.get("client") or {}).get("name"),
                         "status": x.get("status"), "blocked": _v6_blocked(x.get("status"))} for x in queries],
            "devices": [{"mac": d.get("hwaddr"), "vendor": d.get("macVendor"),
                         "ips": [{"ip": i.get("ip"), "name": i.get("name")} for i in d.get("ips", [])],
                         "queries": d.get("numQueries", 0), "last_query": d.get("lastQuery")} for d in devices],
        }

    def _snap_v5(self):
        auth = "&auth=" + urllib.parse.quote(self.password) if self.password else ""
        api = "/admin/api.php?"
        s = self._get(api + "summaryRaw" + auth)
        if not s or "dns_queries_today" not in s:
            raise PermissionError("Pi-hole v5 did not return stats; check the API token")
        clients = self._get(api + "topClients=100" + auth).get("top_sources", {})
        tops = self._get(api + "topItems=25" + auth)
        qs = self._get(api + "getAllQueries=400" + auth).get("data", [])

        def split(k):
            ip, _, name = k.partition("|")
            return (name, ip) if name and ip else ("", k)
        return {
            "ok": True, "version": 5, "fetched": time.time(),
            "summary": {"total": s.get("dns_queries_today", 0), "blocked": s.get("ads_blocked_today", 0),
                        "percent_blocked": round(float(s.get("ads_percentage_today", 0)), 1),
                        "clients": s.get("unique_clients", 0), "gravity": s.get("domains_being_blocked", 0)},
            "clients": [{"ip": split(k)[1], "name": split(k)[0], "count": v} for k, v in clients.items()],
            "top_domains": [{"domain": k, "count": v} for k, v in tops.get("top_queries", {}).items()],
            "top_blocked": [{"domain": k, "count": v} for k, v in tops.get("top_ads", {}).items()],
            "queries": [{"time": int(r[0]), "type": r[1], "domain": r[2], "client": r[3], "client_name": "",
                         "status": r[4], "blocked": str(r[4]) in ("1", "4", "5", "6", "7", "8", "9", "10", "11")} for r in qs],
            "devices": [],
        }


def _v6_blocked(status):
    return bool(status) and status.upper() in ("GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL",
                                                "EXTERNAL_BLOCKED_NXRA", "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME",
                                                "SPECIAL_DOMAIN", "DBBUSY", "EXTERNAL_BLOCKED_EDE15")
