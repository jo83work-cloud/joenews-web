#!/usr/bin/env python3
"""
Vulnerability watch for the products in security.json config.

Sources (all free, read-only):
  * Red Hat Security Data API  - primary for anything RHEL ships: severity, RHSA, fix state per RHEL major
  * NVD CVE API 2.0            - upstream CVEs (CVSS, fixed versions) incl. ones Red Hat hasn't triaged yet
  * CISA KEV                   - known exploited in the wild
  * FIRST EPSS                 - probability of exploitation in the next 30 days

Output: security.json  (consumed by security.html on the laptop and by the phone app)
"""
import concurrent.futures as cf
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

UA = "JoeNews-SecurityWatch/1.0 (personal, read-only)"
RH_LIST = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"

SEV_RANK = {"critical": 4, "important": 3, "high": 3, "moderate": 2, "medium": 2, "low": 1, "none": 0, "": 0}


def get_json(url: str, headers: dict | None = None, tries: int = 3):
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **(headers or {})})
            with urllib.request.urlopen(req, timeout=40) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < tries - 1:
                time.sleep(8 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if attempt < tries - 1:
                time.sleep(5)
                continue
            raise


# ---------------------------------------------------------------- Red Hat

def rh_list(package: str, after: str) -> list[dict]:
    url = f"{RH_LIST}?package={urllib.parse.quote(package)}&after={after}&per_page=500"
    return get_json(url) or []


RHEL_RE = re.compile(r"^Red Hat Enterprise Linux (\d+)\b")
STATE_ORDER = ["Fixed", "Affected", "Fix deferred", "Under investigation", "Will not fix", "Out of support scope", "Not affected"]


def rh_detail(cve: str) -> dict:
    return get_json(f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve}.json")


def rhel_status(detail: dict) -> dict:
    """{'8': {'state': 'Fixed', 'advisory': 'RHSA-...'}, '9': {'state': 'Affected'}, ...}"""
    out: dict[str, dict] = {}
    for r in detail.get("affected_release") or []:
        m = RHEL_RE.match(r.get("product_name", ""))
        if m:
            out.setdefault(m.group(1), {"state": "Fixed", "advisory": r.get("advisory", "")})
    for p in detail.get("package_state") or []:
        m = RHEL_RE.match(p.get("product_name", ""))
        if not m or m.group(1) in out and out[m.group(1)]["state"] == "Fixed":
            continue
        st = p.get("fix_state", "")
        cur = out.get(m.group(1))
        if cur is None or (st in STATE_ORDER and STATE_ORDER.index(st) < STATE_ORDER.index(cur["state"])):
            out[m.group(1)] = {"state": st}
    return dict(sorted(out.items(), key=lambda kv: int(kv[0])))


def clean_rh_title(desc: str, pkg: str = "") -> str:
    # "nginx: nginx: Data injection in ..." -> "Data injection in ...";  keep subsystems like "netfilter: ..."
    names = {pkg.lower(), pkg.lower().split("-")[0], "kernel", "linux"}
    parts = (desc or "").split(": ")
    while len(parts) > 1 and parts[0].strip().lower() in names:
        parts = parts[1:]
    t = ": ".join(parts).strip()
    return t[:1].upper() + t[1:]

# ---------------------------------------------------------------- NVD

def nvd_recent(cpe: str, start: datetime, end: datetime, api_key: str | None) -> list[dict]:
    q = urllib.parse.urlencode({
        "virtualMatchString": cpe,
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 200,
    })
    data = get_json(f"{NVD}?{q}", headers={"apiKey": api_key} if api_key else None)
    return [v["cve"] for v in (data or {}).get("vulnerabilities", [])]


def nvd_metrics(cve: dict) -> tuple[float, str]:
    m = cve.get("metrics") or {}
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(k):
            d = m[k][0].get("cvssData", {})
            return float(d.get("baseScore") or 0), (d.get("baseSeverity") or m[k][0].get("baseSeverity") or "").lower()
    return 0.0, ""


def nvd_fixed(cve: dict, cpe_prefix: str) -> str:
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                if cm.get("vulnerable") and cm.get("criteria", "").startswith(cpe_prefix):
                    if cm.get("versionEndExcluding"):
                        start = cm.get("versionStartIncluding")
                        end = cm["versionEndExcluding"]
                        return f"fixed in {end} (affected from {start})" if start else f"fixed in {end}"
                    if cm.get("versionEndIncluding"):
                        return f"up to {cm['versionEndIncluding']} affected"
    return ""


def first_sentence(desc: str) -> str:
    d = (desc or "").strip()
    if d.startswith("In the Linux kernel, the following vulnerability has been resolved:"):
        rest = d.split("resolved:", 1)[1].strip()
        return rest.split("\n")[0].strip()[:160]
    s = re.split(r"(?<=[.!?])\s", d, maxsplit=1)[0]
    return s[:200]

# ---------------------------------------------------------------- KEV / EPSS

def kev_index() -> dict:
    data = get_json(KEV)
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def epss_scores(cves: list[str]) -> dict:
    out = {}
    for i in range(0, len(cves), 80):
        batch = cves[i:i + 80]
        data = get_json(f"{EPSS}?cve={','.join(batch)}")
        for d in data.get("data", []):
            out[d["cve"]] = (float(d.get("epss", 0)), float(d.get("percentile", 0)))
    return out

# ---------------------------------------------------------------- build

def build_security(cfg: dict, log=print) -> dict:
    now = datetime.now(timezone.utc)
    days = cfg.get("windowDays", 14)
    start = now - timedelta(days=days)
    after = start.strftime("%Y-%m-%d")
    api_key = os.environ.get("NVD_API_KEY") or None
    products = cfg["products"]
    items: dict[str, dict] = {}
    errors = []

    def add(cve_id, prod, **kw):
        it = items.setdefault(cve_id, {"id": cve_id, "product": prod["id"], "title": "", "cvss": 0.0, "sev": "",
                                       "rhSev": "", "published": "", "rhel": {}, "fixed": "", "advisories": []})
        for k, v in kw.items():
            if v and not it.get(k):
                it[k] = v
            elif k in ("cvss",) and v and v > it[k]:
                it[k] = v

    # 1) Red Hat lists per package
    for prod in products:
        for pkg in prod.get("rh", []):
            try:
                for e in rh_list(pkg, after):
                    add(e["CVE"], prod,
                        title=clean_rh_title(e.get("bugzilla_description", ""), pkg),
                        rhSev=(e.get("severity") or "").lower(),
                        cvss=float(e.get("cvss3_score") or 0),
                        published=(e.get("public_date") or "")[:10],
                        advisories=e.get("advisories") or [])
            except Exception as ex:
                errors.append(f"Red Hat {pkg}: {str(ex)[:80]}")
    log(f"  red hat: {len(items)} CVEs")

    # 2) NVD upstream (rate limit: 5 req / 30 s without key, 50 with)
    gap = 0.8 if api_key else 6.5
    for prod in products:
        for cpe in prod.get("cpe", []):
            try:
                for c in nvd_recent(cpe, start, now, api_key):
                    score, sev = nvd_metrics(c)
                    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                    if c.get("vulnStatus") == "Rejected":
                        continue
                    add(c["id"], prod, title=first_sentence(desc), cvss=score, sev=sev,
                        published=(c.get("published") or "")[:10], fixed=nvd_fixed(c, cpe))
            except Exception as ex:
                errors.append(f"NVD {prod['id']}: {str(ex)[:80]}")
            time.sleep(gap)
    log(f"  + nvd: {len(items)} CVEs")

    # 3) KEV: tracked products, added recently, even if the CVE itself is older
    try:
        kev = kev_index()
    except Exception as ex:
        kev = {}
        errors.append(f"CISA KEV: {str(ex)[:80]}")
    kev_cut = (now - timedelta(days=cfg.get("kevDays", 60))).strftime("%Y-%m-%d")
    for cve_id, k in kev.items():
        hay = f"{k.get('vendorProject', '')} {k.get('product', '')}".lower()
        for prod in products:
            if any(re.search(rx, hay) for rx in prod.get("kevMatch", [])) and k.get("dateAdded", "") >= kev_cut:
                add(cve_id, prod, title=k.get("vulnerabilityName", ""), published=k.get("dateAdded", ""))

    # 4) EPSS
    try:
        epss = epss_scores(sorted(items))
    except Exception as ex:
        epss = {}
        errors.append(f"EPSS: {str(ex)[:80]}")

    # 5) score, filter noise (esp. the kernel's high volume), enrich top ones with RHEL status
    for it in items.values():
        k = kev.get(it["id"])
        it["kev"] = bool(k)
        it["ransomware"] = bool(k and k.get("knownRansomwareCampaignUse", "").lower() == "known")
        it["epss"], it["epssPct"] = epss.get(it["id"], (0.0, 0.0))
        if not it["sev"]:
            it["sev"] = ("critical" if it["cvss"] >= 9 else "high" if it["cvss"] >= 7 else
                         "medium" if it["cvss"] >= 4 else "low" if it["cvss"] > 0 else "")
        rs = SEV_RANK.get(it["rhSev"], 0)
        it["score"] = round(
            (100 if it["kev"] else 0) + (20 if it["ransomware"] else 0) + it["epss"] * 60 + it["cvss"] * 4
            + {4: 20, 3: 10, 2: 3}.get(rs, 0) + (5 if it["published"] >= (now - timedelta(days=3)).strftime("%Y-%m-%d") else 0), 2)

    prod_by_id = {p["id"]: p for p in products}

    def keep(it):
        p = prod_by_id[it["product"]]
        if p.get("strict"):  # kernel: only what really matters
            return it["kev"] or it["epss"] >= 0.05 or it["cvss"] >= 7 or SEV_RANK.get(it["rhSev"], 0) >= 3
        return True

    ranked = sorted((i for i in items.values() if keep(i)), key=lambda i: -i["score"])
    ranked = ranked[: cfg.get("maxItems", 150)]

    top = [i for i in ranked if i["id"].startswith("CVE-")][: cfg.get("rhDetailTop", 80)]
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(rh_detail, i["id"]): i for i in top}
        for fut in cf.as_completed(futs):
            it = futs[fut]
            try:
                d = fut.result()
                it["rhel"] = rhel_status(d)
                it["rhSev"] = it["rhSev"] or (d.get("threat_severity") or "").lower()
                if not it["title"] and d.get("details"):
                    it["title"] = first_sentence(d["details"][0] if isinstance(d["details"], list) else d["details"])
            except urllib.error.HTTPError as e:
                if e.code != 404:  # 404 = Red Hat has no record (not RHEL-relevant yet)
                    errors.append(f"Red Hat detail {it['id']}: HTTP {e.code}")
            except Exception as e:
                errors.append(f"Red Hat detail {it['id']}: {str(e)[:60]}")

    for it in ranked:
        it["title"] = it["title"] or "(no description yet)"
        it["sevMax"] = max(SEV_RANK.get(it["sev"], 0), SEV_RANK.get(it["rhSev"], 0))

    tiles = []
    for p in products:
        mine = [i for i in ranked if i["product"] == p["id"]]
        tiles.append({
            "id": p["id"], "name": p["name"], "count": len(mine),
            "worst": max((i["sevMax"] for i in mine), default=0),
            "kev": sum(1 for i in mine if i["kev"]),
            "patchable": sum(1 for i in mine if any(s.get("state") == "Fixed" for s in i["rhel"].values())),
        })

    return {
        "generated": time.time(), "windowDays": days, "products": tiles, "items": ranked,
        "errors": errors, "sources": ["Red Hat Security Data API", "NVD", "CISA KEV", "FIRST EPSS"],
    }


if __name__ == "__main__":
    import sys
    cfg = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "config.json"))["security"]
    out = build_security(cfg)
    print(json.dumps({k: out[k] for k in ("products", "errors")}, indent=1))
