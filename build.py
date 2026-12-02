#!/usr/bin/env python3
"""
Builds the JoeNews web brief (read-only, no server):
fetch feeds -> drop promotions -> group the same story across outlets -> rank -> static HTML.

Runs on a GitHub Actions schedule and publishes to GitHub Pages.
Personal state (👍/👎, read, streak) lives in the browser's localStorage, never here.

Usage: python build.py [--config config.json] [--out _site]
"""
import argparse
import concurrent.futures as cf
import html
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

UA = "Mozilla/5.0 (X11; Linux x86_64) JoeNews/1.0 (+personal news reader)"
HERE = Path(__file__).parent

# ---------------------------------------------------------------- feeds

def gnews_url(f: dict) -> str:
    region, lang = f.get("region", "US"), f.get("lang", "en")
    tail = f"hl={lang}-{region}&gl={region}&ceid={region}:{lang}"
    kind = f["gnews"]
    if kind == "search":
        return "https://news.google.com/rss/search?q=" + urllib.parse.quote_plus(f["q"] + " when:1d") + "&" + tail
    if kind == "site":
        return "https://news.google.com/rss/search?q=" + urllib.parse.quote_plus(f"site:{f['q']} when:1d") + "&" + tail
    if kind == "topic":
        return f"https://news.google.com/rss/headlines/section/topic/{f['q']}?{tail}"
    if kind == "top":
        return f"https://news.google.com/rss?{tail}"
    raise ValueError(f"unknown gnews kind {kind}")


def feed_url(f: dict) -> str:
    return f["url"] if "url" in f else gnews_url(f)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
    })
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read()


def _text(el) -> str:
    return "".join(el.itertext()).strip() if el is not None else ""


def clean(s: str) -> str:
    s = html.unescape(re.sub(r"<[^>]+>", " ", html.unescape(s or "")))
    return re.sub(r"\s+", " ", s).strip()


def parse_date(s: str) -> float:
    s = (s or "").strip()
    if not s:
        return 0.0
    try:
        return parsedate_to_datetime(s).timestamp()
    except Exception:
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def parse(data: bytes, fallback_source: str) -> list[dict]:
    root = ET.fromstring(data)
    out = []
    for el in root.iter():
        if el.tag.split("}")[-1] not in ("item", "entry"):
            continue
        title = link = summary = date = source = ""
        for c in el:
            tag = c.tag.split("}")[-1]
            if tag == "title":
                title = _text(c)
            elif tag == "link":
                href = c.get("href")
                if href:
                    if not link and c.get("rel") in (None, "alternate"):
                        link = href
                elif not link:
                    link = _text(c)
            elif tag in ("description", "summary") and not summary:
                summary = _text(c)
            elif tag in ("pubDate", "published", "date", "updated") and not date:
                date = _text(c)
            elif tag == "source":
                source = clean(_text(c))
        if not title or not link:
            continue
        t = clean(title)
        if source and t.endswith(" - " + source):
            t = t[: -len(" - " + source)]
        s = clean(summary)
        if source and s.startswith(t[:30]):
            s = ""  # Google News summaries repeat the title
        if s.startswith("Article URL:") or "Comments URL:" in s:
            s = ""  # Hacker News
        out.append({
            "t": t, "l": link.strip(), "s": source or fallback_source,
            "sum": s[:220], "p": parse_date(date),
        })
    return out

# ---------------------------------------------------------------- filtering & ranking

PROMO = [re.compile(p, re.I) for p in [
    r"\b(best|top|great|early|holiday|last-minute|today's|weekend|amazon|walmart|tech|laptop|phone|tv|headphones?|gaming|apple|samsung)\b[\w\s'-]{0,25}\bdeals?\b",
    r"\bdeals (on|for|are (here|live)|you can)\b", r"\bdeal alert", r"\bdiscount(ed|s)?\b",
    r"\d+\s?% off", r"[$€£]\s?\d+[\d,.]*\s+off\b", r"\bon sale\b",
    r"black friday", r"cyber monday", r"prime day", r"boxing day", r"singles' day",
    r"gift guide", r"gift ideas", r"\bgifts? for (him|her|kids|dad|mom|mum|everyone|gamers|tech)", r"stocking stuffer",
    r"\bcoupons?\b", r"promo code", r"\bbuying guide\b",
    r"\bbest .{0,50}\b(to buy|you can buy|for the money|under [$€£]\d+)",
    r"\bsave (up to )?[$€£]?\d", r"lowest price", r"price drop", r"all-time low",
    r"\bgiveaway\b", r"\bsponsored\b", r"\bbargains?\b", r"\bshop now\b", r"\b(aanbieding|soldes)\b",
]]
SPONSORED = re.compile(r"\b(sponsored|partner content|advertorial)\b", re.I)


def is_promo(it: dict) -> bool:
    return any(p.search(it["t"]) for p in PROMO) or bool(SPONSORED.search(it["sum"]))


STOP = set("""the and for with from that this after over into about says said will have has are was were its new
more than how why what who but not you your out amid news live het een van voor met naar niet ook die dat zijn
wordt""".split())


def tokens(t: str) -> set[str]:
    return {w for w in re.split(r"[^\w]+", t.lower()) if len(w) > 2 and w not in STOP}


def similar(a: set, b: set) -> bool:
    if not a or not b:
        return False
    inter = len(a & b)
    ratio = inter / min(len(a), len(b))
    return (inter >= 3 and ratio >= 0.5) or (inter >= 2 and ratio >= 0.67)


def key(source: str) -> str:
    return re.split(r" – | · | - ", source)[0].strip().lower()


def rank(items: list[dict], pool: int, now: float) -> list[dict]:
    """Groups the same story across outlets; returns up to `pool` stories with a base score.
    The browser adds the reader's learned taste on top and takes the final top N."""
    clusters: list[dict] = []
    seen = set()
    for it in sorted(items, key=lambda x: -x["p"]):
        if it["l"] in seen:
            continue
        seen.add(it["l"])
        tk = tokens(it["t"])
        home = next((c for c in clusters if any(similar(m, tk) for m in c["tok"])), None)
        if home:
            home["m"].append(it)
            home["tok"].append(tk)
        else:
            clusters.append({"m": [it], "tok": [tk]})

    def score(c):
        newest = max(m["p"] for m in c["m"])
        hours = (now - newest) / 3600 if newest else 12
        return len({key(m["s"]) for m in c["m"]}) * 10 - hours * 0.5

    ranked = sorted(clusters, key=score, reverse=True)
    limit, per_src, chosen = max(2, math.ceil(pool / 4)), {}, []
    for c in ranked:  # diversity: one outlet can't flood a section with single-source stories
        if len(chosen) >= pool:
            break
        src = key(c["m"][0]["s"])
        if len({key(m["s"]) for m in c["m"]}) == 1 and per_src.get(src, 0) >= limit:
            continue
        chosen.append(c)
        per_src[src] = per_src.get(src, 0) + 1
    for c in ranked:
        if len(chosen) >= pool:
            break
        if c not in chosen:
            chosen.append(c)

    out = []
    for c in chosen:
        rep = max(c["m"], key=lambda m: ("news.google.com" not in m["l"], bool(m["sum"]), m["p"]))
        outlets = {key(m["s"]): m["s"] for m in c["m"]}
        also = sorted(v for k, v in outlets.items() if k != key(rep["s"]))
        out.append({**rep, "cov": len(outlets), "also": also, "score": round(score(c), 2)})
    return out

# ---------------------------------------------------------------- build

def build(cfg: dict) -> dict:
    now = time.time()
    max_age = cfg.get("maxAgeHours", 48) * 3600
    jobs = [(si, f) for si, s in enumerate(cfg["sections"]) for f in s["feeds"]]
    results: dict[int, list] = {i: [] for i in range(len(cfg["sections"]))}
    errors = []

    def work(job):
        si, f = job
        return si, f, parse(fetch(feed_url(f)), f["name"])

    def record(job, fn):
        si, f = job
        try:
            results[si].extend(fn())
        except Exception as e:  # one broken feed never breaks the page
            errors.append({"feed": f["name"], "error": str(e)[:120]})

    # Publishers in parallel; Google News one at a time with backoff (it rate-limits cloud IPs).
    google = [j for j in jobs if "news.google.com" in feed_url(j[1])]
    direct = [j for j in jobs if j not in google]
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(work, j): j for j in direct}
        for fut in cf.as_completed(futs):
            record(futs[fut], lambda fut=fut: fut.result()[2])

    def polite(f):
        for attempt in range(4):
            try:
                return parse(fetch(feed_url(f)), f["name"])
            except urllib.error.HTTPError as e:
                if e.code != 429 or attempt == 3:
                    raise
                time.sleep(6 * (attempt + 1))
        return []

    for j in google:
        record(j, lambda f=j[1]: polite(f))
        time.sleep(1.2)

    sections, promos = [], 0
    pool = cfg.get("perSection", 5) * 3
    for si, s in enumerate(cfg["sections"]):
        fresh = [i for i in results[si] if not i["p"] or now - i["p"] < max_age]
        kept = [i for i in fresh if not is_promo(i)] if cfg.get("hidePromos", True) and s.get("promoFilter", True) else fresh
        promos += len(fresh) - len(kept)
        sections.append({
            "id": s["id"], "title": s["title"], "emoji": s.get("emoji", ""), "color": s.get("color", "#5B8FC7"),
            "outlets": len({key(i["s"]) for i in kept}),
            "items": rank(kept, pool, now),
        })
    return {
        "title": cfg.get("title", "News"), "generated": now, "perSection": cfg.get("perSection", 5),
        "promosHidden": promos, "errors": sorted(errors, key=lambda e: e["feed"]), "sections": sections,
    }


def render(data: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    tpl = (HERE / "template.html").read_text(encoding="utf-8")
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    page = tpl.replace("__TITLE__", html.escape(data["title"])).replace("__DATA__", payload)
    (out / "index.html").write_text(page, encoding="utf-8")
    (out / "robots.txt").write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")
    (out / "data.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def security_step(cfg: dict, out: Path) -> None:
    """Vulnerability data changes slowly and NVD is rate-limited: rebuild hourly, else reuse the live copy."""
    import os
    from security import build_security
    fresh = None
    force = os.environ.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch") or time.gmtime().tm_min < 30
    if not force and cfg.get("siteUrl"):
        try:
            prev = json.loads(fetch(cfg["siteUrl"].rstrip("/") + "/security.json"))
            if time.time() - prev.get("generated", 0) < 75 * 60:
                fresh = prev
                print("security: reusing data from", time.strftime("%H:%M UTC", time.gmtime(prev["generated"])))
        except Exception as e:
            print("security: no previous copy (", str(e)[:60], ")")
    if fresh is None:
        print("security: collecting…")
        fresh = build_security(cfg["security"])
        print(f"security: {len(fresh['items'])} CVEs kept, {len(fresh['errors'])} source errors")
        for e in fresh["errors"][:15]:
            print("  !", e)
    (out / "security.json").write_text(json.dumps(fresh, ensure_ascii=False), encoding="utf-8")
    tpl = (HERE / "security.html").read_text(encoding="utf-8")
    payload = json.dumps(fresh, ensure_ascii=False).replace("</", "<\\/")
    (out / "security.html").write_text(tpl.replace("__DATA__", payload), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=str(HERE / "config.json"))
    ap.add_argument("--out", default=str(HERE / "_site"))
    a = ap.parse_args()
    cfg = json.loads(Path(a.config).read_text(encoding="utf-8"))
    data = build(cfg)
    render(data, Path(a.out))
    if "security" in cfg:
        security_step(cfg, Path(a.out))
    n = sum(len(s["items"]) for s in data["sections"])
    print(f"built {n} stories in {len(data['sections'])} sections; {len(data['errors'])} feed errors; "
          f"{data['promosHidden']} promotions hidden")
    for e in data["errors"]:
        print(f"  ! {e['feed']}: {e['error']}")


if __name__ == "__main__":
    main()
