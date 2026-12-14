#!/usr/bin/env python3
"""Pull RSS/Atom feeds and CISA KEV into site/data.json. Stdlib only."""
import html, json, re, sys, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

FEEDS = {
    "thehackernews": "https://feeds.feedburner.com/TheHackersNews",
    "bleepingcomputer": "https://www.bleepingcomputer.com/feed/",
    "securityweek": "https://www.securityweek.com/feed/",
    "microsoft": "https://www.microsoft.com/en-us/security/blog/feed/",
    "wired": "https://www.wired.com/feed/category/security/latest/rss",
}
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TAGS = [  # first match wins
    ("incident", r"breach|attack|hack|ransomware|malware|backdoor|phishing|exploit|stolen|leak|zero-day|flaw|vulnerab"),
    ("research", r"research|discover|patch|fix|takedown|arrest|disrupt|defen[cs]e|framework|release"),
    ("future", r"\bAI\b|quantum|post-quantum|autonomous|passkey"),
]
STOP = set("the a an and or to of in on for with as its new how after over from by is are be that this using use uses".split())
OUT = Path(__file__).parent / "site" / "data.json"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "secfeed/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read(5_000_000)


def clean(s, limit=200):
    s = html.unescape(re.sub(r"<[^>]+>", " ", s or ""))
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0] + "..."


def when(s):
    try:
        d = parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except (AttributeError, ValueError):
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def parse(source, raw):
    atom = "{http://www.w3.org/2005/Atom}"
    root = ET.fromstring(raw)
    for n in root.findall(".//item") + root.findall(f".//{atom}entry"):
        link = n.findtext("link")
        if not link:
            el = n.find(f"{atom}link")
            link = el.get("href") if el is not None else ""
        title = clean(n.findtext("title") or n.findtext(f"{atom}title"), 160)
        date = when(n.findtext("pubDate") or n.findtext(f"{atom}published") or n.findtext(f"{atom}updated"))
        if not (title and date and (link or "").startswith(("https://", "http://"))):
            continue
        summary = clean(n.findtext("description") or n.findtext(f"{atom}summary"))
        tag = next((t for t, rx in TAGS if re.search(rx, f"{title} {summary}", re.I)), "news")
        yield {"source": source, "title": title, "link": link.strip(), "summary": summary,
               "date": date.astimezone(timezone.utc).isoformat(), "tag": tag}


def words(title):
    return {w for w in re.findall(r"[a-z0-9\-]{3,}", title.lower()) if w not in STOP}


def trending(items, n=3):
    """Rank recent stories by how many other outlets have a similar title."""
    recent = items[:60]
    scored = []
    for i, a in enumerate(recent):
        wa = words(a["title"])
        others = {b["source"] for b in recent if b["source"] != a["source"] and len(wa & words(b["title"])) >= 2}
        scored.append((-len(others), i, wa))
    picked, seen = [], []
    for _, i, wa in sorted(scored, key=lambda x: x[:2]):
        if all(len(wa & s) < 2 for s in seen):
            picked.append(recent[i]["link"])
            seen.append(wa)
        if len(picked) == n:
            break
    return picked


def kev_count(raw, now):
    cutoff = (now - timedelta(days=7)).date().isoformat()
    return sum(v.get("dateAdded", "") >= cutoff for v in json.loads(raw)["vulnerabilities"])


def main():
    now = datetime.now(timezone.utc)
    items, failed = [], []
    for name, url in FEEDS.items():
        try:
            items += list(parse(name, get(url)))[:25]
        except Exception as e:
            failed.append(name)
            print(f"{name}: {e}", file=sys.stderr)
    if not items:
        sys.exit("all feeds failed, keeping old data")
    items.sort(key=lambda x: x["date"], reverse=True)
    try:
        kev = kev_count(get(KEV), now)
    except Exception as e:
        kev = None
        print(f"kev: {e}", file=sys.stderr)
    OUT.write_text(json.dumps({"updated": now.isoformat(), "kev7d": kev, "failed": failed,
                               "trending": trending(items), "items": items}))
    print(f"{len(items)} items, {len(failed)} feeds failed")


if __name__ == "__main__":
    main()
