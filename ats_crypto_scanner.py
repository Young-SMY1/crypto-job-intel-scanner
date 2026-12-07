import json, urllib.request
from crypto_job_scanner_v2 import JobPosting, JobDatabase, LegitimacyAndFitScorer, send_discord_alert

GREENHOUSE_BOARDS = ["coinbase", "circle", "chainalysis", "trmlabs", "figure", "anchorage", "paxos", "ripple", "gemini", "fireblocks"]
ASHBY_BOARDS = ["kraken", "alchemy", "phantom", "uniswap", "zerohash", "ondo", "paradigm", "solana"]
TARGET_KW = ("linux", "sysadmin", "systems", "infrastructure", "devops", "sre", "site reliability", "noc", "security", "soc", "operations", "support", "qa", "analyst", "python", "network", "cloud", "platform", "incident")

def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (CryptoJobIntelScanner/2.0)"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode("utf-8", errors="ignore"))

def main():
    db = JobDatabase()
    matched = []
    for slug in GREENHOUSE_BOARDS:
        try:
            data = fetch_json(f"https://boards-api.greenhouse.io/v1/boards/{slug}/jobs?content=true")
        except Exception as e:
            print(f"[GH:{slug}] skip: {e}")
            continue
        for item in data.get("jobs", []):
            title = item.get("title", "")
            loc = (item.get("location") or {}).get("name", "")
            if not any(k  in title.lower() for k in TARGET_KW):
                continue
            jid = f"gh_{slug}_{item.get('id')}"
            if db.is_seen(jid):
                continue
            desc = f"Location: {loc}\n" + (item.get("content") or "")
            job = JobPosting(job_id=jid, source=f"Greenhouse:{slug}", title=title, company=slug.capitalize(), url=item.get("absolute_url", ""), description=desc, posted_at=item.get("updated_at", ""))
            scored = LegitimacyAndFitScorer.evaluate(job)
            db.mark_seen(scored)
            if scored.legitimacy_score >= 70 and scored.fit_score >= 70:
                matched.append(scored)
                send_discord_alert(scored)
    for slug in ASHBY_BOARDS:
        try:
            data = fetch_json(f"https://api.ashbyhq.com/posting-api/job-board/{slug}")
        except Exception as e:
            print(f"[Ashby:{slug}] skip: {e}")
            continue
        for item in data.get("jobs", []):
            title = item.get("title", "")
            loc = item.get("location", "")
            if not any(k in title.lower() for k in TARGET_KW):
                continue
            jid = f"ashby_{slug}_{item.get('id', title[:20])}"
            if db.is_seen(jid):
                continue
            desc = f"Location: {loc}\nWorkplace: {item.get('workplaceType', '')}\n" + (item.get("descriptionPlain") or "")
            job = JobPosting(job_id=jid, source=f"Ashby:{slug}", title=title, company=slug.capitalize(), url=item.get("jobUrl") or item.get("applyUrl", ""), description=desc, posted_at=item.get("publishedAt", ""))
            scored = LegitimacyAndFitScorer.evaluate(job)
            db.mark_seen(scored)
            if scored.legitimacy_score >= 70 and scored.fit_score >= 70:
                matched.append(scored)
                send_discord_alert(scored)
    matched.sort(key=lambda j: (j.fit_score, j.legitimacy_score), reverse=True)
    print(f"\nFound {len(matched)} new crypto-native ATS matches:")
    for j in matched:
        print(f"[Fit: {j.fit_score}/100 | Trust: {j.legitimacy_score}/100] {j.company} - {j.title} | {j.url}")

if __name__ == "__main__":
    main()
