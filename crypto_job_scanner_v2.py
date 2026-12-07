import os
import re
import time
import json
import hashlib
import sqlite3
import logging
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from typing import List, Optional, Dict

import requests
import feedparser
from bs4 import BeautifulSoup
from dotenv import load_dotenv

try:
    import praw
except ImportError:
    praw = None

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("CryptoJobScannerV2")


@dataclass
class JobPosting:
    job_id: str
    source: str
    title: str
    company: str
    url: str
    description: str
    posted_at: str
    author_age_days: Optional[int] = None
    author_karma: Optional[int] = None
    legitimacy_score: int = 0
    fit_score: int = 0
    risk_flags: List[str] = None
    trust_signals: List[str] = None
    fit_reasons: List[str] = None

    def __post_init__(self):
        if self.risk_flags is None:
            self.risk_flags = []
        if self.trust_signals is None:
            self.trust_signals = []
        if self.fit_reasons is None:
            self.fit_reasons = []


class JobDatabase:
    """SQLite deduplication store so you only see new jobs once."""

    def __init__(self, db_path: str = "crypto_jobs.db"):
        self.conn = sqlite3.connect(db_path)
        self._init_table()

    def _init_table(self):
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS seen_jobs (
                    job_id TEXT PRIMARY KEY,
                    source TEXT,
                    title TEXT,
                    company TEXT,
                    url TEXT,
                    legitimacy_score INTEGER,
                    fit_score INTEGER,
                    first_seen TEXT
                )
                """
            )

    def is_seen(self, job_id: str) -> bool:
        cur = self.conn.cursor()
        cur.execute("SELECT 1 FROM seen_jobs WHERE job_id = ?", (job_id,))
        return cur.fetchone() is not None

    def mark_seen(self, job: JobPosting):
        with self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO seen_jobs
                (job_id, source, title, company, url, legitimacy_score, fit_score, first_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.job_id,
                    job.source,
                    job.title,
                    job.company,
                    job.url,
                    job.legitimacy_score,
                    job.fit_score,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )


class LegitimacyAndFitScorer:
    """Evaluates both anti-scam legitimacy and alignment with Linux/Ops/Sec/Python."""

    HARD_SCAM_PATTERNS = [
        r"seed\s*phrase",
        r"private\s*key",
        r"connect\s*(your\s*)?wallet\s*to\s*apply",
        r"security\s*deposit",
        r"registration\s*fee",
        r"pay\s*to\s*apply",
        r"download\s*(our\s*)?(test\s*)?(app|client|exe|dmg)",
        r"whatsapp\s*only",
        r"guaranteed\s*daily\s*profit",
        r"double\s*your\s*(btc|eth|usdt|crypto)",
    ]

    SOFT_WARNING_PATTERNS = [
        (r"dm\s*(me\s*)?on\s*telegram|t\.me/", -20, "Telegram-only contact"),
        (r"unpaid|volunteer\s*only", -35, "Unpaid role"),
        (r"equity\s*only|tokens?\s*only|post[- ]?tge|rev[- ]?share\s*only", -25, "No guaranteed base pay"),
        (r"urgent\s*hiring|no\s*experience\s*needed.*\$[0-9]{4,}", -20, "Unrealistic/clickbait phrasing"),
        (r"gmail\.com|yahoo\.com|hotmail\.com|outlook\.com", -10, "Free webmail contact"),
    ]

    TRUST_PATTERNS = [
        (r"greenhouse\.io|lever\.co|ashbyhq\.com|workable\.com|breezy\.hr|wellfound\.com", 25, "Verified ATS platform"),
        (r"\$[0-9]{2,3}[,k]|\$[0-9]{2,3}\s*[-–]\s*\$?[0-9]{2,3}[,k]|usdc|usdt|salary|compensation", 15, "Explicit compensation"),
        (r"github\.com/[a-zA-Z0-9_-]+|docs\.[a-zA-Z0-9_-]+\.", 10, "Public engineering/docs link"),
        (r"https?://(?!t\.me|telegram|discord|reddit)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", 10, "External company domain"),
    ]

    HIGH_FIT_SIGNALS = [
        (r"\blinux\b|\brhel\b|\brockylinux\b|\bubuntu\b|\bsysadmin\b|system\s*admin", 20, "Linux / SysAdmin"),
        (r"\bnode\b|\bvalidator\b|\brpc\b|infrastructure|devops|\bsre\b|docker|systemd", 20, "Node / Infra / Ops"),
        (r"security|soc\b|incident|firewall|selinux|hardening|siem|triage|monitoring", 20, "Security / Incident Ops"),
        (r"python|automation|scripting|webhook|api\s*integration|bot\b", 15, "Python / Automation"),
        (r"support|escalation|dispatch|operations|customer\s*ops|trust\s*&?\s*safety|fraud", 15, "Tech Support / Escalation Ops"),
        (r"junior|associate|entry|tier\s*1|tier\s*2|l1\b|l2\b|contract|part[- ]?time|bounty", 15, "Accessible / Contract Level"),
    ]

    SENIORITY_PENALTIES = [
        (r"\b(staff|principal|distinguished|vp|vice\s*president|director|head\s*of)\b", -35, "Executive / Principal level"),
        (r"\bsenior\b|\bsr\.?\b|\blead\b", -20, "Senior / Lead title"),
        (r"[5-9]\+?\s*years\s*(of\s*)?experience", -25, "Requires 5+ years experience"),
    ]

    @classmethod
    def evaluate(cls, job: JobPosting) -> JobPosting:
        text_blob = f"{job.title}\n{job.company}\n{job.description}\n{job.url}".lower()
        title_lower = job.title.lower()
        _tc = (job.title + " " + job.company).lower()
        if any(w in _tc for w in ("senior", "sr.", "staff", "principal", "lead", "architect", "manager", "director", "vp ", "vice president", "head of", "sales", "account executive", "business development", "bdr", "sdr", "recruiter", "marketing", "customer success", "rfp", "physician", "medical", "content producer", "coach", "teacher", "offensive security")) or any(g in text_blob for g in ("canada only", "located in canada", "based in canada", "must reside in canada", "emea", "brazil", "ukraine", "uk only", "united kingdom only", "europe only", "eu only", "apac", "latam", "india", "philippines")):
            job.fit_score = 0
            job.risk_flags.append("HARD BLOCK: excluded title/region")
            return job
        if any(k in title_lower for k in ("noc", "linux support", "junior", "jr.", "jr ", "entry level", "associate", "technical operations", "tech ops", "platform support", "systems administrator", "sysadmin", "cloud ops", "operations analyst", "incident")):
            job.fit_score = min(100, job.fit_score + 25)
            job.fit_reasons.append("Accessible Ops / Junior / NOC target")
        _tc = (job.title + " " + job.company).lower()
        if any(w in _tc for w in ("senior", "sr.", "staff", "principal", "lead", "architect", "manager", "director", "vp ", "vice president", "head of", "sales", "account executive", "business development", "bdr", "sdr", "recruiter", "marketing", "customer success", "rfp", "physician", "medical", "content producer", "coach", "teacher", "emea", "canada", "brazil", "ukraine", "uk only", "united kingdom", "europe only", "eu only", "apac", "latam", "india", "philippines")):
            job.fit_score = 0
            job.risk_flags.append("HARD BLOCK: excluded title/region")
            return job

        for pattern in cls.HARD_SCAM_PATTERNS:
            if re.search(pattern, text_blob):
                job.legitimacy_score = 0
                job.fit_score = 0
                job.risk_flags.append(f"HARD BLOCK: matched '{pattern}'")
                return job

        score = 50 if job.source.startswith("Reddit") else 70
        if not job.source.startswith("Reddit"):
            job.trust_signals.append(f"Curated board ({job.source})")

        if job.source.startswith("Reddit"):
            if job.author_age_days is not None:
                if job.author_age_days < 30:
                    score -= 25
                    job.risk_flags.append(f"New Reddit account ({job.author_age_days}d)")
                elif job.author_age_days > 365:
                    score += 10
                    job.trust_signals.append(f"Established account ({job.author_age_days}d)")

            if job.author_karma is not None:
                if job.author_karma < 50:
                    score -= 20
                    job.risk_flags.append(f"Low karma ({job.author_karma})")
                elif job.author_karma > 500:
                    score += 10
                    job.trust_signals.append(f"Strong karma ({job.author_karma})")

        for pattern, penalty, label in cls.SOFT_WARNING_PATTERNS:
            if re.search(pattern, text_blob):
                score += penalty
                job.risk_flags.append(label)

        for pattern, bonus, label in cls.TRUST_PATTERNS:
            if re.search(pattern, text_blob):
                score += bonus
                job.trust_signals.append(label)

        job.legitimacy_score = max(0, min(100, score))

        fit = 30
        for pattern, bonus, label in cls.HIGH_FIT_SIGNALS:
            if re.search(pattern, text_blob):
                fit += bonus
                job.fit_reasons.append(label)

        for pattern, penalty, label in cls.SENIORITY_PENALTIES:
            if re.search(pattern, title_lower) or re.search(pattern, text_blob):
                fit += penalty
                job.risk_flags.append(label)

        job.fit_score = max(0, min(100, fit))
        return job


class CryptoJobScanner:
    def __init__(self, keywords: Optional[List[str]] = None):
        self.keywords = [k.lower() for k in (keywords or [])]
        self.headers = {"User-Agent": "Mozilla/5.0 (compatible; CryptoJobScanner/2.0)"}

    @staticmethod
    def make_id(prefix: str, unique_str: str) -> str:
        digest = hashlib.sha256(unique_str.encode("utf-8")).hexdigest()[:16]
        return f"{prefix}_{digest}"

    def matches_keywords(self, title: str, description: str) -> bool:
        if not self.keywords:
            return True
        combined = f"{title} {description}".lower()
        return any(kw in combined for kw in self.keywords)

    def fetch_reddit_jobs(self, subreddits: List[str], limit_per_sub: int = 25) -> List[JobPosting]:
        client_id = os.getenv("REDDIT_CLIENT_ID")
        client_secret = os.getenv("REDDIT_CLIENT_SECRET")
        user_agent = os.getenv("REDDIT_USER_AGENT", "CryptoJobScanner/2.0")

        if not praw or not client_id or not client_secret:
            logger.warning("Skipping Reddit: PRAW not installed or credentials missing in .env.")
            return []

        results = []
        try:
            reddit = praw.Reddit(
                client_id=client_id,
                client_secret=client_secret,
                user_agent=user_agent,
            )
            now_ts = time.time()

            for sub_name in subreddits:
                logger.info(f"Scanning r/{sub_name}...")
                subreddit = reddit.subreddit(sub_name)
                for post in subreddit.new(limit=limit_per_sub):
                    title_lower = post.title.lower()
                    if "[for hire]" in title_lower or "for hire" in title_lower[:15]:
                        continue
                    if sub_name.lower() == "forhire" and "[hiring]" not in title_lower:
                        continue

                    body = post.selftext or ""
                    if not self.matches_keywords(post.title, body):
                        continue

                    age_days = None
                    karma = None
                    author_name = "[deleted]"
                    if post.author:
                        author_name = post.author.name
                        try:
                            age_days = int((now_ts - post.author.created_utc) / 86400)
                            karma = (post.author.link_karma or 0) + (post.author.comment_karma or 0)
                        except Exception:
                            pass

                    results.append(
                        JobPosting(
                            job_id=self.make_id("reddit", post.id),
                            source=f"Reddit (r/{sub_name})",
                            title=post.title.strip(),
                            company=f"u/{author_name}",
                            url=f"https://www.reddit.com{post.permalink}",
                            description=body[:2500],
                            posted_at=datetime.fromtimestamp(post.created_utc, tz=timezone.utc).isoformat(),
                            author_age_days=age_days,
                            author_karma=karma,
                        )
                    )
        except Exception as e:
            logger.error(f"Reddit scan error: {e}")

        return results

    def fetch_json_board(self, board_name: str, feed_url: str) -> List[JobPosting]:
        if not feed_url:
            return []
        results = []
        try:
            logger.info(f"Scanning {board_name} JSON feed...")
            resp = requests.get(feed_url, headers=self.headers, timeout=15)
            resp.raise_for_status()
            data = resp.json()
            jobs_list = data if isinstance(data, list) else data.get("jobs", [])

            for item in jobs_list[:100]:
                title = str(item.get("title") or item.get("position") or "Untitled Role")
                company = str(item.get("company") or item.get("organization") or "Unknown")
                job_url = str(item.get("url") or item.get("apply_url") or "")
                tags = ", ".join(item.get("tags", [])) if isinstance(item.get("tags"), list) else ""
                desc = f"{item.get('description', '')} Tags: {tags}".strip()

                if not self.matches_keywords(title, desc):
                    continue

                results.append(
                    JobPosting(
                        job_id=self.make_id(board_name.lower(), job_url + title),
                        source=board_name,
                        title=title,
                        company=company,
                        url=job_url,
                        description=desc[:2500],
                        posted_at=str(item.get("date") or item.get("created_at") or datetime.now(timezone.utc).isoformat()),
                    )
                )
        except Exception as e:
            logger.error(f"{board_name} fetch error: {e}")
        return results

    def fetch_rss_board(self, board_name: str, feed_url: str) -> List[JobPosting]:
        if not feed_url:
            return []
        results = []
        try:
            logger.info(f"Scanning {board_name} RSS feed...")
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:60]:
                title = entry.get("title", "Untitled Role")
                link = entry.get("link", feed_url)
                raw_summary = entry.get("summary", "") or entry.get("description", "")
                clean_desc = BeautifulSoup(raw_summary, "html.parser").get_text(" ", strip=True)
                company = entry.get("author", board_name)

                if not self.matches_keywords(title, clean_desc):
                    continue

                results.append(
                    JobPosting(
                        job_id=self.make_id(board_name.lower(), link),
                        source=board_name,
                        title=title,
                        company=company,
                        url=link,
                        description=clean_desc[:2500],
                        posted_at=entry.get("published", datetime.now(timezone.utc).isoformat()),
                    )
                )
        except Exception as e:
            logger.error(f"{board_name} RSS error: {e}")
        return results

    def fetch_web3_career_api(self) -> List[JobPosting]:
        token = os.getenv("WEB3_CAREER_TOKEN")
        base_url = os.getenv("WEB3_CAREER_BASE_URL")
        if not token or not base_url:
            return []

        results = []
        try:
            logger.info("Scanning Web3.career API...")
            resp = requests.get(
                base_url,
                params={"token": token},
                headers=self.headers,
                timeout=15,
            )
            resp.raise_for_status()
            payload = resp.json()
            jobs = payload[2] if isinstance(payload, list) and len(payload) > 2 else []

            for item in jobs[:100]:
                title = item.get("title", "Untitled")
                company = item.get("company", "Unknown")
                link = item.get("apply_url") or item.get("url", "")
                desc = BeautifulSoup(item.get("description", ""), "html.parser").get_text(" ", strip=True)

                if not self.matches_keywords(title, desc):
                    continue

                results.append(
                    JobPosting(
                        job_id=self.make_id("w3c", str(item.get("id", link))),
                        source="Web3.career",
                        title=title,
                        company=company,
                        url=link,
                        description=desc[:2500],
                        posted_at=item.get("date", datetime.now(timezone.utc).isoformat()),
                    )
                )
        except Exception as e:
            logger.error(f"Web3.career API error: {e}")
        return results


def send_discord_alert(job: JobPosting):
    webhook_url = os.getenv("DISCORD_WEBHOOK_URL", "")
    if not webhook_url.startswith("http"):
        return

    fit_str = ", ".join(job.fit_reasons) if job.fit_reasons else "General Match"
    trust_str = ", ".join(job.trust_signals) if job.trust_signals else "Standard"
    warn_str = ", ".join(job.risk_flags) if job.risk_flags else "None"

    payload = {
        "embeds": [
            {
                "title": f"[{job.fit_score}% Fit | {job.legitimacy_score}% Trust] {job.title}",
                "url": job.url,
                "color": 3066993 if job.fit_score >= 60 else 3447003,
                "fields": [
                    {"name": "Company / Poster", "value": job.company, "inline": True},
                    {"name": "Source", "value": job.source, "inline": True},
                    {"name": "Skill Fit", "value": fit_str, "inline": False},
                    {"name": "Trust Signals", "value": trust_str, "inline": False},
                    {"name": "Flags", "value": warn_str, "inline": False},
                ],
                "footer": {"text": f"Posted: {job.posted_at}"},
            }
        ]
    }
    try:
        requests.post(webhook_url, json=payload, timeout=10)
    except Exception as e:
        logger.error(f"Discord webhook failed: {e}")


def main():
    TARGET_KEYWORDS = [
        "linux", "sysadmin", "system administrator", "infrastructure",
        "node", "validator", "rpc", "devops", "sre", "security",
        "soc", "incident", "python", "automation", "support",
        "escalation", "operations", "analyst", "junior", "associate",
    ]

    TARGET_SUBREDDITS = [
        "Jobs4Bitcoins", "forhire", "ethdev",
        "solana", "cryptojobs", "Web3Jobs",
    ]

    min_legit = int(os.getenv("MIN_LEGITIMACY_SCORE", "65"))
    min_fit = int(os.getenv("MIN_FIT_SCORE", "45"))

    db = JobDatabase("crypto_jobs.db")
    scanner = CryptoJobScanner(keywords=TARGET_KEYWORDS)

    all_jobs: List[JobPosting] = []
    all_jobs.extend(scanner.fetch_reddit_jobs(TARGET_SUBREDDITS, limit_per_sub=25))
    json_url = os.getenv("JSON_BOARD_URL", "https://remoteok.com/api")
    if json_url:
        all_jobs.extend(scanner.fetch_json_board("HashtagWeb3", json_url))
    rss_url = os.getenv("RSS_BOARD_URL", "https://weworkremotely.com/categories/remote-devops-sysadmin-jobs.rss")
    if rss_url:
        all_jobs.extend(scanner.fetch_rss_board("CryptocurrencyJobs", rss_url))
    all_jobs.extend(scanner.fetch_web3_career_api())

    matched_jobs: List[JobPosting] = []

    for job in all_jobs:
        if db.is_seen(job.job_id):
            continue

        scored_job = LegitimacyAndFitScorer.evaluate(job)
        db.mark_seen(scored_job)

        blob = str(job).lower()
        scored_job.fit_score = min(100, scored_job.fit_score)
        title_l = scored_job.title.lower()
        comp_l = scored_job.company.lower()
        loc_l = str(getattr(scored_job, "location", "")).lower()
        if any(k in title_l for k in ('account executive', 'sales', 'business development', 'bdr', 'sdr', 'recruiter', 'talent acquisition', 'marketing', 'counsel', 'account manager', 'customer success')):
         scored_job.fit_score = max(0, scored_job.fit_score - 60)
         scored_job.risk_flags.append("Non-technical / sales title")
        if any(k in title_l for k in ('senior ', 'sr.', 'sr ', 'lead ', 'staff ', 'principal ', 'architect', 'manager', 'director', 'vp ', 'vice president', 'head of')):
         scored_job.fit_score = max(0, scored_job.fit_score - 60)
         scored_job.risk_flags.append("Senior / leadership title")
        if any(k in loc_l for k in ('canada', 'brazil', 'mexico', 'colombia', 'argentina', 'uk only', 'united kingdom', 'europe only', 'eu only', 'emea', 'apac', 'latam', 'australia only', 'germany', 'poland', 'romania', 'spain', 'portugal', 'india', 'philippines', 'pakistan', 'vietnam', 'nigeria', 'kenya', 'south africa')) or any(k in title_l for k in ('canada', 'brazil', 'mexico', 'colombia', 'argentina', 'uk only', 'united kingdom', 'europe only', 'eu only', 'emea', 'apac', 'latam', 'australia only', 'germany', 'poland', 'romania', 'spain', 'portugal', 'india', 'philippines', 'pakistan', 'vietnam', 'nigeria', 'kenya', 'south africa')):
         scored_job.fit_score = max(0, scored_job.fit_score - 60)
         scored_job.risk_flags.append("Non-US location restriction")
        if any(y in blob for y in ('5+ years', '6+ years', '7+ years', '8+ years', '9+ years', '10+ years', '5 years of', '7 years of', '8 years of', '10 years of')):
         scored_job.fit_score = max(0, scored_job.fit_score - 40)
         scored_job.risk_flags.append("5+ years experience required")
        if any(k in comp_l for k in ('coinbase', 'kraken', 'gemini', 'binance', 'circle', 'ripple', 'robinhood', 'fidelity', 'paypal', 'stripe', 'block', 'square', 'paxos', 'anchorage', 'sezzle')):
         scored_job.fit_score = max(0, scored_job.fit_score - 45)
         scored_job.risk_flags.append("Regulated custodial / enterprise fintech")
        if any(t in blob for t in ("seed", "series a", "founding", "early stage", "early-stage", "small team", "protocol", "web3", "defi", "remote-first", "async", "open source", "open-source", "startup")):
         scored_job.fit_score = min(100, scored_job.fit_score + 15)
         scored_job.trust_signals.append("Startup / early-stage signal")
        if any(t in blob for t in ("security clearance", "public trust", "fedramp", "finra", "background check", "polygraph", "us citizen only", "u.s. citizen", "dod", "government contract")):
         scored_job.fit_score = max(0, scored_job.fit_score - 25)
         scored_job.risk_flags.append("Compliance / clearance check likely")

        _tc = (scored_job.title + " " + scored_job.company + " " + str(getattr(scored_job, "location", ""))).lower()
        if any(w in _tc for w in ("senior", "sr.", "staff", "principal", "lead", "architect", "manager", "director", "vp ", "vice president", "head of", "sales", "account executive", "business development", "bdr", "sdr", "recruiter", "marketing", "customer success", "rfp", "physician", "medical", "content producer", "coach", "teacher", "emea", "canada", "brazil", "ukraine", "uk only", "united kingdom", "europe only", "eu only", "apac", "latam", "india", "philippines")):
            scored_job.fit_score = 0
        if scored_job.legitimacy_score >= min_legit and scored_job.fit_score >= min_fit:
            matched_jobs.append(scored_job)
            send_discord_alert(scored_job)

    matched_jobs.sort(key=lambda j: (j.fit_score, j.legitimacy_score), reverse=True)

    print(f"\nFound {len(matched_jobs)} new high-fit, verified crypto jobs:\n")
    for j in matched_jobs:
        print(f"[Fit: {j.fit_score}/100 | Trust: {j.legitimacy_score}/100] {j.title} | {j.company} ({j.source})")
        print(f"   URL: {j.url}")
        if j.fit_reasons:
            print(f"   Fit Reasons: {', '.join(j.fit_reasons)}")
        if j.trust_signals:
            print(f"   Trust Signals: {', '.join(j.trust_signals)}")
        if j.risk_flags:
            print(f"   Flags: {', '.join(j.risk_flags)}")
        print("-" * 70)

    with open("latest_verified_crypto_jobs.json", "w", encoding="utf-8") as f:
        json.dump([asdict(j) for j in matched_jobs], f, indent=2)


if __name__ == "__main__":
    main()
