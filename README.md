# Crypto & Startup Infrastructure Job Intelligence Scanner

Automated multi-source Python job ingestion, anti-scam verification, and real-time Discord alerting pipeline tailored for remote infrastructure, Linux sysadmin, security operations, and early-stage startup roles.

## Key Features
- Multi-Source Ingestion: Pulls and normalizes job listings from JSON APIs and RSS feeds.
- Legitimacy & Anti-Scam Scoring: Scores postings against trusted ATS domains, corporate email patterns, and scam red flags.
- Startup & Role Fit Engine: Prioritizes early-stage/remote-first infrastructure, Linux, Python automation, and security roles while flagging heavy clearance/compliance blockers.
- SQLite Deduplication: Tracks seen job hashes locally so alerts fire only once per new listing.
- Real-Time Discord Embeds: Pushes structured alerts with fit scores, trust signals, and direct apply links via Discord webhooks.

## Setup
1. Clone the repository and create a Python virtual environment.
2. Copy .env.example to .env and add your feed URLs and Discord webhook.
3. Install dependencies (requests, feedparser, python-dotenv) and run python crypto_job_scanner_v2.py.
