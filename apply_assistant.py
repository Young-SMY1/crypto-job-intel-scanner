import pathlib
import sqlite3
import sys
from datetime import datetime, timezone

DB_PATH = "crypto_jobs.db"

def init_tracker(con):
    con.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            job_id TEXT PRIMARY KEY,
            title TEXT,
            company TEXT,
            url TEXT,
            fit_score INTEGER,
            status TEXT DEFAULT 'QUEUED',
            applied_at TEXT,
            intro_note TEXT,
            notes TEXT DEFAULT ''
        )
    """)
    con.commit()

def build_intro_note(title, company, fit_reasons):
    if ": " in str(title) and str(company).strip().lower() in ("cryptocurrencyjobs", "hashtagweb3", "weworkremotely"):
        company, title = [x.strip() for x in str(title).split(": ", 1)]
    if ": " in str(company) and str(title).strip().lower() in ("cryptocurrencyjobs", "hashtagweb3", "weworkremotely"):
        company, title = [x.strip() for x in str(company).split(": ", 1)]
    reasons = (fit_reasons or "").lower()
    if any(k in reasons for k in ("support", "escalation", "ops", "incident")):
        angle = "high-pressure incident triage and technical escalation workflows from my Emergency Roadside Assistance dispatch role at GEICO (since Jan 2026)"
    elif any(k in reasons for k in ("security", "audit", "soc")):
        angle = "Linux system hardening, SELinux/firewalld configuration, and active CompTIA Security+ (SY0-701) and RHCSA lab work on Rocky Linux"
    else:
        angle = "hands-on Linux administration (Rocky Linux), Python/SQLite automation pipelines, and active RHCSA and CompTIA Security+ preparation"
    return (
        f"Hi {company} team -- I am reaching out regarding the {title} role. "
        f"I bring {angle}, along with transparent, AI-assisted Python tooling showcased in my public GitHub portfolio (Young-smy1). "
        f"I would welcome the opportunity to contribute to {company} and share how my operational troubleshooting and Linux lab background fit your stack."
    )

def sync_and_generate(min_score=75):
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    init_tracker(con)
    tbls = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name != 'applications'")]
    job_tbl = next((t for t in tbls if "fit_score" in [c[1] for c in con.execute(f"PRAGMA table_info({t})")]), None)
    if not job_tbl:
        print("No scored jobs table found yet. Run: python crypto_job_scanner_v2.py")
        con.close()
        return
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({job_tbl})")]
    has_reasons = "fit_reasons" in cols
    query = f"SELECT * FROM {job_tbl} WHERE fit_score >= ? ORDER BY fit_score DESC"
    rows = con.execute(query, (min_score,)).fetchall()
    queued = []
    for row in rows:
        jid = str(row["job_id"]) if "job_id" in cols else str(row["id"])
        title = row["title"]
        company = row["company"]
        url = row["url"]
        score = row["fit_score"]
        reasons = row["fit_reasons"] if has_reasons else ""
        note = build_intro_note(title, company, reasons)
        con.execute("""
            INSERT INTO applications (job_id, title, company, url, fit_score, status, intro_note)
            VALUES (?, ?, ?, ?, ?, 'QUEUED', ?)
            ON CONFLICT(job_id) DO UPDATE SET fit_score=excluded.fit_score, intro_note=excluded.intro_note
        """, (jid, title, company, url, score, note))
        queued.append((jid, score, title, company, url, note))
    con.commit()
    out_lines = ["# Tailored Application Queue", f"Generated: {datetime.now(timezone.utc).isoformat()}", ""]
    for jid, score, title, company, url, note in queued:
        status = con.execute("SELECT status FROM applications WHERE job_id = ?", (jid,)).fetchone()[0]
        out_lines.extend([f"## [{score}/100] {title} -- {company} ({status})", f"- Job ID: {jid}", f"- URL: {url}", "- Tailored Intro Note:", f"> {note}", ""])
    pathlib.Path("application_queue.md").write_text(chr(10).join(out_lines), encoding="utf-8")
    print(f"Synced {len(queued)} high-fit roles (score >= {min_score}) to crypto_jobs.db and application_queue.md")
    con.close()

def update_status(job_id, new_status, note=""):
    con = sqlite3.connect(DB_PATH)
    init_tracker(con)
    ts = datetime.now(timezone.utc).isoformat() if new_status.upper() == "APPLIED" else None
    cur = con.execute("UPDATE applications SET status = ?, applied_at = COALESCE(?, applied_at), notes = CASE WHEN ? != '' THEN ? ELSE notes END WHERE job_id = ?", (new_status.upper(), ts, note, note, job_id))
    con.commit()
    print(f"Updated {cur.rowcount} record(s) for {job_id} -> {new_status.upper()}")
    con.close()

def list_apps():
    con = sqlite3.connect(DB_PATH)
    init_tracker(con)
    rows = con.execute("SELECT fit_score, status, company, title, job_id FROM applications ORDER BY fit_score DESC").fetchall()
    if not rows:
        print("No tracked applications yet. Run: python apply_assistant.py sync")
    for score, status, company, title, jid in rows:
        print(f"[{score}/100] [{status}] {company} | {title} (ID: {jid})")
    con.close()

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "sync"
    if cmd == "sync":
        min_s = int(sys.argv[2]) if len(sys.argv) > 2 else 75
        sync_and_generate(min_s)
    elif cmd == "list":
        list_apps()
    elif cmd == "mark" and len(sys.argv) >= 4:
        update_status(sys.argv[2], sys.argv[3], " ".join(sys.argv[4:]))
    else:
        print("Usage: python apply_assistant.py [sync [min_score] | list | mark <job_id> <APPLIED<INTERVIEW|SKIPPED> [notes]]")
