"""Renders the live-run results card (results/live-results.png) and summary
(results/SUMMARY.md) from the warehouse. Run after `dbt build`."""

import datetime as dt
import os
import subprocess
from pathlib import Path

from playwright.sync_api import sync_playwright

from ingestion.db import connect

OUT = Path("results")
OUT.mkdir(exist_ok=True)

with connect() as conn, conn.cursor() as cur:
    cur.execute("""
        select count(*),
               count(*) filter (where cvss_severity = 'CRITICAL'),
               (select count(*) from marts.mart_critical_but_unlikely),
               count(*) filter (where in_kev),
               count(*) filter (where in_kev and used_in_ransomware),
               count(*) filter (where priority_tier = 'P1'),
               count(*) filter (where priority_tier = 'P2'),
               count(*) filter (where priority_tier = 'P3'),
               count(*) filter (where priority_tier = 'P4')
        from marts.fct_vuln_priority""")
    total, crit, crit_unlikely, kev, ransom, p1, p2, p3, p4 = cur.fetchone()

pct = lambda n: 100.0 * n / total if total else 0
lab = lambda text, n: text if pct(n) >= 12 else ""   # skip labels on slivers
today = dt.date.today().strftime("%b %-d, %Y").upper()

html = f"""<!doctype html><html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{width:1200px;height:627px;background:#0b1020;font-family:'Inter','Segoe UI',Arial,sans-serif;color:#e5e7eb;overflow:hidden}}
.c{{position:relative;width:1200px;height:627px;padding:44px 56px;background:radial-gradient(900px 420px at 100% 0%,#f9731622 0%,transparent 60%),#0b1020}}
.g{{position:absolute;inset:0;background-image:linear-gradient(#ffffff08 1px,transparent 1px),linear-gradient(90deg,#ffffff08 1px,transparent 1px);background-size:40px 40px}}
.k{{position:relative;font-size:15px;font-weight:700;letter-spacing:.14em;color:#f97316}}
h1{{position:relative;font-size:40px;font-weight:800;color:#fff;margin-top:8px}}
.s{{position:relative;font-size:18px;color:#9ca3af;margin-top:8px}}
.stats{{position:relative;display:flex;gap:16px;margin-top:30px}}
.st{{flex:1;background:#121a35;border:1.5px solid #2a3560;border-radius:14px;padding:18px 20px}}
.st b{{display:block;font-size:44px;color:#fff;font-weight:800}}
.st span{{font-size:15px;color:#94a3b8}}
.st.hl{{border-color:#f97316;box-shadow:0 0 0 3px #f9731622}} .st.hl b{{color:#f97316}}
.bar{{position:relative;margin-top:28px}} .lbl{{font-size:15px;color:#94a3b8;margin-bottom:10px}}
.row{{display:flex;height:46px;border-radius:10px;overflow:hidden}}
.row div{{display:flex;align-items:center;padding-left:12px;font-size:15px;font-weight:700;color:#0b1020;white-space:nowrap;overflow:hidden}}
.f{{position:absolute;left:56px;right:56px;bottom:34px;display:flex;justify-content:space-between;font-size:15px;color:#94a3b8}}
</style></head><body><div class="c"><div class="g"></div>
<div class="k">LIVE RUN · {today} · REAL NVD + CISA KEV + EPSS DATA</div>
<h1>Vulnerability Patch Priority Pipeline</h1>
<div class="s">{total:,} CVEs scored: every vulnerability NVD updated in the past week, plus every CISA KEV entry.</div>
<div class="stats">
 <div class="st"><b>{crit:,}</b><span>rated CRITICAL by CVSS</span></div>
 <div class="st hl"><b>{crit_unlikely:,}</b><span>of those ({100.0 * crit_unlikely / crit if crit else 0:.0f}%) show no sign of real-world exploitation</span></div>
 <div class="st"><b>{kev:,}</b><span>confirmed exploited in the wild (P1)</span></div>
 <div class="st"><b>{ransom:,}</b><span>P1s used in ransomware campaigns</span></div>
</div>
<div class="bar"><div class="lbl">Priority tiers across all {total:,} CVEs &nbsp;·&nbsp; <span style="color:#fbbf24">■</span> P2 Patch this week: {p2:,} ({pct(p2):.1f}%)</div>
<div class="row">
 <div style="width:{pct(p1):.2f}%;background:#f97316">{lab(f"P1 {pct(p1):.0f}%", p1)}</div>
 <div style="width:{pct(p2):.2f}%;background:#fbbf24;padding-left:0"></div>
 <div style="width:{pct(p3):.2f}%;background:#60a5fa">{lab(f"P3 Patch this month {pct(p3):.0f}%", p3)}</div>
 <div style="width:{pct(p4):.2f}%;background:#475569;color:#e5e7eb">{lab(f"P4 Backlog {pct(p4):.0f}%", p4)}</div>
</div></div>
<div class="f"><span>Airflow · dbt · PostgreSQL · Python · Docker · GitHub Actions</span><span>github.com/seanlanning/vuln-priority-pipeline</span></div>
</div></body></html>"""

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME_PATH") or None)
    page = browser.new_page(viewport={"width": 1200, "height": 627}, device_scale_factor=2)
    page.set_content(html)
    page.wait_for_timeout(300)
    page.screenshot(path=str(OUT / "live-results.png"))
    browser.close()

summary = subprocess.run(["python", "-m", "scripts.live_report"], capture_output=True, text=True, check=True).stdout
(OUT / "SUMMARY.md").write_text(summary)
print(f"wrote {OUT}/live-results.png and {OUT}/SUMMARY.md")
