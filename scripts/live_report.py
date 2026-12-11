"""Prints a Markdown results report (used as the GitHub Actions run summary)."""

from ingestion.db import connect


def q(cur, sql):
    cur.execute(sql)
    return cur.fetchall()


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows:
        out.append("| " + " | ".join("" if v is None else str(v) for v in r) + " |")
    return "\n".join(out)


with connect() as conn, conn.cursor() as cur:
    loads = q(cur, """select source, rows_loaded, detail from raw.ingestion_log
                      where id in (select max(id) from raw.ingestion_log group by source) order by source""")
    total, critical, kev, crit_unlikely = q(cur, """
        select count(*),
               count(*) filter (where cvss_severity = 'CRITICAL'),
               count(*) filter (where in_kev),
               (select count(*) from marts.mart_critical_but_unlikely)
        from marts.fct_vuln_priority""")[0]
    tiers = q(cur, "select priority_tier, priority_label, cves, pct_of_all, ransomware from marts.mart_priority_summary order by priority_tier")
    top = q(cur, """select cve_id, vendor, product, cvss_score, round(epss_score * 100, 1),
                           case when used_in_ransomware then 'yes' else '' end
                    from marts.fct_vuln_priority order by risk_score desc limit 10""")
    vendors = q(cur, """select vendor, p1_patch_now, ransomware_cves, total_cves
                        from marts.mart_vendor_risk order by p1_patch_now desc, total_cves desc limit 10""")
    recent_kev = q(cur, """select cve_id, vendor, product, kev_date_added
                           from marts.fct_vuln_priority where in_kev
                           order by kev_date_added desc, cve_id limit 10""")

print("# Live run results\n")
print("## Data loaded\n")
print(table(["Source", "Rows", "Detail"], loads))
print("\n## Headline\n")
print(f"- **{total:,}** CVEs scored")
print(f"- **{critical:,}** are rated CRITICAL by CVSS, but **{crit_unlikely:,}** of those have no exploitation "
      f"signal (not in KEV, EPSS < 1%)")
print(f"- **{kev:,}** are confirmed exploited in the wild (CISA KEV) and land in P1")
print("\n## Priority tiers\n")
print(table(["Tier", "Label", "CVEs", "% of all", "Ransomware"], tiers))
print("\n## Top 10 to patch right now\n")
print(table(["CVE", "Vendor", "Product", "CVSS", "EPSS %", "Ransomware"], top))
print("\n## Vendors with the most P1s\n")
print(table(["Vendor", "P1 patch now", "Ransomware CVEs", "Total CVEs"], vendors))
print("\n## Most recent additions to CISA KEV\n")
print(table(["CVE", "Vendor", "Product", "Added"], recent_kev))
