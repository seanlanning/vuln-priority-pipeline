-- Which vendors carry the most urgent risk right now.
select
    vendor,
    count(*)                                                    as total_cves,
    count(*) filter (where priority_tier = 'P1')                as p1_patch_now,
    count(*) filter (where priority_tier = 'P2')                as p2_patch_this_week,
    count(*) filter (where used_in_ransomware)                  as ransomware_cves,
    count(*) filter (where cvss_severity = 'CRITICAL')          as critical_cves,
    round(avg(epss_score) * 100, 2)                             as avg_epss_pct,
    max(cvss_score)                                             as max_cvss,
    max(kev_date_added)                                         as latest_kev_addition
from {{ ref('fct_vuln_priority') }}
where vendor is not null
group by vendor
