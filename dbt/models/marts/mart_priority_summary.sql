-- One row per priority tier: the headline numbers for a dashboard.
with f as (
    select * from {{ ref('fct_vuln_priority') }}
)

select
    priority_tier,
    priority_label,
    count(*)                                                    as cves,
    round(100.0 * count(*) / sum(count(*)) over (), 1)          as pct_of_all,
    count(*) filter (where cvss_severity = 'CRITICAL')          as critical_severity,
    count(*) filter (where used_in_ransomware)                  as ransomware,
    round(avg(epss_score) * 100, 2)                             as avg_epss_pct
from f
group by priority_tier, priority_label
order by priority_tier
