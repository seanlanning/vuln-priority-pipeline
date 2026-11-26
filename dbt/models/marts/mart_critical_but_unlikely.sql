-- The noise CVSS alone would create: "critical" CVEs with almost no real-world
-- exploitation signal. Shows how much patching effort EPSS + KEV save.
select
    cve_id, vendor, product, cvss_score, epss_score, epss_percentile, published_at
from {{ ref('fct_vuln_priority') }}
where cvss_severity = 'CRITICAL'
  and not in_kev
  and coalesce(epss_score, 0) < 0.01
