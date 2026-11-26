-- Business rule: anything CISA confirms is being exploited must be top priority.
select cve_id, priority_tier
from {{ ref('fct_vuln_priority') }}
where in_kev and priority_tier <> 'P1'
