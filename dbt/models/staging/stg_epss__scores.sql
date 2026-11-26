select
    cve_id,
    epss::numeric(8,5)        as epss_score,        -- probability of exploitation in next 30 days
    percentile::numeric(8,5)  as epss_percentile,   -- rank vs. every other CVE
    score_date,
    model_version
from {{ source('raw', 'epss') }}
