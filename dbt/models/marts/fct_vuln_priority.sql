-- The core answer: every known CVE, ranked by how urgently it should be patched.
--
--   P1  Patch now        : confirmed exploited in the wild (CISA KEV)
--   P2  Patch this week  : high predicted exploitation (EPSS >= 10%),
--                          or critical severity with non-trivial EPSS (>= 1%)
--   P3  Patch this month : high or critical severity (CVSS >= 7)
--   P4  Backlog          : everything else
--
-- CVSS says how bad it *could* be; EPSS and KEV say how likely it is to
-- actually be used against you. Combining them cuts the "critical" pile down
-- to the handful that matter.

{% set p2_epss = var('p2_epss_threshold', 0.10) %}
{% set p2_epss_critical = var('p2_epss_critical_threshold', 0.01) %}

with nvd as (
    select * from {{ ref('stg_nvd__cves') }}
),

kev as (
    select * from {{ ref('stg_kev__vulns') }}
),

epss as (
    select * from {{ ref('stg_epss__scores') }}
),

universe as (
    select cve_id from nvd
    union
    select cve_id from kev
),

joined as (
    select
        u.cve_id,
        coalesce(kev.vendor, initcap(replace(nvd.cpe_vendor, '_', ' ')))   as vendor,
        coalesce(kev.product, initcap(replace(nvd.cpe_product, '_', ' '))) as product,
        coalesce(kev.vulnerability_name, left(nvd.description, 200))       as title,
        nvd.published_at,
        nvd.last_modified_at,
        nvd.cvss_score,
        coalesce(nvd.cvss_severity, 'UNSCORED')                            as cvss_severity,
        nvd.attack_vector,
        nvd.cwe_id,
        epss.epss_score,
        epss.epss_percentile,
        kev.cve_id is not null                                             as in_kev,
        coalesce(kev.used_in_ransomware, false)                            as used_in_ransomware,
        kev.date_added                                                     as kev_date_added,
        kev.cisa_due_date,
        nvd.cve_id is not null                                             as has_nvd_detail
    from universe u
    left join nvd  on nvd.cve_id  = u.cve_id
    left join kev  on kev.cve_id  = u.cve_id
    left join epss on epss.cve_id = u.cve_id
),

scored as (
    select
        *,
        case
            when in_kev then 'P1'
            when epss_score >= {{ p2_epss }} then 'P2'
            when cvss_score >= 9.0 and epss_score >= {{ p2_epss_critical }} then 'P2'
            when cvss_score >= 7.0 then 'P3'
            else 'P4'
        end as priority_tier,

        -- 0-100 score for sorting inside a tier
        round((
              40 * in_kev::int
            + 10 * used_in_ransomware::int
            + 30 * coalesce(epss_percentile, 0)
            + 20 * coalesce(cvss_score, 0) / 10
        )::numeric, 1) as risk_score
    from joined
)

select
    cve_id,
    priority_tier,
    case priority_tier
        when 'P1' then 'Patch now'
        when 'P2' then 'Patch this week'
        when 'P3' then 'Patch this month'
        else 'Backlog'
    end                                                     as priority_label,
    risk_score,
    concat_ws('; ',
        case when in_kev then 'Exploited in the wild (CISA KEV)' end,
        case when used_in_ransomware then 'Used in ransomware' end,
        case when epss_score >= 0.01
             then 'EPSS ' || round(epss_score * 100, 1) || '% chance of exploitation in 30 days' end,
        case when cvss_score >= 7 then 'CVSS ' || cvss_score || ' ' || lower(cvss_severity) end
    )                                                       as priority_reason,
    vendor,
    product,
    title,
    cvss_score,
    cvss_severity,
    attack_vector,
    cwe_id,
    epss_score,
    epss_percentile,
    in_kev,
    used_in_ransomware,
    kev_date_added,
    cisa_due_date,
    published_at,
    last_modified_at,
    has_nvd_detail
from scored
