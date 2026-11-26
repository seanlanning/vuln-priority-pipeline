-- One clean row per CVE: parsed scores, dates, weakness type and affected vendor/product.

with source as (
    select * from {{ source('raw', 'nvd_cves') }}
),

parsed as (
    select
        cve_id,
        payload ->> 'vulnStatus'                                   as vuln_status,
        (payload ->> 'published')::timestamp                       as published_at,
        last_modified                                              as last_modified_at,
        (
            select d ->> 'value'
            from jsonb_array_elements(payload -> 'descriptions') d
            where d ->> 'lang' = 'en'
            limit 1
        )                                                          as description,
        {{ cvss_field('baseScore') }}::numeric(3,1)                as cvss_score,
        {{ cvss_field('version') }}                                as cvss_version,
        {{ cvss_field('vectorString') }}                           as cvss_vector,
        upper(coalesce({{ cvss_field('attackVector') }},
                       {{ cvss_field('accessVector') }}))          as attack_vector,
        (
            select w ->> 'value'
            from jsonb_array_elements(payload -> 'weaknesses') x,
                 jsonb_array_elements(x -> 'description') w
            where w ->> 'value' like 'CWE-%'
            limit 1
        )                                                          as cwe_id,
        -- first vulnerable CPE, e.g. cpe:2.3:o:paloaltonetworks:pan-os:...
        jsonb_path_query_first(
            payload, '$.configurations[*].nodes[*].cpeMatch[*] ? (@.vulnerable == true).criteria'
        ) #>> '{}'                                                 as first_cpe
    from source
)

select
    cve_id,
    vuln_status,
    published_at,
    last_modified_at,
    description,
    cvss_score,
    {{ severity_from_score('cvss_score') }}                        as cvss_severity,
    cvss_version,
    cvss_vector,
    attack_vector,
    cwe_id,
    nullif(split_part(first_cpe, ':', 4), '')                      as cpe_vendor,
    nullif(split_part(first_cpe, ':', 5), '')                      as cpe_product
from parsed
where vuln_status <> 'Rejected'
