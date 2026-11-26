with source as (
    select * from {{ source('raw', 'kev') }}
)

select
    cve_id,
    payload ->> 'vendorProject'                                    as vendor,
    payload ->> 'product'                                          as product,
    payload ->> 'vulnerabilityName'                                as vulnerability_name,
    (payload ->> 'dateAdded')::date                                as date_added,
    (payload ->> 'dueDate')::date                                  as cisa_due_date,
    payload ->> 'requiredAction'                                   as required_action,
    coalesce(payload ->> 'knownRansomwareCampaignUse', 'Unknown') = 'Known'
                                                                   as used_in_ransomware,
    catalog_version
from source
