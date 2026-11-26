-- Sanity check on the risk score: the lowest-scoring P1 should still outrank the median P4.
with p1 as (select min(risk_score) s from {{ ref('fct_vuln_priority') }} where priority_tier = 'P1'),
     p4 as (select percentile_cont(0.5) within group (order by risk_score) s
            from {{ ref('fct_vuln_priority') }} where priority_tier = 'P4')
select * from p1, p4 where p1.s <= p4.s
