{#
  NVD can attach several CVSS scores to one CVE (v4.0, v3.1, v3.0, v2, from NIST
  and/or the vendor). Pick one consistently: NIST's own "Primary" score first,
  newest version first, then fall back to any score that exists.
#}
{% macro cvss_field(field) -%}
coalesce(
  {%- set prefs = [
      ('cvssMetricV31', true), ('cvssMetricV40', true), ('cvssMetricV30', true),
      ('cvssMetricV31', false), ('cvssMetricV40', false), ('cvssMetricV30', false),
      ('cvssMetricV2', true), ('cvssMetricV2', false)] %}
  {%- for key, primary in prefs %}
    jsonb_path_query_first(payload, '$.metrics.{{ key }}[*]{{ " ? (@.type == \"Primary\")" if primary else "" }}.cvssData.{{ field }}') #>> '{}'{{ "," if not loop.last }}
  {%- endfor %}
)
{%- endmacro %}

{% macro severity_from_score(score) -%}
case
  when {{ score }} is null then 'UNSCORED'
  when {{ score }} >= 9.0 then 'CRITICAL'
  when {{ score }} >= 7.0 then 'HIGH'
  when {{ score }} >= 4.0 then 'MEDIUM'
  when {{ score }} >  0.0 then 'LOW'
  else 'NONE'
end
{%- endmacro %}
