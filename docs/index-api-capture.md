# OpenSearch calls hushwatch-index must answer (D0 capture)

Captured 2026-12-06 against a **separate throwaway lab** Wazuh 4.14.10
stack (compose project `hushwatch-lab-capture`, its own network, only the
lab dashboard published on `127.0.0.1:15601`), never the live stack. The
lab was removed after the capture (`docker compose down -v`).

## How

- Lab: `lab/capture/compose.yml`. Images pinned by digest, the same
  release as the live stack: `wazuh/wazuh-manager`, `wazuh/wazuh-indexer`,
  `wazuh/wazuh-dashboard` 4.14.10 (digests in the compose file), config
  and lab certificates from a git-ignored checkout of
  `wazuh/wazuh-docker` tag `v4.14.10` (commit `76ddb88b`) under
  `lab/wazuh-docker/`, with the upstream default lab passwords. Memory
  limits on every lab container (manager 2.5 GB, indexer 2 GB with a 1 GB
  heap, dashboard 1 GB, proxy 512 MB). Free memory checked first: the
  Docker VM had about 12 GB available with the live stack running.
- Proxy: `mitmproxy` 12.3.1 (`mitmproxy/mitmproxy`, MIT) in reverse mode
  holds the network alias `wazuh.indexer` and serves the lab indexer's
  own certificate, so Filebeat, the manager's indexer connector and the
  dashboard reach it with their stock settings (TLS verification on). The
  addon `lab/capture/log_requests.py` writes one line per request:
  method, path, query parameter **names**, status, user agent, and the
  shape of the body (index names on `_bulk`/`_msearch` action lines,
  top-level keys, query clause and aggregation types). No headers,
  credentials, documents or certificates are logged.
- Traffic: the stack's own start-up (manager, Filebeat, indexer
  connector, dashboard), then a headless Chromium
  (`mcr.microsoft.com/playwright:v1.65.2-noble`, pinned by digest; script
  `lab/capture/browse.mjs`) logged in to the lab dashboard and opened 20
  app pages (home, threat hunting, discover, dashboards, endpoints,
  vulnerability detection, FIM, SCA, MITRE, rules, decoders, server APIs,
  health check, settings, management, IT hygiene, Office 365, Docker,
  GitHub; `app/aws` does not exist in 4.14 and showed "Application Not
  Found").
- Summary: `lab/capture/summarise.py` (run in the mitmproxy image's
  Python) turned 2,150 logged requests into the table below. Dates in
  index names became `<date>`, document IDs `{id}`. Client: "manager/
  filebeat" is Filebeat (user agent `Go-http-client/1.1`),
  "manager/indexer-connector" is the manager's own indexer connector (no
  user agent; inventory and vulnerability state indices), "dashboard" is
  the dashboard's server (`opensearch-js/1.1.0`). The browser never talks
  to the indexer directly.

## What it shows

- **Filebeat** writes alerts with `POST /_bulk` (`create` actions) to
  `filebeat-7.10.2-<date>`, and an **ingest pipeline** it installs at start
  (`PUT /_ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline`) moves
  them to `wazuh-alerts-4.x-<date>`. Processor types in that pipeline (read
  from the lab indexer): `json`, `date`, `date_index_name`, `geoip`,
  `remove`, `set`. **hushwatch-index must either run this pipeline (at least
  `date_index_name`, `date`, `json`, `set`, `remove`; `geoip` needs a GeoIP
  database) or recognise it.** Filebeat also calls `GET /`,
  `GET /_cat/templates/wazuh`, `PUT /_template/wazuh` (legacy template).
- **Indexer connector** (Wazuh 4.14 inventory and vulnerability state):
  `GET /_cat/health` every few seconds, `PUT /_index_template/{name}`
  (composable templates), `PUT /<index>` with mappings and settings (a 400
  on the second try: already exists), `GET /<index>/_mapping`,
  `GET /<index>-backup/_settings?filter_path=...`. No documents were
  written: the lab had no agents and the vulnerability feed was not
  downloaded during the capture, so the connector's document writes
  (`_bulk` / update by ID, per the spec) are **not in this capture**.
- **Dashboard**: saved objects in `.kibana` (`GET /.kibana/_doc/{id}`,
  `POST /.kibana/_search`, `_update`, `_create`, `_mget`, alias and
  migration calls on first start: `PUT /.kibana_1`, `POST /_aliases`,
  `GET /_alias/.kibana`); the security plugin on almost every request
  (`/_plugins/_security/authinfo` 720 times, `api/account`,
  `permissionsinfo`, `dashboardsinfo`, plus the old
  `/_opendistro/_security/api/account`); `GET /_nodes?filter_path` every
  few seconds; `_field_caps` and `_search` on `wazuh-alerts-*`,
  `wazuh-states-inventory-*`, `wazuh-states-vulnerabilities-*`,
  `wazuh-monitoring-*`, `wazuh-statistics-*`; it also **writes** its own
  indices (`PUT /_template/wazuh-agent`, `/_template/wazuh-statistics`,
  `PUT /wazuh-monitoring-<week>`, `_settings`, `POST /wazuh-statistics-<week>/_bulk`)
  and probes sample-data indices with `HEAD`.
- **Search features used** (union over the dashboard's `_search` bodies):
  query clauses `bool`, `term`, `range`, `exists`, `nested`,
  `match_phrase`, `match_all` (see the table for each
  index pattern); aggregations `date_histogram`, `terms`, `filter`,
  `filters`, `max`, `geohash_grid`, `geo_centroid`. These are the minimum
  hushwatch-index's query translation must cover for the pages visited.

## Gaps (not captured; to do before or in D9)

- Writes by the indexer connector with real agents (inventory, vulnerability
  states), and the dashboard pages that only render with agent data.
- Security plugin administration (users, roles) from the dashboard's
  security pages; snapshot, ISM and alerting plugins.
- Wazuh 5.0, which moves rules to the indexer and will change this list.
- The live stack was not read (no say-so was given for that, and the lab
  answers the question).

## Reproduce (lab only)

From `lab/` (Git Bash; prefix `MSYS_NO_PATHCONV=1` for the `docker run`
lines on Windows). Never point any of this at the live stack.

```
git clone -b v4.14.10 https://github.com/wazuh/wazuh-docker.git wazuh-docker   # git-ignored
(cd wazuh-docker/single-node && docker compose -p hushwatch-lab-certs -f generate-indexer-certs.yml run --rm generator)
mkdir -p out && cat wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/wazuh.indexer.pem \
  wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/wazuh.indexer-key.pem > out/proxy.pem
# capture/lab.env (git-ignored): LAB_INDEXER_PASSWORD, LAB_API_PASSWORD,
# LAB_DASHBOARD_PASSWORD = the upstream defaults in
# wazuh-docker/single-node/docker-compose.yml (they match its internal_users.yml).
(cd capture && docker compose --env-file lab.env up -d)
# wait until https://127.0.0.1:15601/app/login answers, then:
docker run --rm --memory 1500m --network hushwatch-lab-capture --env-file capture/lab.env \
  -v "$PWD/capture/browse.mjs:/work/browse.mjs:ro" -v "$PWD/out:/lab-out" -w /work \
  mcr.microsoft.com/playwright@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5 \
  sh -c 'npm init -y >/dev/null && npm i --silent playwright@1.65.2 && node browse.mjs'
for c in manager indexer proxy dashboard; do echo "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' hushwatch-lab-capture-$c-1) $c"; done > out/clients.txt
docker run --rm -v "$PWD:/lab" --entrypoint python3 \
  mitmproxy/mitmproxy@sha256:2711066c855659b5af8b1dbb84494ed3eff69b42ece439c60b4fe09a2db829d4 \
  /lab/capture/summarise.py /lab/out/requests.jsonl /lab/out/clients.txt > out/endpoints.md
(cd capture && docker compose --env-file lab.env down -v)
```

## Endpoints (sanitised)

| client | method | path | count | statuses | query params | body shape | bulk/msearch targets |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dashboard | GET | `/.kibana` | 2 | 404x2 |  |  |  |
| dashboard | GET | `/.kibana/_doc/{id}` | 596 | 200x302 404x294 |  |  |  |
| dashboard | GET | `/.kibana_1/_refresh` | 1 | 200x1 |  |  |  |
| dashboard | GET | `/_alias/.kibana` | 1 | 404x1 |  |  |  |
| dashboard | GET | `/_cat/plugins` | 1 | 200x1 | format |  |  |
| dashboard | GET | `/_cat/templates` | 1 | 200x1 |  |  |  |
| dashboard | GET | `/_cat/templates/opensearch_dashboards_index_template*` | 1 | 200x1 | format |  |  |
| dashboard | GET | `/_nodes` | 162 | 200x162 | filter_path |  |  |
| dashboard | GET | `/_opendistro/_security/api/account` | 35 | 200x35 |  |  |  |
| dashboard | GET | `/_plugins/_security/api/account` | 60 | 200x60 |  |  |  |
| dashboard | GET | `/_plugins/_security/api/permissionsinfo` | 20 | 200x20 |  |  |  |
| dashboard | GET | `/_plugins/_security/authinfo` | 720 | 200x720 |  |  |  |
| dashboard | GET | `/_plugins/_security/dashboardsinfo` | 58 | 200x58 |  |  |  |
| dashboard | GET | `/_template/wazuh-agent` | 3 | 200x2 404x1 |  |  |  |
| dashboard | GET | `/_template/wazuh-statistics` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/.kibana` | 3 | 200x3 |  |  |  |
| dashboard | HEAD | `/wazuh-alerts-4.x-sample-auditing-policy-monitoring` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-alerts-4.x-sample-security` | 4 | 404x4 |  |  |  |
| dashboard | HEAD | `/wazuh-alerts-4.x-sample-threat-detection` | 3 | 404x3 |  |  |  |
| dashboard | HEAD | `/wazuh-monitoring-2026.49w` | 2 | 200x1 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-browser-extensions-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-groups-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-hardware-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-hotfixes-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-interfaces-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-networks-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-packages-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-ports-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-processes-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-protocols-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-services-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-system-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-inventory-users-sample-wazuh-inventory-agent` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-states-vulnerabilities-sample-wazuh-vulnerabilities` | 1 | 404x1 |  |  |  |
| dashboard | HEAD | `/wazuh-statistics-2026.49w` | 4 | 200x2 404x2 |  |  |  |
| dashboard | POST | `/.kibana/_search` | 136 | 200x136 | _source from rest_total_hits_as_int size | keys:query,seq_no_primary_term; keys:query,seq_no_primary_term,sort; query:bool; query:exists; query:nested; query:range; query:term |  |
| dashboard | POST | `/.kibana/_update/{id}` | 12 | 200x12 | _source_includes if_primary_term if_seq_no refresh | keys:doc |  |
| dashboard | POST | `/_aliases` | 1 | 200x1 |  | keys:actions |  |
| dashboard | POST | `/_mget` | 30 | 200x30 |  | keys:docs |  |
| dashboard | POST | `/wazuh-alerts-*/_field_caps` | 2 | 200x2 | allow_no_indices fields ignore_unavailable |  |  |
| dashboard | POST | `/wazuh-alerts-*/_search` | 46 | 200x46 | ignore_unavailable preference timeout track_total_hits | agg:date_histogram; agg:filter; agg:filters; agg:geo_centroid; agg:geohash_grid; agg:max; agg:terms; keys:_source,aggs,docvalue_fields,from,query,script_fields,size,sort,stored_fields; keys:_source,aggs,docvalue_fields,highlight,query,script_fields,size,sort,stored_fields,version; keys:_source,aggs,docvalue_fields,query,script_fields,size,stored_fields; keys:_source,docvalue_fields,from,query,script_fields,size,sort,stored_fields; query:bool; query:exists; query:match_all; query:match_phrase; query:range |  |
| dashboard | POST | `/wazuh-monitoring-*/_field_caps` | 1 | 200x1 | allow_no_indices fields ignore_unavailable |  |  |
| dashboard | POST | `/wazuh-states-inventory-*/_field_caps` | 2 | 200x2 | allow_no_indices fields ignore_unavailable |  |  |
| dashboard | POST | `/wazuh-states-inventory-*/_search` | 11 | 200x11 | ignore_unavailable preference timeout track_total_hits | agg:date_histogram; agg:max; agg:terms; keys:_source,aggs,docvalue_fields,query,script_fields,size,stored_fields; keys:_source,docvalue_fields,from,query,script_fields,size,sort,stored_fields; query:bool; query:exists; query:match_all; query:match_phrase |  |
| dashboard | POST | `/wazuh-states-vulnerabilities-*/_field_caps` | 2 | 200x2 | allow_no_indices fields ignore_unavailable |  |  |
| dashboard | POST | `/wazuh-states-vulnerabilities-*/_search` | 13 | 200x13 | ignore_unavailable preference timeout track_total_hits | agg:date_histogram; agg:filters; agg:terms; keys:_source,aggs,docvalue_fields,query,script_fields,size,stored_fields; keys:_source,docvalue_fields,from,query,script_fields,size,sort,stored_fields; query:bool; query:match_all; query:match_phrase |  |
| dashboard | POST | `/wazuh-statistics-*/_field_caps` | 1 | 200x1 | allow_no_indices fields ignore_unavailable |  |  |
| dashboard | POST | `/wazuh-statistics-2026.49w/_bulk` | 4 | 200x4 |  |  | index->wazuh-statistics-2026.49w |
| dashboard | PUT | `/.kibana/_create/{id}` | 6 | 201x6 | refresh | keys:config,migrationVersion,references,type,updated_at; keys:index-pattern,migrationVersion,references,type,updated_at |  |
| dashboard | PUT | `/.kibana/_doc/{id}` | 1 | 201x1 | refresh | keys:references,type,updated_at,wazuh-check-updates-available-updates |  |
| dashboard | PUT | `/.kibana_1` | 1 | 200x1 |  | keys:mappings,settings |  |
| dashboard | PUT | `/_template/wazuh-agent` | 1 | 200x1 |  | keys:index_patterns,mappings,order,settings |  |
| dashboard | PUT | `/_template/wazuh-statistics` | 1 | 200x1 |  | keys:index_patterns,mappings,order,settings |  |
| dashboard | PUT | `/wazuh-monitoring-2026.49w` | 1 | 200x1 |  | keys:settings |  |
| dashboard | PUT | `/wazuh-monitoring-2026.49w/_settings` | 2 | 200x2 |  | keys:settings |  |
| dashboard | PUT | `/wazuh-statistics-2026.49w` | 2 | 200x1 400x1 |  | keys:settings |  |
| manager/filebeat | GET | `/` | 3 | 200x3 |  |  |  |
| manager/filebeat | GET | `/_cat/templates/wazuh` | 1 | 200x1 |  |  |  |
| manager/filebeat | GET | `/_ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline` | 1 | 404x1 |  |  |  |
| manager/filebeat | POST | `/_bulk` | 6 | 200x6 |  |  | create->filebeat-7.10.2-<date> |
| manager/filebeat | PUT | `/_ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline` | 1 | 200x1 |  | keys:description,on_failure,processors |  |
| manager/filebeat | PUT | `/_template/wazuh` | 1 | 200x1 |  | keys:index_patterns,mappings,order,settings,version |  |
| manager/indexer-connector | GET | `/_cat/health` | 98 | 200x98 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-browser-extensions-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-browser-extensions-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-groups-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-groups-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-hardware-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-hardware-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-hotfixes-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-hotfixes-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-interfaces-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-interfaces-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-networks-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-networks-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-packages-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-packages-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-ports-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-ports-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-processes-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-processes-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-protocols-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-protocols-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-services-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-services-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-system-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-system-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-users-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-inventory-users-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | GET | `/wazuh-states-vulnerabilities-wazuh.manager-backup/_settings` | 1 | 404x1 | filter_path |  |  |
| manager/indexer-connector | GET | `/wazuh-states-vulnerabilities-wazuh.manager/_mapping` | 1 | 200x1 |  |  |  |
| manager/indexer-connector | PUT | `/_index_template/{id}` | 14 | 200x14 |  | keys:index_patterns,priority,template |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-browser-extensions-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-groups-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-hardware-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-hotfixes-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-interfaces-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-networks-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-packages-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-ports-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-processes-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-protocols-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-services-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-system-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-inventory-users-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
| manager/indexer-connector | PUT | `/wazuh-states-vulnerabilities-wazuh.manager` | 2 | 200x1 400x1 |  | keys:mappings,settings |  |
