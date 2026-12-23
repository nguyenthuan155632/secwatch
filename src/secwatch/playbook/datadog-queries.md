# Datadog Query Notes

Field semantics and query patterns observed in this deployment's production telemetry. Keep this file specific to your environment and update it as you learn. Entries are leads, not facts. Revalidate each one against current data with a bounded query before relying on it. Use the connector's DDSQL guidance (`list_datadog_skills`, `load_datadog_skill`) for syntax.

## Connector

- Server `datadog` (`https://mcp.datadoghq.com/v1/mcp`). Main log tools are `analyze_datadog_logs` (DDSQL) and `search_datadog_logs`. Only read tools are permitted. The runner lists them in `READ_TOOLS` in `gate.py`.
- Security Signals, security findings and threat-intelligence indicators are readable only when the MCP URL requests the `security` toolset (`…/v1/mcp?toolsets=core,security`). Without it no Signals reader is exposed and Signals stays out of the assigned checks. AppSec attributes on spans are readable either way. See playbook section 4.

## Sources

- Record your usual sources here (for example `nginx`, `ruby`, `nodejs`). Discover the current inventory each run anyway, including audit feeds.

## Nginx

- Access events carry `uri:` in the message, `@status` and `@forwardedfor`. They lack `@http.url_details.path` and `@http.useragent`.
- Quote path phrases. A quoted `"uri:/path"` phrase can match events that the unquoted form misses entirely.
- Path-probe set, as quoted `uri:` phrases on `source:nginx`: `/.env`, `/.git`, `/wp-login`, `/wp-admin`, `/phpmyadmin`, `/xmlrpc.php`, `/cgi-bin`, `/actuator`, `/etc/passwd`, `/adminer`, `/vendor/phpunit`, `/.aws`, `/server-status`, `/boaform`, `/HNAP1`, `/.svn`, `/id_rsa`.
- Also check encoded traversal and SQL probes (`%2e%2e`, `union select`) in edge logs. Check `shell.php` in both access and error messages. Error logs may carry an `open()` path with no `uri:` field. Some failed probes are visible only this way.
- Avoid bare `.env` and `.aws` across all sources, and avoid `..%2f` and `uri:/owa/`. Tokenization matched unrelated traffic, including normal login and OAuth URLs. Login, logout, registration and authorization routes are ordinary surfaces, so judge behavior on them by context.

## Enumeration and brute force

- Group short-bucket 404s by verified client and distinct paths even when fixed probes return zero. One observed enumeration burst produced hundreds of 404s across hundreds of unrelated paths in a few seconds. Verify path mix, cadence and outcomes before classifying enumeration.
- A per-client denied-login threshold (for example 90 in 30 minutes) is triage only. Investigate credible sequences below it too.

## Distributed clients

- A per-address top-N list never shows a client that changes address on every request. Group server spans by `@http.useragent` with a count and the cardinality of `@http.client_ip`, first across all production services, then by service and status for a string that stands out.
- Group on the raw string. The parsed browser family puts a truncated or hand-typed browser string in the same group as real browsers.
- To see what such a client wrote, take the trace IDs of its requests and group the other spans of those traces by operation and resource. Database inserts and object-store writes in them are its effects. The same join shows which tables its reads touched.
- Spans are sampled, so these counts are floors. Use them to name the signature, then count on the request log when it carries the user agent.

## Standing checks

Checks that every scan runs and answers by name. Write one bullet per check: a short name, the query or condition, and what makes it a flag, for example `- admin-signin-abroad: sign-ins of staff accounts by country. Flag any country outside the usual list.` Each check gets one line in the report's Coverage section that ends in `OK` or `Flag`. Leave the list empty when you have none.
