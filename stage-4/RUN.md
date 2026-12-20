# Exposure service

From this directory in PowerShell, build and start a local instance.

```powershell
docker build -t exposure-s4 .
docker run -d --name exposure-s4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-s4
Invoke-RestMethod http://127.0.0.1:8080/health
```

The service uses no outbound connections. Keep it on a trusted interface. The test endpoints can replace state and export credentials without authentication. Protect the database and exports as secrets.

Initialize with POST /_test/reset using a JSON roster of teams, deployments and role tokens. Send application calls with a Bearer token and a distinct Idempotency-Key for each new write. Retry with the same key, path and JSON body. Read GET /summary as ops for the current fleet totals. Plans propose changes. Only scans change installed software.

## Fleet overview

Open [the dashboard](http://127.0.0.1:8080/dashboard), enter the ops token and choose **Open fleet**. The five totals cover all ecosystems. Choose an ecosystem to filter the first 50 matching exposures. **Refresh** keeps your selection. Clear the token to hide fleet data before leaving the screen.

Omitting an ecosystem selects plain. Wren, heron and crane share one slot across deployments moving to the same package and equivalent target version. The planner ranks groups by estimated risk avoided until the next maintenance window, excludes frozen deployments and skips yanked targets. Scores are estimates and may miss better combinations.

## Dependency and history queries

Each release accepts up to ten entries in `requires`. Each entry names a package in the same ecosystem and a version range. The planner checks the resulting versions together, including requirements from packages left in place. Apply each deployment’s upgrades together, then submit the resulting scan.

Use `GET /exposures?as_of=12` to inspect the end of day 12. The `via` field lists every top-level package that reaches the affected package. A cycle without a top-level path has an empty list. The same date parameter works on `GET /summary` and `GET /deployments/{deployment_id}`. The dashboard displays current data.

## Corrections and accepted risk

Scans may arrive up to 14 days late. A late scan corrects that deployment until the next scan and can shift an exposure’s opening date. The fleet day never moves backwards. Report only actual installations. If an upgrade fails and nothing changed, the next plan still uses the last observed version.

Compare `GET /summary?as_of=12` with `GET /summary?as_of=12&known=15` to see how later reports changed the estimate for day 12. The first includes all corrections available now. The second uses only information received by the end of day 15. The same parameters apply to `GET /exposures`.

Feed callers can amend ranges or severity, withdraw an advisory, or report an earlier exploitation date with `since`. Severity changes recalculate deadlines. For a temporary exception, a team or ops can POST a deployment ID, advisory ID, day and inclusive end day to `/acceptances` using the fields `deployment_id`, `advisory_id`, `day` and `until`. The exposure remains visible and contributes zero risk through that date.

## Recovery

Use `docker restart exposure-s4` to restart the same container. Removing it discards its writable layer. To transfer state, save GET /_test/export and POST that JSON unchanged to /_test/import on a compatible instance. The checksum detects accidental edits and provides no authentication.

For a Stage 1 or Stage 2 upgrade, pause writes, export from the old instance and import into the new instance. Check the day and risk before resuming writes. Earlier releases have no requirements. Stage 1 packages become plain and Stage 2 packages retain their ecosystems. Retrying an old request returns its original response, including the original version spelling and record shape. After a Stage 2 import, the exported day is the earliest available date. Earlier queries return HTTP 422.

For Stage 3, follow the same export and import procedure. Existing history remains readable. The exported day becomes the minimum for new scans and for the `known` parameter. Use a fresh database for each new service version.

One process serializes operations. SQLite commits each new command, including keyed refusals, before sending a reply. Startup and import rebuild the in-memory fleet and retry history by replaying the journal in order. Recovery time, storage and retry memory grow with the command history. Run one instance per database.
