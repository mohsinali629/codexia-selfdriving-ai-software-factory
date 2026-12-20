# Exposure service

From this directory in PowerShell, build and start a local instance.

```powershell
docker build -t exposure-s1 .
docker run -d --name exposure-s1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-s1
Invoke-RestMethod http://127.0.0.1:8080/health
```

The service uses no outbound connections. Keep it on a trusted interface. The test endpoints can replace state and export credentials without authentication. Protect the database and exports as secrets.

Initialize with POST /_test/reset using a JSON roster of teams, deployments and role tokens. Send application calls with a Bearer token and a distinct Idempotency-Key for each new write. Retry with the same key, path and JSON body. Read GET /summary as ops for the current fleet totals. Plans propose changes. Only scans change installed software.

## Recovery

Use `docker restart exposure-s1` to restart the same container. Removing it discards its writable layer. To transfer state, save GET /_test/export and POST that JSON unchanged to /_test/import on a compatible instance. The checksum detects accidental edits and provides no authentication.

One process serializes operations. SQLite commits each new command, including state-dependent refusals, before sending a reply. Startup and import rebuild the in-memory fleet and retry history by replaying the journal in order. Recovery time, storage and retry memory grow with the command history. Run one instance per database.
