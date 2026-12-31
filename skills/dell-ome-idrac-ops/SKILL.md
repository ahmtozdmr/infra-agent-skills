---
name: dell-ome-idrac-ops
description: >-
  Query Dell OpenManage Enterprise (OME 4.x) REST API and Dell iDRAC9 Redfish
  endpoints to audit physical disk health, inspect alerts, export inventory,
  and collect SupportAssist/TSR diagnostic bundles safely. Use whenever
  managing Dell PowerEdge fleets, diagnosing hardware/disk failures, or
  automating TSR log collection.
---

# Dell OpenManage Enterprise & iDRAC9 Operations Skill

This skill standardizes safe, repeatable operations across **Dell OpenManage
Enterprise (OME 4.x)** and **iDRAC9 Redfish** using the stdlib-only scripts in
`scripts/`.

## 1. Security & Hygiene

- Never embed, print, or commit `OME_PASSWORD`, `IDRAC_PASSWORD`, `X-Auth-Token`,
  Service Tags, private IP inventories, or TSR `.zip` archives.
- Always load credentials from `.env` or environment variables.
- iDRAC certificates are not checked by default, because iDRACs ship self-signed
  ones. Where they are signed by a CA, set `IDRAC_VERIFY_SSL=true` or to the CA
  file path, so `IDRAC_PASSWORD` is only sent to a verified iDRAC.
- Always close OME sessions (`DELETE /api/SessionService/Sessions('<id>')`) via
  the `OMEClient` context manager to avoid exhausting OME's concurrent API
  session limit.

## 2. OME 4.x API Patterns & Quirks

- **Authentication:** `POST /api/SessionService/Sessions` with
  `{"UserName", "Password", "SessionType": "API"}` returns `X-Auth-Token` in
  response headers. Pass `X-Auth-Token` on all subsequent calls.
- **Pagination:** OME endpoints cap page sizes; use `$top` and `$skip` (or
  follow `@odata.nextLink`) when enumerating large fleets.
- **Built-in MCP Health (OME 4.8+):** Check `GET /mcphealth/live` to verify
  whether the appliance's MCP endpoint is active.

## 3. iDRAC9 Redfish TSR Collection (`scripts/collect_tsr.py`)

When collecting a Tech Support Report (SupportAssist Collection) via Redfish:
- Endpoint:
  `POST /redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellLCService/Actions/DellLCService.SupportAssistCollection`
- Payload: `{"ShareType": "Local", "DataSelectorArrayIn": ["HWData", "TTYLogs"]}`
  (add `"OSAppData"` or `"DebugLogs"` only when vendor support requests them).
- **Important iDRAC9 Download Quirks:** Different iDRAC9 firmware versions expose
  the completed ZIP in three different ways when polling the task `Location`:
  1. Direct `HTTP 200` with `Content-Type: application/zip` or `octet-stream`.
  2. `HTTP 301/302/303/307/308` with a `Location` header pointing to the ZIP.
  3. `HTTP 200` JSON with `TaskState == "Completed"` and the download URI inside
     either the HTTP `Location` header or `Payload.HttpHeaders`.
  `scripts/collect_tsr.py` handles all three automatically.
- Each archive is saved as `<label>_<ip>_TSR_<date>_<time>.zip`, so an earlier
  collection is never overwritten.
- Poll patiently (`10–15s` interval, up to `15 min` timeout); never launch
  concurrent TSR jobs on the same iDRAC.

## 4. Physical Disk Health Audits (`scripts/audit_disks.py`)

- Always inspect both `Status.Health` and `PredictedMediaLifeLeftPercent` /
  `FailurePredicted` on `/redfish/v1/Systems/System.Embedded.1/Storage/*`.
- Distinguish between `Critical` (failed/offline), `Warning` (predictive
  failure or degraded RAID), and `OK`.
- Require explicit user confirmation before any state-changing Redfish action
  (LED blink, firmware update, power cycle, virtual media mount, or config reset).
