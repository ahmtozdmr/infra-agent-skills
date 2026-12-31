---
name: nagios-xi-ops
description: >-
  Safely query, audit, onboard, rename, and manage hosts and services in
  Nagios XI 5.x via REST API v1 with built-in API quirk workarounds and
  zero-dependency Python diagnostic probes (ping, SNMPv2c, NSClient++ check_nt,
  HTTP UI fingerprinting). Use whenever working with Nagios XI automation,
  bulk host/service changes, or fleet monitoring audits.
---

# Nagios XI 5.x Operations Skill

This skill defines safe, repeatable procedures for managing **Nagios XI 5.x**
through its REST API v1 (`scripts/nagios_xi.py`) and zero-dependency network
probes (`scripts/probes.py`).

## 1. Security and Credential Hygiene

- Never hardcode, print, or commit `NAGIOS_API_KEY`, NSClient++ passwords,
  SNMP community strings (other than read-only defaults when explicitly
  requested), or private network inventories in code, logs, or Markdown.
- Read connection details exclusively from `.env` or environment variables
  (`NAGIOS_XI_URL`, `NAGIOS_API_KEY`, `NAGIOS_VERIFY_SSL`).
- Ensure `.env`, `backups/`, and generated reports are excluded via `.gitignore`.

## 2. Mandatory Change & Approval Workflow

Before any write (`POST`, `PUT`, `DELETE`) or `POST system/applyconfig`:

1. **Read-Only Discovery (`GET`):**
   - Query `GET config/host` and `GET objects/hoststatus` (and `GET config/service`
     when services are involved) to verify current state, naming conventions,
     existing IPs (prevent duplicates), and parent hierarchy.
   - Verify live reachability (`ping`, and when applicable `snmp_get`,
     `check_nt`, or `http_fingerprint`) before adding new hosts or services.
2. **Dependency Check (before `DELETE` or rename):**
   - Check whether target host(s) appear in:
     - Another host's `parents` list (dangling parents cause `applyconfig` to fail; reparent children first).
     - Any `config/hostgroup` `members` list.
     - Any `config/service` `host_name` list.
3. **Backup:**
   - Save the exact pre-change JSON of affected hosts/services into `backups/`
     before modifying or deleting anything. `nagios_xi.py backup` saves all
     hosts, services, hostgroups and current host status, and writes nothing if
     any of those calls fails.
4. **User Approval:**
   - Present the exact list of affected hosts/services (and any reparenting)
     and wait for confirmation before executing destructive or production writes
     (unless the user explicitly instructed to proceed without asking).
5. **Batched Write + Single `applyconfig`:**
   - Pass `applyconfig="0"` on every `POST`/`PUT`/`DELETE` call in a batch.
   - Run **one** `POST system/applyconfig` at the end and poll
     `GET system/command/<command_id>` until `status_code` is `"2"` (completed)
     and `result_code` is `"0"`. `apply_config()` does this and raises
     `NagiosXIError` on failure or timeout (needs Nagios XI 5.5.0+).
6. **Post-Write Verification:**
   - Immediately verify writes with `GET config/host` or `GET config/service`.
   - Note: `objects/hoststatus` / `objects/servicestatus` may take 15–30 seconds
     after `applyconfig` for NDOUtils to refresh; use `config/*` for immediate
     write confirmation.

## 3. Nagios XI 5.x REST API Quirks & Workarounds

Keep these real-world Nagios XI 5.x behaviors in mind:

| Quirk | Symptom | Safe Solution |
| --- | --- | --- |
| **`PUT` ignores HTTP body** | `PUT config/host/<name>` returns success or no-op without changing fields. | Send all `PUT` fields in the **URL query string** (`nagios_xi.py`'s `put()` does this automatically) and always verify with `GET`. |
| **Apache `HTTP 403` on spaces/colons** | `PUT config/service/<cfg>/<desc>` fails with `403` when `<desc>` contains spaces or `:` (e.g. `Disk E:`). | Use `POST config/service` under a dedicated `config_name` instead of `PUT` on the encoded path. |
| **Apache `HTTP 414 Request-URI Too Long`** | `PUT config/hostgroup/<group>` fails when member list exceeds URL length (~300+ hosts). | Assign services via a dedicated `config_name` with explicit `host_name` list instead of expanding the oversized hostgroup via `PUT`. |
| **`DELETE config/service` shared-service hazard** | Deleting `config/service/<custom_cfg>/<desc>` can delete a shared service with the same `<desc>` in another `config_name`. | Avoid `DELETE config/service` on any `service_description` that also exists in a shared template/config. Back up `config/service` first. |
| **Single-item vs list JSON** | `objects/*` returns a `dict` when 1 item matches and a `list` when >1 match. | Always normalize with `normalize_list()` before iterating. |

## 4. Standard Host Creation Defaults

When creating standard monitored hosts (adjust to match the target site's existing hosts):

```python
payload = {
    "host_name": host_name,
    "address": ip_address,
    "parents": parent_host,  # omit if root/gateway
    "use": "linux-server",
    "check_command": "check-host-alive!!!!!!!!",
    "max_check_attempts": "5",
    "check_period": "24x7",
    "notification_interval": "60",
    "notification_period": "24x7",
    "contact_groups": "admins",  # match existing site contact_groups
    "register": "1",
    "applyconfig": "0",
}
```

## 5. Common Workflows

### A. Safe Host Rename
Nagios XI REST API does not offer an atomic rename endpoint. Perform renames safely:
1. Verify zero collisions with target names and check `parents`, `hostgroup`, and `service` dependencies.
2. Back up all source host definitions to `backups/`.
3. `POST config/host` for every new name (`applyconfig="0"`). Abort before deleting if any `POST` fails.
4. Reparent any child hosts or update service/hostgroup references if needed.
5. `DELETE config/host/<old_name>` (`applyconfig="0"`).
6. Run `POST system/applyconfig`, wait for `result_code == "0"`, and verify `GET config/host` confirms all new names exist with identical `address`/`parents` and 0 old names remain.

### B. Device Verification Before Onboarding (`scripts/probes.py`)
Do not onboard an IP solely because it responds to ping when the device role is uncertain:
- **UPS / Smart PDU / Appliance:** Run `http_fingerprint(ip)` to check `HTTP 80/443`, `Server`, `WWW-Authenticate`, and `<title>` (e.g., distinguishing a UPS web UI or Smart PDU login from an unrelated embedded controller or NTP server).
- **Server Out-of-Band (iDRAC / BMC):** Run `snmp_get(ip, "1.3.6.1.4.1.674.10892.5.1.3.12.0")` (or `sysDescr` `1.3.6.1.2.1.1.1.0`) to confirm SNMP reachability and hardware model before assigning SNMP service checks. `None` means no reply; `SNMPError` means the agent replied but has no value for that OID.
- **Windows Server (NSClient++ `12489`):** Use `check_nt_query()` to probe live disks (`C`–`I`), memory, and Windows service states before creating alarms—never add blind alarms for non-existent drives or services.

### C. Fleet Template Compliance Audit
1. Group existing hosts by site prefix and classify device roles (firewall, core switch, server, BMC/iDRAC, UPS, access switches, edge devices).
2. Account for naming variants (e.g., `EDGE_FIREWALL` vs `FIREWALL`, `ACCESS_SWITCH` vs `SWITCH`) and legacy/converted sites before flagging gaps.
3. Ping-scan only truly missing candidate IPs, cross-check against existing Nagios IPs to avoid duplicates, and report `UP` candidates separately from `DOWN` ones.
