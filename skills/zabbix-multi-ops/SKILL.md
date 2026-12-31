---
name: zabbix-multi-ops
description: >-
  Safely query, audit, back up, and manage one or more Zabbix servers via the
  Zabbix JSON-RPC API using named .env profiles. Use whenever managing multiple
  Zabbix instances, inspecting active problems, exporting host inventories, or
  automating safe configuration updates.
---

# Zabbix Multi-Instance Operations Skill

This skill guides safe Zabbix JSON-RPC automation across multiple environments
using `scripts/zabbix_client.py`.

## 1. Multi-Instance Configuration

Keep all instances in a single local `.env` (never committed) using uppercase
prefixes:
- Default profile: `ZABBIX_URL`, `ZABBIX_API_TOKEN` (or `ZABBIX_USER` + `ZABBIX_PASSWORD`)
- Named profile (`--profile secondary`): `SECONDARY_ZABBIX_URL`, `SECONDARY_ZABBIX_API_TOKEN`

Always confirm which `--profile` is active before running any write call so a
change is never sent to the wrong Zabbix server.

## 2. Zabbix 6.4+ & 7.x API Notes

- **Bearer Header Preferred:** Zabbix 6.4+ deprecates the JSON body `"auth"`
  field and Zabbix 7.2 removes it; send `Authorization: Bearer <token>` on all
  authenticated calls (`apiinfo.version` must be called **without** an
  `Authorization` header).
- **Safe Mutation Workflow:**
  1. Read-only `host.get` / `problem.get` / `template.get` first.
  2. Export affected objects to `backups/` via `zabbix_client.py backup`.
  3. List affected host IDs/names and obtain user confirmation before calling
     `host.create`, `host.update`, `host.delete`, or `event.acknowledge`.
  4. Verify the final state with a follow-up `*.get` query.
