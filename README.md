# dell-ome-idrac-ops

An **Agent Skill** and zero-dependency Python toolkit for operating **Dell OpenManage Enterprise (OME 4.x)** and **Dell iDRAC9 Redfish** at fleet scale.

## Features

- **OME 4.x REST API Client (`ome_client.py`):** Stdlib-only `X-Auth-Token` session management (login/logout context manager), version/MCP health checks, device listing, and alert retrieval.
- **iDRAC9 Redfish TSR Collector (`collect_tsr.py`):** Automates `DellLCService.SupportAssistCollection` (`ShareType: Local`) with handling for all three iDRAC9 download behaviors (direct `200` binary stream, `30x` `Location` redirect, and `Payload.HttpHeaders` `Location` header).
- **Redfish Physical Disk Health Audit (`audit_disks.py`):** Parallel Redfish storage controller & physical drive health inspection (status, predicted failure, media type, capacity, serial/slot).
- **Safe Operational Guardrails (`SKILL.md`):** Read-only verification first, credential hygiene, SSL handling, and non-disruptive diagnostic workflows.

## Quickstart

```bash
cp .env.example .env
python3 skills/dell-ome-idrac-ops/scripts/ome_client.py test
python3 skills/dell-ome-idrac-ops/scripts/ome_client.py alerts --top 50
python3 skills/dell-ome-idrac-ops/scripts/collect_tsr.py --ip 192.0.2.10 --out-dir tsr_logs
```

## Installing as an Agent Skill

```bash
mkdir -p .agents/skills
cp -r skills/dell-ome-idrac-ops .agents/skills/
```

## License

MIT — see [LICENSE](LICENSE).
