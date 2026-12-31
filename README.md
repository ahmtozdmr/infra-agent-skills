# dell-ome-idrac-ops

An **Agent Skill** and zero-dependency Python toolkit for operating **Dell OpenManage Enterprise (OME 4.x)** and **Dell iDRAC9 Redfish** at fleet scale.

## Features

- **OME 4.x REST API Client (`ome_client.py`):** Stdlib-only `X-Auth-Token` session management (login/logout context manager), version & MCP health checks (`test`), paginated device listing (`devices --all`), and paginated alert retrieval (`alerts --all`).
- **iDRAC9 Redfish TSR Collector (`collect_tsr.py`):** Automates `DellLCService.SupportAssistCollection` (`ShareType: Local`) with handling for all three iDRAC9 download behaviors (direct `200` binary stream, `30x` `Location` redirect, and `Payload.HttpHeaders` `Location` header). File names carry a timestamp, so earlier collections are kept.
- **Resilient Redfish Physical Disk Audit (`audit_disks.py`):** Parallel Redfish storage controller & physical drive inspection with **per-controller and per-drive error isolation** so one failing controller/drive never drops remaining drives (or real disk faults) from the report.
- **Optional iDRAC Certificate Check:** Off by default for self-signed iDRACs; set `IDRAC_VERIFY_SSL` to `true` or a CA file path to turn it on.
- **Zero Dependencies & Tested:** Pure Python standard library with unit tests (`python3 -m unittest discover -s tests`).

## Quickstart

```bash
cp .env.example .env
python3 skills/dell-ome-idrac-ops/scripts/ome_client.py test
python3 skills/dell-ome-idrac-ops/scripts/ome_client.py devices --all
python3 skills/dell-ome-idrac-ops/scripts/ome_client.py alerts --top 50
python3 skills/dell-ome-idrac-ops/scripts/audit_disks.py 192.0.2.10 192.0.2.11
python3 skills/dell-ome-idrac-ops/scripts/collect_tsr.py --ip 192.0.2.10 --out-dir tsr_logs
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Installing as an Agent Skill

```bash
mkdir -p .agents/skills
cp -r skills/dell-ome-idrac-ops .agents/skills/
```

## License

MIT — see [LICENSE](LICENSE).
