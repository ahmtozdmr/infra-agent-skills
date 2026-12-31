# infra-agent-skills

Agent skills for running servers: Dell hardware, OpenVPN, Zabbix, Nagios XI, Linux storage and Rust code audits.

Each skill is a folder with a `SKILL.md`, which tells an AI agent how to do the job safely, and small Python scripts that also work on their own. The scripts need Python 3.10 or newer and no packages.

[Türkçe](#türkçe)

| Skill | What it does | Changes anything? |
| --- | --- | --- |
| [`dell-ome-idrac-ops`](skills/dell-ome-idrac-ops) | Lists devices and alerts from OpenManage Enterprise, checks physical disks and collects TSR logs over iDRAC9 Redfish | Starts a log collection on the iDRAC |
| [`openvpn-ca-ops`](skills/openvpn-ca-ops) | Reads OpenVPN logs, status files and the EasyRSA index to explain failed connections and find expiring certificates | The script no; the guide covers revoking clients |
| [`zabbix-multi-ops`](skills/zabbix-multi-ops) | Queries several Zabbix servers and saves hosts, groups, templates and triggers to JSON | The script no |
| [`nagios-xi-ops`](skills/nagios-xi-ops) | Nagios XI 5.x REST client, with ping, SNMP, NSClient++ and HTTP probes | The commands no; the guide covers changes, with a backup and your approval first |
| [`linux-fleet-storage-audit`](skills/linux-fleet-storage-audit) | Checks mounts, disk usage and `/etc/fstab` on many servers over SSH | No |
| [`rust-security-audit`](skills/rust-security-audit) | Runs gitleaks, cargo-audit, cargo-deny and clippy where installed, and points out code worth reading | No |

## Install

Copy the skills you want into the skills folder of your agent:

```bash
git clone https://github.com/ahmtozdmr/infra-agent-skills
mkdir -p .agents/skills
cp -r infra-agent-skills/skills/zabbix-multi-ops .agents/skills/
```

## Use a script on its own

The Dell, Zabbix and Nagios scripts read their connection details from `.env` in the current folder. Start from the example of that skill:

```bash
cp skills/zabbix-multi-ops/.env.example .env
python3 skills/zabbix-multi-ops/scripts/zabbix_client.py problems
```

The others take everything on the command line; `--help` shows the options:

```bash
python3 skills/openvpn-ca-ops/scripts/openvpn_audit.py --log openvpn.log --index pki/index.txt
python3 skills/linux-fleet-storage-audit/scripts/fleet_storage_audit.py --user ubuntu --hosts 192.0.2.10 --expect-mount /data1:400
```

## Before you use it

- Use a read-only account or token wherever the system has one.
- Never commit `.env`, backups or reports; `.gitignore` leaves them out here.
- iDRAC certificates are not checked by default, because most iDRACs have a self-signed one. `IDRAC_VERIFY_SSL` turns the check on.
- Addresses and names in this repository are documentation examples.

## Tests

```bash
python3 -m unittest discover -s tests
```

The tests use sample data and stand-ins, not real servers.

## Türkçe

Sunucu yönetimi için agent skill'leri: Dell donanımı, OpenVPN, Zabbix, Nagios XI, Linux diskleri ve Rust kod denetimi. Her klasörde yapay zekâ aracına işi güvenle nasıl yapacağını anlatan bir `SKILL.md` ve tek başına da çalışan küçük Python betikleri var. Python 3.10 yeterli, ek paket gerekmez.

Kurmak için istediğiniz skill'in klasörünü aracınızın skill klasörüne kopyalayın. Dell, Zabbix ve Nagios betikleri bağlantı bilgilerini bulunduğunuz klasördeki `.env` dosyasından okur; örneği her skill'in içindeki `.env.example` dosyasıdır. Mümkünse salt okunur hesap kullanın.

## License

[MIT](LICENSE)
