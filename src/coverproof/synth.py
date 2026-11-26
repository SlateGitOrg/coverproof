"""Seeded generator for the synthetic telemetry used by the demo and the tests.

Everything here is synthetic. The inventory has 120 hosts: 100 Windows hosts in four OUs and 20
Linux hosts. Five streams are generated; DNS is declared in rules but has no telemetry.

Planted conditions the assessment must recover:

* ``process.command_line`` is missing for every Windows process event in OU ``Stores``
  (45 of 100 Windows hosts, equal event counts per host, so overall fill is exactly 0.55);
* PowerShell script block logging reaches 70 of 100 Windows hosts (``host index % 10 >= 3``);
* ``process.parent.executable`` is absent on one process event in 20 (fill 0.95);
* the web proxy and the auditd stream each miss a few hosts (coverage 0.90 and 0.95), and
  ``user_agent.original`` is absent on one proxy event in 20;
* the security stream names the subject SID ``subject.sid``; no registry alias maps
  ``SubjectUserSid`` to it.

Run ``python -m coverproof.synth --out DIR`` to write ``inventory.csv``, ``baseline.jsonl`` and
``telemetry/<stream>.jsonl``. The output is a pure function of the seed.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .registry import Asset

SEED = 11

WINDOWS_OUS = (
    ("Stores", "STO", 45),
    ("Corporate", "COR", 25),
    ("Warehouse", "WHS", 20),
    ("Servers", "SRV", 10),
)
LINUX_OU = "Linux"
LINUX_HOSTS = 20

PROCESS_PER_HOST = 60
SECURITY_PER_HOST = 30
POWERSHELL_PER_HOST = 40
AUDITD_PER_HOST = 100
PROXY_PER_HOST = 40

BASELINE_COUNTS = (
    ("win_process", 600),
    ("win_security", 400),
    ("win_powershell", 300),
    ("linux_auditd", 300),
    ("web_proxy", 400),
)

JUMP_SID = "S-1-5-21-1004336348-1177238915-682003330-1107"
SYSTEM_SID = "S-1-5-18"
USERS = ("jsmith", "mlopez", "akhan", "tnguyen", "rpatel", "dwilliams", "sbrown", "kmuller")

_EPOCH = datetime(2026, 3, 2, 6, 0, 0, tzinfo=UTC)

SYS = "C:\\Windows\\System32\\"
EXPLORER = "C:\\Windows\\explorer.exe"
CMD = SYS + "cmd.exe"
PSH = SYS + "WindowsPowerShell\\v1.0\\powershell.exe"
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"

# (weight, image, parent, command line)
PROCESS_TEMPLATES: tuple[tuple[int, str, str, str], ...] = (
    (5, EXPLORER, SYS + "userinit.exe", "C:\\Windows\\Explorer.EXE"),
    (
        20,
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        EXPLORER,
        '"chrome.exe" --type=renderer --lang=en-US',
    ),
    (
        10,
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        EXPLORER,
        '"msedge.exe" --type=utility --lang=en-US',
    ),
    (
        15,
        SYS + "svchost.exe",
        SYS + "services.exe",
        "C:\\Windows\\system32\\svchost.exe -k netsvcs -p",
    ),
    (5, CMD, EXPLORER, "cmd.exe /c dir C:\\Users"),
    (6, PSH, EXPLORER, "powershell.exe -NoLogo -NoProfile"),
    (
        3,
        PSH,
        "C:\\Windows\\CCM\\CcmExec.exe",
        "powershell.exe -ExecutionPolicy Bypass -File C:\\Windows\\CCM\\Scripts\\inventory.ps1",
    ),
    (3, SYS + "rundll32.exe", EXPLORER, "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"),
    (2, SYS + "schtasks.exe", CMD, "schtasks.exe /query /fo list"),
    (1, SYS + "wevtutil.exe", CMD, "wevtutil.exe qe Security /c:5 /f:text"),
    (6, OFFICE + "OUTLOOK.EXE", EXPLORER, '"OUTLOOK.EXE" /recycle'),
    (4, OFFICE + "WINWORD.EXE", EXPLORER, '"WINWORD.EXE" /n'),
    (4, OFFICE + "EXCEL.EXE", EXPLORER, '"EXCEL.EXE" /e'),
    (6, "C:\\Users\\Public\\Teams\\Teams.exe", EXPLORER, "Teams.exe --processStart"),
    (5, SYS + "conhost.exe", CMD, "conhost.exe 0xffffffff -ForceV1"),
    (4, SYS + "taskhostw.exe", SYS + "svchost.exe", "taskhostw.exe {222A245B}"),
    (2, SYS + "ipconfig.exe", CMD, "ipconfig /all"),
)

SCRIPT_BLOCKS = (
    "Get-ChildItem C:\\Users | Sort-Object LastWriteTime",
    "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
    "Import-Module ActiveDirectory",
    "Get-Service | Where-Object Status -eq Running",
    "$env:COMPUTERNAME",
    "Get-WinEvent -LogName System -MaxEvents 20",
    "Test-NetConnection -ComputerName intranet.example.test -Port 443",
    "function prompt { 'PS ' + (Get-Location) + '> ' }",
)

# (weight, image, args, parent)
AUDITD_TEMPLATES: tuple[tuple[int, str, str, str], ...] = (
    (10, "/usr/bin/ls", "ls -la /var/log", "/bin/bash"),
    (8, "/usr/sbin/cron", "cron -f", "/usr/lib/systemd/systemd"),
    (8, "/bin/bash", "-bash", "/usr/sbin/sshd"),
    (
        10,
        "/usr/bin/python3",
        "python3 /opt/app/worker.py --queue default",
        "/usr/lib/systemd/systemd",
    ),
    (6, "/usr/bin/curl", "curl -s http://localhost:8080/health", "/usr/bin/python3"),
    (4, "/usr/bin/sudo", "sudo -l", "/bin/bash"),
    (4, "/usr/bin/crontab", "crontab -l", "/bin/bash"),
    (6, "/usr/bin/systemctl", "systemctl status nginx", "/bin/bash"),
    (4, "/usr/bin/apt", "apt list --upgradable", "/bin/bash"),
    (6, "/bin/sh", "sh -c /usr/lib/update-notifier/apt-check", "/usr/bin/python3"),
    (3, "/usr/bin/tee", "tee /var/log/backup.log", "/bin/bash"),
    (
        3,
        "/usr/bin/wget",
        "wget -q https://repo.internal.test/pkg.deb -O /var/cache/pkg.deb",
        "/bin/bash",
    ),
)

PROXY_DOMAINS = (
    "www.office.com",
    "github.com",
    "login.microsoftonline.com",
    "update.microsoft.com",
    "cdn.jsdelivr.net",
    "slack.com",
    "teams.microsoft.com",
)
PROXY_PATHS = (
    "/",
    "/api/v1/me",
    "/static/app.js",
    "/download/update.cab",
    "/org/repo/archive/main.zip",
    "/v2/status",
)
USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/125.0",
    "Microsoft-Delivery-Optimization/10.0",
    "Windows-Update-Agent/10.0.19045",
)


def build_inventory() -> list[Asset]:
    assets = [
        Asset(f"WIN-{code}-{n:03d}", "windows", ou)
        for ou, code, count in WINDOWS_OUS
        for n in range(1, count + 1)
    ]
    assets += [Asset(f"LNX-{n:03d}", "linux", LINUX_OU) for n in range(1, LINUX_HOSTS + 1)]
    return assets


class _Generator:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.tick = 0

    def stamp(self) -> str:
        self.tick += 1
        moment = _EPOCH + timedelta(seconds=self.tick * 7)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    def pick(self, items: Sequence[tuple[Any, ...]]) -> tuple[Any, ...]:
        total = sum(item[0] for item in items)
        point = self.rng.random() * total
        for item in items:
            point -= item[0]
            if point < 0:
                return item
        return items[-1]

    def choice(self, items: Sequence[Any]) -> Any:
        return items[int(self.rng.random() * len(items))]

    def between(self, low: int, high: int) -> int:
        """Integer in ``[low, high)``; built on ``random()`` only, whose stream is stable."""
        return low + int(self.rng.random() * (high - low))

    def internal_ip(self) -> str:
        return f"10.{self.between(1, 40)}.{self.between(0, 255)}.{self.between(1, 255)}"

    # --- one event per stream ---------------------------------------------------------------

    def process(
        self, host: str, *, command_line: bool = True, parent: bool = True
    ) -> dict[str, Any]:
        _, image, parent_image, cmd = self.pick(PROCESS_TEMPLATES)
        proc: dict[str, Any] = {"pid": self.between(400, 9000), "executable": image}
        if command_line:
            proc["command_line"] = cmd
        if parent:
            proc["parent"] = {"executable": parent_image}
        user = f"CORP\\{self.choice(USERS)}"
        return {
            "@timestamp": self.stamp(),
            "host": {"name": host},
            "event": {"code": 1},
            "process": proc,
            "user": {"name": user},
        }

    def security(self, host: str) -> dict[str, Any]:
        failure = self.rng.random() < 0.08
        user = self.choice(USERS)
        ip = self.internal_ip()
        subject = SYSTEM_SID
        if failure:
            code = 4625
            logon_type = 3 if self.rng.random() < 0.7 else 2
            package, key_length, process = "NTLM", 0, "NtLmSsp"
            sub_status = "0xC000006A" if self.rng.random() < 0.6 else "0xC0000064"
        else:
            code = 4624
            sub_status = "0x0"
            point = self.rng.random()
            if point < 0.30:
                logon_type, package, key_length, process = 2, "Negotiate", 0, "User32"
            elif point < 0.70:
                logon_type, process = 3, "NtLmSsp"
                if self.rng.random() < 0.4:
                    package, key_length = "NTLM", 128
                else:
                    package, key_length, process = "Kerberos", 0, "Kerberos"
            elif point < 0.80:
                logon_type, package, key_length, process = 5, "Negotiate", 0, "Advapi"
            elif point < 0.88:
                logon_type, package, key_length, process = 7, "Negotiate", 0, "User32"
            else:
                logon_type, package, key_length, process = 10, "Negotiate", 0, "User32"
                subject = JUMP_SID
        return {
            "@timestamp": self.stamp(),
            "host": {"name": host},
            "event": {"code": code},
            "logon": {
                "type": logon_type,
                "process": process,
                "auth_package": package,
                "key_length": key_length,
                "sub_status": sub_status,
            },
            "subject": {"sid": subject},
            "target": {"user": user},
            "source": {"ip": ip},
        }

    def powershell(self, host: str) -> dict[str, Any]:
        return {
            "@timestamp": self.stamp(),
            "host": {"name": host},
            "event": {"code": 4104},
            "powershell": {"script_block_text": self.choice(SCRIPT_BLOCKS)},
        }

    def auditd(self, host: str) -> dict[str, Any]:
        _, image, args, parent = self.pick(AUDITD_TEMPLATES)
        return {
            "@timestamp": self.stamp(),
            "host": {"name": host},
            "event": {"action": "executed"},
            "process": {
                "pid": self.between(400, 40000),
                "executable": image,
                "args": args,
                "parent": {"executable": parent},
            },
            "user": {"name": self.choice(("root", "deploy", "svc-app"))},
        }

    def proxy(self, host: str, *, user_agent: bool = True) -> dict[str, Any]:
        domain = self.choice(PROXY_DOMAINS)
        path = self.choice(PROXY_PATHS)
        method = "POST" if self.rng.random() < 0.1 else "GET"
        agent = self.choice(USER_AGENTS)
        event: dict[str, Any] = {
            "@timestamp": self.stamp(),
            "host": {"name": host},
            "http": {"request": {"method": method}},
            "url": {"domain": domain, "path": path, "full": f"https://{domain}{path}"},
        }
        if user_agent:
            event["user_agent"] = {"original": agent}
        return event


def _jsonl(path: Path, events: Sequence[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, separators=(",", ":")) + "\n")


def generate(out: Path, seed: int = SEED) -> dict[str, int]:
    """Write the inventory, telemetry streams and baseline into ``out``; return event counts."""
    out = Path(out)
    (out / "telemetry").mkdir(parents=True, exist_ok=True)
    gen = _Generator(seed)
    assets = build_inventory()
    windows = [a for a in assets if a.platform == "windows"]
    linux = [a for a in assets if a.platform == "linux"]

    with (out / "inventory.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["host", "platform", "ou"])
        writer.writerows((a.host, a.platform, a.ou) for a in assets)

    streams: dict[str, list[dict[str, Any]]] = {
        "win_process": [],
        "win_security": [],
        "win_powershell": [],
        "linux_auditd": [],
        "web_proxy": [],
    }
    for index, asset in enumerate(windows):
        stores = asset.ou == "Stores"
        for i in range(PROCESS_PER_HOST):
            streams["win_process"].append(
                gen.process(asset.host, command_line=not stores, parent=i % 20 != 0)
            )
        for _ in range(SECURITY_PER_HOST):
            streams["win_security"].append(gen.security(asset.host))
        if index % 10 >= 3:
            for _ in range(POWERSHELL_PER_HOST):
                streams["win_powershell"].append(gen.powershell(asset.host))
    for asset in linux[:-1]:
        for _ in range(AUDITD_PER_HOST):
            streams["linux_auditd"].append(gen.auditd(asset.host))
    for index, asset in enumerate(assets):
        if index % 10 == 9:
            continue
        for i in range(PROXY_PER_HOST):
            streams["web_proxy"].append(gen.proxy(asset.host, user_agent=i % 20 != 0))

    for stream, events in streams.items():
        _jsonl(out / "telemetry" / f"{stream}.jsonl", events)

    emitters = {
        "win_process": [a.host for a in windows],
        "win_security": [a.host for a in windows],
        "win_powershell": [a.host for a in windows],
        "linux_auditd": [a.host for a in linux[:-1]],
        "web_proxy": [a.host for i, a in enumerate(assets) if i % 10 != 9],
    }
    builders = {
        "win_process": gen.process,
        "win_security": gen.security,
        "win_powershell": gen.powershell,
        "linux_auditd": gen.auditd,
        "web_proxy": gen.proxy,
    }
    baseline: list[dict[str, Any]] = []
    for stream, count in BASELINE_COUNTS:
        for _ in range(count):
            host = gen.choice(emitters[stream])
            baseline.append({"stream": stream, **builders[stream](host)})
    _jsonl(out / "baseline.jsonl", baseline)

    counts = {stream: len(events) for stream, events in streams.items()}
    counts["baseline"] = len(baseline)
    return counts


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write synthetic telemetry samples.")
    parser.add_argument("--out", type=Path, required=True, help="output directory")
    parser.add_argument("--seed", type=int, default=SEED, help=f"random seed (default {SEED})")
    args = parser.parse_args(argv)
    counts = generate(args.out, args.seed)
    telemetry = sum(v for k, v in counts.items() if k != "baseline")
    print(
        f"wrote {telemetry} telemetry events across {len(counts) - 1} streams and "
        f"{counts['baseline']} baseline events to {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
