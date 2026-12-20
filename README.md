![VULDEC202026SCAN](assets/social-preview.png)

# Dec 2026 vulnerability checkers

Read-only checks for three actively exploited CVEs. Neither script changes the systems it checks.

| CVE | Product | Script | Fix |
|---|---|---|---|
| CVE-2026-142748 (NemesIIS) | ASP.NET on .NET Framework 3.5/4.x via IIS | `Check-IIS-Dec2026.ps1` | Dec 8 2026 .NET Framework update + reboot |
| CVE-2026-105519 | IIS (Forms auth + config access rules) | `Check-IIS-Dec2026.ps1` | Dec 10 2026 out-of-band Windows update + reboot |
| CVE-2026-151754 | Barracuda Email Security Gateway | `check-barracuda-esg-cve-2026-151754.sh` | BNSF-40690 (9.2–9.4.x); 9.1.x and older: upgrade to 9.4.0.033 |

Both IIS fixes are needed. The Dec 8 .NET update does not fix CVE-2026-105519.

## IIS / Windows: `Check-IIS-Dec2026.ps1`

Run it on each Windows server from an elevated PowerShell prompt:

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-IIS-Dec2026.ps1            # 30-day lookback
powershell -ExecutionPolicy Bypass -File .\Check-IIS-Dec2026.ps1 -Days 45 -OutDir C:\IR
powershell -ExecutionPolicy Bypass -File .\Check-IIS-Dec2026.ps1 -SkipLogs  # skip IIS log scan
```

What it checks:

1. **Patch state.** Compares the OS build/UBR and installed KBs (Get-HotFix plus Windows Update history) with the Dec 10 fix. Compares the System.Web.dll version and the Dec 8 .NET KBs with the NemesIIS fix. Flags a pending reboot. Server 2012/2012 R2 have no Microsoft fix listed, so the script reports them as exposed.
2. **Exposure.** Reads every IIS site and application from `applicationHost.config`, plus each application's root `web.config`. For each one it reports: app pool CLR, `httpRuntime targetFramework`, legacy path handling (web.config, machine.config, registry), `urlLinePragmas`, cookieless mode, Forms auth plus `<authorization>` rules (the CVE-2026-105519 precondition), and explicit `machineKey` values.
3. **Compromise indicators.** Covers the NemesIIS Autohunt worm: `WinDefUpd`/`WinDefUpdBoot` tasks, loader files (`iis.exe`, `iisadmin.exe.exe`, `sihosts.exe`, `dll.exe`, `dllhost.exe` outside System32) and SHA-256 matches. Also checks Defender exclusions and detections, DNS cache and live connections to the worm's domains/IPs, and `w3wp.exe` spawning shells or recon tools (Security 4688 / Sysmon 1). It counts `w3wp` → `vbc.exe` launches and `w3wp` crashes, and lists script files changed in web roots. The IIS log scan looks for `(X(` cookieless tokens, `/..?` and encoded traversal, `...` segments, WinSxS references, encoded curly quotes, `autohunt`, `artex-` and the IOC IPs.

Output: colored console output, plus `iis-dec2026-<HOST>-<timestamp>.json` and `.csv` in `-OutDir`.
Exit code: `0` clean, `1` vulnerable/exposed, `2` possible IOC.

To run it across many servers:

```powershell
$s = Get-Content servers.txt
Invoke-Command -ComputerName $s -FilePath .\Check-IIS-Dec2026.ps1 -ArgumentList 30,'C:\Windows\Temp'
```

## Barracuda ESG: `check-barracuda-esg-cve-2026-151754.sh`

Barracuda, Censys and Mandiant publish no way to read ESG firmware or patch state over the network. The script does not guess. It does three things:

- Probes SMTP (25/465/587) and the web UI (80/443/8000/8443). Run it from **outside** your network: a reachable Barracuda web interface is the exploited surface and is reported as exposed.
- Gives a verdict from the firmware version and patch state you read in the admin UI (`--version`, `--patch yes|no`).
- Searches firewall, proxy and syslog exports (`.gz`/`.bz2` supported) for the 6 attacker IPs Barracuda published on 2026-12-18.

```bash
./check-barracuda-esg-cve-2026-151754.sh esg1.example.com
./check-barracuda-esg-cve-2026-151754.sh --version 9.3.1.006 --patch no esg1.example.com
./check-barracuda-esg-cve-2026-151754.sh -f esg-hosts.txt --logs /var/log/fw/ proxy-dec.log.gz --
./check-barracuda-esg-cve-2026-151754.sh --no-probe --logs ./exports
```

Put `--` after `--logs` paths when hostnames follow them.

## If a check finds an IOC

Patching does not remove an attacker who is already in. Preserve logs, isolate the host, and start incident response. For IIS, replace ASP.NET machine keys and rotate credentials. For ESG, contact Barracuda support.

## Limits

- KB numbers and fixed builds come from secondary sources (Aikido, CentralCSP, Tenable). Confirm them against MSRC for your OS. Malware hashes come from Microsoft's Dec 15 blog update. If either script reports clean, that means nothing was found by these checks. It does not prove the host is clean.
- The IIS log patterns can match scanners and failed attempts. A 4xx/5xx response does not rule out success, because code runs before the request is rejected.
- `w3wp` → `vbc.exe` is normal for sites that compile VB.NET pages.

## Sources

- Microsoft: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- Tenable NemesIIS FAQ: https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework
- Aikido: https://www.aikido.dev/blog/nemesiis
- CentralCSP: https://centralcsp.com/en/blog/iis-cve-2026-105519
- Barracuda: https://trust.barracuda.com/security/cve-2026-151754
- Censys: https://censys.com/advisory/cve-2026-151754
