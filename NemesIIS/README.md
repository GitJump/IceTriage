# IceTriage NemesIIS

Part of [IceTriage](../README.md). PowerShell triage for Windows servers and the NemesIIS flaws of December 2026: is
IIS with ASP.NET there and exposed, is the fix installed and active, and are there signs of exploitation? One run checks
many servers through Active Directory and WinRM, or one server locally. What the script cannot determine is reported as UNKNOWN / CHECK MANUALLY,
never guessed.

IceTriage NemesIIS **1.0.1** (`Invoke-IceTriage-NemesIIS.ps1`) holds two IceTriage campaigns, each with its own checks,
fix tables and version:

- **2026-12-NemesIIS**: three IIS flaws from December 2026: **CVE-2026-142748 (NemesIIS, .NET Framework / ASP.NET)**,
  **CVE-2026-105519 (IIS access bypass, Forms authentication)** and **CVE-2026-145705 (iis2bleed, HTTP.sys)**. Exposure,
  patch status, pending restarts, missing updates and, optionally, a threat hunt.
- **2026-12-EtherSnake**: a hunt for the EtherSnake backdoor, which has been seen on servers after NemesIIS exploitation.
  It finds the published implant and loader files by their exact SHA256 hash.

> [!CAUTION]
> **Known issue in 1.0.1: servers missing the iis2bleed fix (CVE-2026-145705) can be shown as not exposed.**
>
> CVE-2026-145705 is being exploited and has been in the CISA Known Exploited Vulnerabilities catalog since 2026-12-16.
> Version 1.0.1 does not say so, and it can give a too positive result in two cases:
>
> - **Servers without IIS.** If the fix is missing, the server gets `NOT EXPOSED - PATCH IN CYCLE`. The flaw is in
>   HTTP.sys, a Windows component that other programs can use too. Researchers report that programs other than IIS can be
>   affected, so do not read this result as "not exposed".
> - **Hotpatches waiting for a restart.** A hotpatch that is registered but not yet active can count as installed. The
>   server can then get `PATCHED` or `NOT EXPOSED`. This also applies to CVE-2026-105519.
>
> **What to do:** install the December 2026 or a later Windows security update on every affected server, with or without
> IIS, and restart if Windows asks for it. Then compare the OS build with Microsoft's pages for
> [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) and
> [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519). Do not rely on `PATCHED` or
> `NOT EXPOSED` from 1.0.1 alone. A corrected version will follow when it has been tested on real servers.

> [!WARNING]
> **Disclaimer: read this before you use the script.**
>
> - This is a community tool, provided **"as is", without warranty of any kind** (MIT license). It is not a Microsoft
>   product and is not endorsed by Microsoft or by the security vendors whose reports it uses. You use it at your own
>   risk.
> - The result is an **indication, not a guarantee**. The fix tables in the script (which build or KB fixes each CVE) are
>   compiled by hand from Microsoft's security update guide (MSRC). Most rows are checked against MSRC, but not all of
>   them, and Microsoft can revise an update. `-Conservative` never reports PATCHED on a row that is not checked. Before
>   you rely on a result, check it against Microsoft's security update guide and the server itself.
> - The threat hunt (`-ThreatHunt`, `-DeepHunt`) gives **leads for triage, not proof**. A finding does not prove a
>   compromise, and a clean result does not prove a clean server.
> - The EtherSnake hunt only finds the **two published files** (implant and loader), by exact hash, in the staging folder
>   the reports name. A changed implant, another file name or folder, an implant that ran only in memory, or a server
>   that was already cleaned up is **not** found. "NO INDICATORS OBSERVED" means exactly that, nothing more. The
>   indicators come from public reports (ANY.RUN, eSentire, Field Effect) and can be incomplete or change.
> - The script and its reports contain published attacker indicators (file hashes, and IP addresses and domain names in
>   the Defender for Endpoint queries). The script never connects to them; it only compares hashes on the server.
> - The script only reads, but it runs PowerShell remotely (WinRM) with administrator rights. **Scan only servers you are
>   authorised to scan**, and test on 2-3 servers before a wide rollout.
> - The output (HTML, CSV, JSON, KQL) contains server names, configuration, findings, command lines, file paths and IP
>   addresses. Treat it as sensitive and do not publish it.
> - IceTriage is maintained here. Report problems with it in this repository, not to Peter Schmidt and not in the
>   NemesIIS Triage repository.

## Credits and thanks

IceTriage grows out of [NemesIIS Triage](https://github.com/GitJump/NemesIIS-Triage), which is based on
**[Invoke-NemesIISScan](https://github.com/peterschmidtdk/NemesIIS-Scan) 3.4 by
[Peter Schmidt](https://github.com/peterschmidtdk)** (MIT license). The NemesIIS checks, the fix logic, the report and the
threat hunt all start from Peter's work, and all credit for the original scanner goes to him.

**Thank you, Peter**, for writing and publishing the original scanner so quickly when these flaws were disclosed.

- Developed by **Thomas Friis Poulsen ([GitJump](https://github.com/GitJump))**.
- Current version: IceTriage NemesIIS **1.0.1** (`Invoke-IceTriage-NemesIIS.ps1`), with campaigns `2026-12-NemesIIS` 1.0.0 and
  `2026-12-EtherSnake` 1.0.1. 1.0.1 changes only texts: the Defender queries cite their public sources, and the
  validation record of the hash rule is shorter. Checks, rules and results are the same as in 1.0.0.
- Requires Windows PowerShell **5.1**. Remote targets need WinRM (5985/5986) and local administrator rights; a local run
  needs an elevated session.

## IceTriage and NemesIIS Triage

[NemesIIS Triage](https://github.com/GitJump/NemesIIS-Triage) 1.1.1 stays as it is: a scanner for the three NemesIIS
flaws. IceTriage is the next step: the same checks rebuilt as the campaign `2026-12-NemesIIS` on an engine that can take
new campaigns, so a later event does not need a new tool.

Before this release, IceTriage was run side by side with NemesIIS Triage on the same servers in production: the
collected facts and the verdicts (action, exposure and state per CVE) were the same, with and without `-ThreatHunt` and
`-DeepHunt`. EtherSnake is new in IceTriage; its hash rule was released after tests, a pilot on real servers and a
positive control (a harmless test file in the staging folder, found and hashed correctly over WinRM).

What is different from NemesIIS Triage:

- The verdicts are computed on the scanning machine from the collected facts. `Facts.json` holds those facts, and the
  report shows the version of every part of the build.
- Hunt campaigns such as EtherSnake have their own hunt window (EtherSnake: since 2026-12-08), their own evidence ids
  and their own Defender for Endpoint queries.
- `-Fast` gives the same verdicts as a normal run; there is no lite scan of servers without IIS.

Look at both and choose the one that fits your needs. The version numbers are independent: IceTriage NemesIIS 1.x is
not related to NemesIIS Triage 1.x.

## Screenshots

The HTML report of a run with `-ThreatHunt`. **All servers, findings, paths, addresses and dates in these pictures are
fictional demo data.** Only the KB numbers and the published EtherSnake hash are real, so the real rules could
evaluate the demo.

Overview: status, action tiles and the server table, with a column per campaign and links to the evidence and the
Defender for Endpoint queries.

![Report overview](docs/report-overview.png)

Server details: state per CVE, threat hunt evidence (here two w3wp.exe child processes and an EtherSnake hash match),
the hunt campaign and the coverage table that says what was checked.

![Server details with hunt evidence](docs/report-evidence.png)

Follow-up queries for Microsoft Defender for Endpoint, each shown once with a copy button.

![Defender for Endpoint queries](docs/report-queries.png)

## How it works

On each server only read-only collection blocks run (WinRM, or locally). They return facts: the OS build, IIS and
ASP.NET, the .NET Framework files, installed updates and restart evidence, and, with a hunt, Defender detections,
processes started by the IIS worker, IIS modules, log patterns, changed web files and the EtherSnake staging folder.
The verdicts are computed on the scanning machine from those facts, by the rules of each campaign.

The script never downloads anything at run time. The fix tables and indicators are embedded when the script is built;
their versions are shown in the report. Anything that could not be read is reported as a probe state (LIMITED,
UNAVAILABLE, ERROR) and a manual check, never as a silent "clean". Full help:

```powershell
Get-Help .\Invoke-IceTriage-NemesIIS.ps1 -Full
```

## Quick start

```powershell
# A downloaded script is blocked by Windows until you unblock it
Unblock-File .\Invoke-IceTriage-NemesIIS.ps1

# Local run on this server (elevated)
.\Invoke-IceTriage-NemesIIS.ps1

# Named servers or AD name patterns, with the threat hunt (needed for EtherSnake)
.\Invoke-IceTriage-NemesIIS.ps1 -ComputerName web01,web02 -ThreatHunt
.\Invoke-IceTriage-NemesIIS.ps1 -ComputerName 'web*' -PreCheck -ThreatHunt -CsvDelimiter ';' -OpenReport

# All Windows servers in AD, deep hunt, live report and a list of missing updates
.\Invoke-IceTriage-NemesIIS.ps1 -DiscoverADServers -SkipStale -PreCheck -DeepHunt -LiveReport -ExportMissing
```

Without `-ThreatHunt` or `-DeepHunt` only the NemesIIS patch verdicts are made; the EtherSnake campaign then has
nothing to check.

## Main options

| Parameter | Purpose |
|---|---|
| `-ComputerName` | Names and/or patterns (`*`, `?`) resolved in Active Directory (needs the ActiveDirectory module) |
| `-DiscoverADServers` | All enabled Windows Server computer objects in AD (optionally below `-SearchBase`) |
| `-Fast`, `-PreCheck`, `-SkipStale`, `-ThrottleLimit` | Shorter run time |
| `-ThreatHunt` | Signs of compromise, for every campaign. Strong signals give `INVESTIGATE`; see "Hunt evidence" below |
| `-DeepHunt` | Every `-ThreatHunt` check plus a bounded deeper hunt (logs, web files, coverage table that must be complete) |
| `-HuntDays` | Days back the hunt looks (default 14; EtherSnake looks back to 2026-12-08 unless `-HuntDays` is given) |
| `-HuntIgnoreClient` | Log hits from these client addresses (for example your own vulnerability scanner) are counted, not shown as leads |
| `-KeyRotationCheck` | Indication (not proof) of whether a static machine key was rotated after the fixes |
| `-LiveReport` | HTML report that is refreshed while the scan runs |
| `-ReportView` | Which servers the report shows first: Present (default), Exposed, Unknown or All |
| `-FullExport` | `Full-Results.csv` and `Full\*.csv` with all details |
| `-ExportMissing` | `Missing-Updates.csv` and `Missing-Servers.txt` (patch list) |
| `-Conservative`, `-TrustEmbeddedBaselines` | Stricter / more lenient verdict on fix table rows not checked against MSRC |
| `-CsvDelimiter ';'` | CSV for Excel with Danish or other European regional settings |
| `-RMM` | Exit code: 2 = action required, 1 = check, 0 = all clear |

## Output

In `-OutputPath` (default `IceTriage-yyyyMMdd-HHmm` in the current folder):

| File | Content |
|---|---|
| `Report.html` | The report: status, actions, server table, server details, Defender for Endpoint queries, build |
| `Summary.csv` | One row per server: action, per campaign `Action_<id>` and `Exposure_<id>`, `State_<CVE>`, hunt status, evidence, gaps and queries |
| `ManualChecks.csv`, `ProbeStates.csv` | What to check by hand, and the state of every collection block per server |
| `Verdicts.json`, `Facts.json` | The verdicts, and the collected facts they were computed from |
| `Evidence.csv`, `Coverage.csv`, `Hunt-Queries.kql` | With a hunt: strong signals with where to find them, what each server could check, and the follow-up queries |
| `Findings.csv` | With `-DeepHunt`: every finding, with a time correlation of strong signals and log hits |

## Hunt evidence (`-ThreatHunt` / `-DeepHunt`)

When a server is `INVESTIGATE`, start here:

1. **Report / `Summary.csv`:** `INVESTIGATE` servers come first. The threat hunt column holds a short reason, such as
   `w3wp child 2 (cmd.exe, whoami.exe; first 2026-12-14 22:41) -> Evidence.csv E001-E002` or
   `[2026-12-EtherSnake] 1 strong: ES-HASH-001 C:\Windows\Temp\EdgeComponentStaging\...`.
2. **`Evidence.csv`:** one row per strong signal with `WhereToLook`: the event log, event id, RecordId and process ids of
   a w3wp.exe child process; the Defender DetectionID; the IIS module; for EtherSnake the file path, its SHA256, the
   indicator and the rule. The evidence ids are `E001`... for the NemesIIS hunt and `2026-12-EtherSnake-E001`... for the
   EtherSnake campaign. `Detail` can hold command lines: treat the file as sensitive.
3. **Leads** (log patterns, changed web files, ASP.NET event 1309, known Microsoft IIS modules) are in the manual checks
   and the report and, with `-DeepHunt`, in `Findings.csv`. Traffic from your own vulnerability scanner looks like an
   attack in the logs: once confirmed, run with `-HuntIgnoreClient <address>`.
4. **Blind spots:** `HuntGaps` names what could not be checked on a server, for example "no process events (w3wp
   children not checked)" or an EtherSnake staging file that could not be read completely. Enable process creation
   auditing with command line (Security 4688) or Sysmon, or use the Defender for Endpoint queries.

### EtherSnake

- **What is checked:** the folder `EdgeComponentStaging` under the Windows temp folder and under every user profile's
  temp folder. Every file there is read and hashed (SHA256), and compared with the implant and loader hashes published by
  ANY.RUN (2026-12-17; the implant hash also by eSentire, 2026-12-10). A match is a strong signal: `INVESTIGATE`.
- **What is not checked by the script:** scheduled tasks and Startup folders (persistence), network connections, and
  anything outside the staging folder. The Defender for Endpoint queries ES-Q01..Q04 cover these as leads.
- **Limits:** at most 512 files, 128 MiB in all and 20 MiB per file, 8 folder levels and 30 seconds per server. Only
  local fixed drives; links and cloud placeholder files are skipped. A file that is locked, changes while it is read or
  is too large gives no hash: a gap (`INCOMPLETE / NO INDICATORS OBSERVED`), never a negative.
- **Window:** since 2026-12-08 (at most 90 days back). The hash check looks at the files that are there now.

## Follow-up in Microsoft Defender for Endpoint

The report has a section with Advanced hunting queries, each shown once with a copy button and also saved as
`Hunt-Queries.kql`. Each server links to the queries that fit it (`HuntQueries` in Summary.csv). Run one query at a time;
in a query that starts with `let server`, only that line has to be changed.

| Id | Query | A server refers to it when |
|---|---|---|
| Q1 | All servers: processes started by w3wp.exe | no server link: run it once for all servers |
| Q2 | One server: processes started by w3wp.exe, with app pool and account | no process events or command lines; strong signal |
| Q3 | Files written by w3wp.exe that a web server can run | changed web files; strong signal |
| Q4 | Defender alerts on one server | strong signal |
| Q5 | Outbound internet connections of w3wp.exe | strong signal |
| Q6 | Which servers report to Defender for Endpoint | the scan could not reach the server |
| ES-Q01 | All servers: Python from the staging folder, the loader URL, a NemesIIS marker from w3wp.exe | EtherSnake could not be fully checked; unreachable; strong signal |
| ES-Q02 | All servers: files or processes with the implant or loader SHA256 | as ES-Q01 |
| ES-Q03 | All servers: connections to the published delivery and C2 addresses | no server link: run it once for all servers |
| ES-Q04 | All servers: Edge-named scheduled task with the staging folder, Startup launcher | EtherSnake could not be fully checked; strong signal |
| ES-Q06 | One server: Defender telemetry per table since the campaign start | unreachable; strong signal |

A query hit is a lead for triage, not proof. Defender for Endpoint does not record a SHA256 for every file event, so
zero rows from ES-Q02 is not a negative.

## License

MIT, see [LICENSE](../LICENSE). Copyright (c) 2026 Peter Schmidt (original work) and Thomas Friis Poulsen (extensions).
