# IceTriage SmbGmac

Part of [IceTriage](../README.md). PowerShell triage for Windows servers and **CVE-2026-126983**, the SMB AES-GMAC
signing weakness of December 2026 (Microsoft advisory
[ADV260003](https://msrc.microsoft.com/update-guide/vulnerability/ADV260003)): which servers can still negotiate
AES-GMAC signing, and which of Microsoft's mitigations are in place? One run checks many servers through Active
Directory and WinRM, or one server locally. What the script cannot determine is shown in the report, as `UNKNOWN`,
`CHECK MANUALLY` or a note, and not guessed.

IceTriage SmbGmac **1.1.0** (`Invoke-IceTriage-SmbGmac.ps1`) holds one IceTriage campaign: `2026-12-SmbGmac` 1.0.0.

**The script finds and reports. It changes nothing**: no setting, no policy, no restart.

**New in 1.1.0:** the report also shows, as information, how long Microsoft supports each server's Windows version, and its
Windows Firewall and audit settings. The checks for CVE-2026-126983 are the same as in 1.0.0. Reading the new settings can start
short processes on a server: see [What runs on the servers](#what-runs-on-the-servers). `-SkipServerSettings` turns it off.

> [!WARNING]
> **Disclaimer: read this before you use the script.**
>
> - This is a community tool, provided **"as is", without warranty of any kind** (MIT license). It is not a Microsoft
>   product and is not endorsed by Microsoft. You use it at your own risk.
> - The result is an **indication, not a guarantee**. It rests on ADV260003 as read on 2026-12-27 (first revision, no
>   update available). **Read the advisory again before you act**: when Microsoft revises it or releases an update, this
>   version of the script does not know.
> - `ESCALATE` means that at least one SMB role has no mitigation. It does not mean that an attack was seen; the script
>   does not look for signs of attack.
> - The advice on Microsoft's options is decision support with low confidence, never an instruction. Test a setting
>   with the clients and servers that connect before you change it.
> - The script only reads, but it runs PowerShell remotely (WinRM) with administrator rights. **Scan only servers you are
>   authorised to scan**, and test on 2-3 servers before a wide rollout.
> - The output (HTML, CSV, JSON) shows which servers are vulnerable. Treat it as sensitive and do not publish it.
> - Report problems in this repository, not to Peter Schmidt.

## What it answers

| Result | Meaning |
|---|---|
| `ESCALATE` | Windows Server 2022 or 2025 (or a listed Windows 11), and the SMB server role, the client role or both have no mitigation. With default settings every such server gets this |
| `CHECK MANUALLY` | The server could not be read, its Windows version is unknown, or a setting cannot be judged from the outside. **Never a clean result** |
| `NOT EXPOSED - PATCH IN CYCLE` | Both roles have a mitigation, or the service is stopped and disabled. Install the update when it comes |
| `NOT EXPOSED` | A Windows version from before AES-GMAC signing: Server 2019, 2016 and 2012 R2, Windows 10. These are only listed under "All servers" |

The server role (what others open on this server) and the client role (what this server opens on others) are judged
apart, because Microsoft's options are set per role. The report explains the three options:

| Microsoft option | Server role | Client role |
|---|---|---|
| 1. Require SMB encryption | `MITIGATED` | `MITIGATED` |
| 2. Signing policy without AES-GMAC | Manual check: it works only after a restart, which cannot be proven | The same |
| 3. SMB Multichannel off | `MITIGATED` when SMB over RDMA is not observed, otherwise a manual check | Manual check |

Microsoft supports only option 1 with **SMB over RDMA**; option 2 can stop such a system (bug check 0x27). The report
says so on servers where RDMA is in use, possible or not ruled out.

## Also in the report: Windows support, firewall and auditing

This is information only. It never changes a result above, the order of the servers or the exit code of `-RMM`.

| Shown | What it says |
|---|---|
| Windows support | The end of mainstream support, extended support and paid Extended Security Updates (ESU), from Microsoft's lifecycle pages as read on 2026-12-26. Nothing extra is read on the server. Whether it has ESU is not checked |
| Windows Firewall | On or off per profile, whether a profile that is off is in use, and whether inbound traffic is allowed by default. Rules, ports and firewalls from other vendors are not checked |
| Auditing | Whether new processes, their command line and logons are written to the Security log. It shows the policy, not whether events are there |

What cannot be read is `UNKNOWN`, never on or off. Firewall and auditing are read on Windows Server 2016 and later. An older
version is skipped and shows `NOT SUPPORTED`, when the script can read the Windows build. If it cannot, it tries to read them.

## What runs on the servers

The script is sent over WinRM and runs in memory. **Tell your security team before you scan many servers.** They can see:

- WinRM sessions (`wsmprovhost.exe`) from the machine that scans
- up to two short `powershell.exe` processes per server, started with `-NoLogo -NoProfile -NonInteractive -Command -`. Each
  reads one group of settings and has a time budget of 20 seconds. When the budget is used up, the script tries to end the
  process. This is not an absolute limit: starting and ending a process can take longer, and ending it can fail. The report
  then shows an error for those settings, and no further settings process is started on that server. Versions older than
  Windows Server 2016 are skipped when the script can read the Windows build. If it cannot, it tries to start the processes
- short `csc.exe` processes: PowerShell compiles two small declarations to call Windows functions. It uses temporary files
  and normally removes them; files can be left if a process is ended early

With `-SkipServerSettings` only the WinRM session is left. In a test on five servers the new settings took 3 to 7.5 seconds more
per server.

## Screenshots

Fictitious servers and data.

![Report overview: status, what the options mean, and the servers](docs/report-overview.png)

![Server details: both roles, the advice and its reasons](docs/report-evidence.png)

![Windows support dates, and the firewall and audit settings](docs/report-windows.png)

## Quick start

Requires Windows PowerShell **5.1**. Remote targets need WinRM (5985/5986) and local administrator rights; a local run
needs an elevated session. AD discovery needs the ActiveDirectory module.

```powershell
# A downloaded script is blocked by Windows until you unblock it
Unblock-File .\Invoke-IceTriage-SmbGmac.ps1

# Local run on this server (elevated)
.\Invoke-IceTriage-SmbGmac.ps1

# Named servers or AD name patterns
.\Invoke-IceTriage-SmbGmac.ps1 -ComputerName file01,file02
.\Invoke-IceTriage-SmbGmac.ps1 -ComputerName 'file*' -PreCheck -Fast -OpenReport

# All Windows servers in AD, with a live report
.\Invoke-IceTriage-SmbGmac.ps1 -DiscoverADServers -SkipStale -PreCheck -Fast -LiveReport

# All parameters
Get-Help .\Invoke-IceTriage-SmbGmac.ps1 -Full
```

| Parameter | Purpose |
|---|---|
| `-ComputerName` | Names and/or patterns (`*`, `?`) resolved in Active Directory |
| `-DiscoverADServers` | All enabled Windows Server computer objects in AD (optionally below `-SearchBase`) |
| `-Fast`, `-PreCheck`, `-SkipStale`, `-ThrottleLimit` | Shorter run time. `-Fast` also avoids a user profile on the servers |
| `-SkipServerSettings` | Do not read the Windows Firewall and audit settings. `-Fast` does not turn them off |
| `-FullExport` | Every collected fact as CSV: `Full-Results.csv` and the folder `Full` |
| `-LiveReport` | HTML report that is refreshed while the scan runs |
| `-ReportView` | Which servers the report shows first: Present (default), Exposed, Unknown or All |
| `-CsvDelimiter ';'` | CSV for Excel with Danish or other European regional settings |
| `-RMM` | Exit code: 2 = action required, 1 = check, 0 = no action from the verdicts. 0 does not mean that everything was read: manual checks, Windows Firewall and auditing do not count, so look at the report too |

The hunt options of the engine (`-ThreatHunt`, `-DeepHunt`) have nothing to do in this release.

## Output

In `-OutputPath` (default `IceTriage-yyyyMMdd-HHmm` in the current folder):

| File | Content |
|---|---|
| `Report.html` | The report: status, the options explained, server table, Windows support, firewall and auditing, server details, build |
| `Summary.csv` | One row per server: action, both roles, RDMA, shares, sessions, the advice with its reason and warnings, Windows support dates, firewall and auditing |
| `ManualChecks.csv`, `ProbeStates.csv` | What to check by hand, and the state of every collection block per server that could be collected |
| `Verdicts.json`, `Facts.json` | The verdicts, and the collected facts they were computed from |

Servers with the same action are listed with an open server role first, then domain controllers, then by number of file
shares and open SMB sessions. **This is an order, not a judgement**: the script cannot see which data is sensitive. The
number of sessions is a snapshot, so scan in working hours.

## Known limits

- **`MITIGATED` is about the setting, not about every open session.** Sessions opened before option 1 or 3 was set stay
  as they were until they are closed or the server restarts. `Get-SmbConnection` on a client shows whether its
  connection is encrypted.
- Windows does not show which signing algorithm a session negotiated. `EXPOSED` means that AES-GMAC can be used.
- The first read of the SMB Direct performance counters can be too slow on a server where nobody has used them. The
  collection block is then `LIMITED` and earlier RDMA traffic cannot be seen. The verdict for the roles does not change.
- Only Windows is checked. Samba and other SMB products are affected too: ask their vendor
  ([Samba](https://www.samba.org/samba/security/CVE-2026-126983.html)).
- Encryption of single shares is shown, but does not count as a mitigation.
- The support dates are built into the script. Look at the link in the report before you plan from them.
- The SMB audit logs, which can name clients without encryption, are not read.

## How it was tested

- Automatic tests with synthetic data for every rule.
- On real servers with Windows Server 2012 R2, 2016, 2019, 2022 and 2025, through Active Directory and WinRM.
- The firewall and audit settings on five servers with Windows Server 2016, 2019, 2022 and 2025, one of them a domain controller:
  every value was the same as from `Get-NetFirewallProfile`, `auditpol` and the registry, and no process was left.
- Option 1 on the server role was set on Windows Server 2022 and 2025 and recognised.
- **Only with synthetic data:** options 2 and 3, option 1 on the client role, both roles mitigated, SMB over RDMA in
  use, and ending a settings process that hangs on a remote server (tried on one local machine).

## Credits and thanks

IceTriage grows out of [NemesIIS Triage](https://github.com/GitJump/NemesIIS-Triage), which is based on
**[Invoke-NemesIISScan](https://github.com/peterschmidtdk/NemesIIS-Scan) 3.4 by
[Peter Schmidt](https://github.com/peterschmidtdk)** (MIT license). The engine and the report start from Peter's work.
**Thank you, Peter.**

Developed by **Thomas Friis Poulsen ([GitJump](https://github.com/GitJump))**.

## License

MIT, see [LICENSE](../LICENSE). Copyright (c) 2026 Peter Schmidt (original work) and Thomas Friis Poulsen (extensions).
