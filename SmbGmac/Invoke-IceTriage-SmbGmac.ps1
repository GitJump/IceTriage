<#
.SYNOPSIS
    IceTriage - triage of selected high-impact vulnerabilities, server by server: what do we have and is it exposed, is it
    fixed and does the fix work, and are there signs of exploitation.

    IceTriage SmbGmac 1.1.0, build 4f8bf1d (engine 0.26.2, built 2026-12-27 12:29). Campaigns in this build:
      2026-12-SmbGmac 1.0.0 (active): SMB AES-GMAC signing nonce reuse (December 2026) - CVE-2026-126983

    TARGETS
      -ComputerName web01,web02          Names, and/or patterns resolved in Active Directory: -ComputerName '*-web*','WEB-??'
      -DiscoverADServers [-SearchBase]   All enabled Windows Servers in AD (or in the OU given by -SearchBase)
      (none)                             The local computer only

    SPEED
      -PreCheck         Tests TCP 5985/5986 on all targets at once before collecting (-PreCheckTimeoutSec, default 3).
      -SkipStale        Do not collect from AD accounts without logon for -StaleDays (default 60).
      -ThrottleLimit n  Parallel servers (default 16).
      -Fast             Less work per server, same verdicts: the Windows feature query only on IIS servers without an
                        ASP.NET signal; update history and event logs only back to 45 days before the earliest fix of
                        the campaigns; remote jobs start before the local collection; sessions without a user profile.
      -SkipServerSettings  Do not read the Windows Firewall and audit settings.

    OUTPUT (in -OutputPath)
      Report.html, Summary.csv, ManualChecks.csv, ProbeStates.csv, Verdicts.json and Facts.json (the collected facts; a
      corrected rule or matrix can be evaluated again from them without collecting again). Summary.csv has one row per
      server and per campaign Action_<id>, Exposure_<id>, State_<CVE> and the columns the campaign declares (<Name>_<id>);
      per hunt campaign HuntStatus_<id>, HuntEvidenceCount_<id> and HuntGapCount_<id>.
      -ReportView       Which servers the report shows first: Present (default: the affected product is on the server),
                        Exposed, Unknown or All. The reader can switch views; the CSV and JSON files hold every server.
      -ExportMissing    Missing-Updates.csv (one row per server, campaign and missing update) and Missing-Servers.txt (a
                        patch list). -MissingScope Exposed: only updates the server is exposed to. -IncludeRestartNeeded:
                        also exposed servers where the update is installed but not yet active.
      -LiveReport       Writes every finished server at once (Live\<server>.json, Live-Summary.csv) and refreshes
                        Report.html during the run (-LiveInterval seconds, default 15).
      -FullExport       Full-Results.csv (one row per server: verdict, campaign states, probe states, every scalar fact)
                        and Full\<table>.csv for every list in the facts and verdicts.

    THREAT HUNT (leads for triage, never proof of compromise or of a clean server)
      -ThreatHunt       Runs the hunt probes of the build on every server. A strong signal (for example a Defender
                        detection of a web shell) makes the server INVESTIGATE; leads ask for a manual review; HuntGaps
                        names what could not be checked. Checks in this version: local Defender detections, processes
                        started by w3wp.exe (Security 4688, Sysmon), IIS native modules outside the IIS folder (strong);
                        IIS/HTTPERR log patterns, changed web files (leads); ASP.NET event 1309 (context).
      -DeepHunt         Everything -ThreatHunt checks, plus schtasks and wmic as w3wp.exe children, other Defender
                        detections as leads, the campaigns' deep log patterns (unless -HuntPattern is given), one count
                        per log line, Findings.csv with a time correlation of strong signals and log hits, and a
                        coverage table that must be complete: otherwise INCOMPLETE. With a hunt, Hunt-Queries.kql and
                        the report hold Defender for Endpoint follow-up queries; HuntQueries names those of a server.
      -HuntDays n       Days back the hunt looks (1-90, default 14). Limits: -MaxEvents, -MaxLogFiles, -MaxLogMB,
                        -MaxWebFiles. -HuntPattern adds a log pattern; -HuntIgnoreClient a,b sets the log hits of
                        these client addresses (for example your vulnerability scanner) apart.
      Hunt campaigns    A campaign marked (hunt) in the list above has no patch verdict of its own: it hunts from its
                        own start date (at most 90 days back; an explicit -HuntDays wins) and adds INVESTIGATE when it
                        finds a strong match. A build of hunt campaigns only must be run with -ThreatHunt or -DeepHunt;
                        its action is INVESTIGATE, CHECK MANUALLY or NO PATCH VERDICT, and the report shows every server.
      -HuntRuleValidation  Pilot of draft hunt rules: their matches go to Hunt-Validation.csv only, never to a verdict.

    VERDICT STRICTNESS
      -Conservative     Never claims PATCHED on fix matrix rows that are not verified with the vendor: shows
                        'PATCHED - VERIFY BASELINE' until you verified them and add -TrustEmbeddedBaselines.

.DESCRIPTION
    Collection and evaluation are separate. On each target only read-only probes run; they return facts. The verdicts are
    computed on the scanning machine from those facts, by the rules of the campaigns in this build.

    What could not be read is shown, but not always as a manual check:
    - A server that could not be collected has no probe states; it is CHECK MANUALLY with a manual check.
    - A probe with the state ERROR or UNAVAILABLE gives a manual check, a probe with the state LIMITED gives a note.
    - Windows Firewall and audit settings are information: what could not be read is UNKNOWN there, without a manual check.
    - A hunt probe with the state UNAVAILABLE or LIMITED is a hunt gap instead (HuntGaps, Coverage.csv).
    ProbeStates.csv has the state of every probe of the servers that were collected.

    The script never downloads anything at run time. Catalogs and fix matrices are embedded at build time; their dates are
    shown in the report.

    Remote targets need WinRM (5985/5986) and local administrator rights. A local run needs an elevated session.

    CAMPAIGN 2026-12-SmbGmac: SMB AES-GMAC signing nonce reuse (December 2026)
      Why: Unusual vendor warning: Microsoft advisory ADV260003 (2026-12-23) before an update exists; Needs more than an update: configuration per SMB role, and a separate choice for SMB over RDMA
.PARAMETER ComputerName
    Targets. Defaults to the local computer. Plain names are used as given. A name with * or ? is a PATTERN, for example
    '*-web*' or 'WEB-??', resolved against Active Directory (needs the ActiveDirectory module): enabled computer accounts with
    OperatingSystem 'Windows Server*' whose Name or DNSHostName matches. -SearchBase limits the search and -SkipStale /
    -StaleDays apply. If nothing matches at all the script stops instead of collecting from the local computer.
.PARAMETER DiscoverADServers
    Adds all enabled computer accounts with OperatingSystem 'Windows Server*' (needs the ActiveDirectory module).
.PARAMETER SearchBase
    Optional OU distinguished name to limit AD discovery and pattern resolution.
.PARAMETER Credential
    Credential for the WinRM sessions. Default: the current user.
.PARAMETER OutputPath
    Folder for the reports. Default: IceTriage-yyyyMMdd-HHmm in the current folder.
.PARAMETER ThrottleLimit
    Parallel WinRM sessions (default 16).
.PARAMETER PreCheck
    Fast parallel TCP test of WinRM ports 5985/5986 before collecting. Unreachable servers are reported at once as CHECK
    MANUALLY. A server with WinRM on a non-default port is reported as unreachable by mistake: do not use -PreCheck there.
.PARAMETER PreCheckTimeoutSec
    Seconds -PreCheck waits for the connection tests (default 3).
.PARAMETER SkipStale
    With -DiscoverADServers or patterns: skips AD accounts whose LastLogonDate is older than -StaleDays.
.PARAMETER StaleDays
    Days without logon that make an AD account stale (default 60).
.PARAMETER CsvDelimiter
    Delimiter of all CSV files: ',' (default) or ';' (Excel with Danish or other European regional settings).
.PARAMETER Fast
    Speed mode. The verdicts are meant to be the same as without it (compare Summary.csv of a run with and without):
    - inventory.iis skips the Windows feature query; the W3SVC service and the InetStp key decide whether IIS is there.
      On an IIS server without any ASP.NET signal the query runs anyway, so "no ASP.NET" is never a guess.
    - patch.updates reads the Windows Update history and the event logs only back to 45 days before the earliest fix
      date of the campaigns. Get-HotFix and the CBS packages are always read.
    - The remote jobs start first and the local server is collected while they run; WinRM sessions use
      -NoMachineProfile.
    -Fast itself leaves no probe out (no lite scan of servers without IIS, unlike NemesIIS Triage -Fast). A probe can still
    be left out for another reason: an option, an older Windows version, or an earlier process that could not be ended.
    Summary.csv always has ScanSeconds, so slow servers can be found.
.PARAMETER SkipServerSettings
    Does not read the Windows Firewall state and the audit policy. They are read by default and shown as information: they
    never change an action, a manual check or an exit code. They are read in up to two child processes (powershell.exe),
    each with a time budget of 20 seconds. When the budget is used up, the script tries to end the process; starting and
    ending it can take longer. If it cannot be ended, the probe state is ERROR and no further settings process is started on
    that server. Versions older than Windows Server 2016 are skipped when the Windows build could be read; if not, the
    script tries to read the settings there too. Small declarations are compiled on the server (Add-Type, csc.exe), which uses temporary files.
    Security monitoring may notice both. -Fast does not turn them off.
.PARAMETER Conservative
    Never claims PATCHED on fix matrix rows that are not verified against the vendor (Verified is not true): a server
    whose verdict relies on such a row (the rows its campaign rules name; otherwise any row of the campaign) is reported
    as 'PATCHED - VERIFY BASELINE' until you verified the rows and add -TrustEmbeddedBaselines. The note names the rows. With -RMM that means exit code 1: an unverified result is never reported as all clear.
.PARAMETER TrustEmbeddedBaselines
    Only meaningful together with -Conservative: you confirm the embedded fix matrices were verified against the vendor.
.PARAMETER ExportMissing
    Writes Missing-Updates.csv (Priority, ComputerName, Campaign, Exposure, Action, Update, CVE, KB, Status,
    CurrentVersion, RequiredVersion, OS, Build, LastBoot, RebootPending, the campaigns' extra columns, Detail) and
    Missing-Servers.txt. Status is MISSING (installed version below the fix), NO FIX MAPPED (no fix known for this
    version, escalate), UNKNOWN - CHECK MANUALLY (could not be determined), NOT ASSESSED - CHECK MANUALLY (the server could
    not be collected; one row per campaign) or, with -IncludeRestartNeeded, INSTALLED - RESTART NEEDED. Priority 1 = the
    server is exposed to the flaw; higher numbers are set by the campaign. Missing-Servers.txt lists only servers with a
    known missing update.
.PARAMETER MissingScope
    With -ExportMissing: All (default) lists every missing update, Exposed only the updates the server is exposed to. An
    unknown exposure counts as exposed (the campaign rules decide this).
.PARAMETER IncludeRestartNeeded
    With -ExportMissing: also list exposed servers where the update is installed but not yet active (restart needed).
.PARAMETER LiveReport
    Reports while the run goes on: every finished server is written at once to Live\<server>.json (its verdict and
    facts) and Live-Summary.csv, and Report.html is rewritten during the run and refreshes itself in the browser. With
    -OpenReport it opens at the first refresh. The final reports are written as usual when the run ends.
.PARAMETER LiveInterval
    Minimum seconds between Report.html refreshes with -LiveReport (5-600, default 15).
.PARAMETER FullExport
    Writes Full-Results.csv, one row per server: the verdict, the action, exposure and state per CVE of every campaign
    (<campaign>.Action, <campaign>.<CVE>), the state of every probe (<probe>.State) and every fact of every probe
    (<probe>.<field>). Lists of objects are written to Full\<probe>.<field>.csv, and the manual checks, notes, probe
    states and missing-update rows (unfiltered) to Full\Verdict.<list>.csv, one row per item with ComputerName first.
    Deeper lists are compact JSON. The other reports are written as before. Contains everything collected: handle it
    as confidential.
.PARAMETER ReportView
    Which servers Report.html shows when opened: Present (default: the product of a campaign is on the server, for
    example IIS), Exposed (a campaign reports the server as exposed), Unknown (presence or exposure could not be
    determined, including servers that could not be reached) or All. The campaign may name the views. The reader can
    switch views in the report, and a hidden server that could not be determined is pointed out. The CSV and JSON
    exports always contain every server. A build of hunt campaigns only shows All unless -ReportView is given.
.PARAMETER ThreatHunt
    Runs the hunt probes of this build (opt-in: without -ThreatHunt or -DeepHunt they do not run and leave no fact). The
    hunt is per server, not per campaign: a strong signal makes the overall action INVESTIGATE, the campaign actions stay
    as they are. Summary.csv has HuntStatus, HuntEvidence, HuntGaps and HuntQueries; Coverage.csv lists what each server
    could check, Evidence.csv where each strong signal can be found again. Hunt-Queries.kql and the report hold the
    Defender for Endpoint (Advanced hunting) follow-up queries of the campaigns; HuntQueries names those that fit a server.
    Hunt status: INVESTIGATE (strong signal), TRIAGE LEADS (leads to review), NO STRONG SIGNALS (-ThreatHunt without
    findings), INCOMPLETE / NO INDICATORS OBSERVED and NO INDICATORS OBSERVED (BOUNDED) (-DeepHunt), NOT RUN.
    Checks in this version (strong signals; leads in brackets):
    - Local Microsoft Defender Antivirus detections in the window: threat names with IIS, WebShell, Backdoor:ASP/MSIL/Win,
      HackTool or Exploit:. Local telemetry only, not Defender for Endpoint alerts.
    - Processes started by w3wp.exe (Security 4688 or Sysmon 1, up to 20000 events per log): cmd, powershell, pwsh,
      whoami, net, nltest, certutil, bitsadmin, rundll32, regsvr32, mshta, wscript, cscript, csc, curl, bash (ASP.NET
      dynamic compilation by the .NET Framework compiler with a Temporary ASP.NET Files response file). Without process
      events on an IIS server the manual check gives a Defender for Endpoint query.
    - IIS native modules outside inetsrv and the .NET folders (a module under Program Files\IIS with a valid Microsoft
      signature).
    Leads: lines of the IIS and HTTPERR logs that match a log pattern of the campaigns or -HuntPattern (streamed,
    bounded by -MaxLogFiles and -MaxLogMB; only line numbers and hashes are collected, never the lines), and web files
    created or changed in the window in every virtual directory (-MaxWebFiles). Context: ASP.NET event 1309.
    Hunt probes that are not in this build are named in HuntGaps.
.PARAMETER DeepHunt
    Implies -ThreatHunt. schtasks and wmic started by w3wp.exe are strong signals too, other Defender detections in the
    window are leads, the log patterns that the campaigns mark for -DeepHunt are used too (unless -HuntPattern is
    given), a log line counts once (for the first pattern that matches), changed web files are hashed (SHA256), and
    every area of the coverage table must be
    complete (OK); otherwise the hunt status is INCOMPLETE / NO INDICATORS OBSERVED and -RMM returns at least 1.
    Findings.csv lists every finding (log hits with line number and hash, changed web files, w3wp.exe children, Defender
    detections; at most 2500 per server; a log hit of a short-name pattern is HTTP_SHORTNAME, any other HTTP_PATTERN). A
    strong signal within 5 minutes of a log hit is a time correlation: a strong
    signal of its own (an association, not proof).
.PARAMETER HuntRuleValidation
    With -ThreatHunt or -DeepHunt: also evaluates the draft hunt rules of the hunt campaigns and writes every match of an
    evaluated rule to Hunt-Validation.csv (campaign, rule, status, indicator, file, hash). Test output for the pilot of a
    rule: these matches never make a server INVESTIGATE, never appear in Evidence.csv or the report, and never change the
    -RMM exit code. Only a validated rule can alarm.
.PARAMETER HuntDays
    Days back the hunt looks (1-90, default 14). The start is computed once on the scanning machine. A hunt campaign
    looks back to its own start date (at most 90 days); given explicitly, -HuntDays wins for it too, and the part of
    the campaign period it cuts off is a hunt gap.
.PARAMETER HuntPattern
    With a hunt: an extra regular expression for the IIS and HTTPERR logs (case is ignored), next to the log patterns of
    the campaigns. Its hits are leads, labelled "custom -HuntPattern". With -DeepHunt it replaces the deep log patterns
    of the campaigns (as NemesIIS Triage replaces its -DeepHunt default pattern).
.PARAMETER HuntIgnoreClient
    With a hunt: log hits from these client addresses (IPv4 or IPv6), for example your own vulnerability scanner, are
    counted apart and are not leads. A log file without a c-ip field cannot be filtered; that is said in a manual check.
.PARAMETER MaxLogFiles
    Hunt limit: log files read per server (10-10000, default 500).
.PARAMETER MaxLogMB
    Hunt limit: megabytes of log read per server (1-1000, default 100).
.PARAMETER MaxWebFiles
    Hunt limit: web files listed per server (10-20000, default 1000).
.PARAMETER MaxEvents
    Hunt limit: events or detections read per check (50-10000, default 2000). A reached limit is shown as LIMITED in
    Coverage.csv and named in HuntGaps.
.PARAMETER OpenReport
    Opens Report.html when the run finishes, without asking.
.PARAMETER NoPrompt
    Never asks to open the report (for scheduled tasks). Implied by -RMM, non-interactive sessions and redirected
    console input (for example powershell -File started from PowerShell ISE).
.PARAMETER RMM
    Exit codes: 2 = at least one INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else that is not PATCHED, NOT
    EXPOSED or NO PATCH VERDICT, or an incomplete -DeepHunt, 0 = no action from the verdicts (NO PATCH VERDICT: a
    build of hunt campaigns only found nothing and had no blind spot). 0 does not mean that everything was read: manual
    checks, Windows Firewall and auditing do not count.

.EXAMPLE
    .\Invoke-IceTriage.ps1
    Local run on this computer.
.EXAMPLE
    .\Invoke-IceTriage.ps1 -DiscoverADServers -SkipStale -PreCheck -ThrottleLimit 32
    Central run against every enabled Windows Server in Active Directory.
.EXAMPLE
    .\Invoke-IceTriage.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -OutputPath D:\Reports

.NOTES
    Tool     : IceTriage SmbGmac 1.1.0 (build 4f8bf1d, engine 0.26.2)
    Author   : Thomas Friis Poulsen (GitJump)
    Based on : NemesIIS Triage 1.1.1, which is based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT license),
               https://github.com/peterschmidtdk/NemesIIS-Scan. Code derived from it keeps that notice.
    License  : MIT
#>
# After the help block: in Windows PowerShell 5.1 a #Requires line before it hides the help from Get-Help.
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [switch]$DiscoverADServers,
    [string]$SearchBase,
    [pscredential]$Credential,
    [string]$OutputPath = (Join-Path (Get-Location) ('IceTriage-{0:yyyyMMdd-HHmm}' -f (Get-Date))),
    [ValidateRange(1, 64)][int]$ThrottleLimit = 16,
    [switch]$Fast,
    [switch]$SkipServerSettings,
    [switch]$PreCheck,
    [ValidateRange(1, 30)][int]$PreCheckTimeoutSec = 3,
    [switch]$SkipStale,
    [ValidateRange(1, 3650)][int]$StaleDays = 60,
    [ValidateSet(',', ';')][string]$CsvDelimiter = ',',
    [switch]$Conservative,
    [switch]$TrustEmbeddedBaselines,
    [switch]$ThreatHunt,
    [switch]$DeepHunt,
    [switch]$HuntRuleValidation,
    [ValidateRange(1, 90)][int]$HuntDays = 14,
    [string]$HuntPattern = '',
    [ValidateScript({ $ip = $null; if (($_ -match '^\d{1,3}(\.\d{1,3}){3}$' -or $_ -match ':') -and [System.Net.IPAddress]::TryParse($_, [ref]$ip)) { $true } else { throw "'$_' is not an IPv4 or IPv6 address" } })]
    [string[]]$HuntIgnoreClient = @(),
    [ValidateRange(10, 10000)][int]$MaxLogFiles = 500,
    [ValidateRange(1, 1000)][int]$MaxLogMB = 100,
    [ValidateRange(10, 20000)][int]$MaxWebFiles = 1000,
    [ValidateRange(50, 10000)][int]$MaxEvents = 2000,
    [switch]$ExportMissing,
    [ValidateSet('All', 'Exposed')][string]$MissingScope = 'All',
    [switch]$IncludeRestartNeeded,
    [switch]$FullExport,
    [switch]$LiveReport,
    [ValidateRange(5, 600)][int]$LiveInterval = 15,
    [ValidateSet('Present', 'Exposed', 'Unknown', 'All')][string]$ReportView = 'Present',
    [switch]$OpenReport,
    [switch]$NoPrompt,
    [switch]$RMM
)

# IceTriage SmbGmac 1.1.0 (build 4f8bf1d, engine 0.26.2) - https://github.com/GitJump/IceTriage
# Copyright (c) 2026 Thomas Friis Poulsen (GitJump). MIT License.
# Based on NemesIIS Triage 1.1.1, which is based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT license),
# https://github.com/peterschmidtdk/NemesIIS-Scan. Copyright (c) 2026 Peter Schmidt. Code derived from it keeps this notice.
# Built by tools/Build-IceTriage.ps1 from commit 4f8bf1d on 2026-12-27 12:29. Do not edit: change the sources and build again.

#region Build stamp and embedded data -----------------------------------------------------------------------
$IceFactSchema = '1.0'
$IceBuild = @{
    BuildId = '4f8bf1d'
    Built = '2026-12-27 12:29'
    Campaigns = @(
        '2026-12-SmbGmac'
    )
    Catalogs = @(
        @{
            Built = '2026-12-26'
            Id = 'catalogs/lifecycle/windows-server.psd1'
            Sha256 = 'aff9d1cb5c62c38859671eaf29474fe3f0d100af6582e63075e3bc7e7da5c2c2'
            Version = '0.1.0'
        }
    )
    Commit = '4f8bf1d'
    Components = @(
        @{
            Id = 'core'
            Type = 'core'
            Version = '0.26.2'
        }
        @{
            Id = 'baseline'
            Type = 'baseline'
            Version = '0.3.0'
        }
        @{
            Id = 'inventory.os'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'patch.reboot'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'config.firewall'
            Type = 'probe'
            Version = '0.3.0'
        }
        @{
            Id = 'config.audit'
            Type = 'probe'
            Version = '0.3.0'
        }
        @{
            Id = 'config.smb'
            Type = 'probe'
            Version = '0.6.0'
        }
        @{
            Id = '2026-12-SmbGmac'
            Type = 'campaign'
            Version = '1.0.0'
        }
    )
    Dirty = $false
    Engine = '0.26.2'
    FactSchema = '1.0'
    Release = '1.1.0'
    ReleaseName = 'SmbGmac'
    Tool = 'IceTriage'
}
$IceLifecycle = @{
    Built = '2026-12-26'
    Rows = @(
        @{
            Build = 7601
            EsuEnd = '2024-01-09'
            ExtendedEnd = '2020-01-14'
            MainstreamEnd = '2015-01-13'
            Product = 'Windows Server 2008 R2'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2008-r2'
        }
        @{
            Build = 9200
            EsuEnd = '2026-10-13'
            ExtendedEnd = '2023-10-10'
            MainstreamEnd = '2018-10-09'
            Product = 'Windows Server 2012'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012'
        }
        @{
            Build = 9600
            EsuEnd = '2026-10-13'
            ExtendedEnd = '2023-10-10'
            MainstreamEnd = '2018-10-09'
            Product = 'Windows Server 2012 R2'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012-r2'
        }
        @{
            Build = 14393
            EsuEnd = '2030-01-08'
            ExtendedEnd = '2027-01-12'
            MainstreamEnd = '2022-01-11'
            Product = 'Windows Server 2016'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016'
        }
        @{
            Build = 17763
            EsuEnd = ''
            ExtendedEnd = '2029-01-09'
            MainstreamEnd = '2024-01-09'
            Product = 'Windows Server 2019'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019'
        }
        @{
            Build = 20348
            EsuEnd = ''
            ExtendedEnd = '2031-10-14'
            MainstreamEnd = '2026-10-13'
            Product = 'Windows Server 2022'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022'
        }
        @{
            Build = 26100
            EsuEnd = ''
            ExtendedEnd = '2034-11-14'
            MainstreamEnd = '2029-11-13'
            Product = 'Windows Server 2025'
            Source = 'https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025'
        }
    )
    Version = '0.1.0'
}
$IceCampaignParameterNames = @()
$IceCampaigns = @(
    @{
        Id       = '2026-12-SmbGmac'
        Manifest = @{
            Contract = '1.3'
            Cves = @(
                @{
                    Cvss = 7.4
                    Exploited = $false
                    Fix = 'No Microsoft update yet: mitigations only (ADV260003)'
                    Id = 'CVE-2026-126983'
                    Kev = $false
                    KevAdded = ''
                    Matrix = 'matrix-affected.psd1'
                    Name = 'SMB AES-GMAC signing nonce reuse'
                    Released = '2026-12-23'
                    Sources = @(
                        'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003'
                        'https://www.cve.org/CVERecord?id=CVE-2026-126983'
                        'https://www.samba.org/samba/security/CVE-2026-126983.html'
                    )
                }
            )
            Export = @{
                MissingColumns = @()
                SummaryColumns = @(
                    'OsListed'
                    'ServerRole'
                    'ClientRole'
                    'Rdma'
                    'RdmaEvidence'
                    'MicrosoftOptions'
                    'ServerSigningRequired'
                    'ClientSigningRequired'
                    'EncryptedShares'
                    'Shares'
                    'PrintShares'
                    'Sessions'
                    'DomainController'
                    'RecommendedMitigation'
                    'RecommendationReason'
                    'MitigationWarnings'
                    'RecommendationConfidence'
                    'MitigationOptions'
                )
            }
            Id = '2026-12-SmbGmac'
            Matrices = @(
                'matrix-affected.psd1'
            )
            Parameters = @()
            Probes = @(
                @{
                    Id = 'inventory.os'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'config.smb'
                    MinVersion = '0.6.0'
                }
            )
            Report = @{
                ActionHelp = @{
                    ESCALATE = 'At least one SMB role (server or client) has no mitigation. Microsoft has no update yet, but there are mitigations: see the role columns.'
                }
                Columns = @(
                    'ServerRole'
                    'ClientRole'
                    'DomainController'
                    'Shares'
                    'Sessions'
                    'RecommendedMitigation'
                )
                ExposedLabel = 'At least one role exposed'
                Legend = @{
                    Headers = @(
                        'Option'
                        'What it does'
                        'Takes effect'
                        'Cost'
                        'With SMB over RDMA'
                    )
                    Notes = @(
                        'The advice is given per SMB role: "Server" is what others open on this computer, "Client" is what this computer opens on others.'
                        'KEEP Option 1 or KEEP Option 3: it is already in place. Keep it until the Microsoft update is installed, then review it.'
                        'MANUAL REVIEW REQUIRED: the facts are missing, contradict each other or speak against every option. The server details say why.'
                        'NONE: the role is not running, or this Windows version does not have the flaw.'
                        'IceTriage only advises and changes nothing. It never proposes option 3 as a new choice. Test with the clients and servers that connect before you change a setting.'
                    )
                    Rows = @(
                        @{
                            Cells = @(
                                'Option 1'
                                'Requires SMB encryption'
                                'At once; restart recommended'
                                'Clients and servers without SMB 3.0 or later cannot connect'
                                'Supported, and the only option that is'
                            )
                        }
                        @{
                            Cells = @(
                                'Option 2'
                                'Takes AES-GMAC out of the signing algorithms, so AES-CMAC is used'
                                'After a restart'
                                'Slower signing'
                                'Do not use: the system can stop (bug check 0x27)'
                            )
                        }
                        @{
                            Cells = @(
                                'Option 3'
                                'Turns SMB Multichannel off'
                                'At once; restart recommended'
                                'Much slower with several network cards or RDMA'
                                'Do not use: it turns SMB Direct off'
                            )
                        }
                    )
                    Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003'
                    Title = 'What the options mean'
                }
                PresentLabel = 'OS listed by Microsoft'
                UnknownLabel = 'Needs a manual check'
            }
            Status = 'active'
            Title = 'SMB AES-GMAC signing nonce reuse (December 2026)'
            Version = '1.0.0'
            Why = @(
                'Unusual vendor warning: Microsoft advisory ADV260003 (2026-12-23) before an update exists'
                'Needs more than an update: configuration per SMB role, and a separate choice for SMB over RDMA'
            )
        }
        Matrices = [ordered]@{
            'matrix-affected.psd1' = @{
                Built = '2026-12-26'
                Cve = 'CVE-2026-126983'
                LastBuildWithout = 19045
                LastBuildWithoutSource = @(
                    'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security'
                    'https://learn.microsoft.com/en-us/windows/release-health/release-information'
                    'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info'
                    'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003'
                )
                MatrixVersion = '0.2.0'
                Rows = @(
                    @{
                        Build = 20348
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            11923
                            11924
                        )
                        Product = 'Windows Server 2022'
                        Sku = 'Server'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                    @{
                        Build = 22631
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            12242
                            12243
                        )
                        Product = 'Windows 11 version 23H2'
                        Sku = 'Client'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                    @{
                        Build = 26100
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            12389
                            12390
                        )
                        Product = 'Windows 11 version 24H2'
                        Sku = 'Client'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                    @{
                        Build = 26100
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            12436
                            12437
                        )
                        Product = 'Windows Server 2025'
                        Sku = 'Server'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                    @{
                        Build = 26200
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            20437
                            20438
                        )
                        Product = 'Windows 11 version 25H2'
                        Sku = 'Client'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                    @{
                        Build = 26300
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            21945
                            21946
                        )
                        Product = 'Windows 11 version 26H2'
                        Sku = 'Client'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                    @{
                        Build = 28000
                        FixedUbr = $null
                        Kb = ''
                        MsrcProductIds = @(
                            20853
                            20854
                        )
                        Product = 'Windows 11 version 26H1'
                        Sku = 'Client'
                        Source = 'https://msrc.microsoft.com/update-guide/vulnerability/ADV260003 (sources/msrc-ADV260003-products.json, 2026-12-24)'
                        Verified = $true
                    }
                )
            }
        }
        Queries  = @()
        # Rules: src/campaigns/2026-12-SmbGmac/rules.ps1
        Rules    = {
# Rules of campaign 2026-12-SmbGmac (CVE-2026-126983, Microsoft ADV260003): run on the scanning machine, never on the
# target. Functions only; the engine calls Get-IceCampaignVerdict once per server, in a scope of its own.
#
# The SMB server role and the SMB client role are assessed apart, because Microsoft's mitigations are set per role. One
# role without a mitigation makes the server EXPOSED. Signing on its own never counts as protection: the weakness is in
# AES-GMAC signing itself, and no signing is not a mitigation either. Nothing read is ever turned into "protected":
# a fact that could not be read is UNKNOWN and a manual check.
#
# The advice (Get-IceSgmAdvice) says which of Microsoft's options fits each role. It is computed apart from the verdict and
# never changes it.

function Get-IceSgmPolicy {
    # The signing algorithm policy (Option 2) of one role: NOT SET, WITHOUT GMAC, WITH GMAC, INVALID or UNKNOWN.
    param($Fact)
    if ($null -eq $Fact -or "$($Fact.State)" -notin 'SET', 'ABSENT') { return 'UNKNOWN' }
    if ($Fact.State -eq 'ABSENT') { return 'NOT SET' }
    if ("$($Fact.Kind)" -ne 'MultiString') { return 'INVALID' }
    $list = @(@($Fact.Value) | ForEach-Object { "$_".Trim().ToUpperInvariant() })
    if (-not $list.Count -or @($list | Where-Object { $_ -notin 'AES_GMAC', 'AES_CMAC', 'HMAC_SHA_256' }).Count) { return 'INVALID' }
    if ($list -contains 'AES_GMAC') { 'WITH GMAC' } else { 'WITHOUT GMAC' }
}

function Get-IceSgmFlag {
    # A registry flag of the advisory: ON (1), OFF (absent or 0) or UNKNOWN (not read, or not a DWORD 0/1).
    param($Fact)
    if ($null -eq $Fact) { return 'UNKNOWN' }
    if ("$($Fact.State)" -eq 'ABSENT') { return 'OFF' }
    if ("$($Fact.State)" -ne 'SET' -or "$($Fact.Kind)" -ne 'DWord') { return 'UNKNOWN' }
    if ("$($Fact.Value)" -eq '1') { 'ON' } elseif ("$($Fact.Value)" -eq '0') { 'OFF' } else { 'UNKNOWN' }
}

function Get-IceSgmRole {
    # One SMB role. Status: MITIGATED, NOT RUNNING, CHECK (a mitigation is set, but not proven to be enough or active),
    # UNKNOWN (facts are missing) or EXPOSED (everything was read and there is no mitigation). By = the mitigation.
    # Rdma = Get-IceSgmRdma: Microsoft supports only Option 1 with SMB over RDMA, so without NOT OBSERVED Option 3 is a check.
    param($Role, [Parameter(Mandatory = $true)][ValidateSet('Server', 'Client')][string]$Name, [string]$Rdma = 'UNKNOWN')
    $r = @{ Status = 'UNKNOWN'; By = ''; Policy = 'UNKNOWN'; Reasons = @() }
    $label = "SMB $($Name.ToLowerInvariant())"
    if ($null -eq $Role) { $r.Reasons = @("${label}: no facts were collected."); return $r }
    $r.Policy = Get-IceSgmPolicy $Role.SigningAlgorithmOrder
    if ($Role.ServiceStatus -eq 'Stopped' -and $Role.ServiceStartType -eq 'Disabled') { $r.Status = 'NOT RUNNING'; $r.By = 'service stopped and disabled'; return $r }
    $read = $Role.ConfigRead -eq 'OK'
    $check = @(); $unknown = @()

    # Option 1: encryption for the whole role. Encryption of single shares is not enough (the caller notes it).
    if ($Name -eq 'Server') {
        $flag = Get-IceSgmFlag $Role.Registry.EncryptData
        if ($read -and $Role.EncryptData -eq $true) {
            if ($Role.RejectUnencryptedAccess -eq $true) { $r.Status = 'MITIGATED'; $r.By = 'Option 1: encryption required'; return $r }
            $check += "${label}: EncryptData is on, but unencrypted access is $(if ($Role.RejectUnencryptedAccess -eq $false) { 'not rejected' } else { 'not known to be rejected' }) (RejectUnencryptedAccess)."
        }
        elseif (-not $read -or $null -eq $Role.EncryptData) { $unknown += "${label}: the encryption setting could not be read." }
        elseif ($flag -eq 'ON') { $check += "${label}: EncryptData is 1 in the registry, but the service does not report it as active." }
    }
    else {
        $flag = Get-IceSgmFlag $Role.Registry.RequireEncryption
        if ($read -and $Role.RequireEncryption -eq $true) { $r.Status = 'MITIGATED'; $r.By = 'Option 1: encryption required'; return $r }
        if (-not $read) { $unknown += "${label}: the encryption setting could not be read." }
        elseif ($flag -eq 'ON') { $check += "${label}: RequireEncryption is 1 in the registry, but the client does not report it as active." }
        elseif ('RequireEncryption' -in @($Role.Malformed)) { $unknown += "${label}: RequireEncryption was reported without a true or false." }
        # Older versions do not report RequireEncryption at all: with nothing in the registry it is not configured.
        elseif ($null -eq $Role.RequireEncryption -and $flag -eq 'UNKNOWN') { $unknown += "${label}: RequireEncryption is not reported and its registry value could not be read." }
    }

    # Option 3: no Multichannel, so no session binding.
    $flag = Get-IceSgmFlag $Role.Registry.DisableMultiChannel
    if ($read -and $Role.EnableMultiChannel -eq $false) {
        if ($Name -eq 'Server' -and $Rdma -eq 'NOT OBSERVED') { $r.Status = 'MITIGATED'; $r.By = 'Option 3: Multichannel off'; return $r }
        if ($Rdma -ne 'NOT OBSERVED') { $check += "${label}: Multichannel is off (Option 3), but SMB over RDMA is $(if ($Rdma -eq 'UNKNOWN') { 'not ruled out' } elseif ($Rdma -eq 'IN USE') { 'or was in use' } else { 'possible (RDMA capable interface)' }), and Microsoft supports only Option 1 (encryption) on systems that use it." }
        if ($Name -eq 'Client') { $check += "${label}: Multichannel is off (Option 3), but that does not protect sessions to an unpatched Samba server, which can reuse a nonce without Multichannel. Confirm that no such server is used, or use Option 1 (or Option 2 without SMB over RDMA)." }
    }
    elseif (-not $read -or $null -eq $Role.EnableMultiChannel) { $unknown += "${label}: the Multichannel setting could not be read." }
    elseif ($flag -eq 'ON') { $check += "${label}: DisableMultiChannel is 1 in the registry, but Multichannel is still reported as on." }

    # Option 2: only the policy can be read, not the algorithm that sessions negotiated. It needs a restart to work.
    switch ($r.Policy) {
        'WITHOUT GMAC' { $check += "${label}: the policy leaves AES-GMAC out (Option 2), but it works only after a restart, and no fact shows whether the server restarted since the policy arrived." }
        'INVALID' { $check += "${label}: the policy SigningAlgorithmOrder is not valid (REG_MULTI_SZ with AES_CMAC and HMAC_SHA_256 is expected); do not count on it." }
        'UNKNOWN' { $unknown += "${label}: the policy SigningAlgorithmOrder could not be read." }
    }
    if ($check.Count) { $r.Status = 'CHECK' } elseif (-not $unknown.Count) { $r.Status = 'EXPOSED' }
    $r.Reasons = @($check) + @($unknown)
    $r
}

function Get-IceSgmCount {
    # A count from the facts, or $null when it is missing, negative or not a whole number: missing is never 0.
    param($Value)
    if ($Value -isnot [ValueType] -or $Value -is [bool] -or $Value -is [char] -or $Value -is [datetime]) { return $null }
    $d = [double]$Value
    if ($d -lt 0 -or $d -gt 1e9 -or $d -ne [math]::Floor($d)) { return $null }
    [long]$d
}

function Test-IceSgmPart {
    # True when the total and every part are counts and the parts fit in the total: facts that contradict each other or are
    # cut say nothing.
    param($Total, [object[]]$Part)
    $t = Get-IceSgmCount $Total
    # One missing part arrives as no part at all, not as a list with $null in it: that is not a pass either.
    if ($null -eq $t -or $null -eq $Part -or -not $Part.Count) { return $false }
    $sum = [long]0
    foreach ($x in $Part) { $c = Get-IceSgmCount $x; if ($null -eq $c) { return $false }; $sum += $c }
    $sum -le $t
}

function Test-IceSgmPositive {
    # True when one of the values is a number above 0. Byte totals can be larger than Get-IceSgmCount accepts.
    param([object[]]$Value)
    foreach ($v in $Value) { if ($v -is [ValueType] -and $v -isnot [bool] -and $v -isnot [char] -and $v -isnot [datetime] -and [double]$v -gt 0) { return $true } }
    $false
}

function Get-IceSgmRdmaEvidence {
    # What was seen of SMB over RDMA, kept apart: what the interfaces can do, the connections open now, and the traffic so
    # far, which can be over. One number above 0 in any source is SEEN. NONE SEEN needs a source that was read in full, and no
    # source that failed; it is never proof that RDMA is not used.
    param($Rdma)
    $interfaces = @(if ($Rdma) { $Rdma.ServerInterfaces; $Rdma.ClientInterfaces })
    $complete = @($interfaces | Where-Object { $_ -and $_.Read -eq 'OK' -and (Get-IceSgmCount $_.Count) -and (Test-IceSgmPart $_.Count $_.Capable, $_.Unknown) -and -not [long]$_.Unknown }).Count -eq 2
    $capability = if (@($interfaces | Where-Object { $_ -and (Get-IceSgmCount $_.Capable) -gt 0 }).Count) { 'YES' } elseif ($complete) { 'NO' } else { 'UNKNOWN' }
    # The two classes of counters. A class this Windows version lacks, or without a row, says nothing.
    $sources = @(if ($Rdma -and $Rdma.Counters) { $Rdma.Counters.Computer; $Rdma.Counters.Connection })
    $telling = @($sources | Where-Object { $_ -and "$($_.Read)" -notin 'ABSENT', 'EMPTY' })
    $seen = {
        param([string[]]$Names)
        foreach ($s in $sources) { foreach ($n in $Names) { if ($s -and (Test-IceSgmPositive $s.$n)) { return 'SEEN' } } }
        if ($sources.Count -ne 2 -or $null -in $sources -or -not $telling.Count) { return 'UNKNOWN' }
        foreach ($s in $telling) {
            if ($s.Read -ne 'OK') { return 'UNKNOWN' }
            foreach ($n in $Names) { if ((Get-IceSgmCount $s.$n) -ne 0 -or $n -in @($s.Partial)) { return 'UNKNOWN' } }
        }
        'NONE SEEN'
    }
    $connections = if ($Rdma -and (Get-IceSgmCount $Rdma.Connections.InUse) -gt 0) { 'SEEN' } else { & $seen 'Connections' }
    $traffic = & $seen 'BytesRead', 'BytesWritten'
    @{ Used = 'SEEN' -in $connections, $traffic; Text = "Capability: $capability; connections: $connections; traffic: $traffic" }
}

function Get-IceSgmRdma {
    # SMB over RDMA: IN USE, CAPABLE, NOT OBSERVED (everything read, nothing found) or UNKNOWN. An empty list of interfaces
    # shows nothing, so it is UNKNOWN; the same for connections whose RDMA use was not reported. The counters can only add
    # IN USE (now, or earlier since they started): zero, or no counters, never makes the answer lower.
    param($Rdma)
    if ($null -eq $Rdma) { return 'UNKNOWN' }
    if ((Get-IceSgmRdmaEvidence $Rdma).Used) { return 'IN USE' }
    if ((Get-IceSgmCount $Rdma.ServerInterfaces.Capable) -gt 0 -or (Get-IceSgmCount $Rdma.ClientInterfaces.Capable) -gt 0) { return 'CAPABLE' }
    foreach ($q in $Rdma.ServerInterfaces, $Rdma.ClientInterfaces) {
        if ($null -eq $q -or $q.Read -ne 'OK' -or -not (Get-IceSgmCount $q.Count) -or -not (Test-IceSgmPart $q.Count $q.Capable, $q.Unknown) -or [long]$q.Unknown) { return 'UNKNOWN' }
    }
    $q = $Rdma.Connections
    if ($null -eq $q -or $q.Read -ne 'OK' -or -not (Test-IceSgmPart $q.Count $q.InUse, $q.RdmaUnknown) -or [long]$q.RdmaUnknown) { return 'UNKNOWN' }
    'NOT OBSERVED'
}

function Get-IceSgmPeer {
    # What is known about the peers of one role: Warnings (Option 1), Signing (Option 2) and State. PROBLEM: a peer without
    # encryption was seen. SEEN: every peer now uses SMB 3.x (which does not prove encryption support). NONE: nobody is
    # connected now. Listed: the list of peers can be used at all; without it nothing may be recommended.
    # The SMB audit logs are not read (config.smb README, Limits), so the warnings say where to look.
    param($Smb, [Parameter(Mandatory = $true)][ValidateSet('Server', 'Client')][string]$Name, $OsBuild)
    $list = $null
    if ($Smb.Peers) { $list = if ($Name -eq 'Server') { $Smb.Peers.Inbound } else { $Smb.Peers.Outbound } }
    $what = if ($Name -eq 'Server') { 'inbound sessions' } else { 'outbound connections' }
    $peer = if ($Name -eq 'Server') { 'AuditClient' } else { 'AuditServer' }
    $log = if ($Name -eq 'Server') { @{ Name = 'SMBServer/Audit'; Encryption = 3022; Signing = 3021 } } else { @{ Name = 'SmbClient/Audit'; Encryption = 31999; Signing = 31998 } }
    $p = @{ State = 'UNKNOWN'; Listed = $false; Warnings = @(); Signing = @() }

    # The list counts only when every number is there and they add up.
    $n = @{}
    foreach ($k in 'Smb1', 'Smb2', 'Smb3', 'Unknown') { $n[$k] = if ($list) { Get-IceSgmCount $list.$k } }
    $n.Total = if ($list) { Get-IceSgmCount $list.Count }
    $whole = $null -notin $n.Smb1, $n.Smb2, $n.Smb3, $n.Unknown, $n.Total -and ($n.Smb1 + $n.Smb2 + $n.Smb3 + $n.Unknown) -eq $n.Total
    $read = $list -and "$($list.Read)" -in 'OK', 'LIMITED'
    $p.Listed = [bool]($read -and $whole)
    # A peer that was seen is a warning, also in a list that cannot be used otherwise.
    $old = [long]$n.Smb1 + [long]$n.Smb2
    if ($old) { $p.Warnings += "Option 1: $old of the $what use SMB 1 or 2.x, which cannot encrypt" }
    if ($p.Listed) {
        if ($n.Unknown) { $p.Warnings += "Option 1: the dialect of $($n.Unknown) $what is not known" }
        if ($list.Read -eq 'LIMITED') { $p.Warnings += "Option 1: the list of $what was cut" }
        if (-not $n.Total) { $p.Warnings += "Option 1: no $what at the time of the scan, so no peer was assessed" }
    }
    else { $p.Warnings += "Option 1: the $what $(if ($read) { 'are incomplete or contradictory' } else { 'could not be read' })" }

    foreach ($q in @{ Option = 1; Key = 'Encryption'; Id = $log.Encryption }, @{ Option = 2; Key = 'Signing'; Id = $log.Signing }) {
        $setting = "${peer}DoesNotSupport$($q.Key)"; $on = $Smb.$Name.$setting
        $text = if ($on -is [bool] -and $on) { "Option $($q.Option): check event $($q.Id) in the log $($log.Name) (auditing is on, the log was not read)" }
        # Windows 11 24H2 and Server 2025 (build 26100) brought these settings: do not send the reader to a log that stays empty.
        elseif ($null -eq $on -and $setting -notin @($Smb.$Name.Malformed) -and $Smb.$Name.ConfigRead -eq 'OK' -and (Get-IceSgmCount $OsBuild) -and [long]$OsBuild -lt 26100) { "Option $($q.Option): this Windows version has no setting to audit missing $($q.Key.ToLowerInvariant()) support, so test the peers" }
        else { "Option $($q.Option): auditing of missing $($q.Key.ToLowerInvariant()) support is not known to be on (event $($q.Id), log $($log.Name))" }
        if ($q.Option -eq 1) { $p.Warnings += $text } else { $p.Signing += $text }
    }
    $p.State = if ($old) { 'PROBLEM' } elseif (-not $p.Listed) { 'UNKNOWN' } elseif (-not $n.Total) { 'NONE' } else { 'SEEN' }
    $p
}

function Get-IceSgmAdvice {
    # Which of Microsoft's options fits one role, from facts only. Options: PREFERRED, CONDITIONAL, NOT ADVISED or NOT
    # ASSESSED per option. Confidence: LOW, INSUFFICIENT or NOT APPLICABLE; never more, because sessions are a
    # snapshot and the audit logs are not read. Option 3 is never recommended, and kept only when nothing speaks against it. $Role = Get-IceSgmRole.
    param($Smb, [Parameter(Mandatory = $true)][ValidateSet('Server', 'Client')][string]$Name, [Parameter(Mandatory = $true)]$Role, [string]$Rdma, [string]$Listed, $OsBuild)
    $a = @{ Recommended = 'MANUAL REVIEW REQUIRED'; Confidence = 'INSUFFICIENT'; Reason = ''; Warnings = @(); Options = @('NOT ASSESSED', 'NOT ASSESSED', 'NOT ASSESSED') }
    if ($Listed -ne 'YES') { $a.Reason = 'Windows version not listed in ADV260003, or not read'; $a.Warnings = @('not assessed'); return $a }
    $fact = if ($Smb) { $Smb.$Name }
    if (-not $fact) { $a.Reason = 'no SMB facts were collected'; $a.Warnings = @('not assessed'); return $a }
    if ($Role.Status -eq 'NOT RUNNING') { $a.Recommended = 'NONE'; $a.Confidence = 'NOT APPLICABLE'; $a.Reason = $Role.By; return $a }

    $noRdma = $Rdma -eq 'NOT OBSERVED'
    $rdmaText = switch ($Rdma) { 'IN USE' { 'SMB over RDMA is or was in use' } 'CAPABLE' { 'an interface is RDMA capable' } default { 'SMB over RDMA is not ruled out' } }
    $peer = Get-IceSgmPeer -Smb $Smb -Name $Name -OsBuild $OsBuild
    # First, so that it is never the warning that is left out of a long list.
    if (-not $noRdma) { $a.Warnings += "Options 2 and 3: $rdmaText; Microsoft supports only Option 1 with it (Option 2 can stop the system, bug check 0x27; Option 3 turns SMB Direct off)" }

    # Option 1. Microsoft documents the client setting from Windows 11 24H2 and Server 2025 (build 26100). Only an older
    # build may leave it out; on a newer one a missing value is a fact that was not read.
    $noValue = $Name -eq 'Client' -and $fact.RequireEncryption -isnot [bool]
    $older = $noValue -and $fact.ConfigRead -eq 'OK' -and $null -eq $fact.RequireEncryption -and 'RequireEncryption' -notin @($fact.Malformed) -and (Get-IceSgmCount $OsBuild) -and [long]$OsBuild -lt 26100
    $a.Options[0] = if ($noValue -or -not $peer.Listed) { 'NOT ASSESSED' } elseif ($peer.State -eq 'PROBLEM') { 'CONDITIONAL' } else { 'PREFERRED' }
    if ($older) { $a.Warnings += 'Option 1: Microsoft does not document required client encryption for this Windows version' }
    elseif ('RequireEncryption' -in @($fact.Malformed)) { $a.Warnings += 'Option 1: RequireEncryption was reported without a true or false' }
    elseif ($noValue) { $a.Warnings += 'Option 1: RequireEncryption is missing from the facts, although this Windows version has it' }
    $a.Warnings += @($peer.Warnings)

    # Option 2: a system stop (0x27) is possible with SMB over RDMA.
    $a.Options[1] = if ($noRdma) { 'CONDITIONAL' } elseif ($Rdma -in 'IN USE', 'CAPABLE') { 'NOT ADVISED' } else { 'NOT ASSESSED' }
    $a.Warnings += @($peer.Signing)

    # Option 3: the last choice, and never enough for the client role (unpatched Samba servers).
    $nic = if ($Name -eq 'Server') { $Smb.Rdma.ServerInterfaces } else { $Smb.Rdma.ClientInterfaces }
    $con = $Smb.Rdma.Connections; $shares = $Smb.Shares
    $cards = Get-IceSgmCount $nic.Interfaces; $rss = Get-IceSgmCount $nic.RssCapable; $channels = Get-IceSgmCount $con.SeveralChannels; $ca = Get-IceSgmCount $shares.ContinuouslyAvailable
    $against = @(); $open = $false
    if ($channels) { $against += "Multichannel in use to $channels server(s)" }
    if ($cards -gt 1) { $against += "$cards SMB interfaces" }
    if ($Smb.Cluster.Service -eq 'PRESENT') { $against += 'failover cluster' }
    if ($ca) { $against += 'continuously available shares' }
    if ($rss) { $against += 'RSS capable interface: even one can benefit from Multichannel' }
    if ("$($nic.Read)" -ne 'OK' -or -not $cards -or -not (Test-IceSgmPart $nic.Count $cards) -or -not (Test-IceSgmPart $nic.Count $rss, $nic.RssUnknown) -or [long]$nic.RssUnknown) { $open = $true; $a.Warnings += 'Option 3: the interfaces or their RSS capability are not fully known' }
    if ("$($con.Read)" -ne 'OK' -or -not (Test-IceSgmPart $con.Count $channels) -or -not (Test-IceSgmPart $con.Count $con.ChannelsUnknown) -or [long]$con.ChannelsUnknown) { $open = $true; $a.Warnings += 'Option 3: the Multichannel connections are not fully known' }
    if ("$($Smb.Cluster.Service)" -notin 'PRESENT', 'ABSENT' -or "$($shares.Read)" -ne 'OK' -or -not (Test-IceSgmPart $shares.Total $ca, $shares.ContinuouslyAvailableUnknown) -or [long]$shares.ContinuouslyAvailableUnknown) { $open = $true; $a.Warnings += 'Option 3: cluster or share facts are missing' }
    if ($against.Count) { $a.Warnings += "Option 3: loss of performance or redundancy ($($against -join ', '))" }
    $a.Options[2] = if ($Name -eq 'Client' -or $against.Count -or $Rdma -in 'IN USE', 'CAPABLE') { 'NOT ADVISED' } elseif ($open -or -not $noRdma) { 'NOT ASSESSED' } else { 'CONDITIONAL' }

    # The choice. What is in place is not the same as what fits: only an option without objections is kept.
    if ($Role.Status -eq 'MITIGATED') {
        if ($Role.By -like 'Option 1*') {
            $a.Recommended = 'KEEP Option 1'; $a.Confidence = 'NOT APPLICABLE'
            # The choice is made: the risks of the other options say nothing about this role any more.
            $a.Warnings = @($a.Warnings | Where-Object { $_ -like 'Option 1:*' })
            $a.Reason = "encryption is required for this role$(if ($peer.State -eq 'PROBLEM') { '; peers without encryption support were seen and can be refused' })"
        }
        elseif ($a.Options[2] -eq 'CONDITIONAL') { $a.Recommended = 'KEEP Option 3'; $a.Confidence = 'LOW'; $a.Reason = 'Multichannel is off and nothing was seen that speaks against it; Option 1 is preferred where every peer can encrypt' }
        else { $a.Reason = "Option 3 is in place, but it is $($a.Options[2].ToLowerInvariant()) here; do not remove it before another option works" }
    }
    elseif ($Role.Status -eq 'UNKNOWN') { $a.Reason = 'settings of this role could not be read' }
    elseif (-not $peer.Listed) { $a.Reason = "the peers of this role could not be assessed$(if ($peer.State -eq 'PROBLEM') { ', and some of them use SMB 1 or 2.x' })" }
    elseif ($noValue -and -not $older) { $a.Reason = 'the encryption setting of the client is missing from the facts' }
    elseif ($noRdma -and $Role.Policy -eq 'WITHOUT GMAC') { $a.Recommended = 'Option 2'; $a.Confidence = 'LOW'; $a.Reason = 'its policy is already set; confirm a restart since then' }
    elseif ($a.Options[0] -eq 'PREFERRED') {
        $a.Recommended = 'Option 1'; $a.Confidence = 'LOW'
        $a.Reason = 'no encryption problem was observed; test every peer first (SMB 3.x does not prove encryption support); restart recommended for open sessions'
    }
    else {
        $why = if ($peer.State -eq 'PROBLEM') { 'peers without encryption support were observed' } else { 'required client encryption is not documented for this Windows version' }
        if ($noRdma) { $a.Recommended = 'Option 2'; $a.Confidence = 'LOW'; $a.Reason = "$why; test signing with AES-CMAC first; needs a restart; slower signing" }
        else { $a.Reason = "$why, and $rdmaText" }
    }
    $a
}

function Get-IceSgmWarningText {
    # The warnings of one role for a Summary.csv cell, which the engine cuts at 1000 characters: whole warnings only, and it
    # says how many are left out. The notes in the report have them all.
    param([string[]]$Warnings)
    $list = @($Warnings | Where-Object { $_ })
    if (-not $list.Count) { return 'none observed' }
    $text = ''; $n = 0
    foreach ($w in $list) { if ($text.Length + $w.Length -gt 430) { break }; $text += $(if ($n) { '; ' }) + $w; $n++ }
    if ($n -lt $list.Count) { $text += "; $($list.Count - $n) more in the report" }
    $text
}

function Get-IceSgmRoleText {
    # The role column of Summary.csv. EXPOSED is only said about a Windows version Microsoft lists.
    param($Role, [string]$Listed)
    if ($Role.Status -eq 'EXPOSED' -and $Listed -ne 'YES') { return 'NO MITIGATION (version not known as affected)' }
    if ($Role.By) { "$($Role.Status) ($($Role.By))" } else { $Role.Status }
}

function Get-IceSgmYesNo {
    param($Value)
    if ($Value -is [bool]) { if ($Value) { 'YES' } else { 'NO' } } else { 'UNKNOWN' }
}

function Get-IceSgmSize {
    # How much a server is used: Text for the column, Rank for the order. A list that was cut is at least its number (2000+).
    # A number that is not known is UNKNOWN. It comes first in the order, and so does a list that was cut, because the rest of it
    # was not counted: neither may look like a server with little use.
    param($Count, $Read)
    $n = Get-IceSgmCount $Count
    if ($null -eq $n -or "$Read" -notin 'OK', 'LIMITED') { return @{ Text = 'UNKNOWN'; Rank = [long]1e9 } }
    @{ Text = "$n$(if ($Read -eq 'LIMITED') { '+' })"; Rank = $(if ($Read -eq 'LIMITED') { [long]1e9 } else { [long]$n }) }
}

function Get-IceCampaignVerdict {
    param($Facts, $Campaign, $Options)
    $null = $Options          # part of the contract; the campaign has no parameters
    $cve = 'CVE-2026-126983'
    $notes = @(); $manual = @()
    $os = Get-IceProbeData -Server $Facts -Id 'inventory.os'
    $smb = Get-IceProbeData -Server $Facts -Id 'config.smb'

    # Which Windows versions are affected: Microsoft's list only.
    $row = $null; $listed = 'UNKNOWN'
    # A build that is not a whole number is not known: it is never rounded to a version. The same for a ProductType that is
    # not 1 (workstation), 2 (domain controller) or 3 (server): without a valid one the version is UNKNOWN, never unaffected.
    $build = if ($os) { Get-IceSgmCount $os.Build }
    $type = if ($os) { Get-IceSgmCount $os.ProductType }
    if ($type -notin 1, 2, 3) { $type = $null }
    if ($build -and $type) {
        $sku = if ($type -eq 1) { 'Client' } else { 'Server' }
        $row = @($Campaign.Matrices['matrix-affected.psd1'].Rows | Where-Object { [int]$_.Build -eq $build -and $_.Sku -eq $sku }) | Select-Object -First 1
        $listed = if ($row) { 'YES' } else { 'NO' }
    }

    # A Windows version from before AES-GMAC signing cannot negotiate it, whatever its SMB settings are: not affected, no
    # advice, and not in the default view of the report, also when the SMB probe failed: the version alone decides, and the
    # engine still reports the failed probe. Any other unlisted version stays a manual check.
    $last = Get-IceSgmCount $Campaign.Matrices['matrix-affected.psd1'].LastBuildWithout
    if ($listed -eq 'NO' -and $last -and $build -le $last) {
        return @{
            Action = 'NOT EXPOSED'; Exposure = 'NOT EXPOSED - this Windows version has no AES-GMAC signing'; Present = 'NO'; States = @{ $cve = 'NA' }
            Notes = @("Windows build $build is from before AES-GMAC signing, which came with Windows Server 2022 and Windows 11 (Microsoft Learn). ADV260003: systems that do not negotiate AES-GMAC signing are not exposed. This is about Windows itself, not other SMB software on the server.")
            ManualChecks = @(); Missing = @(); MatrixRows = @()
            Columns = @{ OsListed = 'NO'; ServerRole = 'NOT AFFECTED'; ClientRole = 'NOT AFFECTED'; RecommendedMitigation = 'NONE'; RecommendationConfidence = 'NOT APPLICABLE' }
        }
    }

    $rdma = Get-IceSgmRdma $(if ($smb) { $smb.Rdma })
    $evidence = (Get-IceSgmRdmaEvidence $(if ($smb) { $smb.Rdma })).Text
    $server = Get-IceSgmRole -Role $(if ($smb) { $smb.Server }) -Name 'Server' -Rdma $rdma
    $client = Get-IceSgmRole -Role $(if ($smb) { $smb.Client }) -Name 'Client' -Rdma $rdma
    $rdmaSafe = $rdma -eq 'NOT OBSERVED'
    $msOptions = if ($rdmaSafe) { 'Option 1 or 2' } else { 'Option 1 only' }

    # Encryption of single shares: visible, never a mitigation.
    $shares = ''
    if ($smb -and $smb.Shares) {
        $shares = if ($smb.Shares.Read -eq 'OK' -and -not [int]$smb.Shares.EncryptionUnknown) { '{0} of {1}' -f $smb.Shares.Encrypted, $smb.Shares.Total } else { 'UNKNOWN' }
        if ([int]$smb.Shares.Encrypted -gt 0 -and $server.Status -ne 'MITIGATED') { $notes += "$($smb.Shares.Encrypted) of $($smb.Shares.Total) shares ask for encryption. Encryption of single shares does not protect the other shares and is not counted as a mitigation." }
    }

    # Which servers to look at first, among those with the same action: an open server role, domain controllers, the most file
    # shares, the most sessions now. It is only an order: it says nothing about the data, and never changes the verdict.
    $files = $null; $print = $null
    if ($smb -and $smb.Shares -and (Test-IceSgmPart $smb.Shares.Total $smb.Shares.Print, $smb.Shares.TypeUnknown) -and -not [long]$smb.Shares.TypeUnknown) {
        $print = [long]$smb.Shares.Print; $files = [long]$smb.Shares.Total - $print
    }
    $fileSize = Get-IceSgmSize $files $(if ($smb) { $smb.Shares.Read })
    $printSize = Get-IceSgmSize $print $(if ($smb) { $smb.Shares.Read })
    $sessionSize = Get-IceSgmSize $(if ($smb) { $smb.Peers.Inbound.Count }) $(if ($smb) { $smb.Peers.Inbound.Read })
    $dc = if ($type) { $type -eq 2 }
    # A server that may be a domain controller is ordered as one.
    $rank = @([long]$(switch ($server.Status) { 'EXPOSED' { 2 } { $_ -in 'CHECK', 'UNKNOWN' } { 1 } default { 0 } }), [long]($dc -ne $false), $fileSize.Rank, $sessionSize.Rank)

    $state = 'UNKNOWN'; $exposure = 'UNKNOWN'; $action = 'CHECK MANUALLY'; $present = 'UNKNOWN'; $missing = @()
    $roles = @(@{ Name = 'server'; R = $server }, @{ Name = 'client'; R = $client })
    if ($listed -eq 'NO') {
        $manual += "Microsoft does not list this Windows version (build $($os.Build)) in ADV260003. Not listed is not proof of not affected: decide it apart from the listed versions."
    }
    elseif ($listed -eq 'UNKNOWN') { $manual += 'The Windows version could not be read, so it is not known whether Microsoft lists it as affected.' }
    else {
        $present = 'YES'; $state = 'NOFIX'          # no update exists for any listed version
        $open = @($roles | Where-Object { $_.R.Status -eq 'EXPOSED' } | ForEach-Object { $_.Name })
        $unsure = @($roles | Where-Object { $_.R.Status -in 'CHECK', 'UNKNOWN' } | ForEach-Object { $_.Name })
        if ($open.Count) {
            $exposure = "EXPOSED - SMB $($open -join ' and '): AES-GMAC signing can be negotiated, no mitigation"
            $action = 'ESCALATE'
            $notes += "No Microsoft update exists yet. Microsoft's mitigations for this server: $msOptions (ADV260003), for the SMB $($open -join ' and ') role."
        }
        elseif (-not $unsure.Count) {
            $exposure = "NOT EXPOSED - mitigated (server: $($server.By); client: $($client.By))"
            $action = 'NOT EXPOSED - PATCH IN CYCLE'
            $notes += 'Keep the mitigation until the Microsoft update is installed, then review whether it should stay. Microsoft recommends a restart after Option 1 or 3: sessions opened before the change are not protected, and no fact shows when it was made.'
        }
        foreach ($x in $roles) { $manual += @($x.R.Reasons) }
    }

    # SMB over RDMA: another signing algorithm than AES-GMAC can stop the system (bug check 0x27, ADV260003).
    if ($rdma -in 'IN USE', 'CAPABLE') { $notes += "SMB over RDMA is $(if ($rdma -eq 'IN USE') { 'or was in use' } else { 'possible (RDMA capable interface)' }): Microsoft supports only Option 1 (encryption) on systems that use it." }
    elseif ($rdma -eq 'UNKNOWN') { $notes += 'It is not known whether SMB over RDMA is used: treat Option 1 (encryption) as the only safe choice until it is.' }
    if (-not $rdmaSafe) { $notes += "RDMA evidence: $evidence. Connections are those open at the scan; traffic is a running total and can be over. No traffic is not proof that RDMA is not used." }
    if (-not $rdmaSafe -and 'WITHOUT GMAC' -in $server.Policy, $client.Policy) {
        $manual += "The policy leaves AES-GMAC out while SMB over RDMA is $(if ($rdma -eq 'IN USE') { 'or was in use' } elseif ($rdma -eq 'CAPABLE') { 'possible' } else { 'not ruled out' }). Microsoft warns of a system stop (bug check 0x27) with this combination on systems that use SMB over RDMA: check it before the next restart."
    }

    # Advice per role: the columns are short, the notes say the same in full. It does not touch the verdict above.
    # An error in it is an advice of its own and is said in a note, so it can never hide an ESCALATE.
    foreach ($x in $roles) {
        try { $x.A = Get-IceSgmAdvice -Smb $smb -Name $(if ($x.Name -eq 'server') { 'Server' } else { 'Client' }) -Role $x.R -Rdma $rdma -Listed $listed -OsBuild $(if ($os) { $os.Build }) }
        catch { $x.A = @{ Recommended = 'MANUAL REVIEW REQUIRED'; Confidence = 'INSUFFICIENT'; Reason = 'the advice could not be computed from these facts'; Warnings = @('not assessed'); Options = @('NOT ASSESSED', 'NOT ASSESSED', 'NOT ASSESSED') } }
    }
    $join = { param([scriptblock]$Text) (@($roles | ForEach-Object { "$(if ($_.Name -eq 'server') { 'Server' } else { 'Client' }): $(& $Text $_.A)" }) -join ' | ') }
    $optionText = { param($A) "1 $($A.Options[0]), 2 $($A.Options[1]), 3 $($A.Options[2])" }
    if ($listed -eq 'YES') {
        foreach ($x in $roles) { $notes += "Advice for the SMB $($x.Name) role: $($x.A.Recommended) ($($x.A.Reason)). Confidence: $($x.A.Confidence). Options: $(& $optionText $x.A).$(if ($x.A.Warnings.Count) { " Warnings: $($x.A.Warnings -join '; ')." })" }
        if (@($roles | Where-Object { $_.R.Status -notin 'MITIGATED', 'NOT RUNNING' }).Count) { $notes += 'Restricting TCP 445 to trusted network segments lowers the risk, but is not a mitigation.' }
    }

    if ($listed -ne 'NO') {
        $missing = @(@{
                Update = 'SMB AES-GMAC signing update (not released)'; Cve = $cve; Kb = ''; Status = $(if ($row) { 'NO FIX MAPPED' } else { 'UNKNOWN - CHECK MANUALLY' })
                Exposed = ($exposure -notlike 'NOT EXPOSED*'); Priority = $(if ($action -eq 'ESCALATE') { 1 } elseif ($exposure -eq 'UNKNOWN') { 2 } else { 3 })
                CurrentVersion = $(if ($os) { "$($os.Build)$(if ($null -ne $os.Ubr) { ".$($os.Ubr)" })" } else { '' }); RequiredVersion = ''
                Detail = "Server: $($server.Status). Client: $($client.Status). $msOptions."
            })
    }
    @{
        Action = $action; Exposure = $exposure; Present = $present; States = @{ $cve = $state }; Notes = $notes; ManualChecks = $manual; Missing = $missing
        MatrixRows = @($row | Where-Object { $_ }); Rank = $rank
        Columns = @{
            OsListed = $listed; Rdma = $rdma; RdmaEvidence = $evidence; MicrosoftOptions = $msOptions; EncryptedShares = $shares
            Shares = $fileSize.Text; PrintShares = $printSize.Text; Sessions = $sessionSize.Text; DomainController = Get-IceSgmYesNo $dc
            ServerRole = Get-IceSgmRoleText $server $listed; ClientRole = Get-IceSgmRoleText $client $listed
            ServerSigningRequired = Get-IceSgmYesNo $(if ($smb) { $smb.Server.RequireSecuritySignature })
            ClientSigningRequired = Get-IceSgmYesNo $(if ($smb) { $smb.Client.RequireSecuritySignature })
            RecommendedMitigation = & $join { param($A) $A.Recommended }; RecommendationReason = & $join { param($A) $A.Reason }
            MitigationWarnings = & $join { param($A) Get-IceSgmWarningText $A.Warnings }
            RecommendationConfidence = & $join { param($A) $A.Confidence }; MitigationOptions = & $join $optionText
        }
    }
}
        }
    }
)
#endregion

#region Collect (runs on each target: probes and runner) ---------------------------------------------------------
$IceCollect = {
    param([string]$OptionsJson = '', [string]$Transport = 'local', [string]$Target = '')
    $ErrorActionPreference = 'Stop'

    # Probe inventory.os 0.1.0: src/probes/inventory/Os
function Get-IceInventoryOs {
    # Probe inventory.os: operating system, build and revision (UBR), edition, installation type and last boot.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 ($Scan, operating system part).
    param()
    $res = @{ Id = 'inventory.os'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $problems = New-Object System.Collections.Generic.List[string]
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $res.Data.Caption = "$($os.Caption)"
        $res.Data.Version = "$($os.Version)"
        $res.Data.Build = [int]$os.BuildNumber
        $res.Data.ProductType = [int]$os.ProductType          # 1 workstation, 2 domain controller, 3 server
        $res.Data.IsServer = ([int]$os.ProductType -ne 1)
        $res.Data.Architecture = "$($os.OSArchitecture)"
        $res.Data.LastBoot = if ($os.LastBootUpTime) { ([DateTimeOffset][datetime]$os.LastBootUpTime).ToString('o') } else { '' }
        $res.Data.InstallDate = if ($os.InstallDate) { ([DateTimeOffset][datetime]$os.InstallDate).ToString('o') } else { '' }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "Win32_OperatingSystem could not be read: $($_.Exception.Message)"
        return $res
    }

    # UBR: the revision after the build number, raised by every cumulative update. $null when it cannot be read: a
    # missing UBR must never look like revision 0.
    $res.Data.Ubr = $null
    $res.Data.DisplayVersion = ''; $res.Data.EditionId = ''; $res.Data.InstallationType = ''
    try {
        $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($null -ne $cv.UBR) { $res.Data.Ubr = [int]$cv.UBR } else { $problems.Add('The OS build revision (UBR) is not in the registry.') }
        $res.Data.DisplayVersion = "$($cv.DisplayVersion)"
        $res.Data.EditionId = "$($cv.EditionID)"
        $res.Data.InstallationType = "$($cv.InstallationType)"   # Server, Server Core, Client
    }
    catch { $problems.Add("The CurrentVersion registry key could not be read: $($_.Exception.Message)") }

    $res.Data.Domain = ''; $res.Data.PartOfDomain = $null
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $res.Data.Domain = "$($cs.Domain)"
        $res.Data.PartOfDomain = [bool]$cs.PartOfDomain
    }
    catch { $problems.Add("Win32_ComputerSystem could not be read: $($_.Exception.Message)") }

    if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
    $res
}

    # Probe patch.reboot 0.1.0: src/probes/patch/Reboot
function Get-IcePatchReboot {
    # Probe patch.reboot: pending-reboot signals (CBS, Windows Update, ConfigMgr), PendingFileRenameOperations (info only)
    # and the latest restarts with who or what started them (System event 1074).
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 ($Scan, reboot state and restart history).
    param()
    $res = @{ Id = 'patch.reboot'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $problems = New-Object System.Collections.Generic.List[string]
    $d = $res.Data
    try {
        $signals = New-Object System.Collections.Generic.List[string]
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $signals.Add('CBS') }
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $signals.Add('WindowsUpdate') }

        # ConfigMgr client: asks the client whether it waits for a restart (a read-only query).
        $d.ConfigMgr = 'NOT PRESENT'
        if (Get-CimInstance -Namespace 'root\ccm' -ClassName SMS_Client -ErrorAction SilentlyContinue) {
            try {
                $ccm = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
                if ($ccm.RebootPending -or $ccm.IsHardRebootPending) { $d.ConfigMgr = 'PENDING'; $signals.Add('ConfigMgr') } else { $d.ConfigMgr = 'NOT PENDING' }
            }
            catch { $d.ConfigMgr = 'ERROR'; $problems.Add("The ConfigMgr client could not be asked: $($_.Exception.Message)") }
        }
        $d.Signals = $signals.ToArray()
        $d.RebootPending = $signals.Count -gt 0

        # Set by many installers: reported, but not a pending reboot on its own.
        $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        $d.PendingFileRename = [bool]($sm -and $sm.PendingFileRenameOperations)

        # Latest restarts (System event 1074, User32): time, process, reason, type and user.
        $d.RestartHistory = @()
        try {
            $d.RestartHistory = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'User32'; Id = 1074 } -MaxEvents 10 -ErrorAction Stop | ForEach-Object {
                    [ordered]@{
                        Time    = ([DateTimeOffset]$_.TimeCreated).ToString('o')
                        Process = "$($_.Properties[0].Value)"
                        Reason  = "$($_.Properties[2].Value)"
                        Type    = "$($_.Properties[4].Value)"
                        User    = "$($_.Properties[6].Value)"
                    }
                })
        }
        catch {
            if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*') { $problems.Add("The restart history (System 1074) could not be read: $($_.Exception.Message)") }
        }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The reboot state could not be read: $($_.Exception.Message)"
    }
    $res
}

    # Probe config.firewall 0.3.0: src/probes/config/Firewall
function Get-IceConfigFirewall {
    $res = @{ Id = 'config.firewall'; Version = '0.3.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    $expected = @('Domain', 'Private', 'Public')
    $profiles = @{}
    $profileRead = 'OK'
    try {
        $rows = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        foreach ($row in $rows) {
            $name = "$($row.Name)"
            if ($name -in $expected) {
                if (-not $profiles.ContainsKey($name)) { $profiles[$name] = New-Object System.Collections.Generic.List[object] }
                $profiles[$name].Add($row)
            }
        }
    }
    catch {
        $profileRead = if ("$($_.FullyQualifiedErrorId)" -like '*CommandNotFoundException*') { 'UNSUPPORTED' } else { 'ERROR' }
    }

    $profileFacts = New-Object System.Collections.Generic.List[object]
    $observed = 0
    $complete = 0
    foreach ($name in $expected) {
        $enabled = $null
        $enabledState = 'UNKNOWN'
        $inbound = 'UNKNOWN'
        $inboundState = 'UNKNOWN'
        $readState = 'OK'
        if ($profileRead -ne 'OK') { $readState = $profileRead }
        elseif (-not $profiles.ContainsKey($name)) { $readState = 'MISSING' }
        elseif ($profiles[$name].Count -ne 1) { $readState = 'DUPLICATE' }
        else {
            $observed++
            $row = $profiles[$name][0]
            if ($row.Enabled -is [bool]) {
                $enabled = $row.Enabled
                $enabledState = 'OK'
            }
            elseif ("$($row.Enabled)" -ieq 'True' -or "$($row.Enabled)" -ieq 'False') {
                $enabled = "$($row.Enabled)" -ieq 'True'
                $enabledState = 'OK'
            }
            $action = "$($row.DefaultInboundAction)"
            if ($action -cin 'Allow', 'Block', 'NotConfigured', 'NotSpecified') {
                $inbound = $action
                if ($action -cin 'Allow', 'Block') { $inboundState = 'OK' }
            }
            if ($enabledState -eq 'OK' -and $inboundState -eq 'OK') { $complete++ }
            elseif ($readState -eq 'OK') { $readState = 'INCOMPLETE' }
        }
        $profileFacts.Add([ordered]@{
                Name = $name
                Source = 'ActiveStore'
                Enabled = $enabled
                EnabledState = $enabledState
                DefaultInboundAction = $inbound
                InboundActionState = $inboundState
                ReadState = $readState
            })
    }
    $d.Profiles = $profileFacts.ToArray()

    $networkRead = 'OK'
    $active = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($network in @(Get-NetConnectionProfile -ErrorAction Stop)) {
            $category = "$($network.NetworkCategory)"
            $mapped = switch -CaseSensitive ($category) {
                'DomainAuthenticated' { 'Domain' }
                'Private' { 'Private' }
                'Public' { 'Public' }
                default { 'UNKNOWN' }
            }
            if (-not $active.Contains($mapped)) { $active.Add($mapped) }
            if ($mapped -eq 'UNKNOWN') { $networkRead = 'LIMITED' }
        }
    }
    catch {
        $networkRead = if ("$($_.FullyQualifiedErrorId)" -like '*CommandNotFoundException*') { 'UNSUPPORTED' } else { 'ERROR' }
    }
    $activeCategories = @($active.ToArray() | Sort-Object -Unique)
    $d.ActiveNetworkProfiles = [ordered]@{
        Categories = $activeCategories
        ReadState = $networkRead
        Observation = if ($networkRead -eq 'OK' -and $activeCategories.Count -eq 0) { 'NONE OBSERVED' } elseif ($networkRead -eq 'OK') { 'OBSERVED' } else { 'UNKNOWN' }
        NoActiveCategoriesObserved = ($networkRead -eq 'OK' -and $activeCategories.Count -eq 0)
    }

    $services = New-Object System.Collections.Generic.List[object]
    foreach ($serviceName in @('MpsSvc', 'BFE')) {
        $status = 'UNKNOWN'
        $readState = 'OK'
        $errorCode = ''
        try {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            $candidate = "$($service.Status)"
            if ($candidate -in 'Running', 'Stopped', 'StartPending', 'StopPending', 'ContinuePending', 'PausePending', 'Paused') {
                $status = $candidate
            }
            else {
                $readState = 'ERROR'
                $errorCode = 'INVALID_SERVICE_STATUS'
            }
        }
        catch {
            if ("$($_.FullyQualifiedErrorId)" -like 'NoServiceFoundForGivenName*') {
                $status = 'NOT FOUND'
                $readState = 'ERROR'
                $errorCode = 'SERVICE_NOT_FOUND'
            }
            else {
                $readState = 'ERROR'
                $errorCode = if ($_.Exception -is [System.UnauthorizedAccessException]) { 'ACCESS_DENIED' } else { 'SERVICE_READ_FAILED' }
            }
        }
        $services.Add([ordered]@{ Name = $serviceName; Status = $status; ReadState = $readState; ErrorCode = $errorCode })
    }
    $d.Services = $services.ToArray()
    $d.Coverage = [ordered]@{
        ExpectedProfiles = 3
        ObservedProfiles = $observed
        CompleteProfiles = $complete
        RequiredFields = @('Enabled', 'DefaultInboundAction')
    }

    $problems = New-Object System.Collections.Generic.List[string]
    if ($profileRead -eq 'UNSUPPORTED') { $res.State = 'UNAVAILABLE'; $problems.Add('Effective firewall profiles are unsupported on this system.') }
    elseif ($observed -ne 3 -or $complete -ne 3) { $res.State = 'LIMITED'; $problems.Add('One or more effective firewall profiles or required fields could not be read.') }
    if ($networkRead -ne 'OK') {
        if ($res.State -eq 'OK') { $res.State = 'LIMITED' }
        $problems.Add('Active network categories are incomplete or unavailable.')
    }
    if (@($services | Where-Object { $_.ReadState -ne 'OK' }).Count) {
        if ($res.State -eq 'OK') { $res.State = 'LIMITED' }
        $problems.Add('One or more supporting firewall service states could not be read.')
    }
    $res.Detail = $problems -join ' '
    $res
}

    # Probe config.audit 0.3.0: src/probes/config/Audit
function Get-IceConfigAudit {
    $res = @{ Id = 'config.audit'; Version = '0.3.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    $nativeSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace IceTriage.Wssb
{
    public static class AuditPolicyNative
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct AuditPolicyInformation
        {
            public Guid AuditSubCategoryGuid;
            public uint AuditingInformation;
            public Guid AuditCategoryGuid;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditQuerySystemPolicy(Guid[] pSubCategoryGuids, uint dwPolicyCount, out IntPtr ppAuditPolicy);

        [DllImport("advapi32.dll")]
        private static extern void AuditFree(IntPtr buffer);

        public static uint Query(string subcategoryGuid)
        {
            IntPtr buffer = IntPtr.Zero;
            Guid requestedGuid = new Guid(subcategoryGuid);
            Guid[] ids = new Guid[] { requestedGuid };
            if (!AuditQuerySystemPolicy(ids, 1, out buffer))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            try
            {
                return ParsePolicy(buffer, requestedGuid.ToString());
            }
            finally
            {
                if (buffer != IntPtr.Zero) { AuditFree(buffer); }
            }
        }

        public static uint ParsePolicy(IntPtr buffer, string expectedSubcategoryGuid)
        {
            if (buffer == IntPtr.Zero) { throw new InvalidOperationException("The audit policy buffer is null."); }
            AuditPolicyInformation info = (AuditPolicyInformation)Marshal.PtrToStructure(buffer, typeof(AuditPolicyInformation));
            Guid expected = new Guid(expectedSubcategoryGuid);
            if (info.AuditSubCategoryGuid != expected)
            {
                throw new InvalidOperationException("The audit policy subcategory did not match the request.");
            }
            return info.AuditingInformation;
        }

        public static string GetState(uint flags)
        {
            switch (flags)
            {
                case 1: return "SUCCESS";
                case 2: return "FAILURE";
                case 3: return "SUCCESS_AND_FAILURE";
                // AuditQuerySystemPolicy reports "No Auditing" as 0 (POLICY_AUDIT_EVENT_UNCHANGED); 4 is also documented.
                case 0: return "NONE";
                case 4: return "NONE";
                default: return "UNKNOWN";
            }
        }
    }
}
'@
    $policyFacts = New-Object System.Collections.Generic.List[object]
    try {
        if (-not ('IceTriage.Wssb.AuditPolicyNative' -as [type])) {
            Add-Type -TypeDefinition $nativeSource -ErrorAction Stop
        }
        foreach ($policy in @(
                @{ Name = 'ProcessCreation'; Guid = '0CCE922B-69AE-11D9-BED3-505054503030' }
                @{ Name = 'Logon'; Guid = '0CCE9215-69AE-11D9-BED3-505054503030' }
            )) {
            $flags = $null
            $readState = 'OK'
            $errorCode = ''
            $state = 'UNKNOWN'
            $success = $null
            $failure = $null
            try {
                $flags = [IceTriage.Wssb.AuditPolicyNative]::Query($policy.Guid)
                $state = [IceTriage.Wssb.AuditPolicyNative]::GetState([uint32]$flags)
                if ($state -ne 'UNKNOWN') {
                    $success = ([uint32]$flags -band 1) -ne 0
                    $failure = ([uint32]$flags -band 2) -ne 0
                }
            }
            catch {
                $readState = 'ERROR'
                $exception = $_.Exception
                $accessDenied = $false
                while ($exception) {
                    if ($exception -is [System.UnauthorizedAccessException] -or
                        ($exception -is [System.ComponentModel.Win32Exception] -and $exception.NativeErrorCode -eq 5)) {
                        $accessDenied = $true
                    }
                    $exception = $exception.InnerException
                }
                $errorCode = if ($accessDenied) { 'ACCESS_DENIED' } else { 'QUERY_FAILED' }
            }
            $policyFacts.Add([ordered]@{
                    Name = $policy.Name
                    SubcategoryGuid = $policy.Guid
                    State = $state
                    Success = $success
                    Failure = $failure
                    ReadState = $readState
                    ErrorCode = $errorCode
                })
        }
        $d.SystemPolicies = $policyFacts.ToArray()
    }
    catch {
        $d.SystemPolicies = @(
            [ordered]@{ Name = 'ProcessCreation'; SubcategoryGuid = '0CCE922B-69AE-11D9-BED3-505054503030'; State = 'UNKNOWN'; Success = $null; Failure = $null; ReadState = 'UNAVAILABLE'; ErrorCode = 'API_UNAVAILABLE' }
            [ordered]@{ Name = 'Logon'; SubcategoryGuid = '0CCE9215-69AE-11D9-BED3-505054503030'; State = 'UNKNOWN'; Success = $null; Failure = $null; ReadState = 'UNAVAILABLE'; ErrorCode = 'API_UNAVAILABLE' }
        )
    }

    $commandLinePolicy = [ordered]@{ State = 'UNKNOWN'; Enabled = $null; ReadState = 'OK'; ErrorCode = ''; RegistryView = '64-bit' }
    if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess) {
        $commandLinePolicy.ReadState = 'UNAVAILABLE'
        $commandLinePolicy.ErrorCode = 'UNSUPPORTED_REGISTRY_VIEW'
        $commandLinePolicy.RegistryView = 'UNKNOWN'
    }
    else {
        try {
            $settings = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction Stop
            $value = $settings.PSObject.Properties['ProcessCreationIncludeCmdLine_Enabled']
            if ($null -eq $value) { $commandLinePolicy.State = 'NOT_CONFIGURED' }
            elseif ($value.Value -is [int] -and $value.Value -eq 1) {
                $commandLinePolicy.State = 'ENABLED'
                $commandLinePolicy.Enabled = $true
            }
            elseif ($value.Value -is [int] -and $value.Value -eq 0) {
                $commandLinePolicy.State = 'DISABLED'
                $commandLinePolicy.Enabled = $false
            }
            else {
                $commandLinePolicy.ReadState = 'UNKNOWN'
                $commandLinePolicy.ErrorCode = 'INVALID_VALUE'
            }
        }
        catch {
            if ("$($_.FullyQualifiedErrorId)" -like 'PathNotFound*' -or
                $_.Exception -is [System.Management.Automation.ItemNotFoundException]) {
                $commandLinePolicy.State = 'NOT_CONFIGURED'
            }
            else {
                $exception = $_.Exception
                $accessDenied = $false
                while ($exception) {
                    if ($exception -is [System.UnauthorizedAccessException] -or
                        ($exception -is [System.ComponentModel.Win32Exception] -and $exception.NativeErrorCode -eq 5) -or
                        $exception -is [System.Security.SecurityException]) {
                        $accessDenied = $true
                    }
                    $exception = $exception.InnerException
                }
                $commandLinePolicy.ReadState = 'ERROR'
                $commandLinePolicy.ErrorCode = if ($accessDenied) { 'ACCESS_DENIED' } else { 'REGISTRY_READ_FAILED' }
            }
        }
    }
    $d.CommandLinePolicy = $commandLinePolicy
    $d.Coverage = [ordered]@{
        ExpectedPolicies = 2
        ObservedPolicies = @($policyFacts | Where-Object { $_.ReadState -eq 'OK' }).Count
        InterpretablePolicies = @($policyFacts | Where-Object { $_.ReadState -eq 'OK' -and $_.State -ne 'UNKNOWN' }).Count
        CommandLinePolicyReadState = $commandLinePolicy.ReadState
    }

    if (@($d.SystemPolicies | Where-Object { $_.ReadState -eq 'UNAVAILABLE' }).Count) {
        $res.State = 'UNAVAILABLE'
        $res.Detail = 'The locale-independent system audit policy API is unavailable.'
    }
    elseif ($d.Coverage.InterpretablePolicies -ne 2 -or $commandLinePolicy.ReadState -ne 'OK' -or $commandLinePolicy.State -eq 'UNKNOWN') {
        $res.State = 'LIMITED'
        $res.Detail = 'One or more audit policy values could not be read or interpreted.'
    }
    $res
}

    # Probe config.smb 0.6.0: src/probes/config/Smb
function Get-IceConfigSmb {
    # Probe config.smb: SMB server and client configuration (signing, encryption, Multichannel), the signing algorithm
    # policy, share counts, network interface signals (RDMA, RSS), the dialects of the sessions open now. Raw facts only: no verdict, no names, no addresses.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail and next to each fact, never thrown. A setting that was not reported is $null, never $false or 0.
    param()
    $res = @{ Id = 'config.smb'; Version = '0.6.0'; State = 'OK'; Detail = ''; Data = @{} }
    $problems = New-Object System.Collections.Generic.List[string]
    $namespace = 'root/Microsoft/Windows/SMB'
    $timeout = 15          # seconds per CIM call
    $maxRows = 2000        # rows per CIM query

    # Why something failed: the type and code of the error. Its text can hold names or paths, so it is never passed on.
    $cause = {
        param($ErrorItem)
        $e = $ErrorItem.Exception
        $native = if ($e.PSObject.Properties['NativeErrorCode'] -and "$($e.NativeErrorCode)") { ", $($e.NativeErrorCode)" } else { '' }
        '{0}, 0x{1:X8}{2}' -f $e.GetType().Name, $e.HResult, $native
    }
    # One registry value: State SET, LIMITED (a list longer than the cap), ABSENT (the key or the value is not there) or ERROR
    # (could not be read). Only a value of the expected type is passed on, and of a list only the names of the signing
    # algorithms: anything else can hold any text, so it is OTHER. What is left out is always named in $problems.
    $readValue = {
        param([string]$Path, [string]$Name, [string]$Kind)
        $f = @{ State = 'ERROR'; Kind = ''; Value = $null }
        try {
            $key = Get-Item -LiteralPath $Path -ErrorAction Stop
            if (@($key.GetValueNames()) -contains $Name) {
                $f.Kind = "$($key.GetValueKind($Name))"
                $raw = $key.GetValue($Name); $state = 'SET'
                # The value can be deleted between two reads: no content is neither 0 nor an empty list.
                if ($null -eq $raw) { $state = 'ERROR'; $problems.Add("The registry value $Name under $Path could not be read (no content was returned).") }
                elseif ($f.Kind -ne $Kind) { $problems.Add("The registry value $Name under $Path has the type $($f.Kind), not $Kind; its content is left out.") }
                elseif ($Kind -eq 'DWord') { $f.Value = [long]$raw }
                else {
                    $list = @($raw)
                    if ($list.Count -gt 16) { $list = $list[0..15]; $state = 'LIMITED'; $problems.Add("The registry value $Name under $Path has more than 16 entries; only the first are kept.") }
                    $f.Value = @($list | ForEach-Object { $t = "$_".Trim(); if ($t -in 'AES_GMAC', 'AES_CMAC', 'HMAC_SHA_256') { $t } else { 'OTHER' } })
                    if ($f.Value -contains 'OTHER') { $problems.Add("The registry value $Name under $Path has an entry that is not a known signing algorithm; it is shown as OTHER.") }
                }
                $f.State = $state
            }
            else { $f.State = 'ABSENT' }
        }
        catch [System.Management.Automation.ItemNotFoundException] { $f.State = 'ABSENT' }
        catch { $problems.Add("The registry value $Name under $Path could not be read ($(& $cause $_)).") }
        $f
    }
    # The named true/false settings of a configuration object. A missing or malformed one is $null; Malformed names those
    # that Windows has, but without a true or false, so that they are not taken for a setting this version lacks.
    $readFlags = {
        param($Config, [string[]]$Names, [hashtable]$Target)
        foreach ($n in $Names) {
            $p = $Config.PSObject.Properties[$n]
            $Target[$n] = if ($p -and $p.Value -is [bool]) { [bool]$p.Value } else { $null }
            if ($p -and $p.Value -isnot [bool]) { $Target.Malformed += $n }
        }
    }
    # The rows of one SMB class, at most $maxRows: Read is OK, LIMITED (more rows than the cap) or ERROR.
    $readRows = {
        param([string]$Class, [string]$What)
        $q = @{ Read = 'ERROR'; Rows = @() }
        try {
            $rows = @(Get-CimInstance -Namespace $namespace -ClassName $Class -OperationTimeoutSec $timeout -ErrorAction Stop | Select-Object -First ($maxRows + 1))
            $q.Read = 'OK'
            if ($rows.Count -gt $maxRows) { $rows = $rows[0..($maxRows - 1)]; $q.Read = 'LIMITED'; $problems.Add("$What`: more than $maxRows rows; only the first are counted.") }
            $q.Rows = $rows
        }
        catch { $problems.Add("$What could not be read ($(& $cause $_)).") }
        $q
    }

    # Rows of sessions or connections counted per SMB major version; a dialect that is not a known one is Unknown.
    $countDialects = {
        param($Query)
        $c = @{ Read = $Query.Read; Count = $Query.Rows.Count; Smb1 = 0; Smb2 = 0; Smb3 = 0; Unknown = 0 }
        foreach ($r in $Query.Rows) {
            if ("$($r.Dialect)" -match '^\s*([123])\.\d') { $c["Smb$($Matches[1])"]++ } else { $c.Unknown++ }
        }
        $c
    }
    try {
        foreach ($role in @(
                @{ Name = 'Server'; Service = 'LanmanServer'; Flags = @('EncryptData', 'RejectUnencryptedAccess', 'RequireSecuritySignature', 'EnableSecuritySignature', 'EnableMultiChannel', 'AuditClientDoesNotSupportEncryption', 'AuditClientDoesNotSupportSigning', 'AuditSmb1Access'); Registry = @('EncryptData', 'DisableMultiChannel') }
                @{ Name = 'Client'; Service = 'LanmanWorkstation'; Flags = @('RequireEncryption', 'RequireSecuritySignature', 'EnableSecuritySignature', 'EnableMultiChannel', 'AuditServerDoesNotSupportEncryption', 'AuditServerDoesNotSupportSigning'); Registry = @('RequireEncryption', 'DisableMultiChannel') }
            )) {
            $d = @{ ServiceStatus = ''; ServiceStartType = ''; ConfigRead = 'ERROR'; Malformed = @(); Registry = @{} }
            foreach ($n in $role.Flags) { $d[$n] = $null }
            try {
                $svc = Get-Service -Name $role.Service -ErrorAction Stop
                $d.ServiceStatus = "$($svc.Status)"
                $d.ServiceStartType = "$($svc.StartType)"
            }
            catch { $problems.Add("Service $($role.Service) could not be read ($(& $cause $_)).") }
            # The effective settings, as the SMB service reports them: the read-only method behind
            # Get-SmbServerConfiguration and Get-SmbClientConfiguration, called directly because the cmdlets have no time limit.
            try {
                $answer = Invoke-CimMethod -Namespace $namespace -ClassName "MSFT_Smb$($role.Name)Configuration" -MethodName GetConfiguration -OperationTimeoutSec $timeout -ErrorAction Stop
                $config = @(if ($null -ne $answer -and "$($answer.ReturnValue)" -eq '0') { $answer.Output })
                if ($config.Count -eq 1 -and $null -ne $config[0]) {
                    & $readFlags $config[0] $role.Flags $d; $d.ConfigRead = 'OK'
                    if ($d.Malformed.Count) { $problems.Add("The SMB $($role.Name.ToLowerInvariant()) configuration has no true or false for $($d.Malformed -join ', ').") }
                }
                else { $problems.Add("The SMB $($role.Name.ToLowerInvariant()) configuration could not be read (no single configuration was returned).") }
            }
            catch { $problems.Add("The SMB $($role.Name.ToLowerInvariant()) configuration could not be read ($(& $cause $_)).") }
            # What is written in the registry: a setting that is not (yet) reported as effective stays visible.
            foreach ($n in $role.Registry) { $d.Registry[$n] = & $readValue "HKLM:\SYSTEM\CurrentControlSet\Services\$($role.Service)\Parameters" $n 'DWord' }
            $d.SigningAlgorithmOrder = & $readValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\$($role.Service)" 'SigningAlgorithmOrder' 'MultiString'
            $res.Data[$role.Name] = $d
        }

        # Counts only. Special shares (administrative, IPC$) are counted apart; an unreadable flag is counted as unknown.
        # ShareType 1 is a print queue (the enumeration ShareType of the SmbShare module); a type that is not a number is unknown.
        $q = & $readRows 'MSFT_SmbShare' 'The SMB shares'
        $plain = @($q.Rows | Where-Object { $_.Special -isnot [bool] -or -not $_.Special })
        $res.Data.Shares = @{
            Read = $q.Read; Total = $plain.Count; Special = $q.Rows.Count - $plain.Count
            Print = @($plain | Where-Object { $_.ShareType -is [uint32] -and $_.ShareType -eq 1 }).Count
            TypeUnknown = @($plain | Where-Object { $_.ShareType -isnot [uint32] }).Count
            Encrypted = @($plain | Where-Object { $_.EncryptData -is [bool] -and $_.EncryptData }).Count
            EncryptionUnknown = @($plain | Where-Object { $_.EncryptData -isnot [bool] }).Count
            ContinuouslyAvailable = @($plain | Where-Object { $_.ContinuouslyAvailable -is [bool] -and $_.ContinuouslyAvailable }).Count
            ContinuouslyAvailableUnknown = @($plain | Where-Object { $_.ContinuouslyAvailable -isnot [bool] }).Count
        }

        # RDMA (SMB Direct) and RSS: the capability of the interfaces, and the Multichannel connections open right now. An
        # interface has one row per address, so Interfaces counts the different interface indexes (null: not all known).
        $res.Data.Rdma = @{}
        foreach ($i in @(@{ Key = 'ServerInterfaces'; Class = 'MSFT_SmbServerNetworkInterface'; What = 'The SMB server network interfaces' }, @{ Key = 'ClientInterfaces'; Class = 'MSFT_SmbClientNetworkInterface'; What = 'The SMB client network interfaces' })) {
            $q = & $readRows $i.Class $i.What
            $res.Data.Rdma[$i.Key] = @{
                Read = $q.Read; Count = $q.Rows.Count
                Capable = @($q.Rows | Where-Object { $_.RdmaCapable -is [bool] -and $_.RdmaCapable }).Count
                Unknown = @($q.Rows | Where-Object { $_.RdmaCapable -isnot [bool] }).Count
                Interfaces = $(if (@($q.Rows | Where-Object { $null -eq $_.InterfaceIndex }).Count) { $null } else { @($q.Rows | ForEach-Object { "$($_.InterfaceIndex)" } | Sort-Object -Unique).Count })
                RssCapable = @($q.Rows | Where-Object { $_.RssCapable -is [bool] -and $_.RssCapable }).Count
                RssUnknown = @($q.Rows | Where-Object { $_.RssCapable -isnot [bool] }).Count
            }
        }
        $q = & $readRows 'MSFT_SmbMultichannelConnection' 'The SMB Multichannel connections'
        # A count as WMI reports it: a whole number type, 0 or more. A fraction, a text or no value is not a count.
        $isCount = { param($Value) $null -ne $Value -and $Value.GetType().FullName -in 'System.Byte', 'System.SByte', 'System.UInt16', 'System.Int16', 'System.UInt32', 'System.Int32', 'System.UInt64', 'System.Int64' -and $Value -ge 0 }
        # RDMA of one connection: USED, NONE or UNKNOWN. Server 2022 has no RdmaConnectionCount, only the capability of each
        # end: RDMA needs both, so one end that is not capable rules it out. Two capable ends do not prove that it is used.
        $rdmaUse = {
            param($Row)
            if ($Row.PSObject.Properties['RdmaConnectionCount']) {
                if (-not (& $isCount $Row.RdmaConnectionCount)) { 'UNKNOWN' } elseif ($Row.RdmaConnectionCount -gt 0) { 'USED' } else { 'NONE' }
            }
            elseif (@($Row.ClientRdmaCapable, $Row.ServerRdmaCapable | Where-Object { $_ -is [bool] -and -not $_ }).Count) { 'NONE' }
            else { 'UNKNOWN' }
        }
        $use = @($q.Rows | ForEach-Object { & $rdmaUse $_ })
        $res.Data.Rdma.Connections = @{
            Read = $q.Read; Count = $q.Rows.Count
            InUse = @($use | Where-Object { $_ -eq 'USED' }).Count
            RdmaUnknown = @($use | Where-Object { $_ -eq 'UNKNOWN' }).Count
            # Peers this computer, as a client, reaches over several channels: several selected rows, or one with several.
            SeveralChannels = @($q.Rows | Where-Object { $_.Selected -is [bool] -and $_.Selected } | Group-Object -Property ServerName | Where-Object { $_.Count -gt 1 -or @($_.Group | Where-Object { (& $isCount $_.CurrentChannels) -and $_.CurrentChannels -gt 1 }).Count }).Count
            ChannelsUnknown = @($q.Rows | Where-Object { $_.Selected -isnot [bool] -or ($_.Selected -and (-not (& $isCount $_.CurrentChannels) -or -not "$($_.ServerName)")) }).Count
        }

        # SMB Direct: raw performance counters, whose names are the same in every language. The class depends on the Windows
        # version: one row for the whole computer (Windows 11), or one per connection (Server 2022). Both are always read and
        # kept apart: a zero in one must not hide a number in the other, and nothing is counted twice. The byte counters are
        # running totals. No class (ABSENT) or no row (EMPTY) is neither an error nor a zero. The name of a row can hold an
        # address: it is only compared with _Total, never kept.
        $res.Data.Rdma.Counters = @{}
        foreach ($k in @{ Key = 'Computer'; Class = 'Win32_PerfRawData_MicrosoftWindowsSMBDirect_SMBDirect' }, @{ Key = 'Connection'; Class = 'Win32_PerfRawData_Counters_SMBDirectConnection' }) {
            # Partial: the numbers with a missing or malformed part in any row, also _Total. They are null, or a sum that is at
            # least that high.
            $f = @{ Read = 'ERROR'; Connections = $null; BytesRead = $null; BytesWritten = $null; Partial = @() }
            $res.Data.Rdma.Counters[$k.Key] = $f
            try {
                $all = @(Get-CimInstance -Namespace 'root/cimv2' -ClassName $k.Class -OperationTimeoutSec $timeout -ErrorAction Stop | Select-Object -First ($maxRows + 1))
                $f.Read = 'OK'
                if ($all.Count -gt $maxRows) { $all = $all[0..($maxRows - 1)]; $f.Read = 'LIMITED'; $problems.Add("The SMB Direct counters ($($k.Key)): more than $maxRows rows; only the first are counted.") }
                $rows = @($all | Where-Object { "$($_.Name)" -ne '_Total' }); $totals = @($all | Where-Object { "$($_.Name)" -eq '_Total' })
                if ($rows.Count -and $k.Key -eq 'Connection') { $f.Connections = $rows.Count }
                $sums = @(@{ Key = 'BytesRead'; Counters = @('BytesRDMAReadPersec') }, @{ Key = 'BytesWritten'; Counters = @('BytesRDMAWrittenPersec') })
                if ($k.Key -eq 'Computer') { $sums += @{ Key = 'Connections'; Counters = @('InboundConnections', 'OutboundConnections') } }
                foreach ($s in $sums) {
                    $sum = [decimal]0; $bad = $false
                    $total = [decimal]0
                    foreach ($row in $rows) { foreach ($n in $s.Counters) { if (& $isCount $row.$n) { $sum += [decimal]$row.$n } else { $bad = $true } } }
                    foreach ($row in $totals) { foreach ($n in $s.Counters) { if (& $isCount $row.$n) { $total += [decimal]$row.$n } else { $bad = $true } } }
                    # The total row is not added, but a number there counts when the rows show none.
                    if ($sum -eq 0) { $sum = $total }
                    if ($sum -gt 0 -or ($rows.Count -and -not $bad)) { $f[$s.Key] = $sum }
                    if ($bad) { $f.Partial += $s.Key }
                }
                if ($f.Read -eq 'OK' -and -not $rows.Count -and -not $f.Partial.Count -and $null -eq $f.BytesRead -and $null -eq $f.BytesWritten -and $null -eq $f.Connections) { $f.Read = 'EMPTY' }
                if ($f.Partial.Count) { $problems.Add("The SMB Direct counters ($($k.Key)): no valid number for a part of $($f.Partial -join ', ').") }
            }
            catch {
                if ("$($_.FullyQualifiedErrorId)" -like 'HRESULT 0x80041010*') { $f.Read = 'ABSENT' }          # invalid class
                else { $f.Read = 'ERROR'; $problems.Add("The SMB Direct counters ($($k.Key)) could not be read ($(& $cause $_)).") }
            }
        }

        # Who speaks SMB with this computer right now, counted per dialect: a snapshot, never the whole picture.
        $res.Data.Peers = @{ Inbound = & $countDialects (& $readRows 'MSFT_SmbSession' 'The SMB sessions') }
        $q = & $readRows 'MSFT_SmbConnection' 'The SMB connections'
        $res.Data.Peers.Outbound = & $countDialects $q
        $res.Data.Peers.Outbound.Encrypted = @($q.Rows | Where-Object { $_.Encrypted -is [bool] -and $_.Encrypted }).Count

        # Failover cluster: PRESENT or ABSENT by its service, or ERROR.
        $res.Data.Cluster = @{ Service = 'ERROR' }
        try { $null = Get-Service -Name 'ClusSvc' -ErrorAction Stop; $res.Data.Cluster.Service = 'PRESENT' }
        catch {
            if ("$($_.FullyQualifiedErrorId)" -like 'NoServiceFoundForGivenName*') { $res.Data.Cluster.Service = 'ABSENT' }
            else { $problems.Add("The cluster service could not be read ($(& $cause $_)).") }
        }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The SMB configuration could not be read ($(& $cause $_))."
    }
    $res
}

function Test-IceWssbDeadline {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Stopwatch]$Timer,
        [Parameter(Mandatory = $true)][int]$DeadlineMs
    )
    $Timer.Elapsed.TotalMilliseconds -ge $DeadlineMs
}

function Invoke-IceProbeInChildProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FunctionName,
        [Parameter(Mandatory = $true)][scriptblock]$Definition,
        [hashtable]$Options = @{},
        [bool]$PassOptions = $false,
        [ValidateRange(1, 16777216)][int]$OutputRetentionLimitCharacters = 8388608,
        [ValidateRange(1, 30000)][int]$TimeoutMs
    )
    $process = $null
    $processStarted = $false
    $job = [IntPtr]::Zero
    $requestTermination = $false
    $cleanupSucceeded = $true
    $timedOut = $false
    $outputExceeded = $false
    $failureCode = 'PROCESS_FAILED'
    $envelope = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $cleanupReserveMs = [math]::Min(1000, [math]::Max(100, [int][math]::Ceiling($TimeoutMs * 0.2)))
    $workDeadlineMs = [math]::Max(1, $TimeoutMs - $cleanupReserveMs)
    $maxOutputCharacters = $OutputRetentionLimitCharacters
    try {
        if (-not ('IceTriage.Wssb.ProcessJob' -as [type])) {
            $jobSource = @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace IceTriage.Wssb
{
    public static class ProcessJob
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimitInformation
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimitInformation
        {
            public BasicLimitInformation BasicLimitInformation;
            public IoCounters IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int informationClass, IntPtr information, uint length);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr job, uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(IntPtr job, int informationClass, IntPtr information, uint length, IntPtr returnedLength);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static IntPtr Create()
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) { return IntPtr.Zero; }
            ExtendedLimitInformation info = new ExtendedLimitInformation();
            info.BasicLimitInformation.LimitFlags = 0x2000;
            IntPtr buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(ExtendedLimitInformation)));
            try
            {
                Marshal.StructureToPtr(info, buffer, false);
                if (!SetInformationJobObject(job, 9, buffer, (uint)Marshal.SizeOf(typeof(ExtendedLimitInformation))))
                {
                    CloseHandle(job);
                    return IntPtr.Zero;
                }
                return job;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        public static bool Assign(IntPtr job, Process process)
        {
            return AssignProcessToJobObject(job, process.Handle);
        }

        public static bool Terminate(IntPtr job)
        {
            return TerminateJobObject(job, 1);
        }

        public static int ActiveProcesses(IntPtr job)
        {
            IntPtr buffer = Marshal.AllocHGlobal(48);
            try
            {
                if (!QueryInformationJobObject(job, 1, buffer, 48, IntPtr.Zero)) { return -1; }
                return Marshal.ReadInt32(buffer, 40);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        public static bool Close(IntPtr job)
        {
            return CloseHandle(job);
        }
    }
}
'@
            Add-Type -TypeDefinition $jobSource -ErrorAction Stop
        }
        $job = [IceTriage.Wssb.ProcessJob]::Create()
        if ($job -eq [IntPtr]::Zero) {
            return [pscustomobject]@{ State = 'ERROR'; ErrorCode = 'PROCESS_JOB_UNAVAILABLE'; Output = @() }
        }
        $optionsJson = ConvertTo-Json -InputObject $Options -Depth 16 -Compress
        $optionsBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($optionsJson))
        $passOptionsToken = if ($PassOptions) { '$true' } else { '$false' }
        $childScript = @"
`$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding(`$false)
function $FunctionName {
$($Definition.ToString())
}
`$optionsJson = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$optionsBase64'))
`$optionsObject = ConvertFrom-Json -InputObject `$optionsJson -ErrorAction Stop
`$probeOptions = @{}
foreach (`$property in `$optionsObject.PSObject.Properties) { `$probeOptions[`$property.Name] = `$property.Value }
try {
    if ($passOptionsToken) { `$probeOutput = @(& $FunctionName -Options `$probeOptions) }
    else { `$probeOutput = @(& $FunctionName) }
    `$envelope = [ordered]@{ Success = `$true; Output = @(`$probeOutput) }
}
catch {
    `$envelope = [ordered]@{ Success = `$false; Output = @(); ErrorCode = 'PROBE_FAILED' }
}
[Console]::Out.WriteLine((ConvertTo-Json -InputObject `$envelope -Depth 20 -Compress))
"@
        $inputText = $childScript + [Environment]::NewLine + [Environment]::NewLine
        $inputBytes = [Text.Encoding]::ASCII.GetBytes($inputText)
        if ([Text.Encoding]::ASCII.GetString($inputBytes) -cne $inputText) {
            $failureCode = 'PROCESS_INPUT_ENCODING_UNSUPPORTED'
            throw 'The child process input must be ASCII.'
        }
        if ($inputBytes.Length -gt 4194304) {
            $failureCode = 'PROCESS_INPUT_LIMIT_EXCEEDED'
            throw 'The child process input exceeded its byte limit.'
        }
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = Join-Path $PSHOME 'powershell.exe'
        $psi.Arguments = '-NoLogo -NoProfile -NonInteractive -Command -'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $psi
        if (Test-IceWssbDeadline -Timer $timer -DeadlineMs $workDeadlineMs) {
            throw (New-Object System.TimeoutException 'The WSSB work deadline expired before process start.')
        }
        if (-not $process.Start()) {
            $failureCode = 'PROCESS_START_FAILED'
            throw 'The child process did not start.'
        }
        $processStarted = $true
        if (-not [IceTriage.Wssb.ProcessJob]::Assign($job, $process)) {
            $requestTermination = $true
            $failureCode = 'PROCESS_JOB_ASSIGN_FAILED'
            throw 'The child process could not be assigned to its job.'
        }
        if (Test-IceWssbDeadline -Timer $timer -DeadlineMs $workDeadlineMs) {
            throw (New-Object System.TimeoutException 'The WSSB work deadline expired before probe input was sent.')
        }
        $inputTask = $process.StandardInput.BaseStream.WriteAsync($inputBytes, 0, $inputBytes.Length)
        $stdoutBuffer = New-Object char[] 8192
        $stderrBuffer = New-Object char[] 8192
        $stdoutTask = $process.StandardOutput.ReadAsync($stdoutBuffer, 0, $stdoutBuffer.Length)
        $stderrTask = $process.StandardError.ReadAsync($stderrBuffer, 0, $stderrBuffer.Length)
        $stdoutBuilder = New-Object System.Text.StringBuilder
        $stdoutDone = $false
        $stderrDone = $false
        $inputDone = $false
        while (-not $inputDone -or -not $stdoutDone -or -not $stderrDone -or -not $process.HasExited) {
            if (Test-IceWssbDeadline -Timer $timer -DeadlineMs $workDeadlineMs) {
                $timedOut = $true
                $requestTermination = $true
                break
            }
            if (-not $inputDone -and $inputTask.IsCompleted) {
                $inputTask.GetAwaiter().GetResult()
                $process.StandardInput.Close()
                $inputDone = $true
            }
            if (-not $stdoutDone -and $stdoutTask.IsCompleted) {
                $read = $stdoutTask.GetAwaiter().GetResult()
                if ($read -eq 0) { $stdoutDone = $true }
                else {
                    if ($stdoutBuilder.Length + $read -le $maxOutputCharacters) {
                        $null = $stdoutBuilder.Append($stdoutBuffer, 0, $read)
                    }
                    else {
                        $outputExceeded = $true
                        $requestTermination = $true
                        break
                    }
                    $stdoutTask = $process.StandardOutput.ReadAsync($stdoutBuffer, 0, $stdoutBuffer.Length)
                }
            }
            if (-not $stderrDone -and $stderrTask.IsCompleted) {
                $read = $stderrTask.GetAwaiter().GetResult()
                if ($read -eq 0) { $stderrDone = $true }
                else { $stderrTask = $process.StandardError.ReadAsync($stderrBuffer, 0, $stderrBuffer.Length) }
            }
            if (-not $inputDone -or -not $stdoutDone -or -not $stderrDone -or -not $process.HasExited) {
                Start-Sleep -Milliseconds 5
            }
        }
        if (-not $timedOut) {
            if (Test-IceWssbDeadline -Timer $timer -DeadlineMs $workDeadlineMs) {
                $timedOut = $true
                $requestTermination = $true
            }
            elseif ($outputExceeded) {
                $envelope = [pscustomobject]@{ Success = $false; ErrorCode = 'OUTPUT_LIMIT_EXCEEDED'; Output = @() }
            }
            elseif ($process.ExitCode -ne 0) {
                $envelope = [pscustomobject]@{ Success = $false; ErrorCode = 'CHILD_EXIT_NONZERO'; Output = @() }
            }
            else {
                try { $parsedEnvelope = ConvertFrom-Json -InputObject $stdoutBuilder.ToString() -ErrorAction Stop }
                catch { $parsedEnvelope = $null }
                if ($null -eq $parsedEnvelope -or $parsedEnvelope -is [array]) {
                    $failureCode = 'INVALID_ENVELOPE'
                    $envelope = [pscustomobject]@{ Success = $false; ErrorCode = $failureCode; Output = @() }
                }
                else {
                    $successProperty = $parsedEnvelope.PSObject.Properties['Success']
                    $outputProperty = $parsedEnvelope.PSObject.Properties['Output']
                    if ($null -eq $successProperty -or $successProperty.Value -isnot [bool] -or
                        $null -eq $outputProperty -or $outputProperty.Value -isnot [array]) {
                        $failureCode = 'INVALID_ENVELOPE'
                        $envelope = [pscustomobject]@{ Success = $false; ErrorCode = $failureCode; Output = @() }
                    }
                    elseif (-not $successProperty.Value) {
                        $errorProperty = $parsedEnvelope.PSObject.Properties['ErrorCode']
                        $errorCode = 'PROBE_FAILED'
                        if ($errorProperty -and $errorProperty.Value -is [string] -and $errorProperty.Value -match '^[A-Z0-9_]{1,64}$') {
                            $errorCode = $errorProperty.Value
                        }
                        $envelope = [pscustomobject]@{ Success = $false; ErrorCode = $errorCode; Output = @() }
                    }
                    else { $envelope = $parsedEnvelope }
                }
                if (Test-IceWssbDeadline -Timer $timer -DeadlineMs $workDeadlineMs) {
                    $timedOut = $true
                    $requestTermination = $true
                }
            }
        }
    }
    catch {
        $requestTermination = $true
        if ($_.Exception -is [System.TimeoutException] -or
            (Test-IceWssbDeadline -Timer $timer -DeadlineMs $workDeadlineMs)) {
            $timedOut = $true
        }
        else {
            $envelope = [pscustomobject]@{ Success = $false; ErrorCode = $failureCode; Output = @() }
        }
    }
    finally {
        if ($job -ne [IntPtr]::Zero) {
            $active = [IceTriage.Wssb.ProcessJob]::ActiveProcesses($job)
            if ($active -lt 0) {
                $cleanupSucceeded = $false
                $requestTermination = $true
            }
            if ($active -gt 0 -and -not $requestTermination) {
                $normalCleanupDeadline = [math]::Min($TimeoutMs, [int][math]::Ceiling($timer.Elapsed.TotalMilliseconds) + 100)
                do {
                    if ($active -eq 0 -or $active -lt 0 -or $timer.Elapsed.TotalMilliseconds -ge $normalCleanupDeadline) { break }
                    Start-Sleep -Milliseconds 5
                    $active = [IceTriage.Wssb.ProcessJob]::ActiveProcesses($job)
                } while ($true)
                if ($active -lt 0) {
                    $cleanupSucceeded = $false
                    $requestTermination = $true
                }
                if ($active -gt 0) {
                    $failureCode = 'CHILD_PROCESS_REMAINS'
                    $envelope = [pscustomobject]@{ Success = $false; ErrorCode = $failureCode; Output = @() }
                }
            }
            if ($requestTermination -or $active -gt 0) {
                if (-not [IceTriage.Wssb.ProcessJob]::Terminate($job)) { $cleanupSucceeded = $false }
                $cleanupDeadline = [math]::Min($TimeoutMs, [int][math]::Ceiling($timer.Elapsed.TotalMilliseconds) + 250)
                do {
                    $active = [IceTriage.Wssb.ProcessJob]::ActiveProcesses($job)
                    if ($active -eq 0 -or $active -lt 0 -or $timer.Elapsed.TotalMilliseconds -ge $cleanupDeadline) { break }
                    Start-Sleep -Milliseconds 10
                } while ($true)
                if ($active -ne 0) { $cleanupSucceeded = $false }
            }
            if (-not [IceTriage.Wssb.ProcessJob]::Close($job)) { $cleanupSucceeded = $false }
        }
        if ($process) {
            try {
                if ($processStarted -and -not $process.HasExited) {
                    $process.Kill()
                    $remaining = [math]::Min(250, $TimeoutMs - [int][math]::Ceiling($timer.Elapsed.TotalMilliseconds))
                    if ($remaining -le 0 -or -not $process.WaitForExit($remaining)) { $cleanupSucceeded = $false }
                }
            }
            catch { $cleanupSucceeded = $false }
            $process.Dispose()
        }
    }
    if ($timer.Elapsed.TotalMilliseconds -ge $TimeoutMs) { $timedOut = $true }
    if (-not $cleanupSucceeded) {
        return [pscustomobject]@{ State = 'ERROR'; ErrorCode = 'PROCESS_CLEANUP_FAILED'; Output = @() }
    }
    if ($timedOut) { return [pscustomobject]@{ State = 'TIMEOUT'; ErrorCode = 'TIMEOUT'; Output = @() } }
    if ($null -eq $envelope -or -not $envelope.Success) {
        $errorCode = if ($envelope -and $envelope.ErrorCode) { "$($envelope.ErrorCode)" } else { 'PROBE_FAILED' }
        return [pscustomobject]@{ State = 'ERROR'; ErrorCode = $errorCode; Output = @() }
    }
    [pscustomobject]@{ State = 'COMPLETED'; ErrorCode = ''; Output = @($envelope.Output) }
}

function Get-IceWssbPayloadText {
    param(
        [System.Collections.IDictionary]$Probes,
        [System.Collections.IDictionary]$OptIn
    )
    $wssbPayload = [ordered]@{}
    foreach ($probeId in @($Probes.Keys)) {
        if ($OptIn -and $OptIn.Contains($probeId) -and $OptIn[$probeId] -eq 'WSSB') {
            $wssbPayload[$probeId] = $Probes[$probeId]
        }
    }
    if (-not $wssbPayload.Count) { return '' }
    ConvertTo-Json -InputObject ([ordered]@{ Probes = $wssbPayload }) -Depth 16 -Compress
}

function Test-IceWssbPayloadWithinBudget {
    param(
        [Parameter(Mandatory = $true)][string]$PayloadText,
        [ValidateRange(1, 4194304)][int]$BudgetBytes
    )
    [System.Text.Encoding]::UTF8.GetByteCount($PayloadText) -le $BudgetBytes
}

function Invoke-IceProbeSet {
    # Runs on the target, inside the collect script block, after the probe functions. Read-only, Windows PowerShell 5.1,
    # no script-scope variables, no output leaks. WSSB opt-in probes and probes with a time limit (-Limit: probe id -> TimeoutSec,
    # MinBuild) run in child processes with a time budget; ending one is tried and can fail (PROCESS_CLEANUP_FAILED). Other probes run in this process. Returns the facts as ONE compressed JSON string (Design section 6.2).
    param(
        [System.Collections.IDictionary]$ProbeMap,
        [System.Collections.IDictionary]$OptIn = @{},
        [System.Collections.IDictionary]$Limit = @{},
        [string]$OptionsJson = '',
        [string]$Transport = 'local',
        [string]$Target = '',
        [ValidateRange(1, 30000)][int]$WssbTimeBudgetMs = 30000,
        [ValidateRange(1, 4194304)][int]$WssbPayloadBudgetBytes = 4194304,
        [ValidateRange(1, 16777216)][int]$WssbOutputRetentionLimitCharacters = 8388608
    )
    $swAll = [Diagnostics.Stopwatch]::StartNew()
    $opt = @{}
    if ($OptionsJson) {
        try {
            $o = ConvertFrom-Json -InputObject $OptionsJson
            foreach ($p in $o.PSObject.Properties) { $opt[$p.Name] = $p.Value }
        }
        catch { $opt = @{} }
    }

    $elevated = $null
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $elevated = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { $elevated = $null }

    $probes = [ordered]@{}
    $wssbTimer = $null
    $wssbBudgetHit = $false
    $wssbPayloadFailure = $false
    $childBlocked = $false
    foreach ($probeId in @($ProbeMap.Keys)) {
        # An opt-in probe (metadata OptIn, for example Hunt) runs only when its option is on, and leaves no fact otherwise.
        if ($OptIn -and $OptIn.Contains($probeId) -and -not $opt[[string]$OptIn[$probeId]]) { continue }
        $fn = [string]$ProbeMap[$probeId]
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $res = $null; $extra = 0
        try {
            $cmd = Get-Command -Name $fn -CommandType Function -ErrorAction Stop
            $lim = if ($Limit -and $Limit.Contains($probeId)) { $Limit[$probeId] } else { @{} }
            # MinBuild: the build inventory.os has just read. Without it the probe runs: it is read-only and says what it cannot read.
            $osBuild = 0
            if ($lim['MinBuild'] -and $probes.Contains('inventory.os') -and $probes['inventory.os']['Data']) { $osBuild = [int]($probes['inventory.os']['Data']['Build'] -as [int]) }
            $isWssbProbe = $opt['WSSB'] -and $OptIn -and $OptIn.Contains($probeId) -and $OptIn[$probeId] -eq 'WSSB'
            if ($lim['MinBuild'] -and $osBuild -gt 0 -and $osBuild -lt [int]$lim['MinBuild']) {
                $res = @{ Id = $probeId; Version = ''; State = 'NOT APPLICABLE'; Detail = "Not supported on this Windows version (build $osBuild; needs $($lim['MinBuild']) or later)."; Data = @{} }
            }
            elseif ($isWssbProbe -or $lim['TimeoutSec']) {
                # The WSSB probes share one time budget; a probe with a limit of its own has its own.
                if ($isWssbProbe) {
                    if (-not $wssbTimer) { $wssbTimer = [Diagnostics.Stopwatch]::StartNew() }
                    $remainingMs = $WssbTimeBudgetMs - [int][math]::Ceiling($wssbTimer.Elapsed.TotalMilliseconds)
                }
                else { $remainingMs = 1000 * [int]$lim['TimeoutSec'] }
                if ($childBlocked -and -not $isWssbProbe) {
                    $res = @{ Id = $probeId; Version = ''; State = 'UNAVAILABLE'; Detail = 'Not started: the process of an earlier probe could not be ended.'; Data = @{} }
                }
                elseif ($isWssbProbe -and ($wssbBudgetHit -or $remainingMs -le 0)) {
                    $wssbBudgetHit = $true
                    $res = @{ Id = $probeId; Version = ''; State = 'LIMITED'; Detail = 'The WSSB probe time budget was exhausted before this probe ran.'; Data = @{} }
                }
                else {
                    $child = Invoke-IceProbeInChildProcess -FunctionName $fn -Definition $cmd.ScriptBlock `
                        -Options $opt -PassOptions ($cmd.Parameters.ContainsKey('Options')) `
                        -OutputRetentionLimitCharacters $WssbOutputRetentionLimitCharacters -TimeoutMs $remainingMs
                    if ($child.State -eq 'TIMEOUT' -and -not $isWssbProbe) {
                        $res = @{ Id = $probeId; Version = ''; State = 'UNAVAILABLE'; Detail = "The probe did not finish within $($lim['TimeoutSec']) s; its process was ended and the collection went on."; Data = @{} }
                    }
                    elseif ($child.State -eq 'TIMEOUT') {
                        $wssbBudgetHit = $true
                        $res = @{ Id = $probeId; Version = ''; State = 'LIMITED'; Detail = 'The WSSB probe time budget was reached; collection was stopped.'; Data = @{} }
                    }
                    elseif ($child.State -ne 'COMPLETED') {
                        if ($child.ErrorCode -in 'PROCESS_CLEANUP_FAILED', 'CHILD_PROCESS_REMAINS') { $wssbBudgetHit = $true; $childBlocked = $true }
                        $res = @{ Id = $probeId; Version = ''; State = 'ERROR'; Detail = "The $(if ($isWssbProbe) { 'WSSB ' })probe process failed ($($child.ErrorCode))."; Data = @{} }
                    }
                    else {
                        $out = @($child.Output | Where-Object { $null -ne $_ })
                        $hits = @($out | Where-Object {
                                if ($_ -is [System.Collections.IDictionary]) { $_.Contains('State') -and $_.Contains('Data') }
                                else { $null -ne $_.PSObject.Properties['State'] -and $null -ne $_.PSObject.Properties['Data'] }
                            })
                        if ($hits.Count) {
                            $hit = $hits[$hits.Count - 1]
                            $res = @{
                                Id = "$($hit.Id)"
                                Version = "$($hit.Version)"
                                State = "$($hit.State)"
                                Detail = "$($hit.Detail)"
                                Data = $hit.Data
                            }
                            $extra = $out.Count - 1
                        }
                        else {
                            $res = @{ Id = $probeId; Version = ''; State = 'ERROR'; Detail = 'The probe returned no result.'; Data = @{} }
                        }
                    }
                }
            }
            else {
                # @() around the whole if: an if statement unrolls its output, so a single hashtable result would otherwise
                # become $out itself, and $out.Count would count its keys.
                $out = @(if ($cmd.Parameters.ContainsKey('Options')) { & $fn -Options $opt } else { & $fn })
                $hits = @($out | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('State') -and $_.Contains('Data') })
                if ($hits.Count) {
                    $res = $hits[$hits.Count - 1]
                    $extra = $out.Count - 1
                }
                else {
                    $res = @{ Id = $probeId; Version = ''; State = 'ERROR'; Detail = 'The probe returned no result.'; Data = @{} }
                }
            }
        }
        catch {
            $res = @{ Id = $probeId; Version = ''; State = 'ERROR'; Detail = "The probe failed: $($_.Exception.Message)"; Data = @{} }
        }
        if ($extra -gt 0) { $res['Detail'] = ("$($res['Detail']) Output leak: $extra extra object(s) ignored.").Trim() }
        if ("$($res['Id'])" -ne $probeId) {
            $res['Detail'] = ("$($res['Detail']) The probe reported id '$($res['Id'])'.").Trim()
            $res['Id'] = $probeId
        }
        $res['Seconds'] = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        $probes[$probeId] = $res
    }

    if ($opt['WSSB']) {
        $payloadText = Get-IceWssbPayloadText -Probes $probes -OptIn $OptIn
        if ($payloadText -and -not (Test-IceWssbPayloadWithinBudget -PayloadText $payloadText -BudgetBytes $WssbPayloadBudgetBytes)) {
            foreach ($probeId in @($probes.Keys)) {
                if ($OptIn -and $OptIn.Contains($probeId) -and $OptIn[$probeId] -eq 'WSSB') {
                    if ($probes[$probeId]['State'] -eq 'OK') {
                        $probes[$probeId]['State'] = 'LIMITED'
                        $probes[$probeId]['Detail'] = 'The WSSB fact payload exceeded its byte budget; WSSB data was omitted.'
                    }
                    elseif ($probes[$probeId]['State'] -eq 'LIMITED') {
                        $probes[$probeId]['Detail'] = ("$($probes[$probeId]['Detail']) WSSB data was omitted because the profile payload exceeded its byte budget.").Trim()
                    }
                    $probes[$probeId]['Data'] = @{}
                }
            }
            $payloadText = Get-IceWssbPayloadText -Probes $probes -OptIn $OptIn
            if ($payloadText -and -not (Test-IceWssbPayloadWithinBudget -PayloadText $payloadText -BudgetBytes $WssbPayloadBudgetBytes)) {
                foreach ($probeId in @($probes.Keys)) {
                    if ($OptIn -and $OptIn.Contains($probeId) -and $OptIn[$probeId] -eq 'WSSB') { $probes.Remove($probeId) }
                }
                $wssbPayloadFailure = $true
            }
        }
    }

    $fact = [ordered]@{
        Meta   = [ordered]@{
            Target       = $Target
            ComputerName = $env:COMPUTERNAME
            CollectedAt  = ([DateTimeOffset](Get-Date)).ToString('o')
            Transport    = $Transport
            Elevated     = $elevated
            PSVersion    = "$($PSVersionTable.PSVersion)"
            BuildId      = "$($opt['BuildId'])"
            Seconds      = [math]::Round($swAll.Elapsed.TotalSeconds, 2)
        }
        Probes = $probes
        Error  = if ($wssbPayloadFailure) { 'WSSB_PAYLOAD_BUDGET_TOO_SMALL' } else { $null }
    }
    ConvertTo-Json -InputObject $fact -Depth 16 -Compress
}

    $IceProbeMap = [ordered]@{
        'inventory.os' = 'Get-IceInventoryOs'
        'patch.reboot' = 'Get-IcePatchReboot'
        'config.firewall' = 'Get-IceConfigFirewall'
        'config.audit' = 'Get-IceConfigAudit'
        'config.smb' = 'Get-IceConfigSmb'
    }
    $IceProbeOptIn = @{
        'config.firewall' = 'ServerSettings'
        'config.audit' = 'ServerSettings'
    }
    $IceProbeLimit = @{
        'config.firewall' = @{ TimeoutSec = 20; MinBuild = 14393 }
        'config.audit' = @{ TimeoutSec = 20; MinBuild = 14393 }
    }
    Invoke-IceProbeSet -ProbeMap $IceProbeMap -OptIn $IceProbeOptIn -Limit $IceProbeLimit -OptionsJson $OptionsJson -Transport $Transport -Target $Target
}
#endregion

#region core/Vocabulary.ps1 --------------------------------------------------------------------------------------
# Shared verdict vocabulary (Design section 6.5), taken from NemesIIS Triage 1.1.1 so reports read the same from event to
# event. Report order = priority order: the most urgent action first.
$IceActionOrder = [string[]]@(
    'INVESTIGATE'
    'PATCH REQUIRED'
    'ESCALATE'
    'REBOOT REQUIRED'
    'CHECK MANUALLY'
    'NOT EXPOSED - PATCH IN CYCLE'
    'PATCHED - VERIFY BASELINE'
    'PATCHED'
    'NOT EXPOSED'
    'NO PATCH VERDICT'
)

$IceActionHelp = [ordered]@{
    'INVESTIGATE'                  = 'A strong sign of exploitation was found. Triage before anything else.'
    'PATCH REQUIRED'               = 'A fix the server is exposed to is missing.'
    'ESCALATE'                     = 'The server is exposed, but no fix is known for its OS or product version.'
    'REBOOT REQUIRED'              = 'The fix is installed, but not proven active (reboot pending, no restart since the fix, or the restart cannot be proven).'
    'CHECK MANUALLY'               = 'Not reachable, or not enough facts to decide.'
    'NOT EXPOSED - PATCH IN CYCLE' = 'A fix is missing, but the server is not exposed. Patch in the normal cycle.'
    'PATCHED - VERIFY BASELINE'    = '-Conservative: every relevant fix is installed and active against fix matrices that are not yet verified with the vendor.'
    'PATCHED'                      = 'Exposed, and every fix it is exposed to is installed and active.'
    'NOT EXPOSED'                  = 'Not exposed, and nothing is missing.'
    'NO PATCH VERDICT'             = 'Hunt campaigns only: no patch verdict in this build. The bounded hunt found no strong signal and had no blind spot; not proof of a clean server.'
}

$IceHuntStatusOrder = [string[]]@(
    'INVESTIGATE'
    'TRIAGE LEADS'
    'NO STRONG SIGNALS'
    'INCOMPLETE / NO INDICATORS OBSERVED'
    'NO INDICATORS OBSERVED (BOUNDED)'
    'NOT RUN'
)

# Per-CVE states a campaign's rules may return.
$IceCveStates = [string[]]@('VULN', 'NOFIX', 'REBOOT', 'OK', 'NA', 'UNKNOWN')

# Status of a row in Missing-Updates.csv (-ExportMissing). The rules may return the first four; the engine adds NOT ASSESSED
# for a server that could not be collected. The last two are uncertain: such servers are not in Missing-Servers.txt.
$IceMissingStatus = [string[]]@('MISSING', 'NO FIX MAPPED', 'INSTALLED - RESTART NEEDED', 'UNKNOWN - CHECK MANUALLY', 'NOT ASSESSED - CHECK MANUALLY')
$IceMissingUncertain = [string[]]@('UNKNOWN - CHECK MANUALLY', 'NOT ASSESSED - CHECK MANUALLY')

# Probe states (Design section 6.1). Anything but OK and NOT APPLICABLE is a blind spot.
$IceProbeStates = [string[]]@('OK', 'LIMITED', 'UNAVAILABLE', 'NOT APPLICABLE', 'ERROR')

function Get-IceActionRank {
    # Position of an action in the priority order. An unknown action ranks as CHECK MANUALLY.
    param([string]$Action)
    $i = [array]::IndexOf($IceActionOrder, $Action)
    if ($i -lt 0) { $i = [array]::IndexOf($IceActionOrder, 'CHECK MANUALLY') }
    $i
}

function Get-IceMostUrgentAction {
    # The most urgent of several actions (the overall action of a server with several campaigns).
    param([string[]]$Action)
    $list = @($Action | Where-Object { $_ })
    if (-not $list.Count) { return 'CHECK MANUALLY' }
    $best = $list[0]
    foreach ($a in $list) { if ((Get-IceActionRank $a) -lt (Get-IceActionRank $best)) { $best = $a } }
    if ([array]::IndexOf($IceActionOrder, $best) -lt 0) { return 'CHECK MANUALLY' }
    $best
}

function Get-IceHuntStatusRank {
    # Position of a hunt status in its order (most urgent first). An unknown status ranks as NOT RUN.
    param([string]$Status)
    $i = [array]::IndexOf($IceHuntStatusOrder, $Status)
    if ($i -lt 0) { $i = $IceHuntStatusOrder.Count - 1 }
    $i
}

function Get-IceActionLevel {
    # Colour level of an action in the console and the report.
    param([string]$Action)
    if ($Action -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE') { 'bad' }
    elseif ($Action -in 'REBOOT REQUIRED', 'CHECK MANUALLY') { 'warn' }
    elseif ($Action -in 'NOT EXPOSED - PATCH IN CYCLE', 'PATCHED - VERIFY BASELINE', 'NO PATCH VERDICT') { 'info' }
    else { 'good' }
}

function Get-IceRmmExitCode {
    # -RMM exit code: 2 = INVESTIGATE / PATCH REQUIRED / ESCALATE, 1 = anything else not PATCHED, NOT EXPOSED or NO PATCH
    # VERDICT (hunt campaigns only), or an incomplete -DeepHunt (HuntIncomplete), 0 = no action.
    param([string[]]$Action, [switch]$HuntIncomplete)
    $list = @($Action)
    if (@($list | Where-Object { $_ -in 'INVESTIGATE', 'PATCH REQUIRED', 'ESCALATE' }).Count) { return 2 }
    if ($HuntIncomplete) { return 1 }
    if (@($list | Where-Object { $_ -notin 'PATCHED', 'NOT EXPOSED', 'NO PATCH VERDICT' }).Count) { return 1 }
    0
}
#endregion

#region core/Util.ps1 --------------------------------------------------------------------------------------------
# Small helpers shared by the core (scanning machine).

function ConvertTo-IceDateTime {
    # Facts carry times as ISO 8601 strings with offset. Windows PowerShell 5.1 keeps them as strings after ConvertFrom-Json,
    # PowerShell 7 turns them into DateTime: accept both. Returns a local DateTime, or $null.
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    if ($Value -is [DateTimeOffset]) { return $Value.LocalDateTime }
    $dto = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeLocal, [ref]$dto)) {
        return $dto.LocalDateTime
    }
    $null
}

function Format-IceTime {
    # yyyy-MM-dd HH:mm for reports, or '' when there is no time.
    param($Value)
    $d = ConvertTo-IceDateTime $Value
    if ($null -eq $d) { return '' }
    $d.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-IceHtmlText {
    param($Value)
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Format-IceNumber {
    # Numbers for CSS and HTML: always with a decimal point, whatever the regional settings.
    param([double]$Value, [int]$Digits = 2)
    ([math]::Round($Value, $Digits)).ToString([Globalization.CultureInfo]::InvariantCulture)
}

function Get-IceSafeName {
    # A name usable in file names and HTML ids.
    param([string]$Name)
    ($Name -replace '[^A-Za-z0-9._-]', '_')
}

function Write-IceCsv {
    # Export-Csv with a stable header: an empty list still writes the header line.
    param($Rows, [Parameter(Mandatory = $true)][string[]]$Columns, [Parameter(Mandatory = $true)][string]$Path, [string]$Delimiter = ',')
    $list = @($Rows | Where-Object { $null -ne $_ })
    if ($list.Count) {
        $list | Select-Object -Property $Columns | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -Delimiter $Delimiter
    }
    else {
        ('"' + ($Columns -join ('"' + $Delimiter + '"')) + '"') | Set-Content -LiteralPath $Path -Encoding UTF8
    }
}

function ConvertTo-IceOptionValue {
    # A parameter value as a collect and rules option: switches as true/false, dictionaries as a hashtable with string
    # keys (JSON for the probes needs string keys, and the rules look keys up as text, so @{ 19045 = 7900 } and
    # @{ '19045' = 7900 } mean the same), anything else unchanged.
    param($Value)
    if ($Value -is [System.Management.Automation.SwitchParameter]) { return $Value.IsPresent }
    if ($Value -is [System.Collections.IDictionary]) {
        $h = @{}
        foreach ($k in @($Value.Keys)) { $h["$k"] = $Value[$k] }
        return $h
    }
    $Value
}

function Get-IceFastSince {
    # -Fast: how far back patch.updates reads the update history and event logs: 45 days before the earliest fix date
    # (Cves[].Released, yyyy-MM-dd) of the campaigns, as NemesIIS Triage -Fast. '' when no campaign has a date: no bound.
    param($Campaign, [int]$Days = 45)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $dates = @(foreach ($c in @($Campaign | Where-Object { $_ })) {
            foreach ($cve in @($c.Manifest.Cves | Where-Object { $_ })) {
                $d = [datetime]::MinValue
                if ([datetime]::TryParseExact("$($cve.Released)", 'yyyy-MM-dd', $inv, [Globalization.DateTimeStyles]::None, [ref]$d)) { $d }
            }
        })
    if (-not $dates.Count) { return '' }
    (@($dates | Sort-Object)[0]).AddDays(-$Days).ToString('yyyy-MM-dd', $inv)
}

function Get-IceProbeText {
    # The probes of one verdict in a few words, for the console. A server without any probe result was not read: never "OK".
    param($Verdict)
    if ($Verdict.ProbesNotOk) { '{0} probe(s) not OK' -f $Verdict.ProbesNotOk } elseif ($Verdict.ProbesOk) { 'probes OK' } else { 'not collected' }
}

function Test-IceInteractiveHost {
    # True when the user can answer a prompt. False for remoting, -NonInteractive, services and a console host whose
    # input is redirected (a child powershell.exe started from PowerShell ISE, scheduled tasks, RMM agents): there a
    # Read-Host would wait for input that never arrives. ISE itself prompts through a dialog, so only ConsoleHost checks
    # redirection. The parameters exist for tests; the defaults read the current process.
    param(
        [string]$HostName = $Host.Name,
        [bool]$UserInteractive = [Environment]::UserInteractive,
        [string[]]$CommandLineArgs = [Environment]::GetCommandLineArgs(),
        [scriptblock]$InputRedirected = { [Console]::IsInputRedirected }
    )
    if (-not $UserInteractive) { return $false }
    if ($HostName -eq 'ServerRemoteHost') { return $false }
    if (@($CommandLineArgs | Where-Object { $_ -match '^-NonI' }).Count) { return $false }
    if ($HostName -eq 'ConsoleHost') {
        try { if (& $InputRedirected) { return $false } }
        catch { return $false }
    }
    return $true
}
#endregion

#region core/Targets.ps1 -----------------------------------------------------------------------------------------
# Targets: plain names, Active Directory discovery, wildcard patterns, stale accounts, local/remote split and the WinRM
# pre-check. Derived from NemesIIS Triage 1.1.1 (main region), based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT).

function Test-IceTargetPattern {
    # A -ComputerName pattern may hold letters, digits, . _ - and the wildcards * and ?. Anything else could change the
    # meaning of the AD filter.
    param([string]$Pattern)
    [bool]($Pattern -match '^[A-Za-z0-9._*?-]+$')
}

function Get-IceLocalName {
    # The names that mean "this computer".
    $names = @('.', 'localhost', $env:COMPUTERNAME)
    if ($env:USERDNSDOMAIN) { $names += "$env:COMPUTERNAME.$env:USERDNSDOMAIN" }
    $names
}

function Split-IceTarget {
    # Unique, trimmed target names split into local and remote.
    param([string[]]$Name, [string[]]$LocalName = (Get-IceLocalName))
    $all = @($Name | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    [pscustomobject]@{
        All    = $all
        Local  = @($all | Where-Object { $_ -in $LocalName })
        Remote = @($all | Where-Object { $_ -notin $LocalName })
    }
}

function Select-IceFreshAccount {
    # Drops AD accounts whose LastLogonDate is older than StaleDays. Accounts without LastLogonDate are kept.
    param($Account, [int]$StaleDays, [datetime]$Now = (Get-Date))
    $limit = $Now.AddDays(-$StaleDays)
    @($Account | Where-Object { -not $_.LastLogonDate -or $_.LastLogonDate -ge $limit })
}

function Get-IceAccountName {
    # DNSHostName when AD has it, otherwise the account name.
    param($Account)
    @($Account | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } })
}

function Resolve-IceTarget {
    # Returns the targets of this run: All, Local, Remote, LocalOnly. Throws when patterns or discovery find nothing.
    param(
        [string[]]$ComputerName,
        [switch]$DiscoverADServers,
        [string]$SearchBase,
        [switch]$SkipStale,
        [int]$StaleDays = 60
    )
    $names = @($ComputerName | Where-Object { $_ })

    if ($DiscoverADServers) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adp = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows Server*"'; Properties = 'DNSHostName', 'LastLogonDate'; ErrorAction = 'Stop' }
        if ($SearchBase) { $adp.SearchBase = $SearchBase }
        $ad = @(Get-ADComputer @adp)
        $fresh = @(Select-IceFreshAccount -Account $ad -StaleDays $StaleDays)
        Write-Host ('AD discovery: {0} enabled server accounts ({1} without logon in {2} days, likely stale).' -f $ad.Count, ($ad.Count - $fresh.Count), $StaleDays) -ForegroundColor Cyan
        if ($SkipStale -and $fresh.Count -lt $ad.Count) {
            Write-Host ('  -SkipStale: {0} stale account(s) are not collected ({1} remain).' -f ($ad.Count - $fresh.Count), $fresh.Count) -ForegroundColor Yellow
            $ad = $fresh
        }
        $names += @(Get-IceAccountName $ad)
    }

    # Wildcard patterns ('*-web*', 'WEB-??') are resolved against Active Directory.
    $patterns = @($names | Where-Object { $_ -match '[\*\?]' } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
    if ($patterns.Count) {
        $names = @($names | Where-Object { $_ -notmatch '[\*\?]' })
        foreach ($pat in $patterns) {
            if (-not (Test-IceTargetPattern $pat)) { throw "Invalid -ComputerName pattern '$pat'. Allowed: letters, digits, . _ - and the wildcards * and ?" }
        }
        try { Import-Module ActiveDirectory -ErrorAction Stop }
        catch { throw "-ComputerName patterns ($($patterns -join ', ')) are resolved in Active Directory, but the ActiveDirectory module could not be loaded: $($_.Exception.Message)" }
        foreach ($pat in $patterns) {
            $pp = @{
                Filter      = 'Enabled -eq $true -and OperatingSystem -like "Windows Server*" -and (Name -like "' + $pat + '" -or DNSHostName -like "' + $pat + '")'
                Properties  = 'DNSHostName', 'LastLogonDate'
                ErrorAction = 'Stop'
            }
            if ($SearchBase) { $pp.SearchBase = $SearchBase }
            $hits = @(Get-ADComputer @pp)
            if ($SkipStale) { $hits = @(Select-IceFreshAccount -Account $hits -StaleDays $StaleDays) }
            if ($hits.Count) { Write-Host ("Pattern '{0}': {1} server(s) matched in AD." -f $pat, $hits.Count) -ForegroundColor Cyan }
            else { Write-Warning "Pattern '$pat' matched no enabled Windows Server account in Active Directory." }
            $names += @(Get-IceAccountName $hits)
        }
        if (-not $names.Count) { throw "No server matched the -ComputerName pattern(s): $($patterns -join ', ')" }
    }

    $localOnly = $false
    if (-not $names.Count) {
        if ($DiscoverADServers) { throw 'No servers discovered.' }
        $names = @($env:COMPUTERNAME)
        $localOnly = $true
    }
    $split = Split-IceTarget -Name $names
    $split | Add-Member -NotePropertyName LocalOnly -NotePropertyValue $localOnly
    $split
}

function Test-IceWinRMReachable {
    # Tests TCP 5985/5986 for all names at once. Returns @{ name = $true/$false }. Assumes the default WinRM ports.
    param([string[]]$Name, [int]$TimeoutSec = 3)
    $tests = @{}
    foreach ($n in $Name) {
        $tests[$n] = @(foreach ($port in 5985, 5986) {
                $c = New-Object System.Net.Sockets.TcpClient
                try { [pscustomobject]@{ Client = $c; Task = $c.ConnectAsync($n, $port) } }
                catch { [pscustomobject]@{ Client = $c; Task = $null } }
            })
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $undecided = @($Name | Where-Object {
                $pl = @($tests[$_])
                -not @($pl | Where-Object { $_.Task -and $_.Task.Status -eq 'RanToCompletion' }).Count -and @($pl | Where-Object { $_.Task -and -not $_.Task.IsCompleted }).Count
            }).Count
        if (-not $undecided) { break }
        Start-Sleep -Milliseconds 100
    }
    $res = @{}
    foreach ($n in $Name) {
        $res[$n] = [bool](@($tests[$n] | Where-Object { $_.Task -and $_.Task.Status -eq 'RanToCompletion' -and $_.Client.Connected }).Count)
        foreach ($t in $tests[$n]) { try { $t.Client.Close() } catch { } }
    }
    $res
}
#endregion

#region core/Collect.ps1 -----------------------------------------------------------------------------------------
# Collection, scanning machine side: runs the collect script block locally or as throttled WinRM jobs and turns what comes
# back into fact objects. Derived from NemesIIS Triage 1.1.1 (main region), based on Invoke-NemesIISScan 3.4 by Peter
# Schmidt (MIT).

function New-IceErrorFact {
    # The facts of a server that could not be collected: no probes, Error set. Built through JSON, so it has exactly the
    # shape of a collected server.
    param([string]$Target, [string]$Message, [string]$Transport = 'winrm', [string]$BuildId = '')
    $fact = [ordered]@{
        Meta   = [ordered]@{
            Target = $Target; ComputerName = $Target; CollectedAt = ([DateTimeOffset](Get-Date)).ToString('o'); Transport = $Transport
            Elevated = $null; PSVersion = ''; BuildId = $BuildId; Seconds = $null
        }
        Probes = [ordered]@{}
        Error  = $Message
    }
    ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $fact -Depth 6 -Compress)
}

function ConvertFrom-IceCollectOutput {
    # The collect script block returns one JSON string. Anything else in the output (a leak from a probe or a profile) is
    # ignored; no JSON string at all gives $null.
    param($Output)
    $json = @($Output | Where-Object { $_ -is [string] -and $_.TrimStart().StartsWith('{"Meta"') }) | Select-Object -Last 1
    if (-not $json) { return $null }
    try { ConvertFrom-Json -InputObject $json } catch { $null }
}

function Invoke-IceLocalCollect {
    # Runs the collect script block in this session. Never throws: a failure gives an error fact.
    param([Parameter(Mandatory = $true)][scriptblock]$Collect, [string]$OptionsJson, [string]$Target = $env:COMPUTERNAME, [string]$BuildId = '')
    try {
        $out = @(& $Collect $OptionsJson 'local' $Target)
        $fact = ConvertFrom-IceCollectOutput $out
        if ($fact) { return $fact }
        New-IceErrorFact -Target $Target -Message 'The collection returned no facts.' -Transport 'local' -BuildId $BuildId
    }
    catch { New-IceErrorFact -Target $Target -Message $_.Exception.Message -Transport 'local' -BuildId $BuildId }
}

function Invoke-IceRemoteCollect {
    # Runs the collect script block on the remote targets as one throttled Invoke-Command job and calls OnResult with the
    # facts of each server as soon as its child job ends (connection failures included, as error facts).
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Collect,
        [string]$OptionsJson,
        [Parameter(Mandatory = $true)][string[]]$Target,
        [int]$ThrottleLimit = 16,
        [pscredential]$Credential,
        [Parameter(Mandatory = $true)][scriptblock]$OnResult,
        [string]$Activity = 'IceTriage',
        [string]$BuildId = '',
        [switch]$NoMachineProfile,
        [scriptblock]$WhileStarting
    )
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $icm = @{
        ComputerName  = $Target
        ScriptBlock   = $Collect
        ArgumentList  = @($OptionsJson, 'winrm', '')
        ThrottleLimit = $ThrottleLimit
        AsJob         = $true
        SessionOption = (New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000 -NoMachineProfile:$NoMachineProfile)
    }
    if ($Credential) { $icm.Credential = $Credential }
    $job = Invoke-Command @icm
    # -Fast: the local collection runs here, while the remote jobs already work.
    if ($WhileStarting) { & $WhileStarting }
    $seen = @{}
    try {
        do {
            foreach ($cj in @($job.ChildJobs | Where-Object { $_.State -notin 'NotStarted', 'Running' -and -not $seen.ContainsKey($_.Id) })) {
                $seen[$cj.Id] = $true
                $jobErr = $null
                $out = @(Receive-Job -Job $cj -ErrorAction SilentlyContinue -ErrorVariable jobErr)
                $fact = ConvertFrom-IceCollectOutput $out
                if ($fact) {
                    $fact.Meta.Target = "$($cj.Location)"
                }
                else {
                    $msg = if ($cj.JobStateInfo.Reason) { $cj.JobStateInfo.Reason.Message } elseif ($jobErr) { "$($jobErr[0])" } else { 'No facts returned' }
                    $fact = New-IceErrorFact -Target "$($cj.Location)" -Message $msg -Transport 'winrm' -BuildId $BuildId
                }
                & $OnResult $fact
            }
            $done = $seen.Count
            $eta = if ($done) { [TimeSpan]::FromSeconds($timer.Elapsed.TotalSeconds / $done * ($Target.Count - $done)).ToString('hh\:mm\:ss') } else { 'calculating' }
            Write-Progress -Activity $Activity -Status "$done / $($Target.Count) remote servers | ETA $eta" -PercentComplete ([int](100 * $done / $Target.Count))
            if ($done -lt $Target.Count) { Start-Sleep -Seconds 2 }
        } while ($done -lt $Target.Count)
    }
    finally {
        Write-Progress -Activity $Activity -Completed
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}
#endregion

#region core/Facts.ps1 -------------------------------------------------------------------------------------------
# Fact store (Design section 6.2): Facts.json holds one object per server, as collected, plus a header with the fact
# schema and the build stamp. Evaluation refuses facts with an unknown major schema version.

function Test-IceFactSchema {
    # True when the facts were written in a schema with the same major version as this engine.
    param([string]$Version, [string]$Supported = $IceFactSchema)
    if (-not $Version) { return $false }
    $a = "$Version".Split('.')[0]; $b = "$Supported".Split('.')[0]
    $a -eq $b
}

function Get-IceProbeResult {
    # The result of one probe for one server, or $null when the probe did not run.
    param($Server, [Parameter(Mandatory = $true)][string]$Id)
    if ($null -eq $Server -or $null -eq $Server.Probes) { return $null }
    $p = $Server.Probes.PSObject.Properties[$Id]
    if ($p) { $p.Value } else { $null }
}

function Get-IceProbeData {
    # The Data of one probe when it could be read (OK or LIMITED), otherwise $null.
    param($Server, [Parameter(Mandatory = $true)][string]$Id)
    $r = Get-IceProbeResult -Server $Server -Id $Id
    if ($r -and $r.State -in 'OK', 'LIMITED') { $r.Data } else { $null }
}

function Get-IceServerName {
    # The name to show: the name the target reported, else the name it was reached by.
    param($Server)
    if ($Server.Meta.ComputerName) { "$($Server.Meta.ComputerName)" } else { "$($Server.Meta.Target)" }
}

function Save-IceFactFile {
    # Writes Facts.json: the header and every server, as collected.
    param([Parameter(Mandatory = $true)]$Server, [Parameter(Mandatory = $true)][string]$Path, $Build)
    $doc = [ordered]@{
        FactSchema = $IceFactSchema
        Tool       = 'IceTriage'
        CreatedAt  = ([DateTimeOffset](Get-Date)).ToString('o')
        Build      = $Build
        Servers    = @($Server)
    }
    ConvertTo-Json -InputObject $doc -Depth 20 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Read-IceFactFile {
    # Reads Facts.json. Throws when the schema major version is not the one of this engine.
    param([Parameter(Mandatory = $true)][string]$Path)
    $doc = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $Path -Raw -Encoding UTF8)
    if (-not (Test-IceFactSchema -Version "$($doc.FactSchema)")) {
        throw "Facts in $Path use fact schema '$($doc.FactSchema)'; this engine reads schema $IceFactSchema (same major version only)."
    }
    # Windows PowerShell 5.1: enumerate the array explicitly.
    $servers = @(foreach ($s in $doc.Servers) { $s })
    [pscustomobject]@{ FactSchema = "$($doc.FactSchema)"; CreatedAt = $doc.CreatedAt; Build = $doc.Build; Servers = $servers }
}
#endregion

#region core/Security.ps1 ----------------------------------------------------------------------------------------
# Separate security outcome and coverage contracts for opt-in profiles. This is a step-1 foundation only:
# no profile rule or probe decides a security result here.
function Resolve-IceSecurityResult {
    param(
        [ValidateSet('PASS', 'FINDING', 'REVIEW', 'UNKNOWN', 'NOT APPLICABLE', 'NOT RUN')][string]$Outcome = 'NOT RUN',
        [ValidateSet('COMPLETE', 'LIMITED', 'UNKNOWN', 'NOT RUN', 'NOT APPLICABLE')][string]$Coverage = 'NOT RUN',
        [int]$Observed = 0,
        [int]$Expected = 0,
        [string]$Rule = '',
        [ValidateSet('draft', 'active', 'archived')][string]$ProfileStatus = 'draft',
        [string]$Detail = ''
    )
    $effectiveOutcome = $Outcome
    $knownCounts = $Observed -ge 0 -and $Expected -gt 0
    $countsMatch = $knownCounts -and $Observed -eq $Expected
    $countsWithinScope = $knownCounts -and $Observed -le $Expected
    $detailBase = "$Detail"
    $detailParts = New-Object System.Collections.Generic.List[string]
    if ($detailBase) { $detailParts.Add($detailBase) }

    # Coverage is validated independently of outcome and rule ID. Invalid counts cannot remain COMPLETE or LIMITED.
    if ($Coverage -eq 'COMPLETE' -and (-not $knownCounts -or -not $countsMatch)) {
        $Coverage = 'UNKNOWN'
        $detailParts.Add('Coverage became UNKNOWN because object counts were missing or conflicted.')
    }
    elseif ($Coverage -eq 'LIMITED' -and (-not $knownCounts -or -not $countsWithinScope)) {
        $Coverage = 'UNKNOWN'
        $detailParts.Add('Coverage became UNKNOWN because object counts were missing or conflicted.')
    }

    if ($ProfileStatus -ne 'active') {
        if ($Outcome -in 'PASS', 'FINDING', 'REVIEW') {
            $effectiveOutcome = 'NOT RUN'
            $Coverage = 'NOT RUN'
            $detailParts.Add('The profile is draft and has no production rules.')
        }
    }
    $ruleText = "$Rule".Trim()
    if ($effectiveOutcome -eq 'FINDING') {
        # Positive findings remain findings regardless of coverage after independent coverage validation.
    }
    elseif ($effectiveOutcome -eq 'PASS') {
        if (-not $ruleText) {
            $effectiveOutcome = 'REVIEW'
            $detailParts.Add('PASS rejected: the concrete rule ID is missing.')
        }
        elseif ($Coverage -ne 'COMPLETE') {
            $effectiveOutcome = 'REVIEW'
            if ($Coverage -eq 'LIMITED' -and (-not $knownCounts -or -not $countsWithinScope)) {
                $Coverage = 'UNKNOWN'
                $detailParts.Add('PASS rejected: complete coverage is missing and object counts conflicted.')
            }
            else { $detailParts.Add('PASS rejected: complete coverage is missing.') }
        }
        elseif (-not $knownCounts -or -not $countsMatch) {
            $effectiveOutcome = 'REVIEW'
            $Coverage = 'UNKNOWN'
            $detailParts.Add('PASS rejected: complete coverage was not supported by valid, matching object counts.')
        }
    }
    if ($effectiveOutcome -eq 'NOT APPLICABLE' -and $Coverage -ne 'NOT APPLICABLE') {
        $effectiveOutcome = 'UNKNOWN'
        $Coverage = 'UNKNOWN'
        $detailParts.Add('NOT APPLICABLE requires positive proof.')
    }
    $detailText = if ($detailParts.Count) { $detailParts.ToArray() -join ' ' } else { '' }
    [pscustomobject][ordered]@{
        Outcome = $effectiveOutcome
        Coverage = [pscustomobject][ordered]@{
            State = $Coverage
            Observed = [int]$Observed
            Expected = [int]$Expected
            Rule = $ruleText
            Detail = $detailText
        }
    }
}

function New-IceWssbNotRunResult {
    Resolve-IceSecurityResult -Outcome 'NOT RUN' -Coverage 'NOT RUN' -ProfileStatus 'draft' `
        -Detail 'WSSB step 1 has no production security probes or rules.'
}

function New-IceWssbSecurityResult {
    param($Server)
    if ($null -ne $Server -and $Server.Error) {
        return Resolve-IceSecurityResult -Outcome 'UNKNOWN' -Coverage 'UNKNOWN' -ProfileStatus 'draft' `
            -Detail 'The requested WSSB scope could not be contacted or collected.'
    }
    $elevated = $null
    $hasElevated = $false
    if ($null -ne $Server -and $null -ne $Server.Meta) {
        $elevatedProperty = $Server.Meta.PSObject.Properties['Elevated']
        if ($elevatedProperty) { $hasElevated = $true; $elevated = $elevatedProperty.Value }
    }
    $elevatedTrue = ($elevated -is [bool] -and $elevated) -or ("$elevated" -ieq 'True')
    if (-not $hasElevated -or $null -eq $elevated -or -not $elevatedTrue) {
        return Resolve-IceSecurityResult -Outcome 'UNKNOWN' -Coverage 'UNKNOWN' -ProfileStatus 'draft' `
            -Detail 'The WSSB scope could not be collected with positively established elevation.'
    }
    New-IceWssbNotRunResult
}
#endregion

#region core/Hunt.ps1 --------------------------------------------------------------------------------------------
# Hunt verdict (Design 10.2): computed on the scanning machine from the facts of the hunt probes. Triage, not forensics:
# strong signals make a server INVESTIGATE, leads ask for a manual review, and every blind spot is named (HuntGaps,
# coverage). A clean result is never proof of a clean server. Derived from NemesIIS Triage 1.1.1 (threat hunt), based on
# Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT).

# The hunt areas, one per hunt probe, in report order. A hunt probe that is not in the build leaves its area NOT RUN.
$IceHuntAreas = [ordered]@{
    'hunt.defender'   = 'Defender AV (local)'
    'hunt.process'    = 'w3wp.exe child processes'
    'hunt.iismodules' = 'IIS native modules'
    'hunt.weblogs'    = 'IIS and HTTPERR logs'
    'hunt.webfiles'   = 'changed web files'
    'hunt.aspnet'     = 'ASP.NET event 1309'
}

# Rules of NemesIIS Triage 1.1.1 (the upstream 3.4 filters and the 8.5.0 lead rules).
# Defender threat names that are strong signals.
$IceHuntDefenderStrong = 'IIS|WebShell|Webshell|Backdoor:(ASP|MSIL|Win)|HackTool|Exploit:'
# Children of w3wp.exe that are strong signals: shells and recon tools; -DeepHunt adds schtasks and wmic.
$IceHuntShell = '\\(cmd|powershell|pwsh|whoami|net1?|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|csc|curl|bash)\.exe$'
$IceHuntShellDeep = '\\(cmd|powershell|pwsh|whoami|net1?|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|csc|curl|bash|schtasks|wmic)\.exe$'
# Most evidence rows per server; the rest is one LIMIT row.
$IceHuntEvidenceCap = 200
# -DeepHunt: most findings per server (Findings.csv) and most time correlations per server (NemesIIS Triage 1.1.1).
$IceHuntFindingCap = 2500
$IceHuntCorrelationCap = 100
# Tags of the Defender for Endpoint queries (campaign queries.psd1). A server refers to a query when one of its tags fits:
# fleet = run once for all servers (never per server), unreachable = the server could not be collected, process = no
# process events, no command line or a w3wp.exe child, files = a strong signal or changed web files, strong = a strong
# signal (NemesIIS Get-HuntQueryRefs). The build checks the tags against the same list ($IceQueryTags).

function Limit-IceText {
    # Cuts a text to Max characters (evidence details: command lines and resources can be long).
    param([string]$Text, [int]$Max = 1000)
    if ($Text.Length -le $Max) { return $Text }
    $Text.Substring(0, $Max) + ' ...[truncated]'
}

function Format-IceHuntTime {
    # Evidence times to the second, as NemesIIS Triage (Format-EvidenceTime); '' without a time.
    param($Value)
    $d = ConvertTo-IceDateTime $Value
    if ($null -eq $d) { return '' }
    $d.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
}

function Join-IceNameList {
    # Up to Max distinct names, then ', +n'.
    param($Names, [int]$Max = 2)
    $u = @($Names | Where-Object { $_ } | Select-Object -Unique)
    if (-not $u.Count) { return '' }
    $txt = (@($u | Select-Object -First $Max) -join ', ')
    if ($u.Count -gt $Max) { $txt += ", +$($u.Count - $Max)" }
    $txt
}

function Get-IceLeafName {
    # The file name of a Windows path ('' for none), without touching the disk.
    param([string]$Path)
    if (-not $Path) { return '' }
    $i = $Path.LastIndexOfAny([char[]]@('\', '/'))
    if ($i -ge 0) { $Path.Substring($i + 1) } else { $Path }
}

function Test-IceHuntCompile {
    # ASP.NET dynamic compilation (NemesIIS 8.5.0): w3wp.exe runs the .NET Framework C#/VB compiler from
    # %windir%\Microsoft.NET\Framework(64)\v...\ with nothing but /noconfig /fullpaths and a response file in "Temporary
    # ASP.NET Files". A lead, not a strong signal. Without a logged command line it cannot be told apart.
    param([string]$Image, [string]$CommandLine)
    if ($Image -notmatch '^[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[0-9.]+\\(csc|vbc)\.exe$') { return $false }
    $CommandLine -match '^\s*"?(?:[A-Za-z]:\\[^"]*\\)?(csc|vbc)\.exe"?\s+/noconfig\s+/fullpaths\s+@"[A-Za-z]:\\[^"]*\\Temporary ASP\.NET Files\\[^"]*\.cmdline"\s*$'
}

function Test-IceHuntKnownModule {
    # Known Microsoft IIS module (NemesIIS 8.5.0): the file exists, its Authenticode signature is Valid, signer AND issuer
    # are O=Microsoft Corporation, and the normalised path is under one of the add-on folders (%ProgramFiles%\IIS).
    # A lead; anything else is a strong signal. Normalising first means '..' cannot escape the folder.
    param([string]$Image, $FileFound, [string]$Signature, [string]$Signer, [string]$Issuer, [string[]]$Roots)
    if (-not $FileFound -or $Signature -ne 'Valid' -or -not $Image) { return $false }
    $msRx = '(^|,\s*)O="?Microsoft Corporation"?\s*(,|$)'
    if ($Signer -notmatch $msRx -or $Issuer -notmatch $msRx) { return $false }
    try { $full = [IO.Path]::GetFullPath($Image) } catch { return $false }
    foreach ($root in @($Roots | Where-Object { $_ })) {
        if ($full.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $false
}

function Get-IceHuntQueryLibrary {
    # The Defender for Endpoint queries of the campaigns (queries.psd1), each id once, in campaign order.
    param($Campaign)
    $seen = @{}
    @(foreach ($c in @($Campaign)) {
            foreach ($q in @($c.Queries | Where-Object { $_ })) {
                if ($seen.ContainsKey("$($q.Id)")) { continue }
                $seen["$($q.Id)"] = $true
                $q
            }
        })
}

function Get-IceHuntPatternSet {
    # The log patterns for hunt.weblogs (option HuntPatterns): Id, Label, Regex and the finding type (HTTP_PATTERN or
    # HTTP_SHORTNAME). First -HuntPattern or, with -DeepHunt and without -HuntPattern, the patterns marked Deep; then the
    # other patterns of the campaigns. NemesIIS Triage 1.1.1: an explicit -HuntPattern replaces the -DeepHunt default
    # pattern, and with -DeepHunt a line counts once, for the first pattern that matches (so these come first).
    param($Campaign, [string]$HuntPattern, [bool]$Deep)
    $all = @(foreach ($c in @($Campaign)) { foreach ($p in @($c.Manifest.Hunt.Patterns | Where-Object { $_ })) { $p } })
    $set = New-Object System.Collections.Generic.List[object]
    if ($HuntPattern) { $set.Add([ordered]@{ Id = 'custom'; Label = 'custom -HuntPattern'; Regex = $HuntPattern; Finding = 'HTTP_PATTERN' }) }
    elseif ($Deep) { foreach ($p in @($all | Where-Object { $_.Deep -eq $true })) { $set.Add([ordered]@{ Id = "$($p.Id)"; Label = "$($p.Label)"; Regex = "$($p.Regex)"; Finding = $(if ("$($p.Finding)") { "$($p.Finding)" } else { 'HTTP_PATTERN' }) }) } }
    foreach ($p in @($all | Where-Object { $_.Deep -ne $true })) { $set.Add([ordered]@{ Id = "$($p.Id)"; Label = "$($p.Label)"; Regex = "$($p.Regex)"; Finding = $(if ("$($p.Finding)") { "$($p.Finding)" } else { 'HTTP_PATTERN' }) }) }
    $set.ToArray()
}

function Get-IceHuntSelectorSet {
    # The selectors of the hunt campaigns (manifest Hunt.Selectors, checked by the build), merged per kind: the probe
    # option Hunt<Kind> (for example HuntTempChildNames for hunt.staging) gets the unique values of every hunt campaign,
    # in a stable order. Generic probes read the names of an event from here, never from their own code.
    param($Campaign)
    $set = [ordered]@{}
    foreach ($c in @($Campaign | Where-Object { Test-IceHuntCampaign $_ })) {
        $sel = $c.Manifest.Hunt.Selectors
        if ($sel -isnot [System.Collections.IDictionary]) { continue }
        foreach ($k in @($sel.Keys | Sort-Object)) {
            $name = "Hunt$k"
            if (-not $set.Contains($name)) { $set[$name] = New-Object System.Collections.Generic.List[string] }
            foreach ($v in @($sel[$k] | Where-Object { $_ })) { if (-not $set[$name].Contains("$v")) { $set[$name].Add("$v") } }
        }
    }
    $out = [ordered]@{}
    foreach ($k in @($set.Keys)) { $out[$k] = [string[]]@($set[$k] | Sort-Object) }
    $out
}

function Get-IceHuntQueryRef {    # The ids of the queries that fit one server (NemesIIS Get-HuntQueryRefs, by tag). Empty when nothing needs a follow-up.
    param($Hunt, $Library, [switch]$Unreachable)
    $tags = New-Object System.Collections.Generic.List[string]
    if ($Unreachable) { $tags.Add('unreachable') }
    else {
        $types = @(@($Hunt.Evidence) | Where-Object { $_ -and $_.Signal -ne 'LIMIT' } | ForEach-Object { "$($_.Signal)" })
        if ((@($Hunt.Gaps) -join '; ') -match 'no process events|command line not logged' -or $types -contains 'W3WP_CHILD') { $tags.Add('process') }
        if ($types.Count -or @(@($Hunt.WebFiles) | Where-Object { $_ }).Count) { $tags.Add('files') }
        if ($types.Count) { $tags.Add('strong') }
    }
    @(foreach ($q in @($Library | Where-Object { $_ })) { if (@(@($q.Tags) | Where-Object { $tags -contains "$_" }).Count) { "$($q.Id)" } })
}

function Get-IceHuntCampaignQueryRef {
    # The ids of a hunt campaign's own queries (its queries.psd1) that fit one server, by tag (Design 6.4): unreachable
    # for a server that was not collected; files and process when the campaign has something to follow up (a match, a
    # lead or a blind spot, also "no validated rules evaluated": then the queries are the only check); strong too for a
    # strong match. Nothing for a bounded negative or without a hunt. fleet queries are run once and are never per server.
    param([Parameter(Mandatory = $true)]$Verdict, $Library = @(), [switch]$Unreachable)
    $tags = New-Object System.Collections.Generic.List[string]
    if ($Unreachable) { $tags.Add('unreachable') }
    elseif ($Verdict.Run -and "$($Verdict.Status)" -ne 'NO INDICATORS OBSERVED (BOUNDED)') {
        $tags.Add('files'); $tags.Add('process')
        if ([int]$Verdict.Strong -gt 0) { $tags.Add('strong') }
    }
    @(foreach ($q in @($Library | Where-Object { $_ })) { if (@(@($q.Tags) | Where-Object { $tags -contains "$_" }).Count) { "$($q.Id)" } })
}

function Add-IceHuntEvidenceReference {
    # Appends the evidence ids to the 'THREAT HUNT:' manual checks, so each says where its evidence is (NemesIIS).
    param([string[]]$Checks, $Evidence)
    $map = [ordered]@{ 'THREAT HUNT: * Defender detection*' = 'DEFENDER'; 'THREAT HUNT: w3wp.exe started*' = 'W3WP_CHILD'
        'THREAT HUNT: IIS native module*' = 'IIS_MODULE'; 'THREAT HUNT: * deep-hunt finding*' = 'DEEP_HIGH'
    }
    $capped = @(@($Evidence) | Where-Object { $_ -and $_.Signal -eq 'LIMIT' }).Count -gt 0
    foreach ($c in @($Checks)) {
        $sig = $null
        foreach ($k in $map.Keys) { if ($c -clike $k) { $sig = $map[$k]; break } }
        if (-not $sig) { $c; continue }
        $ids = @(@($Evidence) | Where-Object { $_ -and $_.Signal -eq $sig } | ForEach-Object { $_.EvidenceId })
        if (-not $ids.Count) { "$c Evidence: beyond the per-server limit, see Verdicts.json."; continue }
        $ref = if ($ids.Count -eq 1) { $ids[0] } else { "$($ids[0])-$($ids[$ids.Count - 1])" }
        "$c Evidence: $ref in Evidence.csv$(if ($capped) { ' (list capped, see row MORE)' })."
    }
}

function New-IceHuntFinding {
    # One -DeepHunt finding (Findings.csv). Level HIGH or LEAD; Time as in the facts (ISO 8601 with offset).
    param([string]$Type, [string]$Level, $Time, [string]$Source, [string]$Detail, [string]$Rule, [string]$Sha256 = '')
    [pscustomobject][ordered]@{ Type = $Type; Level = $Level; Time = "$Time"; Source = $Source; Detail = $Detail; Rule = $Rule; SHA256 = $Sha256 }
}

function Get-IceHuntStatus {
    # Hunt status from the counts (vocabulary 6.5, NemesIIS Triage 1.1.1).
    param([int]$Strong, [int]$Leads, [bool]$Deep, [int]$CoverageBad)
    if ($Strong) { 'INVESTIGATE' }
    elseif ($Leads) { 'TRIAGE LEADS' }
    elseif (-not $Deep) { 'NO STRONG SIGNALS' }
    elseif ($CoverageBad) { 'INCOMPLETE / NO INDICATORS OBSERVED' }
    else { 'NO INDICATORS OBSERVED (BOUNDED)' }
}

function New-IceHuntResult {
    # An empty hunt verdict (also the verdict of a server without a hunt: NOT RUN).
    param([bool]$Run = $false, [bool]$Deep = $false, [string]$Since = '')
    [pscustomobject][ordered]@{
        Run             = $Run
        Deep            = $Deep
        Since           = $Since
        Status          = 'NOT RUN'
        Strong          = 0
        Leads           = 0
        StrongTypes     = 0
        Gaps            = @()
        Incomplete      = @()
        ManualChecks    = @()
        Notes           = @()
        Evidence        = @()
        EvidenceSummary = ''
        Coverage        = @()
        Defender        = @()
        DefenderOther   = @()
        W3wpChildren    = @()
        W3wpCompile     = @()
        Modules         = @()
        ModulesKnown    = @()
        LogHits         = @()
        WebFiles        = @()
        Event1309       = $null
        Findings        = @()
        FindingsCapped  = $false
        Queries         = @()
    }
}

function Get-IceHuntVerdict {
    # The hunt verdict of one server. Options: Hunt (bool, -ThreatHunt or -DeepHunt), Deep (-DeepHunt), HuntSince.
    # The manual checks, gaps and evidence follow the order of NemesIIS Triage 1.1.1 (Defender, w3wp.exe children,
    # IIS modules, -DeepHunt findings), so both tools can be compared. Queries: the query library of the campaigns
    # (Get-IceHuntQueryLibrary); the verdict names the ids that fit the server.
    param([Parameter(Mandatory = $true)]$Server, $Options = @{}, $Queries = @())
    $run = [bool]$Options.Hunt
    $deep = [bool]$Options.Deep
    $since = "$($Options.HuntSince)"
    if (-not $run) { return (New-IceHuntResult -Deep $deep -Since $since) }
    if ($Server.Error) {
        # Not collected: no hunt, but the coverage query shows whether Defender for Endpoint still sees the server.
        $n = New-IceHuntResult -Deep $deep -Since $since
        $n.Queries = @(Get-IceHuntQueryRef -Library $Queries -Unreachable)
        return $n
    }

    $h = New-IceHuntResult -Run $true -Deep $deep -Since $since
    $coverage = New-Object System.Collections.Generic.List[object]
    $notes = New-Object System.Collections.Generic.List[string]
    $notBuilt = New-Object System.Collections.Generic.List[string]
    # Areas that make a -DeepHunt INCOMPLETE (a blind spot where the hunt should have looked).
    $incomplete = New-Object System.Collections.Generic.List[string]
    $results = @{}
    $defAll = @()
    foreach ($id in @($IceHuntAreas.Keys)) {
        $r = Get-IceProbeResult -Server $Server -Id $id
        if ($r) { $results[$id] = $r; continue }
        $notBuilt.Add($IceHuntAreas[$id])
        $incomplete.Add($IceHuntAreas[$id])
        $coverage.Add([pscustomobject][ordered]@{ Area = $IceHuntAreas[$id]; Probe = $id; State = 'NOT RUN'; Count = 0; Detail = 'The hunt probe is not in this build.' })
    }
    if (-not $since) {
        foreach ($id in @($results.Keys)) { if ($results[$id].Data -and $results[$id].Data.Since) { $since = "$($results[$id].Data.Since)"; break } }
        $h.Since = $since
    }
    $sinceDate = ConvertTo-IceDateTime $since
    $sinceText = $(if ($sinceDate) { $sinceDate.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'the start of the window' })
    $leads = 0
    $g = @{ Process = ''; NoCmd = ''; Defender = ''; Modules = ''; LogUnreadable = ''; Deep = ''; DefenderLimit = ''; Children = ''; LogLimited = ''; WebLimited = ''; WebFail = '' }
    $mdeQuery = ''
    # Manual checks raised while reading the areas (NemesIIS adds them during the scan, before the hunt summary).
    $early = New-Object System.Collections.Generic.List[string]
    $late = New-Object System.Collections.Generic.List[string]
    $days = 0
    if ($Options.HuntDays -as [int]) { $days = [int]$Options.HuntDays }
    elseif ($sinceDate -and (ConvertTo-IceDateTime $Server.Meta.CollectedAt)) { $days = [int][Math]::Round(((ConvertTo-IceDateTime $Server.Meta.CollectedAt) - $sinceDate).TotalDays) }
    $maxLogFiles = $(if ($Options.MaxLogFiles -as [int]) { [int]$Options.MaxLogFiles } else { 500 })
    $maxLogMB = $(if ($Options.MaxLogMB -as [int]) { [int]$Options.MaxLogMB } else { 100 })
    $maxWebFiles = $(if ($Options.MaxWebFiles -as [int]) { [int]$Options.MaxWebFiles } else { 1000 })

    # ---- 1. Defender detections ----
    $r = $results['hunt.defender']
    if ($r) {
        $area = $IceHuntAreas['hunt.defender']
        if ("$($r.State)" -notin 'OK', 'LIMITED') {
            $g.Defender = 'Defender not readable'
            $incomplete.Add($area)
            $notes.Add("Threat hunt: Defender detections not available ($($r.State)): $($r.Detail)".Trim())
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.defender'; State = $(if ("$($r.State)" -eq 'ERROR') { 'ERROR' } else { 'UNAVAILABLE' }); Count = 0; Detail = "$($r.Detail)" })
        }
        else {
            $d = $r.Data
            $all = @(@($d.Detections) | Where-Object { $_ })
            $defAll = $all
            $h.Defender = @($all | Where-Object { "$($_.Threat)" -match $IceHuntDefenderStrong } | Sort-Object { ConvertTo-IceDateTime $_.Time })
            $h.DefenderOther = @($all | Where-Object { "$($_.Threat)" -notmatch $IceHuntDefenderStrong })
            if ($d.Limited) { $g.DefenderLimit = "Defender detections limited to the newest $(@($d.Detections).Count)"; $incomplete.Add($area) }
            if ("$($r.State)" -eq 'LIMITED' -and $r.Detail) { $notes.Add("Threat hunt: Defender LIMITED: $($r.Detail)") }
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.defender'; State = "$($r.State)"; Count = [int]$d.Count
                    Detail = "IIS/webshell-related: $(@($h.Defender).Count). Local telemetry only, not Defender for Endpoint alerts; no detection is not proof of a clean server."
                })
        }
    }

    # ---- 2. w3wp.exe child processes ----
    $r = $results['hunt.process']
    if ($r) {
        $area = $IceHuntAreas['hunt.process']
        $d = $r.Data
        # Without IIS there is no w3wp.exe: missing process events are no blind spot (NemesIIS 1.0.1). UNKNOWN keeps the check.
        $relevant = -not ($d -and "$($d.IisPresent)" -eq 'NO')
        if ("$($r.State)" -eq 'ERROR') {
            if ($relevant) { $g.Process = 'no process events (w3wp children not checked)'; $incomplete.Add($area) }
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.process'; State = 'ERROR'; Count = 0; Detail = "$($r.Detail)" })
        }
        else {
            $logs = @(@($d.Logs) | Where-Object { $_ })
            foreach ($l in $logs) {
                $coverage.Add([pscustomobject][ordered]@{ Area = "$area ($($l.Source))"; Probe = 'hunt.process'; State = $(if ($relevant) { "$($l.State)" } else { 'NOT APPLICABLE' }); Count = [int]$l.Count
                        Detail = $(if ($relevant) { "$($l.Detail)" } else { "No IIS on this server: not needed. $($l.Detail)".Trim() })
                    })
            }
            $readable = @($logs | Where-Object { "$($_.State)" -ne 'UNAVAILABLE' }).Count
            $rx = if ($deep) { $IceHuntShellDeep } else { $IceHuntShell }
            $shell = @(@($d.Children) | Where-Object { $_ -and "$($_.Process)" -match $rx })
            $h.W3wpCompile = @($shell | Where-Object { Test-IceHuntCompile "$($_.Process)" "$($_.CommandLine)" })
            $h.W3wpChildren = @($shell | Where-Object { -not (Test-IceHuntCompile "$($_.Process)" "$($_.CommandLine)") } | Sort-Object { ConvertTo-IceDateTime $_.Time })
            if ($relevant -and -not $readable) {
                $g.Process = 'no process events (w3wp children not checked)'
                $incomplete.Add($area)
                $mde = (Get-IceServerName $Server).ToLowerInvariant()
                $mdeQuery = "Threat hunt: no process creation events (Security 4688 or Sysmon), so w3wp.exe child processes were not checked. Check them in Microsoft Defender for Endpoint (Advanced hunting): DeviceProcessEvents | where Timestamp > ago(30d) and (DeviceName =~ `"$mde`" or DeviceName startswith `"$mde.`") and InitiatingProcessFileName =~ `"w3wp.exe`" and FileName !in~ (`"csc.exe`", `"vbc.exe`", `"cvtres.exe`", `"conhost.exe`") | summarize Count = count(), First = min(Timestamp), Last = max(Timestamp), Commands = make_set(ProcessCommandLine, 10) by FileName"
            }
            elseif ($relevant -and @($logs | Where-Object { "$($_.State)" -eq 'LIMITED' }).Count) { $g.Process = 'process events limited to the newest 20000' }
            if ($d.ChildrenLimited) { $g.Children = "w3wp child processes limited to the first $(@($d.Children).Count) of $($d.ChildCount)"; $incomplete.Add($area) }
            $noCmd = @($h.W3wpChildren | Where-Object { -not "$($_.CommandLine)" }).Count
            if ($noCmd) { $g.NoCmd = "command line not logged for $noCmd w3wp child process(es)" }
        }
    }

    # ---- 3. IIS native modules ----
    $r = $results['hunt.iismodules']
    if ($r) {
        $area = $IceHuntAreas['hunt.iismodules']
        $state = "$($r.State)"
        if ($state -eq 'NOT APPLICABLE') {
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.iismodules'; State = 'NOT APPLICABLE'; Count = 0; Detail = "$($r.Detail)" })
        }
        elseif ($state -notin 'OK', 'LIMITED') {
            $g.Modules = 'IIS modules not readable'
            $incomplete.Add($area)
            $notes.Add("Threat hunt: IIS global modules could not be read ($state): $($r.Detail)".Trim())
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.iismodules'; State = $(if ($state -eq 'ERROR') { 'ERROR' } else { 'UNAVAILABLE' }); Count = 0; Detail = "$($r.Detail)" })
        }
        else {
            $d = $r.Data
            $roots = [string[]]@(@($d.AddOnRoots) | Where-Object { $_ } | ForEach-Object { "$_" })
            $mods = @(@($d.Modules) | Where-Object { $_ })
            $h.ModulesKnown = @($mods | Where-Object { Test-IceHuntKnownModule "$($_.Image)" $_.FileFound "$($_.Signature)" "$($_.Signer)" "$($_.Issuer)" $roots })
            $h.Modules = @($mods | Where-Object { -not (Test-IceHuntKnownModule "$($_.Image)" $_.FileFound "$($_.Signature)" "$($_.Signer)" "$($_.Issuer)" $roots) })
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.iismodules'; State = $state; Count = [int]$d.Total
                    Detail = "Outside inetsrv and .NET: $($mods.Count) (known Microsoft: $(@($h.ModulesKnown).Count)). Local applicationHost.config only."
                })
        }
    }

    # ---- 4. IIS and HTTPERR logs (leads) ----
    $r = $results['hunt.weblogs']
    if ($r) {
        $area = $IceHuntAreas['hunt.weblogs']
        $state = "$($r.State)"
        if ($state -eq 'NOT APPLICABLE') {
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.weblogs'; State = 'NOT APPLICABLE'; Count = 0; Detail = "$($r.Detail)" })
        }
        elseif ($state -notin 'OK', 'LIMITED') {
            $g.LogUnreadable = 'logs not readable'
            $incomplete.Add($area)
            $notes.Add("Threat hunt: the logs could not be scanned ($state): $($r.Detail)".Trim())
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.weblogs'; State = $(if ($state -eq 'ERROR') { 'ERROR' } else { 'UNAVAILABLE' }); Count = 0; Detail = "$($r.Detail)" })
        }
        else {
            $d = $r.Data
            $h.LogHits = @(@($d.Hits) | Where-Object { $_ -and [int]$_.Matches -gt 0 })
            $roots = @(@($d.Roots) | Where-Object { $_ })
            foreach ($rt in $roots) {
                if ("$($rt.Error)") { $early.Add("Log hunt incomplete for $($rt.Path)") }
                if ([int]$rt.Unreadable) { $early.Add("Log hunt: $($rt.Unreadable) file(s) in $($rt.Path) could not be read (locked or access denied).") }
            }
            $unreadable = [int]$d.Unreadable + @($roots | Where-Object { "$($_.Error)" }).Count
            if ($unreadable) { $g.LogUnreadable = "$unreadable log file(s) or folder(s) unreadable" }
            if ($d.Limited) { $g.LogLimited = 'log scan limited (-MaxLogFiles / -MaxLogMB)' }
            $cs = if ($d.Limited) { 'LIMITED' } elseif ($unreadable) { 'INCOMPLETE' } elseif (-not [int]$d.Scanned) { 'UNAVAILABLE' } else { 'OK' }
            if ($cs -ne 'OK') { $incomplete.Add($area) }
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.weblogs'; State = $cs; Count = [int]$d.Scanned
                    Detail = "candidate files=$($d.Candidates); unreadable=$unreadable; limits: $maxLogFiles files, $maxLogMB MB per file; retention before the window unknown$(if ($d.LimitReason) { '. ' + $d.LimitReason })"
                })
            $hits = @($h.LogHits)
            $leads += $hits.Count
            if ($hits.Count) {
                $sum = 0; foreach ($x in $hits) { $sum += [int]$x.Matches }
                $files = @($hits | ForEach-Object { "$($_.File)" } | Sort-Object -Unique).Count
                $first = @($hits | ForEach-Object { "$($_.FirstHit)" } | Where-Object { $_ } | Sort-Object)
                $last = @($hits | ForEach-Object { "$($_.LastHit)" } | Where-Object { $_ } | Sort-Object)
                $bases = @($hits | ForEach-Object { "$($_.TimeBase)" } | Where-Object { $_ } | Sort-Object -Unique)
                $ctx = New-Object System.Collections.Generic.List[string]
                if ($first.Count) { $ctx.Add(('hits {0} to {1} ({2} log time)' -f $first[0], $last[$last.Count - 1], $(if ($bases.Count -eq 1) { $bases[0] } else { 'UTC in IIS logs, local in HTTPERR' }))) }
                if (@($hits | Where-Object { $null -eq $_.Clients }).Count) { $ctx.Add('client addresses not counted (no c-ip field)') }
                else {
                    $ips = @(@($d.ClientAddresses) | Where-Object { $_ })
                    $n = [int]$d.ClientCount
                    $ctx.Add(('{0} client address(es){1}' -f $n, $(if ($ips.Count) { ': ' + ($ips -join ', ') + $(if ($n -gt $ips.Count) { ' and {0} more' -f ($n - $ips.Count) } else { '' }) } else { '' })))
                }
                if ("$($d.IisPresent)" -ne 'YES') { $ctx.Add('no IIS on this server: HTTP.sys only (for example WinRM)') }
                $late.Add("Threat hunt: $sum suspicious log line(s) in $files file(s). Review; scanners cause similar entries. Context: $($ctx -join '; '). Files and line numbers: hunt.weblogs Hits in Facts.json.")
            }
            if ([int]$d.IgnoredLines) { $late.Add("Threat hunt: $($d.IgnoredLines) suspicious log line(s) from ignored client address(es) (-HuntIgnoreClient) were not counted as leads.") }
            if ([int]$d.IgnoreNoField) { $late.Add("Threat hunt: -HuntIgnoreClient could not be applied to $($d.IgnoreNoField) log file(s) without a c-ip field; their hits are counted.") }
        }
    }

    # ---- 5. Changed web files (leads) ----
    $r = $results['hunt.webfiles']
    if ($r) {
        $area = $IceHuntAreas['hunt.webfiles']
        $state = "$($r.State)"
        if ($state -eq 'NOT APPLICABLE') {
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.webfiles'; State = 'NOT APPLICABLE'; Count = 0; Detail = 'no IIS on this server' })
        }
        elseif ($state -notin 'OK', 'LIMITED') {
            $g.WebFail = 'web files not readable'
            $incomplete.Add($area)
            $notes.Add("Threat hunt: the web files could not be listed ($state): $($r.Detail)".Trim())
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.webfiles'; State = $(if ($state -eq 'ERROR') { 'ERROR' } else { 'UNAVAILABLE' }); Count = 0; Detail = "$($r.Detail)" })
        }
        else {
            $d = $r.Data
            $h.WebFiles = @(@($d.Files) | Where-Object { $_ })
            if ($d.Limited) { $g.WebLimited = "web file list limited to $maxWebFiles (-MaxWebFiles)" }
            if ([int]$d.Failures) { $g.WebFail = "web files: $($d.Failures) path(s), folder(s) or file(s) unreadable" }
            $cs = if ($d.Limited) { 'LIMITED' } elseif ([int]$d.Failures) { 'INCOMPLETE' } elseif (-not [int]$d.Sites) { 'UNAVAILABLE' } else { 'OK' }
            if ($cs -ne 'OK') { $incomplete.Add($area) }
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.webfiles'; State = $cs; Count = [int]$d.Count
                    Detail = "failures=$($d.Failures); limit $maxWebFiles files; node_modules/.git/reparse points skipped; changes are deployment candidates, not proof of a web shell"
                })
            $leads += @($h.WebFiles).Count
            if (@($h.WebFiles).Count) { $late.Add("Threat hunt: $(@($h.WebFiles).Count) web file(s) created/changed in the last $days days. Confirm they are legitimate deployments (webshell check).") }
        }
    }

    # ---- 6. ASP.NET event 1309 (context only, not a lead) ----
    $r = $results['hunt.aspnet']
    if ($r) {
        $area = $IceHuntAreas['hunt.aspnet']
        $state = "$($r.State)"
        if ($state -notin 'OK', 'LIMITED') {
            $incomplete.Add($area)
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.aspnet'; State = $(if ($state -eq 'ERROR') { 'ERROR' } else { 'UNAVAILABLE' }); Count = 0; Detail = "$($r.Detail)" })
        }
        else {
            $d = $r.Data
            $h.Event1309 = [int]$d.Count
            if ($d.Limited) { $incomplete.Add($area) }
            $coverage.Add([pscustomobject][ordered]@{ Area = $area; Probe = 'hunt.aspnet'; State = $state; Count = [int]$d.Count; Detail = 'Context only; includes benign application exceptions' })
            if ([int]$d.Count -gt 0) { $late.Add("Threat hunt: $($d.Count) ASP.NET event(s) 1309 since $sinceText. Context only (normal application errors cause them too); check the Application log, source ASP.NET, for view state or deserialization errors.") }
        }
    }

    # -DeepHunt: every LIMITED or INCOMPLETE area is a manual check (as NemesIIS), and a gap when coverage is incomplete.
    if ($deep) {
        foreach ($c in @($coverage | Where-Object { $_.State -in 'LIMITED', 'INCOMPLETE' })) { $early.Add("Deep hunt - $($c.Area): $($c.State). $($c.Detail)") }
        $procArea = $IceHuntAreas['hunt.process']
        if (@($incomplete | Where-Object { $_ -ne $procArea -and $notBuilt -notcontains $_ }).Count) { $g.Deep = 'deep hunt coverage incomplete (see Coverage.csv)' }
    }

    # ---- -DeepHunt findings (Findings.csv), NemesIIS order: log hits, web files, w3wp.exe children, Defender, then the
    # time correlation of a HIGH finding with a log hit within 5 minutes (an association, not proof). Bounded.
    $findings = New-Object System.Collections.Generic.List[object]
    $capped = $false
    if ($deep) {
        $todo = New-Object System.Collections.Generic.List[object]
        foreach ($x in @($h.LogHits)) {
            foreach ($s in @(@($x.Samples) | Where-Object { $_ })) {
                $type = if ("$($x.Finding)" -eq 'HTTP_SHORTNAME') { 'HTTP_SHORTNAME' } else { 'HTTP_PATTERN' }
                $todo.Add((New-IceHuntFinding $type 'LEAD' $s.Time "$($x.File)" "line=$($s.Line); rule=$($x.Rule); raw request not exported" "$($x.Label)" "$($s.Sha256)"))
            }
        }
        foreach ($x in @($h.WebFiles)) {
            $todo.Add((New-IceHuntFinding 'RECENT_WEB_FILE' 'LEAD' $x.Modified "$($x.File)" "site=$($x.Site); created=$($x.Created); size=$($x.Size); may be a normal deployment" 'recent application file' "$($x.SHA256)"))
        }
        foreach ($x in @($h.W3wpChildren)) {
            $todo.Add((New-IceHuntFinding 'IIS_CHILD_PROCESS' 'HIGH' $x.Time "$($x.Source)" "parent=w3wp.exe; child=$(Get-IceLeafName "$($x.Process)")" 'web worker started a command interpreter or LOLBin'))
        }
        foreach ($x in @($defAll)) {
            if (@($h.Defender) -contains $x) { $todo.Add((New-IceHuntFinding 'DEFENDER_DETECTION' 'HIGH' $x.Time 'Microsoft Defender Antivirus' "Threat=$($x.Threat); ActionSuccess=$($x.Action)" 'IIS/webshell-related detection; correlate in the Defender portal')) }
            else { $todo.Add((New-IceHuntFinding 'DEFENDER_OTHER' 'LEAD' $x.Time 'Microsoft Defender Antivirus' "Threat=$($x.Threat); ActionSuccess=$($x.Action)" 'other local detection in the window; check whether it touched the web server')) }
        }
        foreach ($f in $todo) {
            if ($findings.Count -ge $IceHuntFindingCap) { $capped = $true; break }
            $findings.Add($f)
        }
        $highs = @($findings | Where-Object { $_.Level -eq 'HIGH' -and (ConvertTo-IceDateTime $_.Time) })
        $lhits = @($findings | Where-Object { $_.Type -in 'HTTP_PATTERN', 'HTTP_SHORTNAME' -and (ConvertTo-IceDateTime $_.Time) })
        $corr = 0
        foreach ($x in $highs) {
            if ($corr -ge $IceHuntCorrelationCap) { break }
            $xt = ConvertTo-IceDateTime $x.Time
            foreach ($l in $lhits) {
                if ([math]::Abs(($xt - (ConvertTo-IceDateTime $l.Time)).TotalMinutes) -le 5) {
                    if ($findings.Count -ge $IceHuntFindingCap) { $capped = $true; break }
                    $findings.Add((New-IceHuntFinding 'TIME_CORRELATION' 'HIGH' $x.Time $x.Source "within 5 min of an HTTP log pattern hit (hash $($l.SHA256)); temporal association only" 'two independent telemetry sources'))
                    $corr++; break
                }
            }
        }
        if ($capped) { $early.Add("Deep hunt: finding limit ($IceHuntFindingCap) reached; the list is truncated.") }
    }
    $h.Findings = $findings.ToArray()
    $h.FindingsCapped = $capped
    # Defender and w3wp.exe child findings are already counted above: only the other HIGH findings are strong signals of their own.
    $deepHigh = @($findings | Where-Object { $_.Level -eq 'HIGH' -and $_.Type -notin 'DEFENDER_DETECTION', 'IIS_CHILD_PROCESS' } | Sort-Object { ConvertTo-IceDateTime $_.Time })

    # ---- Evidence: one row per strong signal, Defender, w3wp.exe children, IIS modules (NemesIIS order) ----
    $raw = New-Object System.Collections.Generic.List[object]
    foreach ($x in @($h.Defender)) {
        $where = if ("$($x.DetectionID)") { "Defender on the server: Get-MpThreatDetection | Where-Object DetectionID -eq '$($x.DetectionID)' (ThreatID $($x.ThreatID)); also the Microsoft Defender portal" }
        else { "Defender on the server: Get-MpThreatDetection, detection at $(Format-IceHuntTime $x.Time)$(if ("$($x.ThreatID)") { ", ThreatID $($x.ThreatID)" })" }
        $raw.Add([pscustomobject][ordered]@{ Signal = 'DEFENDER'; Time = (Format-IceHuntTime $x.Time); WhereToLook = $where; What = "Defender detection: $($x.Threat)"
                Detail = (Limit-IceText ("Resources=$($x.Resources); Process=$($x.ProcessName); User=$($x.User); ActionSuccess=$($x.Action)"))
            })
    }
    foreach ($x in @($h.W3wpChildren)) {
        $leaf = if ("$($x.Process)") { Get-IceLeafName "$($x.Process)" } else { 'unknown process' }
        $where = if ("$($x.RecordId)") {
            '{0} log, event {1}, RecordId {2}; process id {3}, parent w3wp.exe process id {4}{5}' -f $x.LogName, $x.EventId, $x.RecordId, $x.ProcessId, $x.ParentProcessId, $(if ("$($x.AppPool)") { ", app pool '$($x.AppPool)'" } else { '' })
        }
        else { "$($x.Source) event at $(Format-IceHuntTime $x.Time) (record id not captured)" }
        $cmd = if ("$($x.CommandLine)") { "$($x.CommandLine)" } else { "$($x.Process)" }
        $raw.Add([pscustomobject][ordered]@{ Signal = 'W3WP_CHILD'; Time = (Format-IceHuntTime $x.Time); WhereToLook = $where; What = "w3wp.exe started $leaf"
                Detail = (Limit-IceText ("User=$($x.User); CommandLine=$cmd"))
            })
    }
    foreach ($x in @($h.Modules)) {
        $file = if ($x.FileFound) { "SHA256=$($x.SHA256); Signature=$($x.Signature); Signer=$($x.Signer); Created=$(Format-IceHuntTime $x.Created); Modified=$(Format-IceHuntTime $x.Modified)" } else { 'file not found on disk' }
        $raw.Add([pscustomobject][ordered]@{ Signal = 'IIS_MODULE'; Time = (Format-IceHuntTime $x.Modified)
                WhereToLook = "applicationHost.config (%windir%\System32\inetsrv\config) > system.webServer/globalModules, name '$($x.Name)'; file $($x.Image)$(if ("$($x.Modified)") { ' (Time = file last modified)' })"
                What = "IIS native module '$($x.Name)' loaded from outside the IIS folder"; Detail = (Limit-IceText $file)
            })
    }
    foreach ($x in $deepHigh) {
        $raw.Add([pscustomobject][ordered]@{ Signal = 'DEEP_HIGH'; Time = (Format-IceHuntTime $x.Time)
                WhereToLook = "Findings.csv: Type $($x.Type), Time $($x.Time), Source $($x.Source)"; What = "-DeepHunt $($x.Type): $($x.Rule)"; Detail = (Limit-IceText "$($x.Detail)")
            })
    }
    $i = 0
    $h.Evidence = @(foreach ($e in $raw) {
            $i++
            if ($i -gt $IceHuntEvidenceCap) { break }
            [pscustomobject][ordered]@{ EvidenceId = ('E{0:000}' -f $i); Signal = $e.Signal; Time = $e.Time; WhereToLook = $e.WhereToLook; What = $e.What; Detail = $e.Detail }
        })
    if ($raw.Count -gt $IceHuntEvidenceCap) {
        $h.Evidence = @($h.Evidence) + [pscustomobject][ordered]@{ EvidenceId = 'MORE'; Signal = 'LIMIT'; Time = ''; WhereToLook = 'Verdicts.json (Hunt) and the server details in Report.html'
            What = "$($raw.Count - $IceHuntEvidenceCap) more strong signal(s) not listed (limit $IceHuntEvidenceCap per server)"; Detail = ''
        }
    }

    # ---- Short reason (HuntEvidence): counts and names, never command lines ----
    $parts = New-Object System.Collections.Generic.List[string]
    $def = @($h.Defender)
    if ($def.Count) { $parts.Add(('Defender {0} ({1}; first {2})' -f $def.Count, (Join-IceNameList @($def | ForEach-Object { "$($_.Threat)" }) 2), (Format-IceTime $def[0].Time))) }
    $kid = @($h.W3wpChildren)
    if ($kid.Count) { $parts.Add(('w3wp child {0} ({1}; first {2})' -f $kid.Count, (Join-IceNameList @($kid | ForEach-Object { Get-IceLeafName "$($_.Process)" }) 3), (Format-IceTime $kid[0].Time))) }
    $mod = @($h.Modules)
    if ($mod.Count) { $parts.Add(('IIS module {0} ({1})' -f $mod.Count, (Join-IceNameList @($mod | ForEach-Object { "$($_.Name)" }) 2))) }
    if ($deepHigh.Count) { $parts.Add(('deep-hunt HIGH {0} ({1})' -f $deepHigh.Count, (Join-IceNameList @($deepHigh | ForEach-Object { "$($_.Type)" }) 2))) }
    if ($parts.Count) {
        $ids = @($h.Evidence | Where-Object { $_.EvidenceId -like 'E*' } | ForEach-Object { $_.EvidenceId })
        $suffix = if ($ids.Count -eq 1) { " -> Evidence.csv $($ids[0])" } elseif ($ids.Count) { " -> Evidence.csv $($ids[0])-$($ids[-1])" } else { '' }
        if (@($h.Evidence | Where-Object { $_.Signal -eq 'LIMIT' }).Count) { $suffix += ' (+more, list capped)' }
        $body = $parts -join '; '
        if ($body.Length + $suffix.Length -gt 200) { $body = $body.Substring(0, [Math]::Max(0, 200 - $suffix.Length - 3)) + '...' }
        $h.EvidenceSummary = $body + $suffix
    }

    # ---- Manual checks (NemesIIS order) ----
    $manual = New-Object System.Collections.Generic.List[string]
    foreach ($m in $early) { $manual.Add($m) }
    if ($def.Count) { $manual.Add("THREAT HUNT: $($def.Count) Defender detection(s) related to IIS/webshells since $sinceText. Investigate before patching further; keep evidence.") }
    if ($kid.Count) { $manual.Add("THREAT HUNT: w3wp.exe started $($kid.Count) shell/recon process(es). Typical webshell activity; investigate.") }
    if ($mod.Count) { $manual.Add("THREAT HUNT: IIS native module(s) loaded from outside the IIS folder: $(@($mod | ForEach-Object { "$($_.Name)" }) -join ', '). Verify each is legitimate.") }
    if ($deepHigh.Count) { $manual.Add("THREAT HUNT: $($deepHigh.Count) high-confidence deep-hunt finding(s) (see Findings.csv). Investigate; keep evidence.") }
    $compile = @($h.W3wpCompile)
    if ($compile.Count) { $manual.Add("Threat hunt: w3wp.exe ran the .NET C#/VB compiler $($compile.Count) time(s) for ASP.NET dynamic compilation (Temporary ASP.NET Files). Lead only: normal after a deployment or an app pool restart.") }
    if ($mdeQuery) { $manual.Add($mdeQuery) }
    $known = @($h.ModulesKnown)
    if ($known.Count) { $manual.Add("Threat hunt: known Microsoft IIS module(s) outside inetsrv (valid Microsoft signature, under Program Files\IIS): $(@($known | ForEach-Object { "$($_.Name)" } | Select-Object -Unique) -join ', '). Lead only: check that the installed version is expected and patched.") }
    foreach ($m in $late) { $manual.Add($m) }
    # Defender detections that are not IIS/webshell-related: leads with -DeepHunt, a note otherwise; unnamed: always a lead.
    $unnamed = @($h.DefenderOther | Where-Object { -not "$($_.Threat)" })
    $other = @($h.DefenderOther | Where-Object { "$($_.Threat)" })
    if ($unnamed.Count) {
        $leads += $unnamed.Count
        $manual.Add("Threat hunt: $($unnamed.Count) Defender detection(s) since $sinceText without a threat name (not classified). Check them on the server (Get-MpThreatDetection) or in the Defender portal.")
    }
    if ($other.Count) {
        if ($deep) {
            $leads += $other.Count
            $manual.Add("Threat hunt: $($other.Count) other Defender detection(s) since $sinceText ($(Join-IceNameList @($other | ForEach-Object { "$($_.Threat)" }) 3)). Lead only: check whether they touched the web server.")
        }
        else { $notes.Add("Threat hunt: $($other.Count) other Defender detection(s) since $sinceText, not IIS/webshell-related ($(Join-IceNameList @($other | ForEach-Object { "$($_.Threat)" }) 3)); leads with -DeepHunt.") }
    }

    # ---- Gaps (NemesIIS order, then what IceTriage adds) ----
    $gaps = New-Object System.Collections.Generic.List[string]
    foreach ($k in 'Process', 'NoCmd', 'Defender', 'Modules', 'LogUnreadable', 'Deep', 'DefenderLimit', 'Children', 'LogLimited', 'WebLimited', 'WebFail') { if ($g[$k]) { $gaps.Add($g[$k]) } }
    if ($notBuilt.Count) { $gaps.Add("not in this build: $($notBuilt -join ', ')") }

    $h.Strong = $def.Count + $kid.Count + $mod.Count + $deepHigh.Count
    $h.StrongTypes = @(@($def.Count, $kid.Count, $mod.Count, $deepHigh.Count) | Where-Object { $_ -gt 0 }).Count
    $h.Leads = $leads
    $h.Gaps = $gaps.ToArray()
    $h.Incomplete = $incomplete.ToArray()
    $h.ManualChecks = @(Add-IceHuntEvidenceReference -Checks $manual.ToArray() -Evidence $h.Evidence)
    $h.Notes = $notes.ToArray()
    # Coverage in area order (an area of a probe that is not in the build was added first).
    # (Sort-Object -Stable is PowerShell 7 only.)
    $h.Coverage = @(foreach ($id in @($IceHuntAreas.Keys)) { $coverage | Where-Object { "$($_.Probe)" -eq $id } })
    $h.Status = Get-IceHuntStatus -Strong $h.Strong -Leads $leads -Deep $deep -CoverageBad $incomplete.Count
    $h.Queries = @(Get-IceHuntQueryRef -Hunt $h -Library $Queries)
    $h
}

# ---- Hunt campaigns (Design 6.4, 12): campaigns of type hunt, with a hunt window and rules of their own ----------------

function Test-IceHuntCampaign {
    # True for a campaign of type hunt (manifest Type = 'hunt'); a campaign without Type is a vulnerability campaign.
    param($Campaign)
    $m = $Campaign.Manifest
    [bool]($m -is [System.Collections.IDictionary] -and $m.Contains('Type') -and "$($m['Type'])" -eq 'hunt')
}

function Format-IceUtcTime {
    # A point in time as UTC text, yyyy-MM-ddTHH:mm:ssZ.
    param([DateTimeOffset]$Time)
    $Time.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-IceHuntWindow {
    # The hunt window of one hunt campaign, computed once per run on the scanning machine. The campaign gives its start
    # (Hunt.StartUtc); an explicit -HuntDays wins (the part of the campaign period it cuts off is a gap); the window never
    # reaches back more than MaxDays (the part before that is a gap: ask the SOC). The window of the vulnerability
    # campaigns (-HuntDays, default 14) is not touched.
    param([Parameter(Mandatory = $true)]$Campaign, [Parameter(Mandatory = $true)][DateTimeOffset]$Now, [int]$HuntDays = 14, [bool]$HuntDaysGiven = $false, [int]$MaxDays = 90)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $start = [datetime]::MinValue
    $gaps = New-Object System.Collections.Generic.List[string]
    $text = "$($Campaign.Manifest.Hunt.StartUtc)"
    $parsed = [datetime]::TryParseExact($text, 'yyyy-MM-ddTHH:mm:ssZ', $inv, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$start)
    $campaignStart = if ($parsed) { New-Object DateTimeOffset -ArgumentList ([datetime]::SpecifyKind($start, [DateTimeKind]::Utc)) } else { $null }
    $earliest = $Now.AddDays(-$MaxDays)
    if ($HuntDaysGiven -or -not $campaignStart) { $requested = $Now.AddDays(-$HuntDays) } else { $requested = $campaignStart }
    if (-not $campaignStart) { $gaps.Add("campaign start '$text' is not a UTC time; the hunt used -HuntDays $HuntDays") }
    elseif ($campaignStart -gt $Now) { $gaps.Add("campaign start $(Format-IceUtcTime $campaignStart) is in the future") }
    elseif ($HuntDaysGiven -and $requested -gt $campaignStart) { $gaps.Add("-HuntDays $HuntDays cut the campaign period $(Format-IceUtcTime $campaignStart) to $(Format-IceUtcTime $requested)") }
    $effective = $requested
    if ($requested -lt $earliest) {
        $effective = $earliest
        $gaps.Add("campaign period before $(Format-IceUtcTime $earliest) is outside the $MaxDays-day limit; ask the SOC for the older period")
    }
    [pscustomobject][ordered]@{
        CampaignStartUtc  = $(if ($campaignStart) { Format-IceUtcTime $campaignStart } else { '' })
        RequestedStartUtc = Format-IceUtcTime $requested
        EffectiveStartUtc = Format-IceUtcTime $effective
        EffectiveEndUtc   = Format-IceUtcTime $Now
        Gaps              = $gaps.ToArray()
    }
}

function Get-IceHuntRuleResult {
    # Evaluates the condition of one hunt rule (hunt-rules.psd1) against the facts of one server. Data over a fixed list
    # of typed predicates, never code (Design 6.4). Returns Known (the predicate exists in this core), Matches (artifacts
    # that meet the condition), Read (candidates checked) and Gaps (what could not be checked). Never throws.
    param([Parameter(Mandatory = $true)]$Rule, [Parameter(Mandatory = $true)]$Campaign, [Parameter(Mandatory = $true)]$Server)
    $cond = $Rule.Condition
    $matches_ = New-Object System.Collections.Generic.List[object]
    $gaps = New-Object System.Collections.Generic.List[string]
    $read = 0
    switch -CaseSensitive ("$($cond.Predicate)") {
        'ExactFileHash' {
            # A candidate file counts only when it was read completely (ReadState OK) and stably (size and change time
            # equal before and after the read): otherwise its hash is unknown, a gap, never a negative.
            $want = @{}
            foreach ($iid in @($cond.IndicatorIds)) {
                $ind = $Campaign.Indicators["$iid"]
                if ($ind -and "$($ind.Value)" -and "$($ind.Type)" -eq 'SHA256') { $want["$($ind.Value)".ToLowerInvariant()] = "$iid" }
            }
            $seen = @{}
            foreach ($src in @($cond.Facts)) {
                $pr = Get-IceProbeResult -Server $Server -Id "$($src.Probe)"
                if (-not $pr) { $gaps.Add("$($src.Probe) did not run (not in this build or no result)"); continue }
                $items = @(@($pr.Data.$($src.Array)) | Where-Object { $_ })
                $unread = 0
                for ($i = 0; $i -lt $items.Count; $i++) {
                    $f = $items[$i]
                    $hash = "$($f.Sha256)".ToLowerInvariant()
                    $ok = "$($f.ReadState)" -eq "$($cond.RequireReadState)" -and ($f.StableRead -eq $true -or -not $cond.RequireStableRead) -and $hash -match '^[0-9a-f]{64}$'
                    if (-not $ok) { $unread++; continue }
                    $read++
                    if (-not $want.ContainsKey($hash)) { continue }
                    $key = "$($f.Path)|$hash"
                    if ($seen.ContainsKey($key)) { continue }
                    $seen[$key] = $true
                    $matches_.Add([pscustomobject][ordered]@{
                            IndicatorId = $want[$hash]; Path = "$($f.Path)"; Sha256 = $hash; Size = $f.Size; ReadAtUtc = "$($f.ReadAtUtc)"
                            FactRef = ('{0}.{1}[{2}]' -f $src.Probe, $src.Array, $i)
                        })
                }
                if ($unread) { $gaps.Add("$($src.Probe): $unread candidate file(s) not read completely and stably, so their hash is not checked") }
            }
            return [pscustomobject]@{ Known = $true; Matches = $matches_.ToArray(); Read = $read; Gaps = $gaps.ToArray() }
        }
    }
    [pscustomobject]@{ Known = $false; Matches = @(); Read = 0; Gaps = @("predicate '$($cond.Predicate)' is not known to this core") }
}

function Get-IceHuntCampaignVerdict {    # The hunt result of one hunt campaign for one server (scanning machine). Options: Hunt (bool) and HuntCampaigns
    # (per campaign Id and Window, from Main). Status: INVESTIGATE (a strong match of a validated rule), INCOMPLETE / NO
    # INDICATORS OBSERVED (a blind spot: a probe that could not read, a cut window, or no validated rule to evaluate) or
    # NO INDICATORS OBSERVED (BOUNDED); NOT RUN without a hunt or for a server that could not be collected. A hunt
    # campaign never gives a negative it cannot back: without a validated rule nothing can be found. Only a validated rule
    # is evaluated; a strong one that matches gives INVESTIGATE (with evidence), a support one a lead. With
    # HuntRuleValidation draft rules are evaluated too, and every match goes to ValidationMatches only (Hunt-Validation.csv):
    # never to the status, the evidence or the action.
    param([Parameter(Mandatory = $true)]$Campaign, [Parameter(Mandatory = $true)]$Server, $Options = @{})
    $id = "$($Campaign.Id)"
    $window = @(@($Options.HuntCampaigns) | Where-Object { $_ -and "$($_.Id)" -eq $id } | ForEach-Object { $_.Window }) | Select-Object -First 1
    $r = [pscustomobject][ordered]@{
        Id = $id; Run = $false; Status = 'NOT RUN'; Strong = 0; Rules = @(); Window = $window
        Evidence = @(); EvidenceSummary = ''; Gaps = @(); Coverage = @(); ManualChecks = @(); Notes = @(); ValidationMatches = @()
        Queries = @()
    }
    if (-not [bool]$Options.Hunt) { return $r }
    if ($Server.Error) {
        # Not collected: the campaign's coverage queries show whether Defender for Endpoint still sees the server.
        $r.Queries = @(Get-IceHuntCampaignQueryRef -Verdict $r -Library $Campaign.Queries -Unreachable)
        return $r
    }
    $r.Run = $true
    $gaps = New-Object System.Collections.Generic.List[string]
    $coverage = New-Object System.Collections.Generic.List[object]
    foreach ($g in @($window.Gaps | Where-Object { $_ })) { $gaps.Add("$g") }
    foreach ($p in @($Campaign.Manifest.Probes | Where-Object { $_ })) {
        $probeId = "$($p.Id)"
        $pr = Get-IceProbeResult -Server $Server -Id $probeId
        $state = if ($pr) { "$($pr.State)" } else { 'NOT RUN' }
        $detail = if ($pr) { "$($pr.Detail)" } else { 'no result from the probe' }
        if ($state -notin 'OK', 'NOT APPLICABLE') { $gaps.Add(("{0} {1}{2}" -f $probeId, $state, $(if ($detail) { ": $detail" } else { '' })).Trim()) }
        $coverage.Add([pscustomobject][ordered]@{ Area = "${id}: $probeId"; Probe = $probeId; State = $state; Count = 0; Detail = $detail })
    }
    $validation = [bool]$Options.HuntRuleValidation
    $catalog = "$($Campaign.Catalog.IndicatorsVersion)"
    $evidence = New-Object System.Collections.Generic.List[object]
    $validationRows = New-Object System.Collections.Generic.List[object]
    $manual = New-Object System.Collections.Generic.List[string]
    $rules = New-Object System.Collections.Generic.List[object]
    $leads = 0; $evaluated = 0
    foreach ($rule in @($Campaign.HuntRules | Where-Object { $_ })) {
        $rid = "$($rule.RuleId)"; $status = "$($rule.Status)"; $strength = "$($rule.Strength)"
        $probes = (@($rule.Condition.Facts | ForEach-Object { "$($_.Probe)" }) | Select-Object -Unique) -join ', '
        $iids = @($rule.Condition.IndicatorIds) -join ', '
        $rr = [ordered]@{ RuleId = $rid; RuleVersion = "$($rule.RuleVersion)"; Status = $status; Strength = $strength; Evaluated = $false; Matches = 0; Detail = '' }
        if (-not ($status -eq 'validated' -or ($validation -and $status -eq 'draft'))) {
            $rr.Detail = if ($status -eq 'draft') { 'draft: evaluated only with -HuntRuleValidation' } else { "${status}: not evaluated" }
            $coverage.Add([pscustomobject][ordered]@{ Area = "${id}: $rid"; Probe = $probes; State = 'NOT RUN'; Count = 0; Detail = $rr.Detail })
            $rules.Add([pscustomobject]$rr); continue
        }
        $res = Get-IceHuntRuleResult -Rule $rule -Campaign $Campaign -Server $Server
        $rr.Evaluated = [bool]$res.Known
        $rr.Matches = @($res.Matches).Count
        $rr.Detail = "$status $strength; $($res.Read) candidate(s) checked$(if (@($res.Gaps).Count) { '; ' + (@($res.Gaps) -join '; ') })"
        if ($validation) {
            foreach ($mt in @($res.Matches)) {
                $validationRows.Add([pscustomobject][ordered]@{
                        CampaignId = $id; RuleId = $rid; RuleVersion = "$($rule.RuleVersion)"; RuleStatus = $status; Strength = $strength
                        IndicatorIds = $mt.IndicatorId; CatalogVersion = $catalog; Signal = "$($rule.EvidenceType)"; Time = $mt.ReadAtUtc
                        WhereToLook = $mt.Path; Detail = "SHA256 $($mt.Sha256); size $($mt.Size); fact $($mt.FactRef)"
                    })
            }
        }
        if ($status -eq 'validated') {
            # Only a validated rule counts: its gaps are gaps of the campaign, its matches evidence (strong) or leads.
            if ($res.Known) { $evaluated++ }
            foreach ($g in @($res.Gaps)) { $gaps.Add("${rid}: $g") }
            foreach ($mt in @($res.Matches)) {
                if ($strength -eq 'strong') {
                    $evidence.Add([pscustomobject][ordered]@{
                            EvidenceId = ''; Signal = "$($rule.EvidenceType)"; Time = $mt.ReadAtUtc; WhereToLook = $mt.Path; What = "$($rule.EvidenceText)"
                            Detail = "SHA256 $($mt.Sha256); size $($mt.Size); read completely and stably; indicator $($mt.IndicatorId); fact $($mt.FactRef)"
                            CampaignId = $id; RuleId = $rid; RuleVersion = "$($rule.RuleVersion)"; IndicatorIds = $mt.IndicatorId; CatalogVersion = $catalog
                        })
                }
                else {
                    $leads++
                    $manual.Add("Lead from $rid (support, not proof on its own): $($mt.Path) (indicator $($mt.IndicatorId)). Review it with the other hunt results.")
                }
            }
        }
        $state = if (-not $res.Known) { 'ERROR' } elseif (@($res.Gaps).Count) { 'LIMITED' } else { 'OK' }
        $coverage.Add([pscustomobject][ordered]@{ Area = "${id}: $rid"; Probe = $probes; State = $state; Count = $rr.Matches; Detail = "$($rr.Detail); indicators $iids" })
        $rules.Add([pscustomobject]$rr)
    }
    if (-not $evaluated) {
        # Without a validated rule nothing can be found, so the result is never a negative.
        $gaps.Add('no validated rules evaluated')
        $coverage.Add([pscustomobject][ordered]@{ Area = "${id}: rules"; Probe = ''; State = 'NOT RUN'; Count = 0
                Detail = 'No validated hunt rule was evaluated: nothing can be found, so the result is never a negative.'
            })
    }
    # Evidence ids per campaign; at most 200 rows per campaign and server (one row per rule and artifact).
    $max = 200
    $ev = @($evidence.ToArray())
    for ($i = 0; $i -lt [Math]::Min($ev.Count, $max); $i++) { $ev[$i].EvidenceId = '{0}-E{1:000}' -f $id, ($i + 1) }
    if ($ev.Count -gt $max) {
        $ev = @($ev[0..($max - 1)]) + [pscustomobject][ordered]@{ EvidenceId = "$id-MORE"; Signal = 'LIMIT'; Time = ''; WhereToLook = 'Verdicts.json (HuntCampaigns)'; What = "$($ev.Count - $max) more match(es)"; Detail = ''; CampaignId = $id; RuleId = ''; RuleVersion = ''; IndicatorIds = ''; CatalogVersion = $catalog }
    }
    $r.Strong = $evidence.Count
    $r.Rules = $rules.ToArray()
    $r.Evidence = $ev
    $r.ManualChecks = $manual.ToArray()
    $r.ValidationMatches = $validationRows.ToArray()
    if ($evidence.Count) {
        $r.EvidenceSummary = '{0} strong: {1}' -f $evidence.Count, ((@($evidence | Select-Object -First 3 | ForEach-Object { "$($_.RuleId) $($_.WhereToLook)" }) -join ', ') + $(if ($evidence.Count -gt 3) { ', ...' } else { '' }))
    }
    if ($window) {
        $coverage.Add([pscustomobject][ordered]@{ Area = "${id}: window"; Probe = ''; State = $(if (@($window.Gaps).Count) { 'LIMITED' } else { 'OK' }); Count = 0
                Detail = "campaign start $($window.CampaignStartUtc); requested $($window.RequestedStartUtc); effective $($window.EffectiveStartUtc) to $($window.EffectiveEndUtc) (UTC)$(if (@($window.Gaps).Count) { '; ' + (@($window.Gaps) -join '; ') })"
            })
    }
    $r.Gaps = $gaps.ToArray()
    $r.Coverage = $coverage.ToArray()
    # A match proves the artifact is there, whatever the gaps; a lead outranks a gap; a negative needs full coverage.
    $r.Status = if ($r.Strong) { 'INVESTIGATE' } elseif ($leads) { 'TRIAGE LEADS' } elseif ($gaps.Count) { 'INCOMPLETE / NO INDICATORS OBSERVED' } else { 'NO INDICATORS OBSERVED (BOUNDED)' }
    $r.Queries = @(Get-IceHuntCampaignQueryRef -Verdict $r -Library $Campaign.Queries)
    $r
}

function Get-IceCombinedHuntStatus {
    # The hunt status of a server from the statuses of its scopes (the hunt of the vulnerability campaigns and each hunt
    # campaign): the most urgent one, so a blind spot in one scope is never hidden by a bounded negative in another.
    param([string[]]$Status)
    $list = @($Status | Where-Object { $_ })
    if (-not $list.Count) { return 'NOT RUN' }
    $best = $list[0]
    foreach ($s in $list) { if ((Get-IceHuntStatusRank $s) -lt (Get-IceHuntStatusRank $best)) { $best = $s } }
    $best
}
#endregion

#region core/Lifecycle.ps1 ---------------------------------------------------------------------------------------
# Lifecycle (scanning machine): how long Microsoft supports the Windows version of a server, from the embedded catalog
# (catalogs/lifecycle, $IceLifecycle) and the facts of inventory.os. Information only: it never changes an action, the order
# of the servers or the -RMM exit code.

$IceLifecycleSoonDays = 180    # ENDING SOON from this many days before the end of extended support

function Get-IceLifecycle {
    # The support state of one server on the day it was read (Pacific time, as Microsoft's dates): Product, State, MainstreamEnd,
    # SupportEnd (extended support), EsuEnd, Text and Source. The state follows extended support: security updates go on until then. $null in a build without the catalog and for a server that could not be read.
    #   SUPPORTED       extended support has more than $IceLifecycleSoonDays days left
    #   ENDING SOON     extended support ends within that time
    #   ESU ONLY        extended support has ended; updates only with paid ESU, which is not checked
    #   OUT OF SUPPORT  no updates from Microsoft any more
    #   UNKNOWN         the version could not be read or is not in the catalog
    param([Parameter(Mandatory = $true)]$Server, $Catalog = $IceLifecycle)
    if (-not $Catalog -or $Server.Error) { return $null }
    $res = [pscustomobject][ordered]@{ Product = ''; State = 'UNKNOWN'; MainstreamEnd = ''; SupportEnd = ''; EsuEnd = ''; Text = ''; Source = '' }
    $os = Get-IceProbeData -Server $Server -Id 'inventory.os'
    if (-not $os -or -not $os.Build -or -not "$($os.Caption)") { $res.Text = 'The Windows version could not be read.'; return $res }
    # Name and build must both fit: Windows clients, Azure Stack HCI and other releases share build numbers with Windows Server.
    $caption = "$($os.Caption)" -replace '\(R\)|[^\x20-\x7E]', '' -replace '\s+', ' '
    $row = @($Catalog.Rows | Where-Object { "$($_.Build)" -eq "$($os.Build)" -and $caption -match ('\b' + [regex]::Escape("$($_.Product)") + '\b') }) | Select-Object -First 1
    if (-not $row) { $res.Text = 'This Windows version is not in the lifecycle catalog.'; return $res }

    $inv = [Globalization.CultureInfo]::InvariantCulture
    # Microsoft's dates are Pacific dates, so the day of the reading is too: the result does not depend on the time zone of
    # the server or of the scanning machine.
    $read = ConvertTo-IceDateTime $Server.Meta.CollectedAt
    if ($null -eq $read) { $read = Get-Date }
    $day = [TimeZoneInfo]::ConvertTime([datetime]$read, [TimeZoneInfo]::FindSystemTimeZoneById('Pacific Standard Time')).Date
    $end = [datetime]::ParseExact("$($row.ExtendedEnd)", 'yyyy-MM-dd', $inv)
    $res.Product = "$($row.Product)"; $res.MainstreamEnd = "$($row.MainstreamEnd)"; $res.SupportEnd = "$($row.ExtendedEnd)"; $res.EsuEnd = "$($row.EsuEnd)"; $res.Source = "$($row.Source)"
    $left = [int]($end - $day).TotalDays
    if ($left -ge 0) {
        $res.State = if ($left -le $IceLifecycleSoonDays) { 'ENDING SOON' } else { 'SUPPORTED' }
        $res.Text = "Extended support ends $($row.ExtendedEnd)$(if ($res.State -eq 'ENDING SOON') { " ($left days left)" })."
        if ($res.State -eq 'ENDING SOON' -and $res.EsuEnd) { $res.Text += " Paid Extended Security Updates (ESU) are offered until $($res.EsuEnd)." }
    }
    elseif ($res.EsuEnd -and $day -le [datetime]::ParseExact($res.EsuEnd, 'yyyy-MM-dd', $inv)) {
        $res.State = 'ESU ONLY'
        $res.Text = "Extended support ended $($row.ExtendedEnd). Updates need paid Extended Security Updates (ESU), offered until $($res.EsuEnd); not checked on the server."
    }
    else {
        $res.State = 'OUT OF SUPPORT'
        $res.Text = "Extended support ended $($row.ExtendedEnd)$(if ($res.EsuEnd) { " and Extended Security Updates (ESU) ended $($res.EsuEnd)" })."
    }
    if ($res.MainstreamEnd) {
        $over = $day -gt [datetime]::ParseExact($res.MainstreamEnd, 'yyyy-MM-dd', $inv)
        $res.Text = "Mainstream support $(if ($over) { 'ended' } else { 'ends' }) $($res.MainstreamEnd). $($res.Text)"
    }
    $res
}

function Get-IceLifecycleLevel {
    # Badge colour of a support state. Never 'bad': the state is information, not an action.
    param([string]$State)
    switch ($State) { 'SUPPORTED' { 'good' } 'ENDING SOON' { 'warn' } 'ESU ONLY' { 'warn' } 'OUT OF SUPPORT' { 'warn' } default { 'mute' } }
}

function Get-IceLifecycleSection {
    # The report box with one row per Windows version, all servers of the run counted (also those the server table hides).
    # '' when no server has a support state, so a build without the catalog looks as before.
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()]$Verdict)
    $all = @($Verdict | Where-Object { $_ })
    $known = @($all | Where-Object { $_.Lifecycle })
    if (-not $known.Count) { return '' }
    $rank = @{ 'OUT OF SUPPORT' = 0; 'ESU ONLY' = 1; 'ENDING SOON' = 2; 'UNKNOWN' = 3; 'SUPPORTED' = 4 }
    # The day a server was read can differ within a long run, so the state is part of the group.
    $groups = @($known | Group-Object { '{0}|{1}|{2}' -f $rank["$($_.Lifecycle.State)"], $_.Lifecycle.SupportEnd, $_.Lifecycle.Product } | Sort-Object Name)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<section class="legend" id="lifecycle"><h2>Windows support</h2><p class="muted">Information only: it does not change the action of a server. All servers of this run are counted, also those the server table hides.</p><div class="scroll"><table><thead><tr><th>Windows version</th><th>Servers</th><th>Support</th><th>Mainstream support ends</th><th>Extended support ends</th><th>ESU ends</th><th>Source</th></tr></thead><tbody>')
    foreach ($g in $groups) {
        $l = $g.Group[0].Lifecycle
        $src = if ("$($l.Source)" -match '^https://') { '<a href="{0}">Microsoft Lifecycle</a>' -f (ConvertTo-IceHtmlText $l.Source) } else { '' }
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td class="nw">{3}</td><td class="nw">{4}</td><td class="nw">{5}</td><td>{6}</td></tr>',
            (ConvertTo-IceHtmlText $(if ($l.Product) { $l.Product } else { 'Not in the catalog or not read' })), $g.Count, (Get-IceBadge $l.State (Get-IceLifecycleLevel $l.State)),
            (ConvertTo-IceHtmlText $l.MainstreamEnd), (ConvertTo-IceHtmlText $l.SupportEnd), (ConvertTo-IceHtmlText $(if ($l.EsuEnd) { $l.EsuEnd } elseif ($l.Product) { 'none listed' } else { '' })), $src)
    }
    [void]$sb.Append('</tbody></table></div><ul><li>The dates are the last day of support in Pacific time, as Microsoft gives them. After mainstream support, security updates go on until extended support ends; the column Support follows extended support.</li><li>ESU (Extended Security Updates) is a paid service. Whether a server has it is not checked.</li>')
    $unread = $all.Count - $known.Count
    if ($unread) { [void]$sb.AppendFormat('<li>{0} server(s) could not be read and are not counted.</li>', $unread) }
    [void]$sb.Append('</ul></section>')
    $sb.ToString()
}
#endregion

#region core/Settings.ps1 ----------------------------------------------------------------------------------------
# Server settings (scanning machine): Windows Firewall and audit policy per server, from the baseline probes config.firewall
# and config.audit. Information only: it never changes an action, the manual checks, the order of the servers or the -RMM
# exit code. What could not be read is UNKNOWN, never ON or OFF.

$IceSettingProbes = [string[]]@('config.firewall', 'config.audit')

function Get-IceSettingState {
    # The value when a probe has no data: NOT SUPPORTED (this Windows version is not covered), otherwise UNKNOWN. '' when the
    # probe has data.
    param($Server, [string]$Id)
    $p = Get-IceProbeResult -Server $Server -Id $Id
    if ($p -and "$($p.State)" -eq 'NOT APPLICABLE') { return 'NOT SUPPORTED' }
    if (-not (Get-IceProbeData -Server $Server -Id $Id)) { return 'UNKNOWN' }
    ''
}

function Get-IceFirewallSetting {
    # State and Text of Windows Firewall: ON, ON - INBOUND ALLOWED, ON - INBOUND UNKNOWN, PARTLY OFF (only in profiles not in use), OFF IN USE (a
    # profile in use), OFF (every profile), SERVICE NOT RUNNING, UNKNOWN or NOT SUPPORTED.
    param([Parameter(Mandatory = $true)]$Server)
    $state = Get-IceSettingState -Server $Server -Id 'config.firewall'
    if ($state) { return [pscustomobject]@{ State = $state; Text = $(if ($state -eq 'UNKNOWN') { 'The firewall could not be read.' } else { 'Not read on this Windows version.' }) } }
    $d = Get-IceProbeData -Server $Server -Id 'config.firewall'
    $rows = @($d.Profiles | Where-Object { $_ })
    $off = @($rows | Where-Object { $_.EnabledState -eq 'OK' -and $_.Enabled -eq $false } | ForEach-Object { "$($_.Name)" })
    $on = @($rows | Where-Object { $_.EnabledState -eq 'OK' -and $_.Enabled -eq $true })
    $unread = @('Domain', 'Private', 'Public' | Where-Object { $_ -notin (@($off) + @($on | ForEach-Object { "$($_.Name)" })) })
    $open = @($on | Where-Object { $_.DefaultInboundAction -eq 'Allow' } | ForEach-Object { "$($_.Name)" })
    $noAction = @($on | Where-Object { $_.InboundActionState -ne 'OK' } | ForEach-Object { "$($_.Name)" })
    $netRead = "$($d.ActiveNetworkProfiles.ReadState)" -eq 'OK'
    $active = @($d.ActiveNetworkProfiles.Categories | Where-Object { "$_" -in 'Domain', 'Private', 'Public' })
    $offInUse = @($off | Where-Object { $_ -in $active })
    $services = @($d.Services | Where-Object { $_ })
    $stopped = @($services | Where-Object { $_.ReadState -eq 'OK' -and $_.Status -ne 'Running' } | ForEach-Object { "$($_.Name)" })
    $noService = @('MpsSvc', 'BFE' | Where-Object { $_ -notin @($services | Where-Object { $_.ReadState -eq 'OK' } | ForEach-Object { "$($_.Name)" }) })

    $state = if ($stopped.Count) { 'SERVICE NOT RUNNING' }
    elseif ($off.Count -eq 3) { 'OFF' }
    elseif ($offInUse.Count) { 'OFF IN USE' }
    elseif ($off.Count) { if ($netRead) { 'PARTLY OFF' } else { 'UNKNOWN' } }
    elseif ($unread.Count -or $noService.Count) { 'UNKNOWN' }
    elseif ($open.Count) { 'ON - INBOUND ALLOWED' }
    elseif ($noAction.Count) { 'ON - INBOUND UNKNOWN' }
    else { 'ON' }
    $t = New-Object System.Collections.Generic.List[string]
    if ($stopped.Count) { $t.Add("Service not running: $($stopped -join ', ').") }
    if ($off.Count) { $t.Add("Off in profile: $($off -join ', ').") }
    if ($unread.Count) { $t.Add("Could not be read in profile: $($unread -join ', ').") }
    if ($open.Count) { $t.Add("Inbound traffic is allowed by default in profile: $($open -join ', ').") }
    if ($noAction.Count) { $t.Add("Default inbound action not known in profile: $($noAction -join ', ').") }
    if ($noService.Count) { $t.Add("Service state could not be read: $($noService -join ', ').") }
    $t.Add($(if (-not $netRead) { 'The profiles in use could not be read.' } elseif ($active.Count) { "In use: $($active -join ', ')." } else { 'No network profile in use was seen.' }))
    [pscustomobject]@{ State = $state; Text = ($t.ToArray() -join ' ') }
}

function Get-IceServerSetting {
    # The settings of one server: Firewall, FirewallText, ProcessCreation, CommandLine, Logon and AuditText. $null for a server
    # that could not be read and when the probes were not run (-SkipServerSettings, or facts from an older build).
    param([Parameter(Mandatory = $true)]$Server)
    if ($Server.Error) { return $null }
    if (-not @($IceSettingProbes | Where-Object { Get-IceProbeResult -Server $Server -Id $_ }).Count) { return $null }
    $fw = Get-IceFirewallSetting -Server $Server
    $res = [pscustomobject][ordered]@{ Firewall = $fw.State; FirewallText = $fw.Text; ProcessCreation = ''; CommandLine = ''; Logon = ''; AuditText = '' }
    $none = Get-IceSettingState -Server $Server -Id 'config.audit'
    if ($none) {
        $res.ProcessCreation = $none; $res.CommandLine = $none; $res.Logon = $none
        $res.AuditText = if ($none -eq 'UNKNOWN') { 'The audit policy could not be read.' } else { 'Not read on this Windows version.' }
        return $res
    }
    $d = Get-IceProbeData -Server $Server -Id 'config.audit'
    $words = @{ SUCCESS = 'SUCCESS'; FAILURE = 'FAILURE ONLY'; SUCCESS_AND_FAILURE = 'SUCCESS AND FAILURE'; NONE = 'OFF' }
    foreach ($n in 'ProcessCreation', 'Logon') {
        $row = @($d.SystemPolicies | Where-Object { $_ -and $_.Name -eq $n -and $_.ReadState -eq 'OK' }) | Select-Object -First 1
        $res.$n = if ($row -and $words.ContainsKey("$($row.State)")) { $words["$($row.State)"] } else { 'UNKNOWN' }
    }
    $cmd = $d.CommandLinePolicy
    $res.CommandLine = if (-not $cmd -or $cmd.ReadState -ne 'OK') { 'UNKNOWN' }
    elseif ($cmd.State -eq 'ENABLED') { 'ON' } elseif ($cmd.State -eq 'DISABLED') { 'OFF' } elseif ($cmd.State -eq 'NOT_CONFIGURED') { 'NOT CONFIGURED' } else { 'UNKNOWN' }
    $res.AuditText = 'Process creation: {0}. Command line: {1}. Logon: {2}.' -f $res.ProcessCreation, $res.CommandLine, $res.Logon
    if ($res.ProcessCreation -in 'OFF', 'FAILURE ONLY') { $res.AuditText += ' New processes are not written to the Security log (event 4688).' }
    $res
}

function Get-IceSettingLevel {
    # Badge colour of a setting. Never 'bad': it is information, not an action.
    param([string]$State)
    if ($State -in 'ON', 'SUCCESS', 'SUCCESS AND FAILURE') { 'good' } elseif ($State -in 'UNKNOWN', 'NOT SUPPORTED', 'ON - INBOUND UNKNOWN') { 'mute' } else { 'warn' }
}

function Get-IceSettingSection {
    # The report box that counts the servers per setting and value, all servers of the run. '' when nothing was read.
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()]$Verdict)
    $all = @($Verdict | Where-Object { $_ })
    $known = @($all | Where-Object { $_.Settings })
    if (-not $known.Count) { return '' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<section class="legend" id="settings"><h2>Firewall and auditing</h2><p class="muted">Information only: it does not change the action of a server. All servers of this run are counted, also those the server table hides. The server details and Summary.csv show each server.</p><div class="scroll"><table><thead><tr><th>Setting</th><th>State and number of servers</th></tr></thead><tbody>')
    foreach ($s in @(@('Windows Firewall', 'Firewall'), @('Audit: process creation', 'ProcessCreation'), @('Audit: command line of new processes', 'CommandLine'), @('Audit: logon', 'Logon'))) {
        $key = $s[1]
        $cells = @($known | Group-Object { "$($_.Settings.$key)" } | Sort-Object @{ Expression = 'Count'; Descending = $true }, Name | ForEach-Object { '<span class="nw">{0} {1}</span>' -f (Get-IceBadge $_.Name (Get-IceSettingLevel $_.Name)), $_.Count })
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td></tr>', (ConvertTo-IceHtmlText $s[0]), ($cells -join ' &nbsp; '))
    }
    [void]$sb.Append('</tbody></table></div><ul><li>OFF IN USE: the firewall is off in a network profile the server uses now. PARTLY OFF: only in profiles it does not use now. INBOUND ALLOWED or UNKNOWN: what the firewall does with inbound traffic that no rule covers. Another firewall is not seen here.</li><li>The audit policy says what Windows is set to log. It does not prove that the events are there. Without process creation, a hunt cannot see new processes in the Security log.</li><li>UNKNOWN: could not be read. NOT SUPPORTED: not read on this Windows version.</li>')
    $unread = $all.Count - $known.Count
    if ($unread) { [void]$sb.AppendFormat('<li>{0} server(s) could not be read and are not counted.</li>', $unread) }
    [void]$sb.Append('</ul></section>')
    $sb.ToString()
}
#endregion

#region core/Evaluate.ps1 ----------------------------------------------------------------------------------------
# Evaluation (scanning machine): facts -> verdicts. Every campaign's rules run against the facts of each server; the
# engine adds what is true for every campaign (unreachable server, not elevated, probes that could not read) and picks
# the overall action: the most urgent of the campaign actions.

function ConvertTo-IceStringList {
    param($Value)
    @($Value | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" })
}

function Get-IceSummaryColumnName {
    # The extra Summary.csv columns a campaign declares (manifest Export.SummaryColumns), in manifest order.
    param($Campaign)
    $ex = $Campaign.Manifest.Export
    if ($ex -isnot [System.Collections.IDictionary]) { return @() }
    @(@($ex['SummaryColumns']) | Where-Object { "$_" } | ForEach-Object { "$_" })
}

function ConvertTo-IceCellText {
    # One CSV cell from a value of the rules: booleans as YES/NO, lists joined with '; ', one line, at most 1000 characters.
    param($Value)
    $s = if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) { (@($Value | ForEach-Object { Get-IceYesNo $_ } | Where-Object { $_ -ne '' }) -join '; ') }
    else { Get-IceYesNo $Value }
    $s = ("$s" -replace '[\r\n\t]+', ' ').Trim()
    if ($s.Length -gt 1000) { $s = $s.Substring(0, 1000) }
    $s
}

function ConvertTo-IceMissingRow {
    # One row for Missing-Updates.csv from a campaign's rules (-ExportMissing). Normalised so the export never depends on
    # what a campaign forgot: unknown statuses become UNKNOWN - CHECK MANUALLY (and the caller adds a manual check).
    # Rules return every row (also INSTALLED - RESTART NEEDED and not exposed ones); -MissingScope and
    # -IncludeRestartNeeded are applied by the export.
    param([Parameter(Mandatory = $true)]$Row)
    $status = "$($Row['Status'])"
    $known = $status -in ($IceMissingStatus | Where-Object { $_ -ne 'NOT ASSESSED - CHECK MANUALLY' })
    $exposed = [bool]$Row['Exposed']
    $prio = 0
    if (-not [int]::TryParse("$($Row['Priority'])", [ref]$prio) -or $prio -lt 1) { $prio = $(if ($exposed) { 1 } else { 3 }) }
    $ctx = [ordered]@{}
    if ($Row['Context'] -is [System.Collections.IDictionary]) { foreach ($k in @($Row['Context'].Keys)) { $ctx["$k"] = $Row['Context'][$k] } }
    [pscustomobject][ordered]@{
        Update          = "$($Row['Update'])"
        Cve             = "$($Row['Cve'])"
        Kb              = "$($Row['Kb'])"
        Status          = $(if ($known) { $status } else { 'UNKNOWN - CHECK MANUALLY' })
        Exposed         = $exposed
        Priority        = $prio
        CurrentVersion  = "$($Row['CurrentVersion'])"
        RequiredVersion = "$($Row['RequiredVersion'])"
        Detail          = "$($Row['Detail'])"
        Context         = $ctx
        StatusValid     = $known
    }
}

function Test-IceCampaignProvisional {
    # True when a matrix row of the campaign is not verified against the vendor (Verified is not $true). -Conservative
    # then never claims PATCHED for this campaign until -TrustEmbeddedBaselines is given.
    param([Parameter(Mandatory = $true)]$Campaign)
    if ($null -eq $Campaign.Matrices) { return $false }
    foreach ($mx in @($Campaign.Matrices.Values)) {
        foreach ($row in @($mx.Rows)) { if ($row.Verified -ne $true) { return $true } }
    }
    $false
}

function Get-IceUnverifiedRow {
    # The matrix rows a verdict relies on that are not verified against the vendor, as text ("<matrix>: <row>"). Rows: the
    # row objects the rules returned as MatrixRows (rows of $Campaign.Matrices); a row that is not one of the campaign's
    # rows counts as unverified. Without MatrixRows ($null) every row of the campaign counts (per campaign).
    param([Parameter(Mandatory = $true)]$Campaign, $Rows)
    $out = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Campaign.Matrices) { return @() }
    $byRow = @(foreach ($name in @($Campaign.Matrices.Keys | Sort-Object)) { foreach ($row in @($Campaign.Matrices[$name].Rows)) { if ($null -ne $row) { [pscustomobject]@{ Name = "$name"; Row = $row } } } })
    $check = if ($null -eq $Rows) { $byRow } else {
        @(foreach ($x in @($Rows | Where-Object { $null -ne $_ })) {
                $hit = @($byRow | Where-Object { [object]::ReferenceEquals($_.Row, $x) }) | Select-Object -First 1
                if ($hit) { $hit } else { [pscustomobject]@{ Name = '(not a matrix row of the campaign)'; Row = @{ Verified = $false } } }
            })
    }
    foreach ($c in $check) {
        if ($c.Row.Verified -eq $true) { continue }
        $keys = @(foreach ($k in 'Build', 'Sku', 'Family') { if ($c.Row -is [System.Collections.IDictionary] -and $c.Row.Contains($k) -and "$($c.Row[$k])") { "$k $($c.Row[$k])" } })
        $what = "$($c.Row.Product)".Trim()
        if ($keys.Count) { $what = ("$what ($($keys -join ', '))").Trim() }
        $text = if ($what) { "$($c.Name): $what" } else { "$($c.Name)" }
        if (-not $out.Contains($text)) { $out.Add($text) }
    }
    $out.ToArray()
}

function Invoke-IceCampaignRule {
    # Runs one campaign's rules (its Get-IceCampaignVerdict) for one server, in a scope of its own, so campaigns cannot see
    # each other's functions. Never throws: failing rules give CHECK MANUALLY with the error as a manual check.
    # -Conservative (and no -TrustEmbeddedBaselines): PATCHED becomes PATCHED - VERIFY BASELINE when the verdict relies on
    # a matrix row that is not verified: the rows the rules name in MatrixRows, or, without MatrixRows, any row of the
    # campaign.
    param([Parameter(Mandatory = $true)]$Campaign, [Parameter(Mandatory = $true)]$Server, $Options = @{}, [switch]$Conservative)
    $raw = $null; $err = ''
    try {
        $out = @(& {
                param($c, $f, $o)
                . $c.Rules
                Get-IceCampaignVerdict -Facts $f -Campaign $c -Options $o
            } $Campaign $Server $Options)
        $raw = @($out | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('Action') }) | Select-Object -Last 1
        if (-not $raw) { $err = 'the rules returned no verdict' }
    }
    catch { $err = $_.Exception.Message }

    $v = [ordered]@{ Id = "$($Campaign.Id)"; Action = 'CHECK MANUALLY'; Exposure = 'UNKNOWN'; Present = 'UNKNOWN'; States = [ordered]@{}; Notes = @(); ManualChecks = @(); Missing = @(); Columns = [ordered]@{} }
    if ($err) {
        $v.ManualChecks = @("The rules of campaign $($Campaign.Id) failed ($err). Report this as a bug; decide this server manually.")
        return [pscustomobject]$v
    }
    $action = "$($raw['Action'])"
    if ($action -in $IceActionOrder) { $v.Action = $action }
    else { $v.ManualChecks += "Campaign $($Campaign.Id) returned the unknown action '$action'." }
    if ($raw['Exposure']) { $v.Exposure = "$($raw['Exposure'])" }
    # Present: is the product of the campaign on the server (YES, NO, UNKNOWN)? Used by the report views. Rules that do
    # not say are shown in the default view (YES).
    if (-not $raw.Contains('Present')) { $v.Present = 'YES' }
    elseif ("$($raw['Present'])" -in 'YES', 'NO', 'UNKNOWN') { $v.Present = "$($raw['Present'])" }
    else { $v.ManualChecks += "Campaign $($Campaign.Id) returned the unknown value '$($raw['Present'])' for Present." }
    if ($raw['States'] -is [System.Collections.IDictionary]) {
        foreach ($k in @($raw['States'].Keys)) {
            $s = "$($raw['States'][$k])"
            if ($s -notin $IceCveStates) { $v.ManualChecks += "Campaign $($Campaign.Id) returned the unknown state '$s' for $k."; $s = 'UNKNOWN' }
            $v.States["$k"] = $s
        }
    }
    $v.Notes = @(ConvertTo-IceStringList $raw['Notes'])
    $v.ManualChecks = @(@($v.ManualChecks) + @(ConvertTo-IceStringList $raw['ManualChecks']))
    $v.Missing = @(foreach ($m in @($raw['Missing'] | Where-Object { $_ -is [System.Collections.IDictionary] })) {
            $row = ConvertTo-IceMissingRow -Row $m
            if (-not $row.StatusValid) { $v.ManualChecks += "Campaign $($Campaign.Id) returned the unknown missing-update status '$($m['Status'])' for $($row.Update)." }
            $row
        })
    # Columns: values for the extra Summary.csv columns the manifest declares (Export.SummaryColumns). A column the
    # manifest does not declare is a bug in the campaign: reported, never written.
    $declared = @(Get-IceSummaryColumnName $Campaign)
    if ($raw['Columns'] -is [System.Collections.IDictionary]) {
        foreach ($k in @($raw['Columns'].Keys)) {
            $name = @($declared | Where-Object { $_ -eq "$k" }) | Select-Object -First 1
            if (-not $name) { $v.ManualChecks += "Campaign $($Campaign.Id) returned the summary column '$k', which its manifest does not declare (Export.SummaryColumns)."; continue }
            $v.Columns[$name] = ConvertTo-IceCellText $raw['Columns'][$k]
        }
    }
    # Rank: up to 4 whole numbers that order the servers with the same action, higher first (Get-IceSortedVerdict).
    if ($raw.Contains('Rank')) {
        $rank = @($raw['Rank'])
        $wrong = @($rank | Where-Object { ($_ -isnot [int] -and $_ -isnot [long]) -or $_ -lt 0 })
        if ($rank.Count -and $rank.Count -le 4 -and -not $wrong.Count) { $v.Rank = [long[]]$rank }
        else { $v.ManualChecks += "Campaign $($Campaign.Id) returned a Rank that is not 1 to 4 whole numbers of 0 or more; the order of this server is by name only." }
    }
    if ($Conservative -and $v.Action -eq 'PATCHED') {
        $perRow = $raw.Contains('MatrixRows')
        $used = $null
        if ($perRow) { $used = @($raw['MatrixRows']) }
        $open = @(Get-IceUnverifiedRow -Campaign $Campaign -Rows $used)
        if ($open.Count) {
            $v.Action = 'PATCHED - VERIFY BASELINE'
            $v.Notes = @(@($v.Notes) + $(if ($perRow) { "-Conservative: this verdict relies on fix matrix rows of campaign $($Campaign.Id) that are not verified against the vendor: $($open -join '; '). Verify them, then add -TrustEmbeddedBaselines." }
                    else { "-Conservative: the fix matrices of campaign $($Campaign.Id) are provisional (not verified against the vendor). Verify them, then add -TrustEmbeddedBaselines." }))
        }
    }
    [pscustomobject]$v
}

function Get-IceProbeSummary {
    # One row per probe of a server: Id, Version, State, Seconds, Detail.
    param($Server)
    if ($null -eq $Server.Probes) { return @() }
    @(foreach ($p in $Server.Probes.PSObject.Properties) {
            [pscustomobject]@{ Id = $p.Name; Version = "$($p.Value.Version)"; State = "$($p.Value.State)"; Seconds = $p.Value.Seconds; Detail = "$($p.Value.Detail)" }
        })
}

function Get-IceBaselineView {
    # What the report shows for every server, from the baseline probes when they could be read ('' otherwise).
    param($Server)
    $os = Get-IceProbeData -Server $Server -Id 'inventory.os'
    $rb = Get-IceProbeData -Server $Server -Id 'patch.reboot'
    $build = ''
    if ($os -and $os.Build) { $build = if ($null -ne $os.Ubr) { '{0}.{1}' -f $os.Build, $os.Ubr } else { "$($os.Build)" } }
    [pscustomobject]@{
        OS            = $(if ($os) { "$($os.Caption)" } else { '' })
        Build         = $build
        LastBoot      = $(if ($os) { Format-IceTime $os.LastBoot } else { '' })
        RebootPending = $(if ($rb) { $rb.RebootPending } else { $null })
    }
}

function Invoke-IceEvaluation {
    # The verdict of one server: one action per vulnerability campaign, the hunt (of the vulnerability campaigns and of each
    # hunt campaign), the overall action, manual checks, notes and probe states.
    param([Parameter(Mandatory = $true)]$Server, [Parameter(Mandatory = $true)]$Campaign, $Options = @{}, [switch]$Conservative, [switch]$TrustEmbeddedBaselines)
    $manual = New-Object System.Collections.Generic.List[string]
    $notes = New-Object System.Collections.Generic.List[string]
    $probes = @(Get-IceProbeSummary $Server)
    $campaignVerdicts = @()
    # Vulnerability campaigns decide CVEs; hunt campaigns have no campaign verdict (Design 6.4).
    $vulnCamps = @(@($Campaign) | Where-Object { $_ -and -not (Test-IceHuntCampaign $_) })
    $huntCamps = @(@($Campaign) | Where-Object { $_ -and (Test-IceHuntCampaign $_) })
    $prefixAll = @($Campaign).Count -gt 1

    if ($Server.Error) {
        $manual.Add("Not assessed: $($Server.Error). Check DNS, WinRM (5985/5986), firewall and credentials, or run the script locally on the server.")
        $campaignVerdicts = @(foreach ($c in $vulnCamps) {
                [pscustomobject][ordered]@{ Id = "$($c.Id)"; Action = 'CHECK MANUALLY'; Exposure = 'UNKNOWN'; Present = 'UNKNOWN'; States = [ordered]@{}; Notes = @(); ManualChecks = @(); Missing = @(); Columns = [ordered]@{} }
            })
    }
    else {
        if ($Server.Meta.Elevated -eq $false) {
            $manual.Add('The collection did not run elevated, so facts can be missing. Run it as a local administrator.')
        }
        foreach ($p in $probes) {
            # A hunt probe that could not read everything is a blind spot of the hunt (HuntGaps, Coverage.csv), not a
            # manual check of its own; a failed hunt probe (ERROR) still is.
            if ($p.Id -like 'hunt.*' -and $p.State -in 'UNAVAILABLE', 'LIMITED') { continue }
            # The firewall and audit settings are information: what could not be read is UNKNOWN there, not a manual check of a
            # campaign. With -WSSB they are evidence of the profile and are reported like every other probe.
            if ($p.Id -in $IceSettingProbes -and -not [bool]$Options.WSSB) { continue }
            if ($p.State -in 'ERROR', 'UNAVAILABLE') { $manual.Add("Probe $($p.Id) $($p.State): $($p.Detail)".Trim()) }
            elseif ($p.State -eq 'LIMITED') { $notes.Add("Probe $($p.Id) LIMITED: $($p.Detail)".Trim()) }
            elseif ($p.State -notin $IceProbeStates) { $manual.Add("Probe $($p.Id) returned the unknown state '$($p.State)'.") }
        }
        # -Conservative: never claim PATCHED on unverified matrix rows until the operator confirms them
        # (-TrustEmbeddedBaselines); per row when the rules name their MatrixRows, otherwise per campaign.
        $strict = $Conservative -and -not $TrustEmbeddedBaselines
        $campaignVerdicts = @(foreach ($c in $vulnCamps) { Invoke-IceCampaignRule -Campaign $c -Server $Server -Options $Options -Conservative:$strict })
        foreach ($cv in $campaignVerdicts) {
            $prefix = if ($prefixAll) { "[$($cv.Id)] " } else { '' }
            foreach ($m in @($cv.ManualChecks)) { $manual.Add("$prefix$m") }
            foreach ($n in @($cv.Notes)) { $notes.Add("$prefix$n") }
        }
    }

    # The hunt is per server, not per campaign: a strong signal makes the overall action INVESTIGATE (Design 10.2). The
    # hunt areas of the vulnerability campaigns (Get-IceHuntVerdict) run only when the build has one; a build with hunt
    # campaigns only looks with their probes and rules alone. The hunt areas refer to the queries of the vulnerability
    # campaigns; each hunt campaign refers to its own (Get-IceHuntCampaignQueryRef), so a combined build leaves the hunt
    # of the vulnerability campaigns as it is.
    $library = @(Get-IceHuntQueryLibrary $vulnCamps)
    if ($vulnCamps.Count) { $hunt = Get-IceHuntVerdict -Server $Server -Options $Options -Queries $library }
    else {
        $hunt = New-IceHuntResult -Run ([bool]$Options.Hunt -and -not $Server.Error) -Deep ([bool]$Options.Deep) -Since "$($Options.HuntSince)"
        if ([bool]$Options.Hunt -and $Server.Error) { $hunt.Queries = @(Get-IceHuntQueryRef -Library $library -Unreachable) }
    }
    foreach ($m in @($hunt.ManualChecks)) { $manual.Add($m) }
    foreach ($n in @($hunt.Notes)) { $notes.Add($n) }
    $huntVerdicts = @(foreach ($c in $huntCamps) { Get-IceHuntCampaignVerdict -Campaign $c -Server $Server -Options $Options })
    $huntGaps = New-Object System.Collections.Generic.List[string]
    foreach ($g in @($hunt.Gaps)) { $huntGaps.Add("$g") }
    foreach ($hv in $huntVerdicts) {
        foreach ($g in @($hv.Gaps)) { $huntGaps.Add("[$($hv.Id)] $g") }
        foreach ($m in @($hv.ManualChecks)) { $manual.Add("[$($hv.Id)] $m") }
        foreach ($n in @($hv.Notes)) { $notes.Add("[$($hv.Id)] $n") }
    }
    $scopeStatus = @($huntVerdicts | Where-Object { $_.Run } | ForEach-Object { $_.Status })
    if ($vulnCamps.Count) { $scopeStatus = @($hunt.Status) + $scopeStatus }
    $huntStatus = Get-IceCombinedHuntStatus $scopeStatus

    $actions = @($campaignVerdicts | ForEach-Object { $_.Action })
    if ($hunt.Status -eq 'INVESTIGATE' -or @($huntVerdicts | Where-Object { $_.Status -eq 'INVESTIGATE' }).Count) { $actions += 'INVESTIGATE' }
    if (-not $vulnCamps.Count) {
        # Hunt campaigns only: no patch verdict. A blind spot, a lead (or a server that could not be collected) is a manual
        # check, a bounded hunt without a strong signal is NO PATCH VERDICT, never a clean bill of health (Design 12).
        if ([bool]$Options.WssbOnly) {
            $actions += 'CHECK MANUALLY'
            $manual.Add('WSSB step 1 is draft: no production security rules or probes are implemented. NOT RUN is not a PASS.')
        }
        else {
            $blind = @($huntVerdicts | Where-Object { $_.Status -eq 'INCOMPLETE / NO INDICATORS OBSERVED' -or -not $_.Run })
            $lead = @($huntVerdicts | Where-Object { $_.Status -eq 'TRIAGE LEADS' })
            if ($Server.Error) { $actions += 'CHECK MANUALLY' }
            elseif ($blind.Count -or $lead.Count) {
                $actions += 'CHECK MANUALLY'
                foreach ($hv in $blind) {
                    $manual.Add("[$($hv.Id)] Hunt incomplete, so nothing found is not a negative: $(if (@($hv.Gaps).Count) { @($hv.Gaps) -join '; ' } else { 'the hunt did not run' }). See Coverage.csv.")
                }
            }
            else { $actions += 'NO PATCH VERDICT' }
        }
    }

    $view = Get-IceBaselineView $Server
    $result = [pscustomobject][ordered]@{
        ComputerName  = Get-IceServerName $Server
        Target        = "$($Server.Meta.Target)"
        Action        = Get-IceMostUrgentAction $actions
        Campaigns     = $campaignVerdicts
        OS            = $view.OS
        Build         = $view.Build
        LastBoot      = $view.LastBoot
        RebootPending = $view.RebootPending
        Lifecycle     = Get-IceLifecycle -Server $Server
        Settings      = Get-IceServerSetting -Server $Server
        Probes        = $probes
        ProbesOk      = @($probes | Where-Object { $_.State -in 'OK', 'NOT APPLICABLE' }).Count
        ProbesNotOk   = @($probes | Where-Object { $_.State -notin 'OK', 'NOT APPLICABLE' }).Count
        ManualChecks  = $manual.ToArray()
        Notes         = $notes.ToArray()
        CollectedAt   = Format-IceTime $Server.Meta.CollectedAt
        Transport     = "$($Server.Meta.Transport)"
        Elevated      = $Server.Meta.Elevated
        ScanSeconds   = $Server.Meta.Seconds
        ScanError     = $(if ($Server.Error) { "$($Server.Error)" } else { '' })
        HuntStatus    = $huntStatus
        HuntEvidence  = (@(@($hunt.EvidenceSummary) + @($huntVerdicts | Where-Object { $_.EvidenceSummary } | ForEach-Object { "[$($_.Id)] $($_.EvidenceSummary)" }) | Where-Object { $_ }) -join '; ')
        HuntGaps      = ($huntGaps.ToArray() -join '; ')
        HuntQueries   = (@(@($hunt.Queries) + @($huntVerdicts | ForEach-Object { @($_.Queries) }) | Where-Object { $_ } | Select-Object -Unique) -join ', ')
        Hunt          = $hunt
        HuntCampaigns = $huntVerdicts
    }
    if ([bool]$Options.WSSB) {
        $wssb = New-IceWssbSecurityResult -Server $Server
        $result | Add-Member -MemberType NoteProperty -Name WSSB -Value $wssb
    }
    $result
}

function Get-IceSortedVerdict {
    # Report order: most urgent action first; within INVESTIGATE the strongest hunt evidence first (independent signal
    # types, then number of signals, as NemesIIS Triage 1.1.1); then the Rank of the campaign, higher first; then by name.
    # The numbers of two campaigns cannot be compared, so Rank counts only in a build with one campaign: a hunt campaign next
    # to it counts too. A server without a Rank comes after those that have one.
    param($Verdict)
    $rank = {
        param($Item, [int]$Index)
        $cv = @($Item.Campaigns | Where-Object { $_ })
        $r = @(if ($cv.Count -eq 1 -and -not @($Item.HuntCampaigns | Where-Object { $_ }).Count -and $cv[0].Rank) { $cv[0].Rank })
        if ($r.Count -gt $Index) { [long]$r[$Index] } else { [long]-1 }
    }
    @($Verdict | Sort-Object @{ Expression = { Get-IceActionRank $_.Action } }, @{ Expression = { if ($_.Hunt) { [int]$_.Hunt.StrongTypes } else { 0 } }; Descending = $true }, @{ Expression = { if ($_.Hunt) { [int]$_.Hunt.Strong } else { 0 } }; Descending = $true },
        @{ Expression = { & $rank $_ 0 }; Descending = $true }, @{ Expression = { & $rank $_ 1 }; Descending = $true }, @{ Expression = { & $rank $_ 2 }; Descending = $true }, @{ Expression = { & $rank $_ 3 }; Descending = $true }, ComputerName)
}
#endregion

#region core/Report.ps1 ------------------------------------------------------------------------------------------
# Report framework (scanning machine): Report.html, Summary.csv, ManualChecks.csv, ProbeStates.csv and Verdicts.json,
# shared by every campaign. Layout and style derived from NemesIIS Triage 1.1.1 (New-NemesHtml), based on
# Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT).

function Get-IceScanTool {
    # Tool and version for headers and the console: the release when the build has one (tools/Build-IceRelease.ps1),
    # otherwise the engine version.
    param($Build)
    if ("$($Build.Release)") { '{0} {1} (build {2}, engine {3})' -f $(if ("$($Build.ReleaseName)") { "IceTriage $($Build.ReleaseName)" } else { 'IceTriage' }), $Build.Release, $Build.BuildId, $Build.Engine }
    else { 'IceTriage {0} build {1}' -f $Build.Engine, $Build.BuildId }
}

function Get-IceBadge {
    param([string]$Text, [string]$Level)
    '<span class="b {0}">{1}</span>' -f $Level, (ConvertTo-IceHtmlText $Text)
}

function Get-IceYesNo {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { '' } elseif ($Value -eq $true) { 'YES' } elseif ($Value -eq $false) { 'NO' } else { "$Value" }
}

function Get-IceSummaryCampaignColumn {
    # The campaign columns of Summary.csv, grouped per campaign: Action_<id>, Exposure_<id>, State_<CVE> for every CVE of
    # the manifest (State_<CVE>_<id> when two campaigns share a CVE) and the declared columns as <Name>_<id>. A hunt
    # campaign has no action, exposure or CVE states: HuntStatus_<id>, HuntEvidenceCount_<id> and HuntGapCount_<id>.
    param($Campaign)
    $count = @{}
    foreach ($c in @($Campaign)) { foreach ($cve in @($c.Manifest.Cves | Where-Object { $_ })) { $count["$($cve.Id)"] = 1 + [int]$count["$($cve.Id)"] } }
    @(foreach ($c in @($Campaign)) {
            $id = "$($c.Id)"
            if (Test-IceHuntCampaign $c) {
                foreach ($k in 'HuntStatus', 'HuntEvidenceCount', 'HuntGapCount') { [pscustomobject]@{ Header = "${k}_$id"; Id = $id; Kind = $k; Key = '' } }
                continue
            }
            [pscustomobject]@{ Header = "Action_$id"; Id = $id; Kind = 'Action'; Key = '' }
            [pscustomobject]@{ Header = "Exposure_$id"; Id = $id; Kind = 'Exposure'; Key = '' }
            foreach ($cve in @($c.Manifest.Cves | Where-Object { $_ })) {
                $cid = "$($cve.Id)"
                [pscustomobject]@{ Header = $(if ($count[$cid] -gt 1) { "State_${cid}_$id" } else { "State_$cid" }); Id = $id; Kind = 'State'; Key = $cid }
            }
            foreach ($n in @(Get-IceSummaryColumnName $c)) { [pscustomobject]@{ Header = "${n}_$id"; Id = $id; Kind = 'Column'; Key = $n } }
        })
}

function Export-IceSummary {
    # Summary.csv: one row per server; per campaign its action, exposure, the state per CVE and the columns the campaign
    # declares. A CVE state the rules did not give is UNKNOWN, never empty.
    param([Parameter(Mandatory = $true)]$Verdict, [Parameter(Mandatory = $true)]$Campaign, $Build, [string]$Path, [string]$Delimiter = ',')
    $tool = Get-IceScanTool $Build
    $campCols = @(Get-IceSummaryCampaignColumn $Campaign)
    $cols = @('ComputerName', 'Action') + @($campCols | ForEach-Object { $_.Header }) +
    @('OS', 'Build', 'LastBoot', 'RebootPending', 'WindowsSupport', 'WindowsMainstreamEnd', 'WindowsSupportEnd', 'Firewall', 'AuditProcessCreation', 'AuditCommandLine', 'AuditLogon', 'HuntStatus', 'HuntEvidence', 'HuntGaps', 'HuntQueries', 'ProbesOk', 'ProbesNotOk', 'ManualChecks', 'ScanError', 'CollectedAt', 'Transport', 'Elevated', 'ScanSeconds', 'ScanTool')
    $rows = @(foreach ($v in @($Verdict)) {
            $row = [ordered]@{ ComputerName = $v.ComputerName; Action = $v.Action }
            foreach ($cc in $campCols) {
                $cv = @($v.Campaigns | Where-Object { $_.Id -eq $cc.Id }) | Select-Object -First 1
                $hv = @($v.HuntCampaigns | Where-Object { $_ -and $_.Id -eq $cc.Id }) | Select-Object -First 1
                $row[$cc.Header] = switch ($cc.Kind) {
                    'HuntStatus' { if ($hv -and $hv.Status) { "$($hv.Status)" } else { 'NOT RUN' } }
                    'HuntEvidenceCount' { if ($hv) { @($hv.Evidence | Where-Object { $_ }).Count } else { 0 } }
                    'HuntGapCount' { if ($hv) { @($hv.Gaps | Where-Object { $_ }).Count } else { 0 } }
                    'Action' { if ($cv) { $cv.Action } else { '' } }
                    'Exposure' { if ($cv -and "$($cv.Exposure)") { "$($cv.Exposure)" } else { 'UNKNOWN' } }
                    'State' { if ($cv -and $cv.States -and $cv.States.Contains($cc.Key)) { "$($cv.States[$cc.Key])" } else { 'UNKNOWN' } }
                    default { if ($cv -and $cv.Columns -and $cv.Columns.Contains($cc.Key)) { "$($cv.Columns[$cc.Key])" } else { '' } }
                }
            }
            $row.OS = $v.OS; $row.Build = $v.Build; $row.LastBoot = $v.LastBoot; $row.RebootPending = Get-IceYesNo $v.RebootPending
            $row.WindowsSupport = "$($v.Lifecycle.State)"; $row.WindowsMainstreamEnd = "$($v.Lifecycle.MainstreamEnd)"; $row.WindowsSupportEnd = "$($v.Lifecycle.SupportEnd)"
            $row.Firewall = "$($v.Settings.Firewall)"; $row.AuditProcessCreation = "$($v.Settings.ProcessCreation)"; $row.AuditCommandLine = "$($v.Settings.CommandLine)"; $row.AuditLogon = "$($v.Settings.Logon)"
            $row.HuntStatus = $(if ($v.HuntStatus) { $v.HuntStatus } else { 'NOT RUN' }); $row.HuntEvidence = $v.HuntEvidence; $row.HuntGaps = $v.HuntGaps; $row.HuntQueries = $v.HuntQueries
            $row.ProbesOk = $v.ProbesOk; $row.ProbesNotOk = $v.ProbesNotOk; $row.ManualChecks = (@($v.ManualChecks) -join ' | ')
            $row.ScanError = $v.ScanError; $row.CollectedAt = $v.CollectedAt; $row.Transport = $v.Transport; $row.Elevated = Get-IceYesNo $v.Elevated
            $row.ScanSeconds = $(if ($null -ne $v.ScanSeconds) { Format-IceNumber ([double]$v.ScanSeconds) 1 } else { '' })
            $row.ScanTool = $tool
            [pscustomobject]$row
        })
    Write-IceCsv -Rows $rows -Columns $cols -Path $Path -Delimiter $Delimiter
}

function Export-IceHuntCoverage {
    # Coverage.csv (a hunt ran): one row per server and hunt area, then the areas of the hunt campaigns (probes, rules,
    # window). Anything but OK is a blind spot of the hunt.
    param([Parameter(Mandatory = $true)]$Verdict, [string]$Path, [string]$Delimiter = ',')
    $rows = @(foreach ($v in @($Verdict)) {
            if (-not ($v.Hunt -and $v.Hunt.Run)) { continue }
            foreach ($c in @(@($v.Hunt.Coverage) + @($v.HuntCampaigns | Where-Object { $_ -and $_.Run } | ForEach-Object { @($_.Coverage) }) | Where-Object { $_ })) {
                [pscustomobject]@{ ComputerName = $v.ComputerName; HuntStatus = $v.HuntStatus; Area = $c.Area; Probe = $c.Probe; State = $c.State; Count = $c.Count; Detail = $c.Detail }
            }
        })
    Write-IceCsv -Rows $rows -Columns 'ComputerName', 'HuntStatus', 'Area', 'Probe', 'State', 'Count', 'Detail' -Path $Path -Delimiter $Delimiter
    $rows.Count
}

function Export-IceHuntEvidence {
    # Evidence.csv (a hunt ran): one row per strong signal, with where to find it again on the server. Details are cut at
    # 1000 characters; they can hold command lines and paths: confidential, as all output. A build with a hunt campaign
    # adds the columns CampaignId, RuleId, RuleVersion, IndicatorIds and CatalogVersion (empty for the core signals).
    param([Parameter(Mandatory = $true)]$Verdict, $Campaign = @(), [string]$Path, [string]$Delimiter = ',')
    $extra = @(@($Campaign) | Where-Object { $_ -and (Test-IceHuntCampaign $_) }).Count -gt 0
    $more = 'CampaignId', 'RuleId', 'RuleVersion', 'IndicatorIds', 'CatalogVersion'
    $rows = @(foreach ($v in @($Verdict)) {
            if (-not ($v.Hunt -and $v.Hunt.Run)) { continue }
            $all = @(@($v.Hunt.Evidence | Where-Object { $_ }) + @($v.HuntCampaigns | Where-Object { $_ -and $_.Run } | ForEach-Object { @($_.Evidence) } | Where-Object { $_ }))
            foreach ($e in $all) {
                $row = [ordered]@{ ComputerName = $v.ComputerName; EvidenceId = $e.EvidenceId; Signal = $e.Signal; Time = $e.Time; WhereToLook = $e.WhereToLook; What = $e.What; Detail = $e.Detail }
                if ($extra) { foreach ($k in $more) { $row[$k] = $(if ($e.PSObject.Properties[$k]) { ConvertTo-IceCellText $e.$k } else { '' }) } }
                [pscustomobject]$row
            }
        })
    $cols = @('ComputerName', 'EvidenceId', 'Signal', 'Time', 'WhereToLook', 'What', 'Detail') + $(if ($extra) { $more } else { @() })
    Write-IceCsv -Rows $rows -Columns $cols -Path $Path -Delimiter $Delimiter
    $rows.Count
}

function Export-IceHuntValidation {
    # Hunt-Validation.csv (-HuntRuleValidation): every match of an evaluated hunt rule, draft rules included, for the
    # pilot of a rule (Design 6.4). Test output: these rows never become INVESTIGATE, evidence or an exit code.
    param([Parameter(Mandatory = $true)]$Verdict, [string]$Path, [string]$Delimiter = ',')
    $cols = 'ComputerName', 'CampaignId', 'RuleId', 'RuleVersion', 'RuleStatus', 'Strength', 'IndicatorIds', 'CatalogVersion', 'Signal', 'Time', 'WhereToLook', 'Detail'
    $rows = @(foreach ($v in @($Verdict)) {
            foreach ($m in @($v.HuntCampaigns | Where-Object { $_ } | ForEach-Object { @($_.ValidationMatches) } | Where-Object { $_ })) {
                $row = [ordered]@{ ComputerName = $v.ComputerName }
                foreach ($k in $cols | Select-Object -Skip 1) { $row[$k] = ConvertTo-IceCellText $m.$k }
                [pscustomobject]$row
            }
        })
    Write-IceCsv -Rows $rows -Columns $cols -Path $Path -Delimiter $Delimiter
    $rows.Count
}

function Export-IceHuntFinding {    # Findings.csv (-DeepHunt): every finding, HIGH and LEAD, as NemesIIS Triage 1.1.1. Raw log lines are never exported
    # (line number and SHA256 only).
    param([Parameter(Mandatory = $true)]$Verdict, [string]$Path, [string]$Delimiter = ',')
    $rows = @(foreach ($v in @($Verdict)) {
            if (-not ($v.Hunt -and $v.Hunt.Run)) { continue }
            foreach ($f in @($v.Hunt.Findings | Where-Object { $_ })) {
                [pscustomobject]@{ ComputerName = $v.ComputerName; Type = $f.Type; Level = $f.Level; Time = $f.Time; Source = $f.Source; Detail = $f.Detail; Rule = $f.Rule; SHA256 = $f.SHA256 }
            }
        })
    Write-IceCsv -Rows $rows -Columns 'ComputerName', 'Type', 'Level', 'Time', 'Source', 'Detail', 'Rule', 'SHA256' -Path $Path -Delimiter $Delimiter
    $rows.Count
}

function Get-IceHuntQueryText {
    # The text of one query (its lines, CRLF).
    param($Query)
    @($Query.Query) -join "`r`n"
}

function Format-IceHuntQueryFile {
    # Hunt-Queries.kql: the queries of the campaigns as plain text with comments, the same as in the report.
    param($Library, $Build)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(('// {0}: Microsoft Defender for Endpoint (Advanced hunting) queries for the follow-up of a threat hunt.' -f (Get-IceScanTool $Build)))
    $lines.Add('// Run one query at a time (select it, or paste it alone). Queries with "let server" need the server name on that line.')
    foreach ($q in @($Library)) {
        $lines.Add(''); $lines.Add("// ---- $($q.Id): $($q.Title)"); $lines.Add("// When: $($q.Use)"); $lines.Add("// Read: $($q.Notes)"); $lines.Add("// Source: $($q.Source)")
        $lines.Add((Get-IceHuntQueryText $q))
    }
    $lines -join "`r`n"
}

function Get-IceHuntQueryLink {
    # Links from a server to its queries in the report's query section ('' when there are none).
    param([string]$Ids)
    $list = @($Ids -split ',\s*' | Where-Object { $_ })
    if (-not $list.Count) { return '' }
    (@($list | ForEach-Object { '<a href="#kql-{0}">{1}</a>' -f (Get-IceSafeName $_), (ConvertTo-IceHtmlText $_) })) -join ' '
}

function Export-IceManualCheck {
    # ManualChecks.csv: one row per manual check, with empty Owner and Resolved columns for follow-up.
    param([Parameter(Mandatory = $true)]$Verdict, [string]$Path, [string]$Delimiter = ',')
    $rows = @(foreach ($v in @($Verdict)) {
            foreach ($m in @($v.ManualChecks)) { [pscustomobject]@{ ComputerName = $v.ComputerName; Action = $v.Action; Check = $m; Owner = ''; Resolved = '' } }
        })
    Write-IceCsv -Rows $rows -Columns 'ComputerName', 'Action', 'Check', 'Owner', 'Resolved' -Path $Path -Delimiter $Delimiter
}

function Export-IceProbeState {
    # ProbeStates.csv: one row per server and probe. Everything but OK and NOT APPLICABLE is a blind spot.
    param([Parameter(Mandatory = $true)]$Verdict, [string]$Path, [string]$Delimiter = ',')
    $rows = @(foreach ($v in @($Verdict)) {
            foreach ($p in @($v.Probes)) {
                [pscustomobject]@{ ComputerName = $v.ComputerName; Probe = $p.Id; Version = $p.Version; State = $p.State
                    Seconds = $(if ($null -ne $p.Seconds) { Format-IceNumber ([double]$p.Seconds) 2 } else { '' }); Detail = $p.Detail }
            }
        })
    Write-IceCsv -Rows $rows -Columns 'ComputerName', 'Probe', 'Version', 'State', 'Seconds', 'Detail' -Path $Path -Delimiter $Delimiter
}

function Get-IceMissingColumn {
    # Extra columns of Missing-Updates.csv that the campaigns declare (manifest Export.MissingColumns), in build order.
    param($Campaign)
    $cols = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Campaign)) {
        $ex = $c.Manifest.Export
        if ($ex -is [System.Collections.IDictionary]) { foreach ($n in @($ex['MissingColumns'])) { if ($n -and -not $cols.Contains("$n")) { $cols.Add("$n") } } }
    }
    $cols.ToArray()
}

function Export-IceMissingUpdate {
    # -ExportMissing: Missing-Updates.csv (one row per server, campaign and update that is missing or uncertain) and
    # Missing-Servers.txt (a patch list: servers with a known missing update, one per line, UTF-8 without BOM). The rows
    # come from the campaigns' rules; a server that could not be collected gets one NOT ASSESSED row per campaign.
    # Derived from NemesIIS Triage 1.1.1 (Export-MissingUpdates).
    param(
        [Parameter(Mandatory = $true)]$Verdict,
        [Parameter(Mandatory = $true)]$Campaign,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$ServerListPath,
        [ValidateSet('All', 'Exposed')][string]$Scope = 'All',
        [switch]$IncludeRestartNeeded,
        [string]$Delimiter = ','
    )
    $extra = @(Get-IceMissingColumn $Campaign)
    $cols = @('Priority', 'ComputerName', 'Campaign', 'Exposure', 'Action', 'Update', 'CVE', 'KB', 'Status', 'CurrentVersion', 'RequiredVersion',
        'OS', 'Build', 'LastBoot', 'RebootPending') + $extra + @('Detail')
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($v in @($Verdict)) {
        foreach ($cv in @($v.Campaigns)) {
            $camp = @($Campaign | Where-Object { "$($_.Id)" -eq "$($cv.Id)" }) | Select-Object -First 1
            $items = @()
            if ($v.ScanError) {
                # Nothing is known about this server: one row, so the gap is visible in the CSV itself.
                $cves = @(if ($camp) { @($camp.Manifest.Cves) | ForEach-Object { "$($_.Id)" } })
                $items = @([pscustomobject]@{ Priority = 1; Update = "all updates of campaign $($cv.Id)"; Cve = ($cves -join ', '); Kb = ''
                        Status = 'NOT ASSESSED - CHECK MANUALLY'; CurrentVersion = ''; RequiredVersion = ''; Detail = "Not assessed: $($v.ScanError)"; Context = @{} })
            }
            else {
                $items = @(foreach ($m in @($cv.Missing)) {
                        if ($Scope -eq 'Exposed' -and -not $m.Exposed) { continue }
                        if ($m.Status -eq 'INSTALLED - RESTART NEEDED' -and -not ($IncludeRestartNeeded -and $m.Exposed)) { continue }
                        $m
                    })
            }
            foreach ($m in $items) {
                $row = [ordered]@{ Priority = $m.Priority; ComputerName = $v.ComputerName; Campaign = "$($cv.Id)"; Exposure = $cv.Exposure; Action = $cv.Action
                    Update = $m.Update; CVE = $m.Cve; KB = $m.Kb; Status = $m.Status; CurrentVersion = $m.CurrentVersion; RequiredVersion = $m.RequiredVersion
                    OS = $v.OS; Build = $v.Build; LastBoot = $v.LastBoot; RebootPending = Get-IceYesNo $v.RebootPending
                }
                foreach ($n in $extra) { $row[$n] = $(if ($m.Context -and $m.Context.Contains($n)) { Get-IceYesNo $m.Context[$n] } else { '' }) }
                $row.Detail = $m.Detail
                $rows.Add([pscustomobject]$row)
            }
        }
    }
    $sorted = @($rows.ToArray() | Sort-Object Priority, ComputerName, Campaign, Update)
    Write-IceCsv -Rows $sorted -Columns $cols -Path $Path -Delimiter $Delimiter
    $patch = @($sorted | Where-Object { $_.Status -notin $IceMissingUncertain } | ForEach-Object { $_.ComputerName } | Sort-Object -Unique)
    $uncertain = @($sorted | Where-Object { $_.Status -in $IceMissingUncertain } | ForEach-Object { $_.ComputerName } | Sort-Object -Unique)
    [IO.File]::WriteAllLines($ServerListPath, [string[]]$patch, (New-Object System.Text.UTF8Encoding -ArgumentList $false))
    [pscustomobject]@{ Rows = @($sorted | Where-Object { $_.Status -notin $IceMissingUncertain }).Count; Servers = $patch.Count; Uncertain = $uncertain.Count }
}
function Export-IceVerdictJson {
    param([Parameter(Mandatory = $true)]$Verdict, $Build, [string]$Path)
    $doc = [ordered]@{ Tool = 'IceTriage'; CreatedAt = ([DateTimeOffset](Get-Date)).ToString('o'); Build = $Build; Servers = @($Verdict) }
    ConvertTo-Json -InputObject $doc -Depth 10 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Get-IceReportStyle {
    @'
<style>
:root{--ink:#1b2a3a;--mute:#5b6b7c;--line:#dfe4ea;--bg:#f4f6f9;--good:#2e9d57;--warn:#e0a019;--bad:#d64545;--info:#5b8def;--unk:#9aa5b1}
*{box-sizing:border-box}body{font:14px/1.45 "Segoe UI",Arial,sans-serif;margin:0;color:var(--ink);background:var(--bg)}
header{background:#14263a;color:#fff;padding:20px}header h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#c4d0dc}
header .cve{display:inline-block;margin:10px 6px 0 0;background:#c0392b;color:#fff;border-radius:4px;padding:3px 10px;font-weight:600;font-size:13px}
header .cve.camp{background:#2b4c6f}
main{padding:20px 20px 40px;width:100%}section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:0 0 18px}
h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:14px 0 6px}
.headline{font-size:20px;margin:0 0 10px}.headline b{font-size:26px}
.bar{display:flex;height:26px;border-radius:6px;overflow:hidden;background:#eceff3}.bar span{display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:13px;min-width:28px}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}.tile{flex:0 1 210px;border-radius:8px;padding:10px 14px;cursor:pointer;border:2px solid transparent;user-select:none}
.tile strong{font-size:24px;margin-right:8px}.tile span{font-weight:600}.tile small{display:block;opacity:.85;font-size:12px;margin-top:2px}.tile.active{border-color:var(--ink)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{background:#eef2f6;position:sticky;top:0;cursor:pointer;vertical-align:bottom}tbody tr:hover td{background:#f8fafc}
.scroll{overflow-x:auto}.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.bad{background:#fde2e1;color:#9b1c1c}.warn{background:#fef1c7;color:#8a4b08}.good{background:#dcf5e3;color:#14632f}.info{background:#dde9fd;color:#1d4ab0}.mute{background:#eceff3;color:#5b6b7c}
td:first-child{white-space:nowrap}
tr.row-bad td:first-child{box-shadow:inset 4px 0 var(--bad)}tr.row-warn td:first-child{box-shadow:inset 4px 0 var(--warn)}tr.row-good td:first-child{box-shadow:inset 4px 0 var(--good)}tr.row-info td:first-child{box-shadow:inset 4px 0 var(--info)}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:10px}input[type=search]{padding:7px 10px;width:320px;border:1px solid var(--line);border-radius:6px}
details{border-top:1px solid var(--line);padding:8px 0}summary{cursor:pointer;font-weight:600}summary span{font-weight:400;color:var(--mute)}
ul{margin:4px 0 4px 18px;padding:0}li{margin:2px 0}.muted{color:var(--mute)}code{font-size:12px}
.kv{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;max-width:1000px}.kv b{color:var(--mute);font-weight:600}
.notice{background:#eef4ff;border-color:#b9cdf5;border-left:5px solid #1d4ab0}.notice code{background:#fff;padding:1px 6px;border-radius:4px}
footer{padding:0 20px 28px;color:var(--mute);font-size:12px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden}.seg button{border:0;border-right:1px solid var(--line);background:#fff;padding:7px 12px;font:inherit;cursor:pointer}
.seg button:last-child{border-right:0}.seg button span{margin-left:6px;color:var(--mute)}.seg button.on{background:#14263a;color:#fff}.seg button.on span{color:#c4d0dc}
.legend th{cursor:default}.legend td:first-child{font-weight:600}
pre{background:#f4f6f9;border:1px solid var(--line);border-radius:6px;padding:8px 10px;overflow-x:auto;font-size:12px}button.cp{font:inherit;font-size:12px;padding:1px 8px;cursor:pointer}
.hidden-note{margin:0 0 8px;color:var(--mute)}.hidden-note.warn-note{color:#8a4b08;font-weight:600}.sub{display:block;color:var(--mute);font-size:12px}.nw{white-space:nowrap}
@media print{body{background:#fff}th{position:static}.tile{cursor:default}.toolbar{display:none}section{break-inside:avoid}}
</style>
'@
}

function Get-IceReportScript {
    @'
<script>
(function(){var q=document.getElementById('q'),act=null,rows=[].slice.call(document.querySelectorAll('#main tbody tr'));
var seg=document.getElementById('view'),view=seg.getAttribute('data-default'),note=document.getElementById('hiddenNote');
function unk(r){return r.getAttribute('data-present')==='unknown'||r.getAttribute('data-exposed')==='unknown'}
function inView(r){return view==='All'||(view==='Present'&&r.getAttribute('data-present')==='yes')||(view==='Exposed'&&r.getAttribute('data-exposed')==='yes')||(view==='Unknown'&&unk(r))}
function apply(){var t=q.value.toLowerCase(),out=0,outUnk=0;rows.forEach(function(r){var v=inView(r);if(!v){out++;if(unk(r))outUnk++}var ok=v&&(!act||r.getAttribute('data-action')===act)&&r.textContent.toLowerCase().indexOf(t)>-1;r.style.display=ok?'':'none'});
var msg=out?out+' server(s) hidden by this view.':'';if(outUnk)msg+=' '+outUnk+' of them could not be determined and may be affected: see '+seg.getAttribute('data-unknown')+'.';note.textContent=msg;note.classList.toggle('warn-note',outUnk>0);
[].forEach.call(seg.querySelectorAll('button'),function(b){b.classList.toggle('on',b.getAttribute('data-view')===view)})}
[].forEach.call(seg.querySelectorAll('button'),function(b){b.addEventListener('click',function(){view=b.getAttribute('data-view');apply()})});
q.addEventListener('input',apply);
[].forEach.call(document.querySelectorAll('.tile[data-action]'),function(el){el.addEventListener('click',function(){var a=el.getAttribute('data-action');act=(act===a)?null:a;
[].forEach.call(document.querySelectorAll('.tile'),function(x){x.classList.toggle('active',x.getAttribute('data-action')===act)});apply()})});
[].forEach.call(document.querySelectorAll('#main th'),function(th,i){th.addEventListener('click',function(){var tb=th.closest('table').tBodies[0],asc=th.getAttribute('data-asc')!=='1';th.setAttribute('data-asc',asc?'1':'0');
var rs=[].slice.call(tb.rows);rs.sort(function(a,b){var x=a.cells[i].getAttribute('data-sort')||a.cells[i].textContent,y=b.cells[i].getAttribute('data-sort')||b.cells[i].textContent;return (asc?1:-1)*x.localeCompare(y,undefined,{numeric:true})});rs.forEach(function(r){tb.appendChild(r)})})});
function openHash(){var h=decodeURIComponent(location.hash.slice(1)),d=h?document.getElementById(h):null;if(d&&d.tagName==='DETAILS'){d.open=true;d.scrollIntoView()}}
[].forEach.call(document.querySelectorAll('button.cp'),function(b){b.addEventListener('click',function(){var t=document.getElementById(b.getAttribute('data-for')).textContent;if(navigator.clipboard){navigator.clipboard.writeText(t).then(function(){b.textContent='Copied'})}})});
window.addEventListener('hashchange',openHash);openHash();apply();
})();
</script>
'@
}

function Get-IceCampaignHeader {
    # One badge per campaign in the header: id, title and its CVEs.
    param($Campaign)
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in @($Campaign)) {
        $m = $c.Manifest
        [void]$sb.AppendFormat('<span class="cve camp">{0} &middot; {1}</span>', (ConvertTo-IceHtmlText $c.Id), (ConvertTo-IceHtmlText $m.Title))
        foreach ($cve in @($m.Cves | Where-Object { $_ -and $_.Id })) {
            $tags = @()
            if ($cve.Cvss) { $tags += 'CVSS ' + (Format-IceNumber ([double]$cve.Cvss) 1) }
            if ($cve.Kev) { $tags += 'CISA KEV' } elseif ($cve.Exploited) { $tags += 'exploited' }
            [void]$sb.AppendFormat('<span class="cve">{0}{1}</span>', (ConvertTo-IceHtmlText $cve.Id), $(if ($tags.Count) { ' &middot; ' + (ConvertTo-IceHtmlText ($tags -join ' / ')) } else { '' }))
        }
    }
    $sb.ToString()
}

function Get-IceViewState {
    # The view attributes of one server row: data-present and data-exposed as yes, no or unknown over all campaigns.
    # Present: the product of a campaign is on the server (rules field Present). Exposed: a campaign exposure EXPOSED...
    # A server is unknown when no campaign says yes and one cannot tell.
    param([Parameter(Mandatory = $true)]$Verdict)
    $cvs = @($Verdict.Campaigns | Where-Object { $_ })
    $present = if (@($cvs | Where-Object { "$($_.Present)" -eq 'YES' }).Count) { 'yes' }
    elseif (-not $cvs.Count -or @($cvs | Where-Object { "$($_.Present)" -notin 'YES', 'NO' }).Count) { 'unknown' } else { 'no' }
    $exposed = if (@($cvs | Where-Object { "$($_.Exposure)" -like 'EXPOSED*' }).Count) { 'yes' }
    elseif (-not $cvs.Count -or @($cvs | Where-Object { "$($_.Exposure)" -eq 'UNKNOWN' -or "$($_.Exposure)" -eq '' }).Count) { 'unknown' } else { 'no' }
    [pscustomobject]@{ Present = $present; Exposed = $exposed }
}

function Get-IceViewLabel {
    # Button labels of the report views. A single campaign may name them (manifest Report.PresentLabel, ExposedLabel,
    # UnknownLabel); with several campaigns the labels are generic.
    param($Campaign)
    $l = [ordered]@{ Present = 'Product present'; Exposed = 'Exposed'; Unknown = 'Unknown'; All = 'All servers' }
    $camps = @($Campaign | Where-Object { $_ })
    if ($camps.Count -eq 1 -and $camps[0].Manifest.Report -is [System.Collections.IDictionary]) {
        foreach ($k in 'Present', 'Exposed', 'Unknown') { if ($camps[0].Manifest.Report["${k}Label"]) { $l[$k] = "$($camps[0].Manifest.Report["${k}Label"])" } }
    }
    $l
}

function Get-IceReportColumn {
    # The columns a campaign shows in the report (manifest Report.Columns): Name as in Export.SummaryColumns, Title for people.
    param($Campaign)
    $r = if ($Campaign) { $Campaign.Manifest.Report }
    if ($r -isnot [System.Collections.IDictionary]) { return }
    foreach ($n in @($r['Columns'] | Where-Object { "$_" })) {
        $title = "$n" -creplace '([a-z0-9])([A-Z])', '$1 $2'
        [pscustomobject]@{ Name = "$n"; Title = $title.Substring(0, 1).ToUpperInvariant() + $title.Substring(1).ToLowerInvariant() }
    }
}

function Get-IceReportColumnValue {
    # The value of one report column for one campaign verdict; empty when the rules gave none (an unreachable server).
    param($CampaignVerdict, [string]$Name)
    if ($CampaignVerdict -and $CampaignVerdict.Columns -and $CampaignVerdict.Columns.Contains($Name)) { "$($CampaignVerdict.Columns[$Name])" } else { '' }
}

function Get-IceActionHelpText {
    # What an action means, for its tile. A single campaign may word it for its event (manifest Report.ActionHelp); with
    # several campaigns the text is generic, because one action can come from any of them.
    param($Campaign, [string]$Action)
    $camps = @($Campaign | Where-Object { $_ })
    if ($camps.Count -eq 1 -and $camps[0].Manifest.Report -is [System.Collections.IDictionary]) {
        $own = $camps[0].Manifest.Report['ActionHelp']
        if ($own -is [System.Collections.IDictionary] -and "$($own[$Action])") { return "$($own[$Action])" }
    }
    "$($IceActionHelp[$Action])"
}

function Get-IceReportLegend {
    # The box that explains the words of a campaign (manifest Report.Legend), one per campaign that has one; '' without.
    param($Campaign)
    $camps = @($Campaign | Where-Object { $_ })
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in $camps) {
        $l = if ($c.Manifest.Report -is [System.Collections.IDictionary]) { $c.Manifest.Report['Legend'] }
        if ($l -isnot [System.Collections.IDictionary]) { continue }
        $title = if ($camps.Count -gt 1) { "$($c.Id): $($l['Title'])" } else { "$($l['Title'])" }
        [void]$sb.AppendFormat('<section class="legend"><h2>{0}</h2><div class="scroll"><table><thead><tr>', (ConvertTo-IceHtmlText $title))
        foreach ($h in @($l['Headers'])) { [void]$sb.AppendFormat('<th>{0}</th>', (ConvertTo-IceHtmlText $h)) }
        [void]$sb.Append('</tr></thead><tbody>')
        foreach ($r in @($l['Rows'])) {
            [void]$sb.Append('<tr>')
            foreach ($t in @($r['Cells'])) { [void]$sb.AppendFormat('<td>{0}</td>', (ConvertTo-IceHtmlText $t)) }
            [void]$sb.Append('</tr>')
        }
        [void]$sb.Append('</tbody></table></div>')
        $notes = @($l['Notes'] | Where-Object { "$_" })
        if ($notes.Count) {
            [void]$sb.Append('<ul>')
            foreach ($t in $notes) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-IceHtmlText $t)) }
            [void]$sb.Append('</ul>')
        }
        if ("$($l['Source'])" -match '^https://') { [void]$sb.AppendFormat('<p>Source: <a href="{0}">{0}</a></p>', (ConvertTo-IceHtmlText $l['Source'])) }
        [void]$sb.Append('</section>')
    }
    $sb.ToString()
}

function Get-IceHuntLevel {
    # Colour level of a hunt status.
    param([string]$Status)
    switch ($Status) {
        'INVESTIGATE' { 'bad' }
        'TRIAGE LEADS' { 'warn' }
        'INCOMPLETE / NO INDICATORS OBSERVED' { 'warn' }
        'NOT RUN' { 'mute' }
        default { 'good' }
    }
}

function Get-IceHuntCell {
    # The hunt column of the server table: status, the short evidence and what could not be checked.
    param($Verdict)
    $st = if ($Verdict.HuntStatus) { "$($Verdict.HuntStatus)" } else { 'NOT RUN' }
    $cell = Get-IceBadge $st (Get-IceHuntLevel $st)
    if ($Verdict.HuntEvidence) { $cell += '<span class="sub">{0}</span>' -f (ConvertTo-IceHtmlText $Verdict.HuntEvidence) }
    if ($Verdict.HuntQueries) { $cell += '<span class="sub">Defender KQL: {0}</span>' -f (Get-IceHuntQueryLink $Verdict.HuntQueries) }
    if ($Verdict.HuntGaps) { $cell += '<span class="sub" title="Not checked by the hunt on this server">Not checked: {0}</span>' -f (ConvertTo-IceHtmlText $Verdict.HuntGaps) }
    $cell
}

function New-IceHtmlReport {
    # The HTML report. Verdict must already be in report order (Get-IceSortedVerdict).
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()]$Verdict,
        [Parameter(Mandatory = $true)]$Campaign,
        [Parameter(Mandatory = $true)]$Build,
        [switch]$LocalOnly,
        [string]$LocalName = $env:COMPUTERNAME,
        [ValidateSet('Present', 'Exposed', 'Unknown', 'All')][string]$View = 'Present',
        [switch]$Live,
        [int]$Expected = 0,
        [int]$RefreshSeconds = 15
    )
    $list = @($Verdict)
    $camps = @($Campaign)
    $total = $list.Count
    $sb = New-Object System.Text.StringBuilder
    $tool = Get-IceScanTool $Build
    $huntRun = @($list | Where-Object { $_.Hunt -and $_.Hunt.Run }).Count -gt 0
    # Hunt campaigns only: no hunt areas of vulnerability campaigns, so no common window to name.
    $huntOnly = -not @($camps | Where-Object { -not (Test-IceHuntCampaign $_) }).Count

    [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    if ($Live) { [void]$sb.AppendFormat('<meta http-equiv="refresh" content="{0}">', [Math]::Max(5, $RefreshSeconds)) }
    [void]$sb.AppendFormat('<meta name="generator" content="{0}"><title>IceTriage - {1}</title>{2}</head><body>', (ConvertTo-IceHtmlText $tool), (Get-Date -Format 'yyyy-MM-dd'), (Get-IceReportStyle))
    [void]$sb.AppendFormat('<header><h1>IceTriage</h1><p>Triage of selected high-impact vulnerabilities &middot; generated {0} &middot; {1} server(s) &middot; {2}</p>{3}</header><main>',
        (Get-Date -Format 'yyyy-MM-dd HH:mm'), $total, (ConvertTo-IceHtmlText $tool), (Get-IceCampaignHeader $camps))

    if ($Live) {
        [void]$sb.AppendFormat('<section class="notice"><b>Live report: {0} of {1} server(s) done.</b> The run is still going; this page refreshes every {2} s (the view and filter reset). The final report replaces it when the run ends.</section>',
            $total, $(if ($Expected -gt 0) { $Expected } else { '?' }), [Math]::Max(5, $RefreshSeconds))
    }
    if ($LocalOnly) {
        [void]$sb.AppendFormat('<section class="notice"><b>Local run only.</b> This report covers <b>{0}</b>, the computer the script ran on. To assess more servers, run it with a server list or AD discovery:<br><code>.\Invoke-IceTriage.ps1 -ComputerName web01,web02</code> &nbsp;or&nbsp; <code>.\Invoke-IceTriage.ps1 -DiscoverADServers [-SearchBase "OU=Servers,DC=contoso,DC=local"]</code></section>',
            (ConvertTo-IceHtmlText $LocalName))
    }

    # ---- Status: one tile per action, and a bar in priority order ----
    [void]$sb.Append('<section><h2>Status</h2>')
    $attention = @($list | Where-Object { (Get-IceActionLevel $_.Action) -in 'bad', 'warn' }).Count
    [void]$sb.AppendFormat('<p class="headline"><b>{0} of {1}</b> server(s) need attention</p>', $attention, $total)
    if ($total) {
        $colors = @{ bad = 'var(--bad)'; warn = 'var(--warn)'; info = 'var(--info)'; good = 'var(--good)' }
        [void]$sb.Append('<div class="bar">')
        foreach ($a in $IceActionOrder) {
            $n = @($list | Where-Object { $_.Action -eq $a }).Count
            if ($n) { [void]$sb.AppendFormat('<span style="width:{0}%;background:{1}" title="{2}">{3}</span>', (Format-IceNumber (100.0 * $n / $total) 2), $colors[(Get-IceActionLevel $a)], (ConvertTo-IceHtmlText $a), $n) }
        }
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append('<div class="tiles">')
    foreach ($a in $IceActionOrder) {
        $n = @($list | Where-Object { $_.Action -eq $a }).Count
        if (-not $n) { continue }
        [void]$sb.AppendFormat('<div class="tile {0}" data-action="{1}"><strong>{2}</strong><span>{1}</span><small>{3}</small></div>', (Get-IceActionLevel $a), (ConvertTo-IceHtmlText $a), $n, (ConvertTo-IceHtmlText (Get-IceActionHelpText $camps $a)))
    }
    [void]$sb.Append('</div></section>')

    # ---- The words of the campaigns, explained before the table that uses them ----
    [void]$sb.Append((Get-IceReportLegend $camps))

    # ---- Server table ----
    $viewState = @(foreach ($v in $list) { Get-IceViewState $v })
    $count = @{
        Present = @($viewState | Where-Object { $_.Present -eq 'yes' }).Count
        Exposed = @($viewState | Where-Object { $_.Exposed -eq 'yes' }).Count
        Unknown = @($viewState | Where-Object { $_.Present -eq 'unknown' -or $_.Exposed -eq 'unknown' }).Count
        All     = $total
    }
    $row = 0
    $labels = Get-IceViewLabel $camps
    [void]$sb.AppendFormat('<section><h2>Servers</h2><div class="toolbar"><div class="seg" id="view" data-default="{0}" data-unknown="&quot;{1}&quot;">', $View, (ConvertTo-IceHtmlText $labels.Unknown))
    foreach ($k in 'Present', 'Exposed', 'Unknown', 'All') { [void]$sb.AppendFormat('<button type="button" data-view="{0}">{1}<span>{2}</span></button>', $k, (ConvertTo-IceHtmlText $labels[$k]), $count[$k]) }
    [void]$sb.Append('</div><input id="q" type="search" placeholder="Filter servers, actions, OS ..."><span class="muted">Click a tile to filter by action, a column header to sort.</span></div><p class="hidden-note" id="hiddenNote"></p>')
    [void]$sb.Append('<div class="scroll"><table id="main"><thead><tr><th>Server</th><th>Action</th>')
    # One column per campaign: its action, or for a hunt campaign its hunt status.
    if ($camps.Count -gt 1) { foreach ($c in $camps) { [void]$sb.AppendFormat('<th>{0}</th>', (ConvertTo-IceHtmlText $c.Id)) } }
    # The columns of the campaign itself, when it is the only one; with several campaigns they are in the server details.
    $ownColumns = @(if ($camps.Count -eq 1) { Get-IceReportColumn $camps[0] })
    foreach ($c in $ownColumns) { [void]$sb.AppendFormat('<th>{0}</th>', (ConvertTo-IceHtmlText $c.Title)) }
    if ($huntRun) { [void]$sb.Append('<th>Threat hunt</th>') }
    [void]$sb.Append('<th>OS</th><th>Build</th><th>Last boot</th><th>Reboot pending</th><th>Probes</th><th>Manual checks</th></tr></thead><tbody>')
    foreach ($v in $list) {
        $lvl = Get-IceActionLevel $v.Action
        $anchor = 'srv-' + (Get-IceSafeName $v.ComputerName)
        $vs = $viewState[$row]; $row++
        $expShort = switch ($vs.Exposed) { 'yes' { 'exposed' } 'no' { 'not exposed' } default { 'exposure unknown' } }
        [void]$sb.AppendFormat('<tr class="row-{0}" data-action="{1}" data-present="{6}" data-exposed="{7}"><td><a href="#{2}">{3}</a><span class="sub">{8}</span></td><td data-sort="{4:D2}">{5}</td>',
            $lvl, (ConvertTo-IceHtmlText $v.Action), $anchor, (ConvertTo-IceHtmlText $v.ComputerName), (Get-IceActionRank $v.Action), (Get-IceBadge $v.Action $lvl), $vs.Present, $vs.Exposed, $expShort)
        if ($camps.Count -gt 1) {
            foreach ($c in $camps) {
                if (Test-IceHuntCampaign $c) {
                    $hv = @($v.HuntCampaigns | Where-Object { $_ -and $_.Id -eq $c.Id }) | Select-Object -First 1
                    $hst = if ($hv) { "$($hv.Status)" } else { 'NOT RUN' }
                    [void]$sb.AppendFormat('<td data-sort="{0:D2}">{1}</td>', (Get-IceHuntStatusRank $hst), (Get-IceBadge $hst (Get-IceHuntLevel $hst)))
                    continue
                }
                $cv = @($v.Campaigns | Where-Object { $_.Id -eq $c.Id }) | Select-Object -First 1
                $ca = if ($cv) { $cv.Action } else { '' }
                [void]$sb.AppendFormat('<td data-sort="{0:D2}">{1}</td>', (Get-IceActionRank $ca), $(if ($ca) { Get-IceBadge $ca (Get-IceActionLevel $ca) } else { '' }))
            }
        }
        if ($ownColumns.Count) {
            $cv = @($v.Campaigns | Where-Object { $_ -and $_.Id -eq $camps[0].Id }) | Select-Object -First 1
            foreach ($c in $ownColumns) { [void]$sb.AppendFormat('<td>{0}</td>', (ConvertTo-IceHtmlText (Get-IceReportColumnValue $cv $c.Name))) }
        }
        if ($huntRun) { [void]$sb.AppendFormat('<td data-sort="{0:D2}">{1}</td>', (Get-IceHuntStatusRank $v.HuntStatus), (Get-IceHuntCell $v)) }
        $rp = Get-IceYesNo $v.RebootPending
        $probeCell = if ($v.ProbesNotOk) { Get-IceBadge ('{0} of {1} not OK' -f $v.ProbesNotOk, ($v.ProbesOk + $v.ProbesNotOk)) 'warn' } elseif ($v.ProbesOk) { Get-IceBadge ('{0} OK' -f $v.ProbesOk) 'good' } else { Get-IceBadge 'none' 'mute' }
        [void]$sb.AppendFormat('<td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>',
            (ConvertTo-IceHtmlText $v.OS), (ConvertTo-IceHtmlText $v.Build), (ConvertTo-IceHtmlText $v.LastBoot),
            $(if ($rp -eq 'YES') { Get-IceBadge 'YES' 'warn' } else { ConvertTo-IceHtmlText $rp }), $probeCell, @($v.ManualChecks).Count)
    }
    [void]$sb.Append('</tbody></table></div></section>')

    # ---- Windows support and settings, after the server table: information next to the verdicts, not one of them ----
    [void]$sb.Append((Get-IceLifecycleSection $list))
    [void]$sb.Append((Get-IceSettingSection $list))

    # ---- Per-server details ----
    [void]$sb.Append('<section><h2>Server details</h2>')
    foreach ($v in $list) {
        $anchor = 'srv-' + (Get-IceSafeName $v.ComputerName)
        [void]$sb.AppendFormat('<details id="{0}"><summary>{1} <span>&middot; {2}</span></summary>', $anchor, (ConvertTo-IceHtmlText $v.ComputerName), (ConvertTo-IceHtmlText $v.Action))
        [void]$sb.AppendFormat('<div class="kv"><b>Reached as</b><span>{0}</span><b>Collected</b><span>{1}</span><b>Transport</b><span>{2}</span><b>Elevated</b><span>{3}</span><b>OS</b><span>{4}</span><b>Build</b><span>{5}</span><b>Last boot</b><span>{6}</span>',
            (ConvertTo-IceHtmlText $v.Target), (ConvertTo-IceHtmlText $v.CollectedAt), (ConvertTo-IceHtmlText $v.Transport), (ConvertTo-IceHtmlText (Get-IceYesNo $v.Elevated)),
            (ConvertTo-IceHtmlText $v.OS), (ConvertTo-IceHtmlText $v.Build), (ConvertTo-IceHtmlText $v.LastBoot))
        if ($v.Lifecycle) { [void]$sb.AppendFormat('<b>Windows support</b><span>{0} {1}</span>', (Get-IceBadge $v.Lifecycle.State (Get-IceLifecycleLevel $v.Lifecycle.State)), (ConvertTo-IceHtmlText $v.Lifecycle.Text)) }
        if ($v.Settings) {
            [void]$sb.AppendFormat('<b>Windows Firewall</b><span>{0} {1}</span><b>Auditing</b><span>{2}</span>', (Get-IceBadge $v.Settings.Firewall (Get-IceSettingLevel $v.Settings.Firewall)), (ConvertTo-IceHtmlText $v.Settings.FirewallText), (ConvertTo-IceHtmlText $v.Settings.AuditText))
        }
        if ($v.ScanError) { [void]$sb.AppendFormat('<b>Error</b><span>{0}</span>', (ConvertTo-IceHtmlText $v.ScanError)) }
        [void]$sb.Append('</div>')
        if (@($v.Campaigns).Count) {
            [void]$sb.Append('<h3>Campaigns</h3><table><thead><tr><th>Campaign</th><th>Action</th><th>Exposure</th><th>States</th></tr></thead><tbody>')
            foreach ($cv in @($v.Campaigns)) {
                $states = @(foreach ($k in @($cv.States.Keys)) { '{0}: {1}' -f $k, $cv.States[$k] }) -join ', '
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-IceHtmlText $cv.Id), (Get-IceBadge $cv.Action (Get-IceActionLevel $cv.Action)), (ConvertTo-IceHtmlText $cv.Exposure), (ConvertTo-IceHtmlText $states))
            }
            [void]$sb.Append('</tbody></table>')
            foreach ($cv in @($v.Campaigns)) {
                $cols = @(Get-IceReportColumn (@($camps | Where-Object { $_.Id -eq $cv.Id }) | Select-Object -First 1) | Where-Object { Get-IceReportColumnValue $cv $_.Name })
                if (-not $cols.Count) { continue }
                [void]$sb.AppendFormat('<h3>{0}</h3><div class="kv">', (ConvertTo-IceHtmlText $cv.Id))
                foreach ($c in $cols) { [void]$sb.AppendFormat('<b>{0}</b><span>{1}</span>', (ConvertTo-IceHtmlText $c.Title), (ConvertTo-IceHtmlText (Get-IceReportColumnValue $cv $c.Name))) }
                [void]$sb.Append('</div>')
            }
        }
        if ($v.Hunt -and $v.Hunt.Run) {
            $hs = $v.Hunt
            [void]$sb.AppendFormat('<h3>Threat hunt ({0}{1})</h3><p>{2} <b>Strong signals:</b> {3} &middot; <b>Leads:</b> {4}{5}</p>',
                $(if ($huntOnly) { 'hunt campaigns' } else { 'since ' + (ConvertTo-IceHtmlText (Format-IceTime $hs.Since)) }), $(if ($hs.Deep) { ', deep' } else { '' }), (Get-IceBadge $v.HuntStatus (Get-IceHuntLevel $v.HuntStatus)), ($hs.Strong + (@($v.HuntCampaigns | Where-Object { $_ } | ForEach-Object { [int]$_.Strong }) | Measure-Object -Sum).Sum), $hs.Leads,
                $(if ($v.HuntGaps) { '<br><b>Not checked:</b> ' + (ConvertTo-IceHtmlText $v.HuntGaps) } else { '' }) + $(if ($v.HuntQueries) { '<br><b>Defender for Endpoint queries:</b> ' + (Get-IceHuntQueryLink $v.HuntQueries) } else { '' }))
            $hcs = @($v.HuntCampaigns | Where-Object { $_ -and $_.Run })
            # The evidence of the vulnerability campaigns' hunt and of every hunt campaign, as in Evidence.csv.
            $evRows = @(@($hs.Evidence | Where-Object { $_ }) + @($hcs | ForEach-Object { @($_.Evidence) } | Where-Object { $_ }))
            if ($evRows.Count) {
                [void]$sb.Append('<table><thead><tr><th>Id</th><th>Signal</th><th>Time</th><th>What</th><th>Where to look</th></tr></thead><tbody>')
                foreach ($e in $evRows) {
                    [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td class="nw">{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-IceHtmlText $e.EvidenceId), (ConvertTo-IceHtmlText $e.Signal), (ConvertTo-IceHtmlText $e.Time), (ConvertTo-IceHtmlText $e.What), (ConvertTo-IceHtmlText (("$($e.WhereToLook)" + $(if ("$($e.Detail)" -and "$($e.RuleId)") { ' (' + $e.Detail + ')' } else { '' })))))
                }
                [void]$sb.Append('</tbody></table>')
            }
            if ($hcs.Count) {
                [void]$sb.Append('<table><thead><tr><th>Hunt campaign</th><th>Status</th><th>Window (UTC)</th><th>Evidence</th><th>Not checked</th></tr></thead><tbody>')
                foreach ($hc in $hcs) {
                    $win = if ($hc.Window) { '{0} to {1}' -f $hc.Window.EffectiveStartUtc, $hc.Window.EffectiveEndUtc } else { '' }
                    [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td class="nw">{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-IceHtmlText $hc.Id), (Get-IceBadge $hc.Status (Get-IceHuntLevel $hc.Status)), (ConvertTo-IceHtmlText $win),
                        @($hc.Evidence | Where-Object { $_ }).Count, (ConvertTo-IceHtmlText (@($hc.Gaps) -join '; ')))
                }
                [void]$sb.Append('</tbody></table>')
            }
            $cov = @(@($hs.Coverage) + @($hcs | ForEach-Object { @($_.Coverage) }) | Where-Object { $_ })
            if ($cov.Count) {
                [void]$sb.Append('<table><thead><tr><th>Area</th><th>Coverage</th><th>Count</th><th>Detail</th></tr></thead><tbody>')
                foreach ($c in $cov) {
                    $cl = switch ($c.State) { 'OK' { 'good' } 'LIMITED' { 'warn' } 'NOT RUN' { 'mute' } default { 'bad' } }
                    [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-IceHtmlText $c.Area), (Get-IceBadge $c.State $cl), $c.Count, (ConvertTo-IceHtmlText $c.Detail))
                }
                [void]$sb.Append('</tbody></table>')
            }
        }
        if (@($v.ManualChecks).Count) {
            [void]$sb.Append('<h3>Manual checks</h3><ul>')
            foreach ($m in @($v.ManualChecks)) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-IceHtmlText $m)) }
            [void]$sb.Append('</ul>')
        }
        if (@($v.Notes).Count) {
            [void]$sb.Append('<h3>Notes</h3><ul>')
            foreach ($n in @($v.Notes)) { [void]$sb.AppendFormat('<li>{0}</li>', (ConvertTo-IceHtmlText $n)) }
            [void]$sb.Append('</ul>')
        }
        if (@($v.Probes).Count) {
            [void]$sb.Append('<h3>Probes</h3><table><thead><tr><th>Probe</th><th>Version</th><th>State</th><th>Seconds</th><th>Detail</th></tr></thead><tbody>')
            foreach ($p in @($v.Probes)) {
                $pl = switch ($p.State) { 'OK' { 'good' } 'NOT APPLICABLE' { 'mute' } 'LIMITED' { 'warn' } default { 'bad' } }
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-IceHtmlText $p.Id), (ConvertTo-IceHtmlText $p.Version), (Get-IceBadge $p.State $pl),
                    $(if ($null -ne $p.Seconds) { Format-IceNumber ([double]$p.Seconds) 2 } else { '' }), (ConvertTo-IceHtmlText $p.Detail))
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</details>')
    }
    [void]$sb.Append('</section>')

    # ---- -DeepHunt findings (all servers), HIGH first ----
    $allFind = @(foreach ($v in $list) { if ($v.Hunt -and $v.Hunt.Run) { foreach ($f in @($v.Hunt.Findings | Where-Object { $_ })) { [pscustomobject]@{ Server = $v.ComputerName; Level = "$($f.Level)"; Time = "$($f.Time)"; Type = $f.Type; Source = $f.Source; Detail = $f.Detail } } } })
    if ($allFind.Count) {
        $showMax = 300
        [void]$sb.AppendFormat('<section><h2>Threat-hunt findings</h2><p class="muted">{0} finding(s) from -DeepHunt, HIGH first{1}. Log matches and recently changed files are leads, not confirmed attacks; a clean result is not proof of no compromise. Raw HTTP requests are not exported (line number and hash only). The full list is in Findings.csv.</p><div class="scroll"><table><thead><tr><th>Server</th><th>Level</th><th>Time</th><th>Type</th><th>Source</th><th>Detail</th></tr></thead><tbody>',
            $allFind.Count, $(if ($allFind.Count -gt $showMax) { ", first $showMax shown" } else { '' }))
        foreach ($f in @($allFind | Sort-Object @{ Expression = { if ($_.Level -eq 'HIGH') { 0 } else { 1 } } }, Server, Time | Select-Object -First $showMax)) {
            [void]$sb.AppendFormat('<tr><td class="nw">{0}</td><td>{1}</td><td class="nw">{2}</td><td>{3}</td><td><code>{4}</code></td><td>{5}</td></tr>',
                (ConvertTo-IceHtmlText $f.Server), (Get-IceBadge $f.Level $(if ($f.Level -eq 'HIGH') { 'bad' } else { 'info' })), (ConvertTo-IceHtmlText (Format-IceTime $f.Time)), (ConvertTo-IceHtmlText $f.Type), (ConvertTo-IceHtmlText $f.Source), (ConvertTo-IceHtmlText $f.Detail))
        }
        [void]$sb.Append('</tbody></table></div></section>')
    }

    # ---- Defender for Endpoint queries (once; servers link to them) ----
    $lib = @(Get-IceHuntQueryLibrary $camps)
    if ($huntRun -and $lib.Count) {
        [void]$sb.Append('<section id="kql"><h2>Follow-up queries for Microsoft Defender for Endpoint</h2><p class="muted">Advanced hunting (Microsoft Defender XDR, 30 days of data). Each server links to the queries that fit it (column Threat hunt, server details, HuntQueries in Summary.csv). Run one query at a time; in queries that start with <code>let server</code> only that line has to be changed. Also saved as Hunt-Queries.kql. Results are leads for triage, not proof.</p>')
        foreach ($q in $lib) {
            $qid = Get-IceSafeName "$($q.Id)"
            $users = @($list | Where-Object { @("$($_.HuntQueries)" -split ',\s*') -contains "$($q.Id)" }).Count
            $usersText = if (@($q.Tags) -contains 'fleet' -and -not $users) { 'run once for all servers' } else { '{0} server(s) refer to it' -f $users }
            [void]$sb.AppendFormat('<div id="kql-{0}"><h3>{1}: {2} <span class="muted">({3})</span> <button type="button" class="cp" data-for="kqlt-{0}">Copy</button></h3><p>{4}</p><pre id="kqlt-{0}">{5}</pre><p class="muted">{6} Source: {7}</p></div>',
                $qid, (ConvertTo-IceHtmlText $q.Id), (ConvertTo-IceHtmlText $q.Title), $usersText, (ConvertTo-IceHtmlText $q.Use), (ConvertTo-IceHtmlText (Get-IceHuntQueryText $q)), (ConvertTo-IceHtmlText $q.Notes), (ConvertTo-IceHtmlText $q.Source))
        }
        [void]$sb.Append('</section>')
    }

    # ---- Campaigns: the events, their CVEs and sources ----
    [void]$sb.Append('<section><h2>Campaigns</h2>')
    foreach ($c in $camps) {
        $m = $c.Manifest
        [void]$sb.AppendFormat('<h3>{0} &middot; {1} <span class="muted">(version {2}, {3})</span></h3>', (ConvertTo-IceHtmlText $c.Id), (ConvertTo-IceHtmlText $m.Title), (ConvertTo-IceHtmlText $m.Version), (ConvertTo-IceHtmlText $m.Status))
        if (@($m.Why).Count) { [void]$sb.AppendFormat('<p>Why a campaign: {0}</p>', (ConvertTo-IceHtmlText (@($m.Why) -join '; '))) }
        $cves = @($m.Cves | Where-Object { $_ -and $_.Id })
        if ($cves.Count) {
            [void]$sb.Append('<table><thead><tr><th>CVE</th><th>CVSS</th><th>CISA KEV</th><th>Exploited</th><th>Sources</th></tr></thead><tbody>')
            foreach ($cve in $cves) {
                $links = @(foreach ($u in @($cve.Sources)) { if ("$u" -match '^https://') { '<a href="{0}">{0}</a>' -f (ConvertTo-IceHtmlText $u) } else { ConvertTo-IceHtmlText $u } }) -join '<br>'
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>', (ConvertTo-IceHtmlText $cve.Id),
                    $(if ($cve.Cvss) { Format-IceNumber ([double]$cve.Cvss) 1 } else { '' }), (Get-IceYesNo ([bool]$cve.Kev)), (Get-IceYesNo ([bool]$cve.Exploited)), $links)
            }
            [void]$sb.Append('</tbody></table>')
        }
        elseif (Test-IceHuntCampaign $c) {
            [void]$sb.AppendFormat('<p class="muted">Hunt campaign: no CVE verdicts of its own; it looks for later activity with -ThreatHunt or -DeepHunt. Hunt window from {0} (UTC) unless -HuntDays is given, at most 90 days back.{1}</p>',
                (ConvertTo-IceHtmlText "$($m.Hunt.StartUtc)"), $(if (@($m['Related'] | Where-Object { $_ }).Count) { ' Meant to be built with ' + (ConvertTo-IceHtmlText (@($m['Related']) -join ', ')) + '.' } else { '' }))
            # The hunt rules of the campaign: only a validated rule can alarm (Design 6.4).
            $hr = @($c['HuntRules'] | Where-Object { $_ })
            if ($hr.Count) {
                [void]$sb.AppendFormat('<p class="muted">Hunt rules {0}, indicators {1}. Only a validated rule can make a server INVESTIGATE; a draft rule is evaluated only with -HuntRuleValidation (Hunt-Validation.csv).</p>',
                    (ConvertTo-IceHtmlText "$($c['Catalog'].RulesVersion)"), (ConvertTo-IceHtmlText "$($c['Catalog'].IndicatorsVersion)"))
                [void]$sb.Append('<table><thead><tr><th>Rule</th><th>Version</th><th>Status</th><th>Strength</th><th>Title</th><th>Limitations</th><th>Sources</th></tr></thead><tbody>')
                foreach ($rule in $hr) {
                    $links = @(foreach ($s in @($rule.Sources)) { '<a href="{0}">{0}</a>' -f (ConvertTo-IceHtmlText $s.Url) }) -join '<br>'
                    [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td></tr>', (ConvertTo-IceHtmlText $rule.RuleId), (ConvertTo-IceHtmlText $rule.RuleVersion),
                        (ConvertTo-IceHtmlText $rule.Status), (ConvertTo-IceHtmlText $rule.Strength), (ConvertTo-IceHtmlText $rule.Title), (ConvertTo-IceHtmlText $rule.Limitations), $links)
                }
                [void]$sb.Append('</tbody></table>')
            }
        }
        else { [void]$sb.Append('<p class="muted">No CVEs in this campaign.</p>') }
        foreach ($name in @($c.Matrices.Keys)) {
            $mx = $c.Matrices[$name]
            [void]$sb.AppendFormat('<p class="muted">Matrix {0}: version {1}, built {2}, {3} row(s).</p>', (ConvertTo-IceHtmlText $name), (ConvertTo-IceHtmlText $mx.MatrixVersion), (ConvertTo-IceHtmlText $mx.Built), @($mx.Rows).Count)
        }
    }
    [void]$sb.Append('</section>')

    # ---- Build stamp ----
    [void]$sb.Append('<section><h2>Build</h2><div class="kv">')
    if ("$($Build.Release)") { [void]$sb.AppendFormat('<b>Release</b><span>{0}</span>', (ConvertTo-IceHtmlText ("$($Build.ReleaseName) $($Build.Release)").Trim())) }
    [void]$sb.AppendFormat('<b>Build</b><span>{0}</span><b>Engine</b><span>{1}</span><b>Built</b><span>{2}</span><b>Fact schema</b><span>{3}</span></div>',
        (ConvertTo-IceHtmlText $Build.BuildId), (ConvertTo-IceHtmlText $Build.Engine), (ConvertTo-IceHtmlText $Build.Built), (ConvertTo-IceHtmlText $Build.FactSchema))
    [void]$sb.Append('<h3>Components</h3><table><thead><tr><th>Type</th><th>Id</th><th>Version</th></tr></thead><tbody>')
    foreach ($comp in @($Build.Components)) {
        [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>', (ConvertTo-IceHtmlText $comp.Type), (ConvertTo-IceHtmlText $comp.Id), (ConvertTo-IceHtmlText $comp.Version))
    }
    [void]$sb.Append('</tbody></table>')
    $cats = @($Build.Catalogs)
    if ($cats.Count) {
        [void]$sb.Append('<h3>Catalogs</h3><table><thead><tr><th>Catalog</th><th>Version</th><th>Built</th><th>SHA256</th></tr></thead><tbody>')
        foreach ($cat in $cats) { [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td><code>{3}</code></td></tr>', (ConvertTo-IceHtmlText $cat.Id), (ConvertTo-IceHtmlText $cat.Version), (ConvertTo-IceHtmlText $cat.Built), (ConvertTo-IceHtmlText $cat.Sha256)) }
        [void]$sb.Append('</tbody></table>')
    }
    else { [void]$sb.Append('<p class="muted">No catalogs embedded in this build.</p>') }
    [void]$sb.Append('</section></main>')

    [void]$sb.AppendFormat('<footer>{0}. Based on NemesIIS Triage 1.1.1, which is based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT), https://github.com/peterschmidtdk/NemesIIS-Scan. Verdicts are computed from collected facts; a probe that could not read is a blind spot, never proof of a clean server.</footer>', (ConvertTo-IceHtmlText $tool))
    [void]$sb.Append((Get-IceReportScript))
    [void]$sb.Append('</body></html>')
    $sb.ToString()
}
#endregion

#region core/Export.ps1 ------------------------------------------------------------------------------------------
# Full export (-FullExport): every fact and every verdict as CSV, for analysis in Excel or another tool. Derived from
# NemesIIS Triage 1.1.1 (-FullExport), based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT).
# Full-Results.csv: one row per server (verdict, campaign actions and states, probe states, the scalar facts of every
# probe). Full\<table>.csv: one row per item of every list of objects, with ComputerName first. Lists of plain values
# are joined with '; '; deeper lists and objects are written as compact JSON.
# Live output (-LiveReport): Live\<server>.json and Live-Summary.csv per finished server, and a self-refreshing report.

function ConvertTo-IceFlatValue {
    # One value as CSV text. $Table is the name of the Full\ table for a list of objects at the top level, or ''.
    param($Value, [string]$Table = '')
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss', $inv) }
    if ($Value -is [DateTimeOffset]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss zzz', $inv) }
    if ($Value -is [bool]) { return "$Value" }
    if ($Value -is [IFormattable] -and $Value -is [ValueType]) { return $Value.ToString($null, $inv) }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary]) {
        $items = @($Value)
        if (-not $items.Count) { return '' }
        $complex = @($items | Where-Object { Test-IceComplexValue $_ })
        if (-not $complex.Count) { return (@($items | ForEach-Object { ConvertTo-IceFlatValue $_ }) -join '; ') }
        if ($Table) { return ('{0} row(s) - see Full\{1}.csv' -f $items.Count, $Table) }
    }
    try { ConvertTo-Json -InputObject $Value -Compress -Depth 6 } catch { "$Value" }
}

function Test-IceComplexValue {
    # True for objects and dictionaries (not strings, numbers, booleans or times).
    param($Value)
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) { return $false }
    if ($Value -is [System.Collections.IDictionary]) { return $true }
    $Value -isnot [System.Collections.IEnumerable]
}

function Get-IceMemberList {
    # Name/value pairs of a dictionary or an object, in their own order.
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [System.Collections.IDictionary]) { return @(foreach ($k in @($Value.Keys)) { [pscustomobject]@{ Name = "$k"; Value = $Value[$k] } }) }
    @(foreach ($p in $Value.PSObject.Properties) { [pscustomobject]@{ Name = $p.Name; Value = $p.Value } })
}

function Add-IceFullTableRow {
    # Adds the items of one list to a Full\ table: one row per item, ComputerName first. A list without items makes no table.
    param([Parameter(Mandatory = $true)][hashtable]$Tables, [Parameter(Mandatory = $true)][string]$Table, [string]$Computer, $Items, [hashtable]$Extra = @{})
    if (-not @($Items | Where-Object { $null -ne $_ }).Count) { return }
    if (-not $Tables.ContainsKey($Table)) { $Tables[$Table] = @{ Columns = New-Object System.Collections.Generic.List[string]; Rows = New-Object System.Collections.Generic.List[object] } }
    $t = $Tables[$Table]
    foreach ($item in @($Items)) {
        if ($null -eq $item) { continue }
        $row = [ordered]@{ ComputerName = $Computer }
        foreach ($k in @($Extra.Keys | Sort-Object)) { $row[$k] = "$($Extra[$k])" }
        if (Test-IceComplexValue $item) { foreach ($m in (Get-IceMemberList $item)) { $row[$m.Name] = ConvertTo-IceFlatValue $m.Value } }
        else { $row['Value'] = ConvertTo-IceFlatValue $item }
        foreach ($k in $row.Keys) { if (-not $t.Columns.Contains($k)) { $t.Columns.Add($k) } }
        $t.Rows.Add([pscustomobject]$row)
    }
}

function Export-IceFullResult {
    # Writes Full-Results.csv and Full\<table>.csv. $Fact and $Verdict are the lists of the run (any order).
    # Returns the number of servers and tables.
    param(
        $Fact,
        [Parameter(Mandatory = $true)]$Verdict,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Folder,
        [string]$Delimiter = ','
    )
    $byKey = @{}
    foreach ($f in @($Fact | Where-Object { $_ })) { $byKey["$($f.Meta.Target)|$(Get-IceServerName $f)"] = $f }
    $tables = @{}
    $columns = New-Object System.Collections.Generic.List[string]
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($v in @($Verdict | Where-Object { $_ })) {
        $name = "$($v.ComputerName)"
        $row = [ordered]@{}
        foreach ($p in 'ComputerName', 'Target', 'Action', 'OS', 'Build', 'LastBoot', 'RebootPending', 'HuntStatus', 'HuntEvidence', 'HuntGaps', 'HuntQueries', 'ProbesOk', 'ProbesNotOk', 'CollectedAt', 'Transport', 'Elevated', 'ScanSeconds', 'ScanError') {
            $row[$p] = ConvertTo-IceFlatValue $v.$p
        }
        $row['WindowsSupport'] = "$($v.Lifecycle.State)"
        $row['WindowsMainstreamEnd'] = "$($v.Lifecycle.MainstreamEnd)"
        $row['WindowsSupportEnd'] = "$($v.Lifecycle.SupportEnd)"
        $row['Firewall'] = "$($v.Settings.Firewall)"
        $row['AuditProcessCreation'] = "$($v.Settings.ProcessCreation)"
        $row['AuditCommandLine'] = "$($v.Settings.CommandLine)"
        $row['AuditLogon'] = "$($v.Settings.Logon)"
        $row['ManualChecks'] = @($v.ManualChecks).Count
        $row['Notes'] = @($v.Notes).Count
        foreach ($cv in @($v.Campaigns | Where-Object { $_ })) {
            $row["$($cv.Id).Action"] = "$($cv.Action)"
            $row["$($cv.Id).Exposure"] = "$($cv.Exposure)"
            foreach ($s in (Get-IceMemberList $cv.States)) { $row["$($cv.Id).$($s.Name)"] = "$($s.Value)" }
            Add-IceFullTableRow -Tables $tables -Table 'Verdict.Missing' -Computer $name -Items @($cv.Missing) -Extra @{ Campaign = "$($cv.Id)" }
        }
        foreach ($hc in @($v.HuntCampaigns | Where-Object { $_ })) {
            $row["$($hc.Id).HuntStatus"] = "$($hc.Status)"
            $row["$($hc.Id).HuntEvidenceCount"] = @($hc.Evidence | Where-Object { $_ }).Count
            $row["$($hc.Id).HuntGapCount"] = @($hc.Gaps | Where-Object { $_ }).Count
            if ($hc.Run) {
                Add-IceFullTableRow -Tables $tables -Table 'Verdict.HuntCampaignCoverage' -Computer $name -Items @($hc.Coverage) -Extra @{ Campaign = "$($hc.Id)" }
                Add-IceFullTableRow -Tables $tables -Table 'Verdict.HuntCampaignEvidence' -Computer $name -Items @($hc.Evidence) -Extra @{ Campaign = "$($hc.Id)" }
            }
        }
        foreach ($p in @($v.Probes | Where-Object { $_ })) { $row["$($p.Id).State"] = "$($p.State)" }
        Add-IceFullTableRow -Tables $tables -Table 'Verdict.ManualChecks' -Computer $name -Items @($v.ManualChecks)
        Add-IceFullTableRow -Tables $tables -Table 'Verdict.Notes' -Computer $name -Items @($v.Notes)
        Add-IceFullTableRow -Tables $tables -Table 'Verdict.Probes' -Computer $name -Items @($v.Probes)
        if ($v.Hunt -and $v.Hunt.Run) {
            Add-IceFullTableRow -Tables $tables -Table 'Verdict.HuntCoverage' -Computer $name -Items @($v.Hunt.Coverage)
            Add-IceFullTableRow -Tables $tables -Table 'Verdict.HuntEvidence' -Computer $name -Items @($v.Hunt.Evidence)
            Add-IceFullTableRow -Tables $tables -Table 'Verdict.HuntFindings' -Computer $name -Items @($v.Hunt.Findings)
        }
        $f = $byKey["$($v.Target)|$name"]
        if ($f -and $f.Probes) {
            foreach ($pp in $f.Probes.PSObject.Properties) {
                foreach ($m in (Get-IceMemberList $pp.Value.Data)) {
                    $table = "$($pp.Name).$($m.Name)"
                    $isList = $m.Value -is [System.Collections.IEnumerable] -and $m.Value -isnot [string] -and $m.Value -isnot [System.Collections.IDictionary]
                    if ($isList -and @(@($m.Value) | Where-Object { Test-IceComplexValue $_ }).Count) {
                        Add-IceFullTableRow -Tables $tables -Table $table -Computer $name -Items @($m.Value)
                    }
                    $row[$table] = ConvertTo-IceFlatValue $m.Value -Table $table
                }
            }
        }
        foreach ($k in $row.Keys) { if (-not $columns.Contains($k)) { $columns.Add($k) } }
        $rows.Add([pscustomobject]$row)
    }
    Write-IceCsv -Rows $rows.ToArray() -Columns $columns.ToArray() -Path $Path -Delimiter $Delimiter
    $null = New-Item -ItemType Directory -Path $Folder -Force -ErrorAction Stop
    foreach ($t in @($tables.Keys | Sort-Object)) {
        $file = Join-Path $Folder ((Get-IceSafeName $t) + '.csv')
        Write-IceCsv -Rows $tables[$t].Rows.ToArray() -Columns $tables[$t].Columns.ToArray() -Path $file -Delimiter $Delimiter
    }
    [pscustomobject]@{ Servers = $rows.Count; Tables = $tables.Count }
}

# ---- -LiveReport: every finished server at once, and a Report.html that refreshes itself during the run ----------------

function Save-IceLiveResult {
    # Writes Live\<server>.json (verdict and facts) and appends one row to Live-Summary.csv. Never throws: a failing live
    # write must not stop the run (the final reports are written as usual).
    param([Parameter(Mandatory = $true)]$Verdict, $Fact, [Parameter(Mandatory = $true)][string]$Folder, [string]$Delimiter = ',')
    try {
        $live = Join-Path $Folder 'Live'
        $null = New-Item -ItemType Directory -Path $live -Force -ErrorAction Stop
        $doc = [ordered]@{ Verdict = $Verdict; Facts = $Fact }
        ConvertTo-Json -InputObject $doc -Depth 20 | Set-Content -LiteralPath (Join-Path $live ((Get-IceSafeName $Verdict.ComputerName) + '.json')) -Encoding UTF8
        [pscustomobject][ordered]@{
            Time          = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
            ComputerName  = "$($Verdict.ComputerName)"
            Action        = "$($Verdict.Action)"
            Campaigns     = (@(@($Verdict.Campaigns | Where-Object { $_ } | ForEach-Object { '{0}: {1} ({2})' -f $_.Id, $_.Action, $_.Exposure }) +
                @($Verdict.HuntCampaigns | Where-Object { $_ } | ForEach-Object { '{0}: {1}' -f $_.Id, $_.Status })) -join '; ')
            OS            = "$($Verdict.OS)"
            Build         = "$($Verdict.Build)"
            RebootPending = Get-IceYesNo $Verdict.RebootPending
            HuntStatus    = "$($Verdict.HuntStatus)"
            ProbesNotOk   = $Verdict.ProbesNotOk
            ManualChecks  = @($Verdict.ManualChecks).Count
            ScanSeconds   = ConvertTo-IceFlatValue $Verdict.ScanSeconds
            ScanError     = "$($Verdict.ScanError)"
        } | Export-Csv -LiteralPath (Join-Path $Folder 'Live-Summary.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $Delimiter -Append
    }
    catch { Write-Warning "Live output failed for $($Verdict.ComputerName): $($_.Exception.Message)" }
}

function Update-IceLiveReport {
    # Rewrites Report.html from the servers finished so far when the interval has passed (or with -Force), through a
    # temporary file so a browser never reads half a page. $State: Folder, Campaign, Build, LocalOnly, View, Expected,
    # Interval, Open, Opened, Last (updated here). Never throws.
    param([Parameter(Mandatory = $true)][hashtable]$State, [AllowEmptyCollection()]$Verdict, [switch]$Force)
    if (-not $Force -and ((Get-Date) - $State.Last).TotalSeconds -lt $State.Interval) { return }
    try {
        $file = Join-Path $State.Folder 'Report.html'
        $tmp = "$file.tmp"
        New-IceHtmlReport -Verdict @(Get-IceSortedVerdict @($Verdict)) -Campaign $State.Campaign -Build $State.Build -LocalOnly:$State.LocalOnly -View $State.View -Live -Expected $State.Expected -RefreshSeconds $State.Interval |
            Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $file -Force
        $State.Last = Get-Date
        if ($State.Open -and -not $State.Opened) {
            $State.Opened = $true
            try { Invoke-Item -LiteralPath $file -ErrorAction Stop } catch { Write-Warning "Could not open the live report: $file" }
        }
    }
    catch { Write-Warning "Live report refresh failed: $($_.Exception.Message)" }
}
#endregion

#region core/Main.ps1 --------------------------------------------------------------------------------------------
# Main flow of the built script. Runs after the parameters, the embedded data ($IceBuild, $IceFactSchema, $IceCampaigns,
# $IceCampaignParameterNames, $IceCollect) and the core functions. Derived from NemesIIS Triage 1.1.1 (main region),
# based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT).

$iceTimer = [Diagnostics.Stopwatch]::StartNew()
$iceWssbProfiles = @($(if ($IceBuild.ContainsKey('Profiles')) { @($IceBuild.Profiles) } else { @() }))
$iceWssbProfile = @($iceWssbProfiles | Where-Object { $_.Id -eq 'WSSB' })[0]
$iceWssbOnly = [bool]($iceWssbProfile -and -not @($IceCampaigns).Count)
# Only a build with the profile has -WSSB. Read it from the bound parameters: without the parameter, $WSSB could be a
# variable of the caller's session.
$iceWssbRequested = $PSBoundParameters.ContainsKey('WSSB') -and [bool]$PSBoundParameters['WSSB']
$iceWssbActive = [bool]($iceWssbProfile -and $iceWssbRequested)
if ($iceWssbOnly -and -not $iceWssbRequested) { throw 'This WSSB-only build requires -WSSB; no collection or evaluation will run.' }
if ($iceWssbOnly -and $RMM) { throw 'RMM is not defined for WSSB-only builds in step 1. Run without -RMM.' }
if ($iceWssbActive -and @($IceCampaigns).Count -and $RMM) { throw 'RMM is not defined for combined WSSB builds in step 1. Run without -RMM or run campaigns without -WSSB.' }
if ($iceWssbOnly) {
    $iceWssbIrrelevantHunt = @('ThreatHunt', 'DeepHunt', 'HuntRuleValidation', 'HuntDays', 'HuntPattern', 'HuntIgnoreClient', 'MaxLogFiles', 'MaxLogMB', 'MaxWebFiles', 'MaxEvents') |
        Where-Object { $PSBoundParameters.ContainsKey($_) }
    if (@($iceWssbIrrelevantHunt).Count) {
        throw ('Hunt parameters are not allowed in a WSSB-only build: -' + (@($iceWssbIrrelevantHunt | ForEach-Object { $_ }) -join ', -') + '.')
    }
}
Write-Host (Get-IceScanTool $IceBuild) -ForegroundColor Cyan
foreach ($c in @($IceCampaigns)) { Write-Host ('  Campaign {0} {1}{2}: {3}' -f $c.Id, $c.Manifest.Version, $(if (Test-IceHuntCampaign $c) { ' (hunt)' } else { '' }), $c.Manifest.Title) -ForegroundColor DarkCyan }
# A build with hunt campaigns only has nothing to decide without a hunt (Design 12): stop before anything is collected.
$iceHunt = $ThreatHunt.IsPresent -or $DeepHunt.IsPresent
$iceHuntOnly = -not @(@($IceCampaigns) | Where-Object { -not (Test-IceHuntCampaign $_) }).Count
if ($iceHuntOnly -and -not $iceHunt -and -not $iceWssbOnly) { throw 'This build has hunt campaigns only (no patch verdicts): run it with -ThreatHunt or -DeepHunt.' }
# -HuntRuleValidation measures draft hunt rules in a pilot: it needs a hunt, and its matches never become verdicts.
if ($HuntRuleValidation -and -not $iceHunt) { throw '-HuntRuleValidation needs -ThreatHunt or -DeepHunt.' }

$iceTargets = Resolve-IceTarget -ComputerName $ComputerName -DiscoverADServers:$DiscoverADServers -SearchBase $SearchBase -SkipStale:$SkipStale -StaleDays $StaleDays
if ($iceTargets.LocalOnly) {
    Write-Host "`nLOCAL RUN: only $env:COMPUTERNAME is assessed." -ForegroundColor Yellow
    Write-Host '  To assess more servers, run with -ComputerName web01,web02 or -DiscoverADServers [-SearchBase].' -ForegroundColor Yellow
    Write-Host ''
}
else { Write-Host ('Targets: {0} ({1} remote, throttle {2})' -f $iceTargets.All.Count, $iceTargets.Remote.Count, $ThrottleLimit) -ForegroundColor Cyan }

# Options for the probes and rules: the build id, -Fast, the hunt (Hunt switches the opt-in hunt probes on; the window
# starts at the same moment on every server) and every opt-in parameter of the campaigns (switches as true/false,
# hashtables with string keys).
# Log patterns for hunt.weblogs (Get-IceHuntPatternSet): -HuntPattern or, with -DeepHunt, the Deep patterns of the
# campaigns; then the other patterns of the campaigns (manifest Hunt.Patterns).
if ($HuntPattern) {
    try { $null = New-Object Text.RegularExpressions.Regex -ArgumentList $HuntPattern }
    catch { throw "-HuntPattern is not a valid regular expression: $($_.Exception.Message)" }
}
$icePatterns = @(Get-IceHuntPatternSet -Campaign $IceCampaigns -HuntPattern $HuntPattern -Deep $DeepHunt.IsPresent)
# The hunt window ends now on every server. Hunt campaigns have a window of their own (Get-IceHuntWindow): from the
# campaign start, unless -HuntDays is given explicitly; the -HuntDays window of the vulnerability campaigns is unchanged.
$iceNow = [DateTimeOffset]::Now
$iceHuntCampaigns = @(foreach ($c in @($IceCampaigns | Where-Object { Test-IceHuntCampaign $_ })) {
        [ordered]@{ Id = "$($c.Id)"; Window = (Get-IceHuntWindow -Campaign $c -Now $iceNow -HuntDays $HuntDays -HuntDaysGiven $PSBoundParameters.ContainsKey('HuntDays')) }
    })
$iceOptions = [ordered]@{
    BuildId = $IceBuild.BuildId; Fast = $Fast.IsPresent; FastSince = $(if ($Fast) { Get-IceFastSince $IceCampaigns } else { '' })
    WSSB = $iceWssbActive; WssbOnly = $iceWssbOnly
    # Firewall and audit settings: always read, unless -SkipServerSettings; the WSSB profile needs them.
    ServerSettings = (-not $SkipServerSettings.IsPresent -or $iceWssbActive)
    Hunt = $iceHunt; Deep = $DeepHunt.IsPresent; HuntDays = $HuntDays
    HuntSince = $(if ($iceHunt) { ($iceNow.AddDays(-$HuntDays)).ToString('o') } else { '' })
    HuntCampaigns = @($iceHuntCampaigns); HuntRuleValidation = $HuntRuleValidation.IsPresent
    HuntPattern = $HuntPattern; HuntPatterns = @($icePatterns); HuntIgnoreClient = [string[]]@($HuntIgnoreClient)
    MaxLogFiles = $MaxLogFiles; MaxLogMB = $MaxLogMB; MaxWebFiles = $MaxWebFiles; MaxEvents = $MaxEvents
}
# Selectors of the hunt campaigns for generic hunt probes (Get-IceHuntSelectorSet): option Hunt<Kind>, for example
# HuntTempChildNames for hunt.staging.
$iceSelectors = Get-IceHuntSelectorSet -Campaign $IceCampaigns
foreach ($k in @($iceSelectors.Keys)) { $iceOptions[$k] = $iceSelectors[$k] }
if ($iceHunt -and -not $iceHuntOnly) { Write-Host ('Threat hunt{0}: since {1} ({2} days). Leads for triage, never proof of a clean server.' -f $(if ($DeepHunt) { ' (deep)' } else { '' }), $iceOptions.HuntSince.Substring(0, 10), $HuntDays) -ForegroundColor DarkCyan }
if ($iceHunt) {
    foreach ($hc in $iceHuntCampaigns) {
        Write-Host ('Hunt campaign {0}: window {1} to {2} (UTC){3}' -f $hc.Id, $hc.Window.EffectiveStartUtc, $hc.Window.EffectiveEndUtc, $(if (@($hc.Window.Gaps).Count) { '; ' + (@($hc.Window.Gaps) -join '; ') } else { '' })) -ForegroundColor $(if (@($hc.Window.Gaps).Count) { 'Yellow' } else { 'DarkCyan' })
    }
    if ($HuntRuleValidation) { Write-Host '-HuntRuleValidation: draft hunt rules are evaluated too; their matches go to Hunt-Validation.csv only, never to a verdict.' -ForegroundColor Yellow }
}
if ($SkipServerSettings) { Write-Host $(if ($iceWssbActive) { '-SkipServerSettings has no effect with -WSSB: the profile needs the firewall and audit settings.' } else { '-SkipServerSettings: firewall and audit settings are not read.' }) -ForegroundColor DarkCyan }
if ($Fast) { Write-Host ('-Fast: feature query only where needed, update history and event logs since {0}, remote jobs first.' -f $(if ($iceOptions.FastSince) { $iceOptions.FastSince } else { '(no bound)' })) -ForegroundColor DarkCyan }
foreach ($n in @($IceCampaignParameterNames)) {
    $iceOptions[$n] = ConvertTo-IceOptionValue (Get-Variable -Name $n -ValueOnly -ErrorAction SilentlyContinue)
}
$iceOptionsJson = ConvertTo-Json -InputObject $iceOptions -Compress -Depth 5

# Read here, not inside the script block below, so the parameters are visibly used.
$iceConservative = $Conservative.IsPresent
$iceTrust = $TrustEmbeddedBaselines.IsPresent
$iceFacts = New-Object System.Collections.Generic.List[object]
$iceVerdicts = New-Object System.Collections.Generic.List[object]

# -LiveReport: the output folder exists from the start; every finished server is written at once (state in a hashtable,
# because the result script block below runs in a scope of its own).
$iceLive = $null
if ($LiveReport) {
    $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop
    $iceLive = @{
        Folder = (Resolve-Path -LiteralPath $OutputPath).ProviderPath; Campaign = $IceCampaigns; Build = $IceBuild; LocalOnly = [bool]$iceTargets.LocalOnly
        View = $(if ($iceHuntOnly -and -not $PSBoundParameters.ContainsKey('ReportView')) { 'All' } else { $ReportView }); Expected = @($iceTargets.All).Count; Interval = $LiveInterval; Open = $OpenReport.IsPresent; Opened = $false; Last = [datetime]::MinValue
    }
    Write-Host ('Live output: {0} (Live-Summary.csv, Live\<server>.json; Report.html refreshes every {1} s)' -f $iceLive.Folder, $LiveInterval) -ForegroundColor Cyan
}
$iceDelimiter = $CsvDelimiter
$iceOnResult = {
    param($Fact)
    $v = Invoke-IceEvaluation -Server $Fact -Campaign $IceCampaigns -Options $iceOptions -Conservative:$iceConservative -TrustEmbeddedBaselines:$iceTrust
    $iceFacts.Add($Fact)
    $iceVerdicts.Add($v)
    if ($iceLive) {
        Save-IceLiveResult -Verdict $v -Fact $Fact -Folder $iceLive.Folder -Delimiter $iceDelimiter
        Update-IceLiveReport -State $iceLive -Verdict $iceVerdicts.ToArray()
    }
    $col = @{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[(Get-IceActionLevel $v.Action)]
    Write-Host ('  {0,-28} {1,-30} {2,-40} {3}' -f $v.ComputerName, $v.Action, $v.OS, (Get-IceProbeText $v)) -ForegroundColor $col
}

$remote = @($iceTargets.Remote)
if ($PreCheck -and $remote.Count) {
    Write-Host ('Pre-check: testing WinRM ports 5985/5986 on {0} server(s), timeout {1} s ...' -f $remote.Count, $PreCheckTimeoutSec) -ForegroundColor Cyan
    $reach = Test-IceWinRMReachable -Name $remote -TimeoutSec $PreCheckTimeoutSec
    $dead = @($remote | Where-Object { -not $reach[$_] })
    foreach ($d in $dead) {
        & $iceOnResult (New-IceErrorFact -Target $d -Message "no answer on TCP 5985/5986 within $PreCheckTimeoutSec s (-PreCheck: server off, DNS or firewall problem)" -BuildId $IceBuild.BuildId)
    }
    $remote = @($remote | Where-Object { $reach[$_] })
    Write-Host ('Pre-check: {0} reachable, {1} not reachable (reported as CHECK MANUALLY).' -f $remote.Count, $dead.Count) -ForegroundColor Cyan
}

$iceRunLocal = {
    if (@($iceTargets.Local).Count) {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) { Write-Warning 'The local run is not elevated; facts will be incomplete. Run as administrator.' }
        & $iceOnResult (Invoke-IceLocalCollect -Collect $IceCollect -OptionsJson $iceOptionsJson -Target $env:COMPUTERNAME -BuildId $IceBuild.BuildId)
    }
}
# -Fast: the remote jobs start first and the local server is collected while they run (NemesIIS -Fast).
$iceRemoteFirst = $Fast -and $remote.Count
if (-not $iceRemoteFirst) { & $iceRunLocal }

if ($remote.Count) {
    $rc = @{ Collect = $IceCollect; OptionsJson = $iceOptionsJson; Target = $remote; ThrottleLimit = $ThrottleLimit; OnResult = $iceOnResult; Activity = 'IceTriage'; BuildId = $IceBuild.BuildId }
    if ($Credential) { $rc.Credential = $Credential }
    if ($Fast) { $rc.NoMachineProfile = $true; $rc.WhileStarting = $iceRunLocal }
    Invoke-IceRemoteCollect @rc
}

# ---- Output ----------------------------------------------------------------------------------------------------------
$null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop
$iceOut = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
$iceSorted = @(Get-IceSortedVerdict $iceVerdicts.ToArray())

Save-IceFactFile -Server $iceFacts.ToArray() -Path (Join-Path $iceOut 'Facts.json') -Build $IceBuild
Export-IceVerdictJson -Verdict $iceSorted -Build $IceBuild -Path (Join-Path $iceOut 'Verdicts.json')
Export-IceSummary -Verdict $iceSorted -Campaign $IceCampaigns -Build $IceBuild -Path (Join-Path $iceOut 'Summary.csv') -Delimiter $CsvDelimiter
Export-IceManualCheck -Verdict $iceSorted -Path (Join-Path $iceOut 'ManualChecks.csv') -Delimiter $CsvDelimiter
Export-IceProbeState -Verdict $iceSorted -Path (Join-Path $iceOut 'ProbeStates.csv') -Delimiter $CsvDelimiter
if ($iceHunt) {
    $null = Export-IceHuntCoverage -Verdict $iceSorted -Path (Join-Path $iceOut 'Coverage.csv') -Delimiter $CsvDelimiter
    $iceEvidence = Export-IceHuntEvidence -Verdict $iceSorted -Campaign $IceCampaigns -Path (Join-Path $iceOut 'Evidence.csv') -Delimiter $CsvDelimiter
    $iceInvestigate = @($iceSorted | Where-Object { $_.HuntStatus -eq 'INVESTIGATE' }).Count
    Write-Host ('Threat hunt: {0} server(s) INVESTIGATE, {1} evidence row(s) -> Evidence.csv; coverage -> Coverage.csv; blind spots in Summary.csv (HuntGaps).' -f $iceInvestigate, $iceEvidence) -ForegroundColor $(if ($iceInvestigate) { 'Red' } else { 'Cyan' })
    if ($HuntRuleValidation) {
        $iceValidation = Export-IceHuntValidation -Verdict $iceSorted -Path (Join-Path $iceOut 'Hunt-Validation.csv') -Delimiter $CsvDelimiter
        Write-Host ('Hunt rule validation: {0} match(es) -> Hunt-Validation.csv (test output for the pilot, not verdicts).' -f $iceValidation) -ForegroundColor Yellow
    }
    if ($DeepHunt) {
        $iceFindings = Export-IceHuntFinding -Verdict $iceSorted -Path (Join-Path $iceOut 'Findings.csv') -Delimiter $CsvDelimiter
        Write-Host ('Deep hunt: {0} finding(s) -> Findings.csv (leads and HIGH; raw log lines are never exported).' -f $iceFindings) -ForegroundColor Cyan
    }
    # Follow-up queries for Defender for Endpoint, the same as in the report (servers refer to them in HuntQueries).
    $iceQueries = @(Get-IceHuntQueryLibrary $IceCampaigns)
    if ($iceQueries.Count) {
        Format-IceHuntQueryFile -Library $iceQueries -Build $IceBuild | Set-Content -LiteralPath (Join-Path $iceOut 'Hunt-Queries.kql') -Encoding UTF8
        $iceKql = @($iceSorted | Where-Object { $_.HuntQueries }).Count
        if ($iceKql) { Write-Host ('Follow-up: {0} server(s) refer to Defender for Endpoint queries -> Hunt-Queries.kql and the report (HuntQueries).' -f $iceKql) -ForegroundColor Yellow }
    }
}
# Hunt campaigns only: no product to be present, so the report opens on all servers unless -ReportView is given.
$iceView = if ($iceHuntOnly -and -not $PSBoundParameters.ContainsKey('ReportView')) { 'All' } else { $ReportView }
New-IceHtmlReport -Verdict $iceSorted -Campaign $IceCampaigns -Build $IceBuild -LocalOnly:$iceTargets.LocalOnly -View $iceView |
    Set-Content -LiteralPath (Join-Path $iceOut 'Report.html') -Encoding UTF8
if ($ExportMissing) {
    $iceMissing = Export-IceMissingUpdate -Verdict $iceSorted -Campaign $IceCampaigns -Path (Join-Path $iceOut 'Missing-Updates.csv') -ServerListPath (Join-Path $iceOut 'Missing-Servers.txt') -Scope $MissingScope -IncludeRestartNeeded:$IncludeRestartNeeded -Delimiter $CsvDelimiter
    Write-Host ('Missing updates: {0} server(s), {1} row(s) -> Missing-Updates.csv + Missing-Servers.txt' -f $iceMissing.Servers, $iceMissing.Rows) -ForegroundColor $(if ($iceMissing.Servers) { 'Yellow' } else { 'Green' })
    if ($iceMissing.Uncertain) { Write-Host ('  {0} server(s) could not be fully assessed: rows with status UNKNOWN / NOT ASSESSED in Missing-Updates.csv, not in Missing-Servers.txt. See ManualChecks.csv.' -f $iceMissing.Uncertain) -ForegroundColor Yellow }
}
if ($FullExport) {
    $iceFull = Export-IceFullResult -Fact $iceFacts.ToArray() -Verdict $iceSorted -Path (Join-Path $iceOut 'Full-Results.csv') -Folder (Join-Path $iceOut 'Full') -Delimiter $CsvDelimiter
    Write-Host ('Full export: {0} server(s) -> Full-Results.csv + {1} table(s) in Full\' -f $iceFull.Servers, $iceFull.Tables) -ForegroundColor Cyan
}
Write-Host ("`nSummary ({0} servers, {1}):" -f $iceSorted.Count, $iceTimer.Elapsed.ToString('hh\:mm\:ss')) -ForegroundColor Cyan
foreach ($a in $IceActionOrder) {
    $n = @($iceSorted | Where-Object { $_.Action -eq $a }).Count
    if ($n) { Write-Host ('  {0,-30} {1}' -f $a, $n) -ForegroundColor (@{ bad = 'Red'; warn = 'Yellow'; info = 'Cyan'; good = 'Green' }[(Get-IceActionLevel $a)]) }
}
Write-Host "Reports: $iceOut" -ForegroundColor Cyan

# ---- Offer to open the HTML report -----------------------------------------------------------------------------------
$reportFile = Join-Path $iceOut 'Report.html'
$interactive = Test-IceInteractiveHost
$open = $OpenReport.IsPresent -and -not ($iceLive -and $iceLive.Opened)   # -LiveReport opened it at the first refresh
if (-not $OpenReport -and -not $NoPrompt -and -not $RMM -and $interactive) {
    $answer = Read-Host "`nOpen the HTML report now? [Y/n]"
    $open = $answer -eq '' -or $answer -match '^(y|yes|j|ja)$'
}
if ($open) {
    try { Invoke-Item -LiteralPath $reportFile -ErrorAction Stop }
    catch { Write-Warning "Could not open the report on this computer (no browser or Server Core?). Copy it from: $reportFile" }
}

if ($RMM) {
    $iceIncomplete = @($iceSorted | Where-Object { $_.Hunt -and $_.Hunt.Deep -and $_.HuntStatus -eq 'INCOMPLETE / NO INDICATORS OBSERVED' }).Count -gt 0
    exit (Get-IceRmmExitCode @($iceSorted | ForEach-Object { $_.Action }) -HuntIncomplete:$iceIncomplete)
}
#endregion
