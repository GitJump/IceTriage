<#
.SYNOPSIS
    IceTriage - triage of selected high-impact vulnerabilities, server by server: what do we have and is it exposed, is it
    fixed and does the fix work, and are there signs of exploitation.

    IceTriage NemesIIS 1.0.1, build 031a29a (engine 0.16.0, built 2026-12-19 14:14). Campaigns in this build:
      2026-12-NemesIIS 1.0.0 (active): NemesIIS, IIS access bypass and iis2bleed (December 2026) - CVE-2026-142748, CVE-2026-105519, CVE-2026-145705
      2026-12-EtherSnake 1.0.1 (active, hunt): EtherSnake backdoor after NemesIIS exploitation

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
    computed on the scanning machine from those facts, by the rules of the campaigns in this build. Anything that could not
    be read is reported as a probe state (LIMITED, UNAVAILABLE, ERROR) and as a manual check, never as a silent "clean".

    The script never downloads anything at run time. Catalogs and fix matrices are embedded at build time; their dates are
    shown in the report.

    Remote targets need WinRM (5985/5986) and local administrator rights. A local run needs an elevated session.

    CAMPAIGN 2026-12-NemesIIS: NemesIIS, IIS access bypass and iis2bleed (December 2026)
      Why: CVSS 9.0+ (CVE-2026-142748, 9.8); Exploited in the wild and in CISA KEV (CVE-2026-142748, CVE-2026-105519); flagged by CISA as used in ransomware campaigns; Out-of-band update (CVE-2026-105519, 2026-12-10); The fix needs more than the update: reboot or app pool recycle, and machine key rotation after a suspected leak

    CAMPAIGN 2026-12-EtherSnake: EtherSnake backdoor after NemesIIS exploitation
      Why: Actively exploited (CISA KEV) with a follow-on backdoor that survives patching and reboots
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
    Every probe still runs on every server (no lite scan of servers without IIS, unlike NemesIIS Triage -Fast).
    Summary.csv always has ScanSeconds, so slow servers can be found.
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
    EXPOSED or NO PATCH VERDICT, or an incomplete -DeepHunt, 0 = all clear (NO PATCH VERDICT: a build of hunt campaigns
    only found nothing and had no blind spot).
.PARAMETER HttpSysMinUBR
    Optional override: hashtable of OS build -> minimum UBR for the iis2bleed fix (CVE-2026-145705), for builds where the table has no fixed build, for example @{ 19045 = 7900 }. A value that is not a positive number is ignored and reported as a manual check. (campaign 2026-12-NemesIIS)
.PARAMETER KeyRotationCheck
    Indication only of whether the static ASP.NET machine key may have been rotated after the update (Microsoft guidance, step 3). Compares the IIS2heal rotation marker (HKLM\SOFTWARE\Axon\IISKeyRotate) and the last-write time of every config file with a static machineKey with the LATEST install time of the three fixes (fallback: the release date). Results: ROTATION MARKER AFTER/BEFORE PATCH, CONFIG CHANGED AFTER PATCH, CONFIG NOT CHANGED SINCE PATCH, MIXED, NOT ASSESSABLE or UNKNOWN, as a note per server. Not proof of rotation, nor that it happened after a compromise; auto-generated, registry-backed and IIS-managed keys cannot be assessed. It never changes the verdict or the action. (campaign 2026-12-NemesIIS)
.EXAMPLE
    .\Invoke-IceTriage.ps1
    Local run on this computer.
.EXAMPLE
    .\Invoke-IceTriage.ps1 -DiscoverADServers -SkipStale -PreCheck -ThrottleLimit 32
    Central run against every enabled Windows Server in Active Directory.
.EXAMPLE
    .\Invoke-IceTriage.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -OutputPath D:\Reports

.NOTES
    Tool     : IceTriage NemesIIS 1.0.1 (build 031a29a, engine 0.16.0)
    Author   : Thomas Friis Poulsen (GitJump)
    Based on : NemesIIS Triage 1.1.1, which is based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT license),
               https://github.com/peterschmidtdk/NemesIIS-Scan. Code derived from it keeps that notice.
    License  : MIT
#>
# After the help block: in Windows PowerShell 5.1 a #Requires line before it hides the help from Get-Help.
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'HttpSysMinUBR', Justification = 'Campaign parameter, read with Get-Variable into the options.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'KeyRotationCheck', Justification = 'Campaign parameter, read with Get-Variable into the options.')]
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [switch]$DiscoverADServers,
    [string]$SearchBase,
    [pscredential]$Credential,
    [string]$OutputPath = (Join-Path (Get-Location) ('IceTriage-{0:yyyyMMdd-HHmm}' -f (Get-Date))),
    [ValidateRange(1, 64)][int]$ThrottleLimit = 16,
    [switch]$Fast,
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
    [switch]$RMM,
    [hashtable]$HttpSysMinUBR = @{},
    [switch]$KeyRotationCheck
)

# IceTriage NemesIIS 1.0.1 (build 031a29a, engine 0.16.0) - https://github.com/GitJump/IceTriage
# Copyright (c) 2026 Thomas Friis Poulsen (GitJump). MIT License.
# Based on NemesIIS Triage 1.1.1, which is based on Invoke-NemesIISScan 3.4 by Peter Schmidt (MIT license),
# https://github.com/peterschmidtdk/NemesIIS-Scan. Copyright (c) 2026 Peter Schmidt. Code derived from it keeps this notice.
# Built by tools/Build-IceTriage.ps1 from commit 031a29a on 2026-12-19 14:14. Do not edit: change the sources and build again.

#region Build stamp and embedded data -----------------------------------------------------------------------
$IceFactSchema = '1.0'
$IceBuild = @{
    BuildId = '031a29a'
    Built = '2026-12-19 14:14'
    Campaigns = @(
        '2026-12-NemesIIS'
        '2026-12-EtherSnake'
    )
    Catalogs = @(
        @{
            Built = '2026-12-19'
            Id = '2026-12-EtherSnake/indicators.psd1'
            Sha256 = 'badc667e13fbc357af622a3c506c5c3c3a436a56902f5008d6aec37f04ca1f63'
            Version = '0.2.0'
        }
        @{
            Built = ''
            Id = '2026-12-EtherSnake/hunt-rules.psd1'
            Sha256 = '31ff13472522beb4473051367a37888b3987726391340e93ec15a7130261bc00'
            Version = '0.2.1'
        }
    )
    Commit = '031a29a'
    Components = @(
        @{
            Id = 'core'
            Type = 'core'
            Version = '0.16.0'
        }
        @{
            Id = 'baseline'
            Type = 'baseline'
            Version = '0.1.0'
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
            Id = 'inventory.iis'
            Type = 'probe'
            Version = '0.2.0'
        }
        @{
            Id = 'inventory.dotnet'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'patch.updates'
            Type = 'probe'
            Version = '0.2.0'
        }
        @{
            Id = 'inventory.roles'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'config.aspnet'
            Type = 'probe'
            Version = '0.1.2'
        }
        @{
            Id = 'hunt.defender'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'hunt.process'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'hunt.iismodules'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'hunt.weblogs'
            Type = 'probe'
            Version = '0.2.0'
        }
        @{
            Id = 'hunt.webfiles'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'hunt.aspnet'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = 'hunt.staging'
            Type = 'probe'
            Version = '0.1.0'
        }
        @{
            Id = '2026-12-NemesIIS'
            Type = 'campaign'
            Version = '1.0.0'
        }
        @{
            Id = '2026-12-EtherSnake'
            Type = 'campaign'
            Version = '1.0.1'
        }
    )
    Dirty = $false
    Engine = '0.16.0'
    FactSchema = '1.0'
    Release = '1.0.1'
    ReleaseName = 'NemesIIS'
    Tool = 'IceTriage'
}
$IceCampaignParameterNames = @(
    'HttpSysMinUBR'
    'KeyRotationCheck'
)
$IceCampaigns = @(
    @{
        Id       = '2026-12-NemesIIS'
        Manifest = @{
            Cves = @(
                @{
                    Cvss = 9.8
                    Exploited = $true
                    Fix = '.NET Framework update'
                    Id = 'CVE-2026-142748'
                    Kev = $true
                    KevAdded = '2026-12-09'
                    Matrix = 'matrix-dotnet.psd1'
                    Name = 'NemesIIS'
                    Released = '2026-12-08'
                    Sources = @(
                        'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        'https://cycode.com/blog/nemesiis-cve-2026-142748/'
                    )
                }
                @{
                    Cvss = 8.1
                    Exploited = $true
                    Fix = 'Out-of-band Windows cumulative update'
                    Id = 'CVE-2026-105519'
                    Kev = $true
                    KevAdded = '2026-12-10'
                    Matrix = 'matrix-oob.psd1'
                    Name = 'IIS path equivalence (access bypass)'
                    Released = '2026-12-10'
                    Sources = @(
                        'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        'https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519'
                    )
                }
                @{
                    Cvss = 7.5
                    Exploited = $false
                    Fix = 'Windows cumulative update'
                    Id = 'CVE-2026-145705'
                    Kev = $false
                    KevAdded = ''
                    Matrix = 'matrix-httpsys.psd1'
                    Name = 'iis2bleed (HTTP.sys out-of-bounds read)'
                    Released = '2026-12-08'
                    Sources = @(
                        'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                    )
                }
            )
            Export = @{
                MissingColumns = @(
                    'FormsAuth'
                    'Exchange'
                    'SharePoint'
                )
                SummaryColumns = @(
                    'RequiredKB'
                    'OobKB'
                    'HttpKB'
                    'RebootAfterPatch'
                    'FormsAuth'
                    'StaticMachineKey'
                    'KeyRotation'
                )
            }
            Hunt = @{
                Patterns = @(
                    @{
                        Finding = 'HTTP_SHORTNAME'
                        Id = 'iis2bleed-shortname'
                        Label = 'short name ~1 with 404/206 (iis2bleed-style)'
                        Regex = '~[0-9][^ ]* .* (404|206) '
                        Source = 'NemesIIS Triage 1.1.1, threat hunt check 4 (from Invoke-NemesIISScan 3.4): 8.3 short-name requests answered with 404 or 206, as used by iis2bleed; deep hunt finding type HTTP_SHORTNAME'
                    }
                    @{
                        Deep = $true
                        Id = 'deep-default'
                        Label = 'deep hunt default (U+2028/U+2029, WEB~n.CON, double-encoded dot or backslash)'
                        Regex = '%E2%80%A8|%E2%80%A9|WEB~[0-9]+\.CON|%252e%252e|%255c'
                        Source = 'NemesIIS Triage 1.1.1, -DeepHunt default pattern when -HuntPattern is not given ($effectivePattern); a lead generator, not a published indicator'
                    }
                )
                Queries = 'queries.psd1'
            }
            Id = '2026-12-NemesIIS'
            Matrices = @(
                'matrix-dotnet.psd1'
                'matrix-oob.psd1'
                'matrix-httpsys.psd1'
            )
            Parameters = @(
                @{
                    Help = 'Optional override: hashtable of OS build -> minimum UBR for the iis2bleed fix (CVE-2026-145705), for builds where the table has no fixed build, for example @{ 19045 = 7900 }. A value that is not a positive number is ignored and reported as a manual check.'
                    Name = 'HttpSysMinUBR'
                    Type = 'hashtable'
                }
                @{
                    Help = 'Indication only of whether the static ASP.NET machine key may have been rotated after the update (Microsoft guidance, step 3). Compares the IIS2heal rotation marker (HKLM\SOFTWARE\Axon\IISKeyRotate) and the last-write time of every config file with a static machineKey with the LATEST install time of the three fixes (fallback: the release date). Results: ROTATION MARKER AFTER/BEFORE PATCH, CONFIG CHANGED AFTER PATCH, CONFIG NOT CHANGED SINCE PATCH, MIXED, NOT ASSESSABLE or UNKNOWN, as a note per server. Not proof of rotation, nor that it happened after a compromise; auto-generated, registry-backed and IIS-managed keys cannot be assessed. It never changes the verdict or the action.'
                    Name = 'KeyRotationCheck'
                    Type = 'switch'
                }
            )
            Probes = @(
                @{
                    Id = 'inventory.os'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'inventory.iis'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'inventory.dotnet'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'patch.reboot'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'patch.updates'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'inventory.roles'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'config.aspnet'
                    MinVersion = '0.1.2'
                }
                @{
                    Id = 'hunt.defender'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'hunt.process'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'hunt.iismodules'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'hunt.weblogs'
                    MinVersion = '0.2.0'
                }
                @{
                    Id = 'hunt.webfiles'
                    MinVersion = '0.1.0'
                }
                @{
                    Id = 'hunt.aspnet'
                    MinVersion = '0.1.0'
                }
            )
            Report = @{
                ExposedLabel = 'IIS + ASP.NET (affected)'
                PresentLabel = 'IIS installed'
                UnknownLabel = 'IIS unknown'
            }
            Status = 'active'
            Title = 'NemesIIS, IIS access bypass and iis2bleed (December 2026)'
            Version = '1.0.0'
            Why = @(
                'CVSS 9.0+ (CVE-2026-142748, 9.8)'
                'Exploited in the wild and in CISA KEV (CVE-2026-142748, CVE-2026-105519); flagged by CISA as used in ransomware campaigns'
                'Out-of-band update (CVE-2026-105519, 2026-12-10)'
                'The fix needs more than the update: reboot or app pool recycle, and machine key rotation after a suspected leak'
            )
        }
        Matrices = [ordered]@{
            'matrix-dotnet.psd1' = @{
                Built = '2026-12-18'
                Cve = 'CVE-2026-142748'
                MatrixVersion = '0.2.0'
                Rows = @(
                    @{
                        Build = 14393
                        Family = '4.8'
                        FixedVersion = '4.8.4813.0'
                        Kb = 'KB5137295'
                        Note = ''
                        Product = 'Server 2016 / Win10 1607'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 14393
                        Family = '4.7'
                        FixedVersion = '4.7.4152.0'
                        Kb = 'KB5134786'
                        Note = ''
                        Product = 'Server 2016 / Win10 1607'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 14393
                        Family = '2.0'
                        FixedVersion = '2.0.50727.8990'
                        Kb = 'KB5134786'
                        Note = ''
                        Product = 'Server 2016 / Win10 1607'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 17763
                        Family = '4.8'
                        FixedVersion = '4.8.4813.0'
                        Kb = 'KB5137289'
                        Note = ''
                        Product = 'Server 2019 / Win10 1809'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 17763
                        Family = '4.7'
                        FixedVersion = '4.7.4152.0'
                        Kb = 'KB5137290'
                        Note = ''
                        Product = 'Server 2019 / Win10 1809'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 17763
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9077'
                        Kb = '=4x'
                        Note = ''
                        Product = 'Server 2019 / Win10 1809'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 19044
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137285'
                        Note = ''
                        Product = 'Win10 21H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 19044
                        Family = '4.8'
                        FixedVersion = '4.8.4813.0'
                        Kb = 'KB5137288'
                        Note = ''
                        Product = 'Win10 21H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 19044
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = ''
                        Product = 'Win10 21H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 19045
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137285'
                        Note = ''
                        Product = 'Win10 22H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 19045
                        Family = '4.8'
                        FixedVersion = '4.8.4813.0'
                        Kb = 'KB5137288'
                        Note = ''
                        Product = 'Win10 22H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 19045
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = ''
                        Product = 'Win10 22H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 20348
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137284'
                        Note = ''
                        Product = 'Server 2022'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 20348
                        Family = '4.8'
                        FixedVersion = '4.8.4813.0'
                        Kb = 'KB5137287'
                        Note = ''
                        Product = 'Server 2022'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 20348
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = ''
                        Product = 'Server 2022'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 22631
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137286'
                        Note = 'Not listed by MSRC for CVE-2026-142748 (2026-12-18; Windows 11 23H2 is probably out of servicing); KB from the Cycode write-up, unconfirmed'
                        Product = 'Win11 23H2'
                        Source = 'Cycode NemesIIS write-up (retrieved 2026-12-09), reflecting the MSRC 2026-12-08 .NET Framework release: https://cycode.com/blog/nemesiis-cve-2026-142748/ ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $false
                    }
                    @{
                        Build = 22631
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = 'Not listed by MSRC for CVE-2026-142748 (2026-12-18; Windows 11 23H2 is probably out of servicing); KB from the Cycode write-up, unconfirmed'
                        Product = 'Win11 23H2'
                        Source = 'Cycode NemesIIS write-up (retrieved 2026-12-09), reflecting the MSRC 2026-12-08 .NET Framework release: https://cycode.com/blog/nemesiis-cve-2026-142748/ ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $false
                    }
                    @{
                        Build = 26100
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137282'
                        Note = ''
                        Product = 'Server 2025 / Win11 24H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 26100
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = ''
                        Product = 'Server 2025 / Win11 24H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 26200
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137282'
                        Note = ''
                        Product = 'Win11 25H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 26200
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = ''
                        Product = 'Win11 25H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 28000
                        Family = '4.8.1'
                        FixedVersion = '4.8.9366.0'
                        Kb = 'KB5137297'
                        Note = 'Build number confirmed by MSRC: Windows 11 26H1 is 10.0.28000 (CVE-2026-105519 and CVE-2026-145705 fixed builds, sources/)'
                        Product = 'Win11 26H1'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 28000
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = 'KB5138063'
                        Note = 'Build number confirmed by MSRC: Windows 11 26H1 is 10.0.28000 (CVE-2026-105519 and CVE-2026-145705 fixed builds, sources/)'
                        Product = 'Win11 26H1'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 26300
                        Family = '4.8.1'
                        FixedVersion = '4.8.10011.0'
                        Kb = 'KB5137299'
                        Note = 'Build number confirmed by MSRC: Windows 11 26H2 is 10.0.26300 (CVE-2026-105519 and CVE-2026-145705 fixed builds, sources/)'
                        Product = 'Win11 26H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                    @{
                        Build = 26300
                        Family = '2.0'
                        FixedVersion = '2.0.50727.9192'
                        Kb = '=4x'
                        Note = 'Build number confirmed by MSRC: Windows 11 26H2 is 10.0.26300 (CVE-2026-105519 and CVE-2026-145705 fixed builds, sources/)'
                        Product = 'Win11 26H2'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-142748 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-142748.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-142748%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
                        Verified = $true
                    }
                )
            }
            'matrix-oob.psd1' = @{
                Built = '2026-12-18'
                Cve = 'CVE-2026-105519'
                MatrixVersion = '0.2.0'
                Rows = @(
                    @{
                        AltKb = ''
                        Build = 14393
                        FixedUbr = 9784
                        Kb = 'KB5143581'
                        Product = 'Server 2016 / Win10 1607'
                        Sku = 'Any'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 17763
                        FixedUbr = 9625
                        Kb = 'KB5143582'
                        Product = 'Server 2019 / Win10 1809'
                        Sku = 'Any'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 19044
                        FixedUbr = 7943
                        Kb = 'KB5143583'
                        Product = 'Win10 21H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 19045
                        FixedUbr = 7943
                        Kb = 'KB5143583'
                        Product = 'Win10 22H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 20348
                        FixedUbr = 6019
                        Kb = 'KB5143584'
                        Product = 'Server 2022'
                        Sku = 'Server'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5143588'
                        Build = 26100
                        FixedUbr = 34034
                        Kb = 'KB5143580'
                        Product = 'Server 2025'
                        Sku = 'Server'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5143587'
                        Build = 26100
                        FixedUbr = 10251
                        Kb = 'KB5143579'
                        Product = 'Win11 24H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5143587'
                        Build = 26200
                        FixedUbr = 10251
                        Kb = 'KB5143579'
                        Product = 'Win11 25H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5143587'
                        Build = 26300
                        FixedUbr = 10251
                        Kb = 'KB5143579'
                        Product = 'Win11 26H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 28000
                        FixedUbr = 3782
                        Kb = 'KB5143578'
                        Product = 'Win11 26H1'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-105519 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-105519.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-105519%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
                        Verified = $true
                    }
                )
            }
            'matrix-httpsys.psd1' = @{
                Built = '2026-12-18'
                Cve = 'CVE-2026-145705'
                MatrixVersion = '0.2.0'
                Rows = @(
                    @{
                        AltKb = ''
                        Build = 14393
                        FixedUbr = 0
                        Kb = ''
                        NotAffected = $true
                        Product = 'Server 2016 / Win10 1607'
                        Sku = 'Any'
                        Source = 'Not listed as affected by MSRC (Server 2019, 2022, 2025 and supported Windows 10/11 are). MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 17763
                        FixedUbr = 9623
                        Kb = 'KB5134640'
                        NotAffected = $false
                        Product = 'Server 2019 / Win10 1809'
                        Sku = 'Any'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 19044
                        FixedUbr = 7940
                        Kb = 'KB5134642'
                        NotAffected = $false
                        Product = 'Win10 21H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 19045
                        FixedUbr = 7940
                        Kb = 'KB5134642'
                        NotAffected = $false
                        Product = 'Win10 22H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 20348
                        FixedUbr = 6016
                        Kb = 'KB5133464'
                        NotAffected = $false
                        Product = 'Server 2022'
                        Sku = 'Server'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5134633'
                        Build = 26100
                        FixedUbr = 34029
                        Kb = 'KB5134635'
                        NotAffected = $false
                        Product = 'Server 2025'
                        Sku = 'Server'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5135659'
                        Build = 26100
                        FixedUbr = 10248
                        Kb = 'KB5135566'
                        NotAffected = $false
                        Product = 'Win11 24H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5135659'
                        Build = 26200
                        FixedUbr = 10248
                        Kb = 'KB5135566'
                        NotAffected = $false
                        Product = 'Win11 25H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = 'KB5135659'
                        Build = 26300
                        FixedUbr = 10248
                        Kb = 'KB5135566'
                        NotAffected = $false
                        Product = 'Win11 26H2'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                    @{
                        AltKb = ''
                        Build = 28000
                        FixedUbr = 3779
                        Kb = 'KB5135564'
                        NotAffected = $false
                        Product = 'Win11 26H1'
                        Sku = 'Client'
                        Source = 'MSRC Security Update Guide API, affected products of CVE-2026-145705 (retrieved 2026-12-18; copy: sources/msrc-CVE-2026-145705.json): https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber%20eq%20%27CVE-2026-145705%27 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'
                        Verified = $true
                    }
                )
            }
        }
        Queries  = @(
            @{
                Id = 'Q1'
                Notes = 'Normal: "where.exe" dotnet.exe from an ASP.NET Core app pool (the ASP.NET Core Module looks up dotnet.exe). Investigate whoami, cmd, powershell, net, nltest, certutil, rundll32 and similar: typical web shell activity.'
                Query = @(
                    'DeviceProcessEvents'
                    '| where Timestamp > ago(30d) and InitiatingProcessFileName =~ "w3wp.exe"'
                    '| where FileName !in~ ("csc.exe", "vbc.exe", "cvtres.exe", "conhost.exe")'
                    '| summarize Count = count(), First = min(Timestamp), Last = max(Timestamp), Commands = make_set(ProcessCommandLine, 10) by DeviceName, FileName'
                    '| order by Count desc'
                )
                Source = 'NemesIIS Triage 1.1.1, Get-HuntQueryLibrary Q1 (8.5.0)'
                Tags = @(
                    'fleet'
                )
                Title = 'All servers: processes started by the IIS worker (w3wp.exe)'
                Use = 'Fills the gap when the servers have no process creation events (HuntGaps). Compiler runs of ASP.NET are filtered out.'
            }
            @{
                Id = 'Q2'
                Notes = 'A fixed rhythm (for example every start of the app pool) points to an application; irregular times and arguments such as /priv, /all or /groups point to a person. Look up the IIS request at the same time (IIS logs are in UTC).'
                Query = @(
                    'let server = "<server name>";   // short name or FQDN as in Defender'
                    'DeviceProcessEvents'
                    '| where Timestamp > ago(30d) and (DeviceName =~ server or DeviceName startswith strcat(server, "."))'
                    '| where InitiatingProcessFileName =~ "w3wp.exe" and FileName !in~ ("csc.exe", "vbc.exe", "cvtres.exe", "conhost.exe")'
                    '| project Timestamp, FileName, ProcessCommandLine, AccountName, AppPool = extract(@''-ap "([^"]+)"'', 1, InitiatingProcessCommandLine)'
                    '| order by Timestamp asc'
                )
                Source = 'NemesIIS Triage 1.1.1, Get-HuntQueryLibrary Q2 (8.5.0)'
                Tags = @(
                    'process'
                )
                Title = 'One server: every process started by w3wp.exe, with app pool and account'
                Use = 'Timeline for one server: when, which command, which app pool.'
            }
            @{
                Id = 'Q3'
                Notes = 'Deployments are usually written by another process (msdeploy, robocopy, an agent), not by w3wp.exe. A .aspx/.ashx written by w3wp.exe is a strong lead.'
                Query = @(
                    'let server = "<server name>";   // short name or FQDN as in Defender'
                    'DeviceFileEvents'
                    '| where Timestamp > ago(30d) and (DeviceName =~ server or DeviceName startswith strcat(server, "."))'
                    '| where InitiatingProcessFileName =~ "w3wp.exe"'
                    '| where FileName endswith ".aspx" or FileName endswith ".ashx" or FileName endswith ".asmx" or FileName endswith ".asax" or FileName endswith ".ascx" or FileName endswith ".config" or FileName endswith ".dll"'
                    '| where FolderPath !contains @"\Temporary ASP.NET Files\"'
                    '| project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessAccountName'
                    '| order by Timestamp desc'
                )
                Source = 'NemesIIS Triage 1.1.1, Get-HuntQueryLibrary Q3 (8.5.0)'
                Tags = @(
                    'files'
                )
                Title = 'Files the IIS worker wrote that a web server can run (web shell drop)'
                Use = 'For changed web files, strong signals and as a routine check of all servers (remove the server line).'
            }
            @{
                Id = 'Q4'
                Notes = 'Alerts such as "Possible IIS web shell" or "Suspicious IIS worker process behavior" need an incident, not only a patch. No rows can also mean that your role cannot see alerts: run it once without the server line to check.'
                Query = @(
                    'let server = "<server name>";   // short name or FQDN as in Defender'
                    'AlertEvidence'
                    '| where Timestamp > ago(30d) and (DeviceName =~ server or DeviceName startswith strcat(server, "."))'
                    '| distinct AlertId'
                    '| join kind=inner (AlertInfo) on AlertId'
                    '| project Timestamp, Title, Severity, Category, DetectionSource, AlertId'
                    '| order by Timestamp desc'
                )
                Source = 'NemesIIS Triage 1.1.1, Get-HuntQueryLibrary Q4 (8.5.0)'
                Tags = @(
                    'strong'
                )
                Title = 'One server: Defender alerts in the last 30 days'
                Use = 'For every INVESTIGATE server: did Defender itself raise an alert (web shell, IIS worker behaviour, exploit)?'
            }
            @{
                Id = 'Q5'
                Notes = 'Applications call APIs, licence and update servers too: compare with what the application is known to use. login.microsoftonline.com (Entra ID sign-in) and *.vault.azure.net (Azure Key Vault) are normal for applications that use them.'
                Query = @(
                    'let server = "<server name>";   // short name or FQDN as in Defender'
                    'DeviceNetworkEvents'
                    '| where Timestamp > ago(30d) and (DeviceName =~ server or DeviceName startswith strcat(server, "."))'
                    '| where InitiatingProcessFileName =~ "w3wp.exe" and RemoteIPType == "Public"'
                    '| summarize Count = count(), First = min(Timestamp), Last = max(Timestamp) by RemoteIP, RemoteUrl, RemotePort'
                    '| order by Count desc'
                )
                Source = 'NemesIIS Triage 1.1.1, Get-HuntQueryLibrary Q5 (8.5.0)'
                Tags = @(
                    'strong'
                )
                Title = 'Outbound connections from the IIS worker to the internet'
                Use = 'For INVESTIGATE servers: does w3wp.exe talk to addresses a web application should not (command and control, data theft)?'
            }
            @{
                Id = 'Q6'
                Notes = 'Run the query with nothing selected: Advanced hunting runs only the selected text. "Can be onboarded" means Defender discovered the device but it is not onboarded: no Defender for Endpoint coverage on it.'
                Query = @(
                    'DeviceInfo'
                    '| where Timestamp > ago(1d) and OSPlatform startswith "WindowsServer"'
                    '| summarize LastSeen = max(Timestamp), Health = take_any(SensorHealthState), Onboarding = take_any(OnboardingStatus) by DeviceName'
                    '| order by DeviceName asc'
                )
                Source = 'NemesIIS Triage 1.1.1, Get-HuntQueryLibrary Q6 (8.5.0)'
                Tags = @(
                    'unreachable'
                    'fleet'
                )
                Title = 'Coverage: which Windows servers report to Defender for Endpoint'
                Use = 'Servers in the scan that are missing here are not seen by Defender for Endpoint either. Also for servers the scan could not reach: are they alive?'
            }
        )
        # Rules: src/campaigns/2026-12-NemesIIS/rules.ps1
        Rules    = {
# Campaign rules for 2026-12-NemesIIS (validation campaign, Design section 10). Ported from NemesIIS Triage 1.1.1: the
# exposure, file status, out-of-band and HTTP.sys parts of $Scan, Get-CveStates, Get-NemesAction and the rows of
# Export-MissingUpdates. They run on the scanning machine against the facts of one server; times are compared on the
# server's own clock (the offset in the facts), as NemesIIS compared them on the server.
# Not ported here: the threat hunt (INVESTIGATE; platform hunt framework, phase 2 A3) and the -Fast lite scan. Options:
# -HttpSysMinUBR (string keys) and -KeyRotationCheck (a note, never a verdict). -Conservative is applied by the engine.
# Contract: see templates/campaign/rules.ps1.

function ConvertTo-IceNemClock {
    # A time from the facts as a DateTime on the server's clock, or $null.
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value.DateTime }
    if ($Value -is [datetime]) { return $Value }
    $o = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$o)) { return $o.DateTime }
    $null
}

function Get-IceNemFamily {
    # The .NET family of a System.Web.dll file version (NemesIIS Get-Family).
    param([version]$Version)
    if ($Version.Major -eq 2) { return '2.0' }
    if ($Version.Major -eq 4 -and $Version.Minor -in 6, 7) { return '4.7' }
    # 4.8 file builds below 9000 are .NET 4.8, 9000+ are 4.8.1 (10000+ is the 26H2 servicing line of 4.8.1).
    if ($Version.Major -eq 4 -and $Version.Minor -eq 8) { if ($Version.Build -ge 9000) { return '4.8.1' } else { return '4.8' } }
    'other'
}

function Get-IceNemEvidence {
    # Install evidence for one KB from patch.updates (NemesIIS $getEvidence): found, and the earliest exact time over the
    # sources (each source holds its newest time), else the Get-HotFix date.
    param($Updates, [string]$Kb)
    $u = @($Updates | Where-Object { "$($_.Kb)" -eq $Kb }) | Select-Object -First 1
    $seen = @(if ($u) { @($u.Seen) | Where-Object { $_ } })
    $exact = @($seen | Where-Object { -not $_.DateOnly -and "$($_.At)" } | ForEach-Object {
            [pscustomobject]@{ Source = "$($_.Source)"; At = (ConvertTo-IceNemClock $_.At) } } | Where-Object { $_.At } | Sort-Object At)
    $hf = @($seen | Where-Object { "$($_.Source)" -eq 'Get-HotFix' })
    $at = $null; $src = ''; $dateOnly = $false
    if ($exact.Count) {
        $at = $exact[0].At
        $src = 'exact time: ' + (@($exact | ForEach-Object { '{0} {1}' -f $_.Source, $_.At.ToString('yyyy-MM-dd HH:mm') }) -join '; ')
    }
    elseif ($hf.Count -and "$($hf[0].At)") { $at = ConvertTo-IceNemClock $hf[0].At; $dateOnly = $true; $src = 'Get-HotFix (date only)' }
    [pscustomobject]@{ Kb = $Kb; Found = [bool]($hf.Count -or $exact.Count); At = $at; DateOnly = $dateOnly; Source = $src }
}

function Get-IceNemKeyRotation {
    # -KeyRotationCheck (NemesIIS 8.2.1): an INDICATION from timestamps and the IIS2heal rotation marker, never proof of a
    # rotation, and never a change of verdict or action. Reference: the LATEST install time of the three fixes (.NET,
    # out-of-band, HTTP.sys), because a key that may have leaked must be rotated after the last fix; fallback the release
    # date. Evidence: the marker HKLM\SOFTWARE\Axon\IISKeyRotate (RotatedAt, KeyMode; config.aspnet RotationMarker) and
    # the last-write time of every config file with a static machineKey (config.aspnet StaticKeyFiles).
    # Deviation from NemesIIS: NOT ASSESSABLE (no static key, no marker) needs full coverage of the config files
    # (StaticMachineKey NOT FOUND, Design 6.4); otherwise UNKNOWN. NemesIIS only needed a readable IIS configuration.
    param($Cfg, [string]$IisInstalled, [string]$StaticMachineKey, $PatchAt, $OobAt, $HttpAt, [datetime]$ReleaseDate)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $out = [ordered]@{ KeyRotation = ''; Ref = ''; Marker = ''; Modified = ''; Note = '' }
    if ($IisInstalled -eq 'NO') { $out.KeyRotation = 'NOT APPLICABLE (no IIS)'; return [pscustomobject]$out }

    $cands = @(
        if ($PatchAt) { [pscustomobject]@{ At = [datetime]$PatchAt; Src = '.NET update install time' } }
        if ($OobAt) { [pscustomobject]@{ At = [datetime]$OobAt; Src = 'out-of-band update install time' } }
        if ($HttpAt) { [pscustomobject]@{ At = [datetime]$HttpAt; Src = 'HTTP.sys update install time' } }
    )
    if ($cands.Count) { $latest = @($cands | Sort-Object At -Descending)[0]; $refTime = $latest.At; $refSrc = "latest fix: $($latest.Src)" }
    else { $refTime = $ReleaseDate; $refSrc = 'release date (install time not found)' }
    $out.Ref = '{0} ({1})' -f $refTime.ToString('yyyy-MM-dd HH:mm', $inv), $refSrc
    $fallback = if ($refSrc -like 'release*') { ' [compared with release date]' } else { '' }

    # Evidence 2: the rotation marker, as config.aspnet read it.
    $markerAt = $null; $markerErr = ''
    $mk = if ($Cfg) { $Cfg.RotationMarker } else { $null }
    if (-not $Cfg) { $markerErr = 'probe config.aspnet gave no data'; $out.Marker = "IISKeyRotate marker could not be read: $markerErr" }
    elseif ($mk -and "$($mk.Error)") { $markerErr = "$($mk.Error)"; $out.Marker = "IISKeyRotate marker could not be read: $markerErr" }
    elseif ($mk -and $mk.Present) {
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParseExact("$($mk.RotatedAt)", 'yyyy-MM-dd HH:mm', $inv, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $markerAt = $parsed }
        $out.Marker = 'IISKeyRotate marker: RotatedAt {0}, KeyMode {1}' -f $mk.RotatedAt, $mk.KeyMode
    }

    # Evidence 1: the config files with a static key.
    $files = @(if ($Cfg) { @($Cfg.StaticKeyFiles) | Where-Object { $_ } })
    $after = 0; $before = 0; $unreadable = 0
    $mods = @(foreach ($f in $files) {
            $w = ConvertTo-IceNemClock $f.LastWrite
            if ($null -eq $w) { $unreadable++; '{0} = unreadable' -f $f.Path }
            else {
                if ($w -gt $refTime) { $after++ } else { $before++ }
                '{0} = {1}' -f $f.Path, $w.ToString('yyyy-MM-dd HH:mm', $inv)
            }
        })
    $out.Modified = $mods -join '; '

    if ($markerAt) {
        $out.KeyRotation = $(if ($markerAt -gt $refTime) { 'ROTATION MARKER AFTER PATCH (IISKeyRotate; not proof)' } else { 'ROTATION MARKER BEFORE PATCH (IISKeyRotate; not proof)' }) + $fallback
    }
    elseif ($out.Marker -and -not $markerErr) { $out.KeyRotation = 'ROTATION MARKER PRESENT BUT UNREADABLE (IISKeyRotate)' }
    elseif (-not $files.Count) {
        $out.KeyRotation = if ($markerErr) { 'UNKNOWN (the rotation marker could not be read)' }
        elseif ($StaticMachineKey -eq 'NOT FOUND') { 'NOT ASSESSABLE (no static key in config files and no rotation marker: auto-generated, registry-backed or IIS-managed keys cannot be checked)' }
        else { 'UNKNOWN' }
    }
    else {
        $out.KeyRotation = if ($unreadable) { 'UNKNOWN' }
        elseif ($after -and -not $before) { 'CONFIG CHANGED AFTER PATCH (not proof of rotation)' }
        elseif ($before -and -not $after) { 'CONFIG NOT CHANGED SINCE PATCH (static key unchanged in these files)' }
        else { 'MIXED (some files changed after the patch, some not)' }
        if ($out.KeyRotation -ne 'UNKNOWN') { $out.KeyRotation += $fallback }
    }
    $out.Note = "Key rotation indication ($($out.KeyRotation)): reference $($out.Ref). $($out.Marker) File timestamps and an optional marker only; this is not proof of rotation and not proof that rotation happened after a compromise. Auto-generated or registry-backed keys are not covered.".Replace('.  ', '. ')
    [pscustomobject]$out
}

function Get-IceNemView {
    # The NemesIIS result fields of one server, derived from the IceTriage facts: exposure, file status, OOB and HTTP.sys
    # status, restart evidence, Forms authentication and context. Manual checks and notes as NemesIIS words them.
    param($Facts, $Campaign, $Options)
    $manual = New-Object System.Collections.Generic.List[string]
    $notes = New-Object System.Collections.Generic.List[string]
    $os = Get-IceProbeData -Server $Facts -Id 'inventory.os'
    $iisRes = Get-IceProbeResult -Server $Facts -Id 'inventory.iis'
    $iis = if ($iisRes -and "$($iisRes.State)" -in 'OK', 'LIMITED', 'NOT APPLICABLE') { $iisRes.Data } else { $null }
    $net = Get-IceProbeData -Server $Facts -Id 'inventory.dotnet'
    $netRes = Get-IceProbeResult -Server $Facts -Id 'inventory.dotnet'
    $rb = Get-IceProbeData -Server $Facts -Id 'patch.reboot'
    $upd = Get-IceProbeData -Server $Facts -Id 'patch.updates'
    $roles = Get-IceProbeData -Server $Facts -Id 'inventory.roles'
    $cfg = Get-IceProbeData -Server $Facts -Id 'config.aspnet'

    $netCve = @($Campaign.Manifest.Cves | Where-Object { $_.Id -eq 'CVE-2026-142748' }) | Select-Object -First 1
    $patchDate = [datetime]::ParseExact("$($netCve.Released)", 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $matrix = @($Campaign.Matrices['matrix-dotnet.psd1'].Rows)
    $oobMatrix = @($Campaign.Matrices['matrix-oob.psd1'].Rows)
    $httpMatrix = @($Campaign.Matrices['matrix-httpsys.psd1'].Rows)
    $httpMin = $null
    if ($Options -is [System.Collections.IDictionary] -and $Options['HttpSysMinUBR'] -is [System.Collections.IDictionary]) { $httpMin = $Options['HttpSysMinUBR'] }

    $r = [ordered]@{}
    # ---- Operating system ----------------------------------------------------------------------------------------------
    $build = if ($os -and $os.Build) { [int]$os.Build } else { 0 }
    $ubr = if ($os -and $null -ne $os.Ubr -and "$($os.Ubr)" -ne '') { [int]$os.Ubr } else { $null }
    $isServer = if ($os) { [bool]$os.IsServer } else { $true }
    $boot = if ($os) { ConvertTo-IceNemClock $os.LastBoot } else { $null }
    $r.Build = $(if ($build) { if ($null -ne $ubr) { "$build.$ubr" } else { "$build" } } else { '' })
    $rows = @($matrix | Where-Object { [int]$_.Build -eq $build })
    if (-not $os) { $manual.Add('The OS build could not be read (probe inventory.os): no CVE state can be decided. Check the build with winver / Get-ComputerInfo.') }
    elseif (-not $rows.Count) {
        $manual.Add("OS build $build is not in the CVE-2026-142748 fix matrix (out of support such as 2012 R2, or newer than the matrix). Confirm fix/ESU availability on MSRC.")
    }

    # ---- IIS and classic ASP.NET ---------------------------------------------------------------------------------------
    # Direct assignment: an "if" expression would turn an empty feature list (none installed) into $null (query failed).
    $features = $null
    if ($iis) {
        $features = $iis.Features
        # -Fast skipped the feature query (inventory.iis 0.2.0): the service and InetStp decide, as in NemesIIS -Fast. The
        # probe still queries when IIS shows no ASP.NET signal, so a skipped query never decides "no ASP.NET".
        if ($null -eq $features -and "$($iis.FeatureQuery)" -eq 'SKIPPED') { $features = @(); $notes.Add('-Fast: the Windows feature query was skipped; IIS presence comes from the W3SVC service and the InetStp key.') }
    }
    $featureList = @(if ($null -ne $features) { @($features) | Where-Object { $_ } | ForEach-Object { "$_" } })
    $r.IISInstalled = if ($iis -and ($iis.ServicePresent -or $iis.InetStpPresent -or $featureList -contains 'Web-Server')) { 'YES' }
    elseif ($iis -and $null -ne $features) { 'NO' } else { 'UNKNOWN' }
    $iisRunning = if ($iis -and $iis.ServicePresent) { if ("$($iis.ServiceStatus)" -eq 'Running') { 'YES' } else { 'NO' } } elseif ($r.IISInstalled -eq 'NO') { 'NO' } else { 'UNKNOWN' }
    $mwaOK = $iis -and "$($iis.ConfigRead)" -eq 'OK'
    $aspSignals = New-Object System.Collections.Generic.List[string]
    foreach ($f in 'Web-Asp-Net45', 'Web-Asp-Net') { if ($featureList -contains $f) { $aspSignals.Add("feature $f") } }
    foreach ($c in 'ASPNET45', 'ASPNET') { if ($iis -and @($iis.AspNetComponents) -contains $c) { $aspSignals.Add("InetStp $c") } }
    if ($mwaOK -and [int]$iis.AspNetHandlers -gt 0) { $aspSignals.Add("$($iis.AspNetHandlers) ASP.NET page handler(s)") }
    if ($r.IISInstalled -eq 'YES' -and -not $mwaOK) {
        $manual.Add('IIS configuration could not be read. Check handler mappings, app pools and sites in IIS Manager.')
    }
    $aspNet = if ($aspSignals.Count) { 'YES' } elseif ($r.IISInstalled -eq 'NO') { 'NO' } elseif ($mwaOK -and $null -ne $features) { 'NO' } else { 'UNKNOWN' }
    $r.Exposure = if ($r.IISInstalled -eq 'NO') { 'NOT EXPOSED - no IIS' }
    elseif ($r.IISInstalled -eq 'YES' -and $aspNet -eq 'YES' -and $iisRunning -eq 'YES') { 'EXPOSED - IIS running + ASP.NET' }
    elseif ($r.IISInstalled -eq 'YES' -and $aspNet -eq 'YES') { 'EXPOSED - IIS + ASP.NET (W3SVC not running)' }
    elseif ($r.IISInstalled -eq 'YES' -and $aspNet -eq 'NO') { 'NOT EXPOSED - IIS without classic ASP.NET' }
    else { 'UNKNOWN' }
    if ($r.Exposure -eq 'UNKNOWN') { $manual.Add('Could not determine whether IIS and classic ASP.NET are installed. Check roles Web-Server, Web-Asp-Net45 and Web-Asp-Net.') }

    # ---- System.Web.dll file versions (authoritative) ------------------------------------------------------------------
    $r.Files = @(foreach ($sw in @(if ($net) { @($net.SystemWeb) | Where-Object { $_ } })) {
            $v = $null
            if (-not [version]::TryParse("$($sw.Version)", [ref]$v)) { $manual.Add("Could not read the file version of $($sw.Path)"); continue }
            $fam = Get-IceNemFamily $v
            $row = @($rows | Where-Object { $_.Family -eq $fam }) | Select-Object -First 1
            [pscustomobject]@{
                Path         = "$($sw.Path)"
                Family       = $fam
                Version      = "$v"
                FixedVersion = $(if ($row) { "$($row.FixedVersion)" } else { '' })
                Status       = $(if (-not $row) { 'NO FIX MAPPED' } elseif ($v -ge [version]"$($row.FixedVersion)") { 'FIXED' } else { 'VULNERABLE' })
            }
        })
    if ($netRes -and "$($netRes.State)" -eq 'LIMITED') { $manual.Add("System.Web.dll inventory incomplete: $($netRes.Detail)") }
    $fileStatuses = @($r.Files | ForEach-Object { $_.Status })
    $r.FileStatus = if (-not $r.Files.Count) { 'UNKNOWN' } elseif ($fileStatuses -contains 'VULNERABLE') { 'VULNERABLE' } elseif ($fileStatuses -contains 'NO FIX MAPPED') { 'NO FIX MAPPED' } else { 'FIXED' }
    if (-not $r.Files.Count) { $manual.Add('No readable System.Web.dll found. Verify the .NET Framework installation manually.') }

    # ---- Required KBs for the families present -------------------------------------------------------------------------
    $fams = @($r.Files | ForEach-Object { $_.Family } | Sort-Object -Unique)
    $fourRow = @($rows | Where-Object { $_.Family -in $fams -and $_.Family -ne '2.0' }) | Select-Object -First 1
    $r.RequiredKB = (@(foreach ($f in $fams) {
                $r0 = @($rows | Where-Object { $_.Family -eq $f }) | Select-Object -First 1
                if ($r0) { if ("$($r0.Kb)" -eq '=4x') { if ($fourRow) { "$($fourRow.Kb)" } } else { "$($r0.Kb)" } }
            }) | Sort-Object -Unique) -join ', '
    $updates = @(if ($upd) { @($upd.Updates) | Where-Object { $_ } })
    $r.KBEvidence = @(foreach ($kb in @($r.RequiredKB -split ', ' | Where-Object { $_ })) { Get-IceNemEvidence $updates $kb })

    # ---- When was the .NET fix installed? ------------------------------------------------------------------------------
    $patchAt = $null; $patchSrc = ''
    $dated = @($r.KBEvidence | Where-Object { $_.At } | Sort-Object At -Descending)
    if ($dated.Count) { $patchAt = $dated[0].At; $patchSrc = "$($dated[0].Kb) - $($dated[0].Source)" }
    else {
        # KB not visible: a later .NET cumulative update may have superseded it. Use the first one dated in the fix month or later.
        $netCU = @(@(foreach ($u in $updates) {
                if ("$($u.Title)" -match '(\d{4})-(\d{2}) Cumulative Update[^\r\n]*\.NET Framework' -and
                    ([int]$Matches[1] * 100 + [int]$Matches[2]) -ge ($patchDate.Year * 100 + $patchDate.Month)) {
                    foreach ($s in @($u.Seen | Where-Object { "$($_.Source)" -in 'WU history', 'System event 19' })) {
                        $t = ConvertTo-IceNemClock $s.At
                        if ($t) { [pscustomobject]@{ Title = "$($u.Title)"; At = $t } }
                    }
                }
            }) | Sort-Object At)
        if ($netCU.Count) { $patchAt = $netCU[0].At; $patchSrc = "exact time: superseding .NET update - $($netCU[0].Title)" }
    }

    # ---- CVE-2026-105519: out-of-band Windows update, by OS build ------------------------------------------------------
    $sku = if ($isServer) { 'Server' } else { 'Client' }
    $oobRow = @($oobMatrix | Where-Object { [int]$_.Build -eq $build -and "$($_.Sku)" -in $sku, 'Any' }) | Select-Object -First 1
    $r.OobStatus = 'NO FIX MAPPED'; $r.OobDetail = ''; $r.OobKB = ''; $r.OobMinBuild = ''
    $oobEvidence = @()
    if (-not $os) { $r.OobStatus = 'UNKNOWN'; $r.OobDetail = 'The OS build could not be read' }
    elseif ($oobRow) {
        $r.OobKB = "$($oobRow.Kb)"; $r.OobMinBuild = "$build.$($oobRow.FixedUbr)"
        $oobEvidence = @(foreach ($k in @("$($oobRow.Kb)", "$($oobRow.AltKb)") | Where-Object { $_ }) { Get-IceNemEvidence $updates $k })
        $hotpatch = @($oobEvidence | Where-Object { "$($oobRow.AltKb)" -and $_.Kb -eq "$($oobRow.AltKb)" -and $_.Found })
        if ($null -eq $ubr) {
            $r.OobStatus = 'UNKNOWN'; $r.OobDetail = 'OS build revision (UBR) could not be read'
            $manual.Add('OS build revision (UBR) could not be read from the registry; CVE-2026-105519 status unknown. Check the build with winver / Get-ComputerInfo.')
        }
        elseif ($ubr -ge [int]$oobRow.FixedUbr) { $r.OobStatus = 'FIXED'; $r.OobDetail = "OS build $build.$ubr is at or above $build.$($oobRow.FixedUbr)" }
        elseif ($hotpatch.Count) { $r.OobStatus = 'FIXED'; $r.OobDetail = "Hotpatch $($oobRow.AltKb) installed (build $build.$ubr)" }
        else { $r.OobStatus = 'VULNERABLE'; $r.OobDetail = "OS build $build.$ubr is below $build.$($oobRow.FixedUbr)" }
    }
    else { $manual.Add("OS build $build ($sku) is not in the CVE-2026-105519 fix table (out of support, or newer than the table). Check MSRC for an update for this OS.") }

    # ---- Reboot state --------------------------------------------------------------------------------------------------
    $r.RebootPending = if ($rb) { [bool]$rb.RebootPending } else { $null }
    $rebootPending = [bool]$r.RebootPending
    if ($null -eq $r.RebootPending) { $manual.Add('The pending-reboot state could not be read (probe patch.reboot): restart-dependent states are unknown.') }
    if ($r.OobStatus -eq 'VULNERABLE' -and $rebootPending -and @($oobEvidence | Where-Object { $_.Found }).Count) {
        $r.OobStatus = 'REBOOT PENDING'; $r.OobDetail += "; $($r.OobKB) installed, waiting for restart"
    }

    # ---- Restart after the .NET patch ----------------------------------------------------------------------------------
    $r.RebootAfterPatch = 'UNKNOWN'
    if ($patchAt -and $boot) {
        if ($patchSrc -like '*date only*') {
            # Date-only evidence: decide on the calendar day; same day cannot be ordered.
            $r.RebootAfterPatch = if ($boot.Date -gt $patchAt.Date) { 'YES' } elseif ($boot.Date -lt $patchAt.Date) { 'NO' } else { 'UNKNOWN' }
            if ($r.RebootAfterPatch -eq 'UNKNOWN') { $manual.Add("Patch and last boot fall on the same day ($($boot.ToString('yyyy-MM-dd'))) and no exact install time was found (WU history, event logs, CBS). Reboot or recycle the app pools to be certain.") }
        }
        else { $r.RebootAfterPatch = if ($boot -gt $patchAt) { 'YES' } else { 'NO' } }
    }
    elseif ($r.FileStatus -eq 'FIXED' -and $boot) {
        # Fixed files on a server booted before the fix shipped were updated without a reboot since.
        if ($boot -lt $patchDate) { $r.RebootAfterPatch = 'NO'; $patchSrc = "inferred: fixed files, last boot before $($patchDate.ToString('yyyy-MM-dd'))" }
        else { $manual.Add("Patch install time not found (no KB in Get-HotFix, WU history, event logs or CBS). Confirm the last reboot ($($boot.ToString('yyyy-MM-dd HH:mm'))) came after the .NET update, or recycle all ASP.NET app pools.") }
    }
    $r.PatchInstalledAt = $patchAt; $r.PatchTimeSource = $patchSrc

    # ---- IIS worker processes older than the patch ---------------------------------------------------------------------
    $staleBefore = if ($patchAt) { $patchAt } elseif ($r.FileStatus -eq 'FIXED') { $patchDate } else { $null }
    $r.StaleW3wp = 0
    if ($staleBefore -and $iis) {
        $r.StaleW3wp = @(@($iis.Workers) | Where-Object { $_ } | ForEach-Object { ConvertTo-IceNemClock $_.Started } | Where-Object { $_ -and $_ -lt $staleBefore }).Count
    }

    # ---- CVE-2026-145705 (iis2bleed): HTTP.sys, fixed by the cumulative update of the fix month -------------------------
    $httpRow = @($httpMatrix | Where-Object { [int]$_.Build -eq $build -and "$($_.Sku)" -in $sku, 'Any' }) | Select-Object -First 1
    # The matrix rows this verdict relies on: the .NET rows of the families present (and the 4.x row whose KB fixes .NET 3.5),
    # the out-of-band and the HTTP.sys row. Core -Conservative checks that they are verified (MatrixRows).
    $usedRows = New-Object System.Collections.Generic.List[object]
    foreach ($x in @(@($rows | Where-Object { $_.Family -in $fams }) + @($fourRow) + @($oobRow) + @($httpRow))) {
        if ($null -ne $x -and -not @($usedRows | Where-Object { [object]::ReferenceEquals($_, $x) }).Count) { $usedRows.Add($x) }
    }
    $r.MatrixRows = $usedRows.ToArray()
    $r.HttpSys = 'NO FIX MAPPED'; $r.HttpSysDetail = ''; $r.HttpKB = ''; $r.HttpMinBuild = ''; $httpEvidence = @()
    if (-not $os) { $r.HttpSys = 'UNKNOWN'; $r.HttpSysDetail = 'The OS build could not be read' }
    elseif ($httpRow -and $httpRow.NotAffected) { $r.HttpSys = 'NOT AFFECTED'; $r.HttpSysDetail = "Microsoft does not list build $build for CVE-2026-145705" }
    elseif ($httpRow) {
        $r.HttpKB = "$($httpRow.Kb)"
        $httpEvidence = @(foreach ($k in @("$($httpRow.Kb)", "$($httpRow.AltKb)") | Where-Object { $_ }) { Get-IceNemEvidence $updates $k })
        $min = if ([int]$httpRow.FixedUbr) { [int]$httpRow.FixedUbr } else { 0 }
        if ($httpMin -and $httpMin.Contains("$build")) {
            # -HttpSysMinUBR overrides the table for this build (NemesIIS: same). A value that is not a positive number is
            # ignored and said, where NemesIIS failed the scan.
            $over = $httpMin["$build"] -as [int]
            if ($over -gt 0) { $min = $over; $notes.Add("CVE-2026-145705 (iis2bleed): minimum build $build.$over from -HttpSysMinUBR, not from the table.") }
            else { $manual.Add("-HttpSysMinUBR: the value '$($httpMin["$build"])' for build $build is not a positive number and was ignored.") }
        }
        if ($min) { $r.HttpMinBuild = "$build.$min" }
        $httpFound = @($httpEvidence | Where-Object { $_.Found })
        $httpHot = @($httpFound | Where-Object { "$($httpRow.AltKb)" -and $_.Kb -eq "$($httpRow.AltKb)" })
        if ($null -eq $ubr -and $min) {
            # Without the UBR the build cannot be compared. Same as CVE-2026-105519.
            if ($httpHot.Count) { $r.HttpSys = 'FIXED'; $r.HttpSysDetail = "Hotpatch $($httpRow.AltKb) installed (UBR could not be read)" }
            else { $r.HttpSys = 'UNKNOWN'; $r.HttpSysDetail = 'OS build revision (UBR) could not be read, so the build cannot be compared with the fixed build' }
        }
        elseif ($min -and $ubr -ge $min) { $r.HttpSys = 'FIXED'; $r.HttpSysDetail = "OS build $build.$ubr is at or above $build.$min" }
        elseif ($oobRow -and $null -ne $ubr -and $ubr -ge [int]$oobRow.FixedUbr) { $r.HttpSys = 'FIXED'; $r.HttpSysDetail = "OS build $build.$ubr includes the cumulative out-of-band update" }
        elseif ($httpHot.Count) { $r.HttpSys = 'FIXED'; $r.HttpSysDetail = "Hotpatch $($httpRow.AltKb) installed (build $build.$ubr)" }
        elseif (-not $min) {
            # Fixed build not published for this OS: fall back to the KB record.
            if ($httpFound.Count) { $r.HttpSys = $(if ($rebootPending) { 'REBOOT PENDING' } else { 'FIXED' }); $r.HttpSysDetail = "$($r.HttpKB) installed; fixed build for $build not in the table" }
            else { $r.HttpSys = 'UNKNOWN'; $r.HttpSysDetail = "Fixed build for $build not in the table and $($r.HttpKB) not found" }
        }
        else {
            # Also pending when only the out-of-band update is waiting: it is cumulative and contains this fix.
            $r.HttpSys = if (($httpFound.Count -and $rebootPending) -or $r.OobStatus -eq 'REBOOT PENDING') { 'REBOOT PENDING' } else { 'VULNERABLE' }
            $r.HttpSysDetail = "OS build $build.$ubr is below $build.$min"
        }
    }
    else { $r.HttpSysDetail = "OS build $build is not in the CVE-2026-145705 table" }
    if ($os -and $r.HttpSys -in 'UNKNOWN', 'NO FIX MAPPED' -and $r.IISInstalled -ne 'NO') {
        $manual.Add($(if ($null -eq $ubr -and $r.HttpSys -eq 'UNKNOWN') { "CVE-2026-145705 (iis2bleed): $($r.HttpSysDetail). Check the build with winver / Get-ComputerInfo." }
                else { "CVE-2026-145705 (iis2bleed): $($r.HttpSysDetail). Check MSRC for the fix for this OS and compare the OS build." }))
    }

    # ---- Forms authentication and static machine keys (absence rule, Design 6.4) ---------------------------------------
    $formsSites = @(if ($cfg) { @($cfg.Sites) | Where-Object { $_ -and $_.Forms } | ForEach-Object { "$($_.Name)" } })
    $keyFiles = @(if ($cfg) { @($cfg.StaticKeyFiles) | Where-Object { $_ } | ForEach-Object { "$($_.Path)" } })
    $complete = $mwaOK -and $cfg -and "$($cfg.IisConfig)" -eq 'OK' -and [int]$cfg.Unreadable -eq 0 -and [int]$cfg.PathsUnreachable -eq 0 -and -not $cfg.FileLimitReached
    $r.FormsAuth = if ($formsSites.Count) { 'YES' } elseif ($r.IISInstalled -eq 'NO') { 'NO' } elseif ($complete) { 'NOT FOUND' } else { 'UNKNOWN' }
    $r.StaticMachineKey = if ($keyFiles.Count) { 'YES' } elseif ($r.IISInstalled -eq 'NO') { 'NO' } elseif ($complete) { 'NOT FOUND' } else { 'UNKNOWN' }
    if ($cfg -and [int]$cfg.Unreadable -gt 0) {
        $manual.Add("$($cfg.Unreadable) web.config file(s) or folder(s) could not be read (for example $(@($cfg.UnreadableSample) -join ', ')). Forms authentication and static machine keys in them are not known.")
    }
    if ($cfg -and [int]$cfg.PathsUnreachable -gt 0) {
        $manual.Add("$($cfg.PathsUnreachable) site path(s) could not be reached (for example $(@($cfg.PathsUnreachableSample) -join ', ')). Forms authentication and static machine keys in them are not known.")
    }
    if ($keyFiles.Count) { $notes.Add("Static ASP.NET machine key in: $($keyFiles -join ', '). If this server may have been compromised, rotate it: a leaked static key stays valid after patching.") }
    if ($formsSites.Count) { $notes.Add("Forms authentication found in: $($formsSites -join ', '). These sites match the exploitation condition for CVE-2026-105519.") }

    # ---- -KeyRotationCheck: an indication only, never a change of verdict ---------------------------------------------
    $r.KeyRotation = ''; $r.KeyRotationRef = ''; $r.KeyRotationMarker = ''; $r.MachineKeyModified = ''
    if ($Options -is [System.Collections.IDictionary] -and $Options['KeyRotationCheck'] -eq $true) {
        $oobAt = @($oobEvidence | Where-Object { $_.At } | Sort-Object At -Descending | ForEach-Object { $_.At }) | Select-Object -First 1
        $httpAt = @($httpEvidence | Where-Object { $_.At } | Sort-Object At -Descending | ForEach-Object { $_.At }) | Select-Object -First 1
        $kr = Get-IceNemKeyRotation -Cfg $cfg -IisInstalled $r.IISInstalled -StaticMachineKey $r.StaticMachineKey -PatchAt $patchAt -OobAt $oobAt -HttpAt $httpAt -ReleaseDate $patchDate
        $r.KeyRotation = $kr.KeyRotation; $r.KeyRotationRef = $kr.Ref; $r.KeyRotationMarker = $kr.Marker; $r.MachineKeyModified = $kr.Modified
        if ($kr.Note) { $notes.Add($kr.Note) }
    }

    # ---- Context -------------------------------------------------------------------------------------------------------
    $r.Exchange = if ($roles) { [bool]$roles.Exchange } else { $null }
    $r.SharePoint = if ($roles) { [bool]$roles.SharePoint } else { $null }
    $r.ContainerHost = if ($roles) { [bool]$roles.ContainerHost } else { $null }
    if ($r.Exchange -or $r.SharePoint) { $notes.Add('Exchange/SharePoint server: ASP.NET on .NET Framework, treat as high priority.') }
    if ("$($r.Exposure)" -like 'EXPOSED*') {
        $notes.Add('Both CVEs were exploited in the wild. If this server was reachable from untrusted networks before patching, check for compromise and rotate ASP.NET machine keys after patching.')
    }
    if ($r.ContainerHost) {
        $manual.Add('Container runtime present: host patching does not update .NET Framework inside Windows container images. Rebuild ASP.NET images from aspnet 4.8/4.8.1 tags dated 20261208 or later; .NET 3.5 images need the update installed in the Dockerfile.')
    }
    $r.ManualChecks = $manual.ToArray()
    $r.Notes = $notes.ToArray()
    [pscustomobject]$r
}

function Get-IceNemCveState {
    # Per-CVE state (NemesIIS Get-CveStates): VULN, NOFIX, REBOOT, OK, NA or UNKNOWN. A reboot state that could not be read
    # makes a state that depends on it UNKNOWN (NemesIIS always had it).
    param($View)
    $kbSeen = @($View.KBEvidence | Where-Object { $_.Found }).Count -gt 0
    $pending = $View.RebootPending
    $net = switch ($View.FileStatus) {
        'VULNERABLE' { if ($pending -and $kbSeen) { 'REBOOT' } else { 'VULN' } }
        'NO FIX MAPPED' { 'NOFIX' }
        # Only a proven restart after the .NET patch counts: w3wp.exe must have loaded the new System.Web.dll.
        'FIXED' { if ($null -eq $pending) { 'UNKNOWN' } elseif ($pending -or $View.RebootAfterPatch -ne 'YES' -or $View.StaleW3wp -gt 0) { 'REBOOT' } else { 'OK' } }
        default { 'UNKNOWN' }
    }
    $osState = {
        param($v)
        switch ($v) {
            'VULNERABLE' { 'VULN' }
            'REBOOT PENDING' { 'REBOOT' }
            'NO FIX MAPPED' { 'NOFIX' }
            'NOT AFFECTED' { 'NA' }
            # The OS build only reaches the fixed revision after the update completes at restart.
            'FIXED' { if ($null -eq $pending) { 'UNKNOWN' } elseif ($pending) { 'REBOOT' } else { 'OK' } }
            default { 'UNKNOWN' }
        }
    }
    [ordered]@{ 'CVE-2026-142748' = $net; 'CVE-2026-105519' = (& $osState $View.OobStatus); 'CVE-2026-145705' = (& $osState $View.HttpSys) }
}

function Get-IceNemAction {
    # The action (NemesIIS Get-NemesAction without the hunt): exposure differs per flaw. NemesIIS and CVE-2026-105519 need
    # IIS + classic ASP.NET; iis2bleed needs IIS (HTTP.sys). Unknown exposure counts as exposed.
    param($View, $States)
    $aspExposed = "$($View.Exposure)" -like 'EXPOSED*' -or $View.Exposure -eq 'UNKNOWN'
    $iisExposed = $View.IISInstalled -ne 'NO'
    $relevant = @(); if ($aspExposed) { $relevant += $States['CVE-2026-142748'], $States['CVE-2026-105519'] }; if ($iisExposed) { $relevant += $States['CVE-2026-145705'] }
    $other = @(); if (-not $aspExposed) { $other += $States['CVE-2026-142748'], $States['CVE-2026-105519'] }; if (-not $iisExposed) { $other += $States['CVE-2026-145705'] }
    if ($relevant -contains 'VULN') { return 'PATCH REQUIRED' }
    if ($relevant -contains 'NOFIX') { return 'ESCALATE' }
    if ($relevant -contains 'UNKNOWN') { return 'CHECK MANUALLY' }
    if ($relevant -contains 'REBOOT') { return 'REBOOT REQUIRED' }
    if ($other -contains 'VULN' -or $other -contains 'NOFIX' -or $other -contains 'UNKNOWN') { return 'NOT EXPOSED - PATCH IN CYCLE' }
    if ($iisExposed) { return 'PATCHED' }
    'NOT EXPOSED'
}

function Get-IceNemMissing {
    # Rows for Missing-Updates.csv (NemesIIS Export-MissingUpdates): one per update that is not fixed or not certain. All
    # rows are returned; the engine applies -MissingScope and -IncludeRestartNeeded.
    param($View, $States)
    $expAsp = "$($View.Exposure)" -like 'EXPOSED*' -or $View.Exposure -eq 'UNKNOWN'
    $expIis = $View.IISInstalled -ne 'NO'
    $context = [ordered]@{ FormsAuth = $View.FormsAuth; Exchange = $View.Exchange; SharePoint = $View.SharePoint }
    $kinds = @(
        @{ State = $States['CVE-2026-142748']; Update = '.NET Framework update 2026-12-08'; Cve = 'CVE-2026-142748'; Kind = 'Net'; Exp = $expAsp }
        @{ State = $States['CVE-2026-105519']; Update = 'Windows out-of-band update 2026-12-10'; Cve = 'CVE-2026-105519'; Kind = 'Oob'; Exp = $expAsp }
        @{ State = $States['CVE-2026-145705']; Update = 'Windows cumulative update 2026-12-08 (iis2bleed)'; Cve = 'CVE-2026-145705'; Kind = 'Http'; Exp = $expIis }
    )
    @(foreach ($k in $kinds) {
            $status = switch ($k.State) {
                'VULN' { 'MISSING' }
                'NOFIX' { 'NO FIX MAPPED' }
                'UNKNOWN' { 'UNKNOWN - CHECK MANUALLY' }
                'REBOOT' { 'INSTALLED - RESTART NEEDED' }
                default { '' }
            }
            if (-not $status) { continue }
            $exp = [bool]$k.Exp
            $row = @{ Update = $k.Update; Cve = $k.Cve; Status = $status; Exposed = $exp; Context = $context
                Priority = $(if ($exp) { 1 } elseif ($expIis) { 2 } else { 3 })
            }
            if ($k.Kind -eq 'Net') {
                $files = @($View.Files)
                $shown = @($files | Where-Object { $status -eq 'INSTALLED - RESTART NEEDED' -or $_.Status -ne 'FIXED' })
                $row.CurrentVersion = (@($shown | ForEach-Object { '{0} ({1})' -f $_.Version, $_.Family } | Sort-Object -Unique) -join '; ')
                $row.RequiredVersion = (@($shown | ForEach-Object { $_.FixedVersion } | Where-Object { $_ } | Sort-Object -Unique) -join '; ')
                $row.Kb = "$($View.RequiredKB)"
                $row.Detail = "System.Web.dll copies checked: $($files.Count); not fixed: $(@($files | Where-Object { $_.Status -ne 'FIXED' }).Count)"
            }
            elseif ($k.Kind -eq 'Http') { $row.CurrentVersion = "$($View.Build)"; $row.RequiredVersion = "$($View.HttpMinBuild)"; $row.Kb = "$($View.HttpKB)"; $row.Detail = "$($View.HttpSysDetail)" }
            else { $row.CurrentVersion = "$($View.Build)"; $row.RequiredVersion = "$($View.OobMinBuild)"; $row.Kb = "$($View.OobKB)"; $row.Detail = "$($View.OobDetail)" }
            $row
        })
}

function Get-IceCampaignVerdict {
    param($Facts, $Campaign, $Options)
    $view = Get-IceNemView -Facts $Facts -Campaign $Campaign -Options $Options
    $states = Get-IceNemCveState $view
    @{
        Exposure     = "$($view.Exposure)"
        Present      = "$($view.IISInstalled)"
        States       = $states
        Action       = (Get-IceNemAction $view $states)
        Notes        = @($view.Notes)
        ManualChecks = @($view.ManualChecks)
        Missing      = @(Get-IceNemMissing $view $states)
        MatrixRows   = @($view.MatrixRows)
        # The Summary.csv columns of the manifest (Export.SummaryColumns), as NemesIIS Triage 1.1.1 has them.
        Columns      = [ordered]@{
            RequiredKB = $view.RequiredKB; OobKB = $view.OobKB; HttpKB = $view.HttpKB; RebootAfterPatch = $view.RebootAfterPatch
            FormsAuth = $view.FormsAuth; StaticMachineKey = $view.StaticMachineKey; KeyRotation = $view.KeyRotation
        }
    }
}
        }
    }
    @{
        Id       = '2026-12-EtherSnake'
        Manifest = @{
            Cves = @()
            Hunt = @{
                Indicators = 'indicators.psd1'
                Queries = 'queries.psd1'
                Rules = 'hunt-rules.psd1'
                Selectors = @{
                    TempChildNames = @(
                        'EdgeComponentStaging'
                    )
                }
                StartUtc = '2026-12-08T00:00:00Z'
            }
            Id = '2026-12-EtherSnake'
            Matrices = @()
            Parameters = @()
            Probes = @(
                @{
                    Id = 'hunt.staging'
                    MinVersion = '0.1.0'
                }
            )
            Related = @(
                '2026-12-NemesIIS'
            )
            Status = 'active'
            Title = 'EtherSnake backdoor after NemesIIS exploitation'
            Type = 'hunt'
            Version = '1.0.1'
            Why = @(
                'Actively exploited (CISA KEV) with a follow-on backdoor that survives patching and reboots'
            )
        }
        Matrices = [ordered]@{
        }
        Queries  = @(
            @{
                Id = 'ES-Q01'
                Notes = 'Staged: python(w).exe from the staging folder (the implant runs this way). Loader: the loader URL in a command line. Wrapper: the NemesIIS marker in a command started by w3wp.exe (a general NemesIIS trace, later KH-END; not EtherSnake on its own). Needs process telemetry; a hit is a lead until the file and the parent are known.'
                Query = @(
                    'let startUtc = datetime(2026-12-08T00:00:00Z);'
                    'DeviceProcessEvents'
                    '| where Timestamp >= startUtc'
                    '| extend Staged = FileName in~ ("pythonw.exe", "python.exe") and FolderPath contains @"\EdgeComponentStaging\"'
                    '| extend Loader = ProcessCommandLine contains "45.86.68.64/1.ps1"'
                    '| extend Wrapper = InitiatingProcessFileName =~ "w3wp.exe" and ProcessCommandLine has_any ("NEMESIIS-END", "KH-END")'
                    '| where Staged or Loader or Wrapper'
                    '| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, ProcessId, ProcessCreationTime, ReportId, Staged, Loader, Wrapper'
                    '| order by Timestamp asc'
                )
                Source = 'Indicators ES-IOC-02, ES-IOC-03, ES-IOC-09 and the staging folder: ANY.RUN 2026-12-17, https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/; KH-END: Field Effect 2026-12-10, https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved'
                Tags = @(
                    'fleet'
                    'process'
                    'unreachable'
                )
                Title = 'All servers: Python from EdgeComponentStaging, the loader URL, or a NemesIIS wrapper from w3wp.exe'
                Use = 'Execution traces of the implant and its loader since the campaign start. Fills the gap when the staging folder could not be read or the hash rule is not validated yet.'
            }
            @{
                Id = 'ES-Q02'
                Notes = 'A hit is an artifact on the server, not proof that it ran. SHA256 is often empty in Defender for Endpoint (large files, some actions), so zero rows is not a negative. The loader runs in memory and is rarely on disk.'
                Query = @(
                    'let startUtc = datetime(2026-12-08T00:00:00Z);'
                    'let hashes = dynamic(["de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728", "802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9"]);'
                    'union (DeviceFileEvents | extend EvidenceTable = "DeviceFileEvents"),'
                    '      (DeviceProcessEvents | extend EvidenceTable = "DeviceProcessEvents")'
                    '| where Timestamp >= startUtc and isnotempty(SHA256) and tolower(SHA256) in (hashes)'
                    '| project Timestamp, DeviceId, DeviceName, EvidenceTable, ActionType, FileName, FolderPath, SHA256, ReportId'
                    '| order by Timestamp asc'
                )
                Source = 'Indicators ES-IOC-01 and ES-IOC-11: ANY.RUN 2026-12-17, https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/; ES-IOC-01 also eSentire 2026-12-10, https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity'
                Tags = @(
                    'fleet'
                    'files'
                    'unreachable'
                    'strong'
                )
                Title = 'All servers: files or processes with the exact SHA256 of the implant or the loader'
                Use = 'The same identity as rule ES-HASH-001, in Defender telemetry: also for servers IceTriage could not read, and for files that are gone.'
            }
            @{
                Id = 'ES-Q03'
                Notes = 'Historical addresses: they can change or be reused. A hit is a lead until the process is known; Staged shows a process from the staging folder. historical-dns-only: the address of the first C2 domain, not contacted in the sandbox.'
                Query = @(
                    'let startUtc = datetime(2026-12-08T00:00:00Z);'
                    'DeviceNetworkEvents'
                    '| where Timestamp >= startUtc'
                    '| extend Host = tolower(trim_end(@"\.+", iff(RemoteUrl contains "://", tostring(parse_url(RemoteUrl).Host), RemoteUrl)))'
                    '| extend Role = case(RemoteIP == "45.86.68.64", "delivery",'
                    '    RemoteIP == "68.164.5.179" or Host == "plexmex1bcd.tech" or Host endswith ".plexmex1bcd.tech", "historical-c2",'
                    '    RemoteIP == "85.192.42.38", "historical-dns-only", "")'
                    '| where isnotempty(Role)'
                    '| extend Staged = InitiatingProcessFolderPath contains @"\EdgeComponentStaging\"'
                    '| project Timestamp, DeviceId, DeviceName, ActionType, Role, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, Staged, ReportId'
                    '| order by Timestamp asc'
                )
                Source = 'Indicators ES-IOC-02, ES-IOC-04, ES-IOC-12, ES-IOC-13: ANY.RUN 2026-12-17, https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/'
                Tags = @(
                    'fleet'
                )
                Title = 'All servers: connections to the known delivery and C2 addresses'
                Use = 'Network traces (the script never checks the network). Run once for all servers.'
            }
            @{
                Id = 'ES-Q04'
                Notes = 'Task: schtasks.exe with MicrosoftEdgeUpdateTask and four hex digits, and the staging folder in the command line. Startup: MicrosoftEdgeUpdate.cmd or .vbs in a Startup folder. The names imitate Microsoft Edge: check the folder and the command before acting. A task created another way (not schtasks.exe) is not found here.'
                Query = @(
                    'let startUtc = datetime(2026-12-08T00:00:00Z);'
                    'union'
                    '  (DeviceProcessEvents'
                    '   | where Timestamp >= startUtc and FileName =~ "schtasks.exe"'
                    '   | where ProcessCommandLine matches regex @"(?i)MicrosoftEdgeUpdateTask[0-9a-f]{4}\b" and ProcessCommandLine contains "EdgeComponentStaging"'
                    '   | project Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, Context = ProcessCommandLine, ReportId),'
                    '  (DeviceFileEvents'
                    '   | where Timestamp >= startUtc and FileName in~ ("MicrosoftEdgeUpdate.cmd", "MicrosoftEdgeUpdate.vbs")'
                    '   | where FolderPath contains @"\Start Menu\Programs\Startup"'
                    '   | project Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, Context = InitiatingProcessCommandLine, ReportId)'
                    '| order by Timestamp asc'
                )
                Source = 'Task and Startup names and the staging folder: ANY.RUN 2026-12-17, https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/'
                Tags = @(
                    'fleet'
                    'files'
                )
                Title = 'All servers: an Edge-named scheduled task with the staging folder, or a Startup launcher with the EtherSnake name'
                Use = 'Persistence traces (IceTriage does not read tasks or Startup folders in this release).'
            }
            @{
                Id = 'ES-Q06'
                Notes = 'No rows: no sensor, another name in Defender, or no data in the window. Few process or file events: the other queries cannot say much for this server.'
                Query = @(
                    'let startUtc = datetime(2026-12-08T00:00:00Z);'
                    'let server = "<server name>";   // short name or FQDN as in Defender'
                    'union (DeviceInfo | extend Table = "DeviceInfo"), (DeviceProcessEvents | extend Table = "DeviceProcessEvents"),'
                    '      (DeviceFileEvents | extend Table = "DeviceFileEvents"), (DeviceNetworkEvents | extend Table = "DeviceNetworkEvents"),'
                    '      (DeviceEvents | extend Table = "DeviceEvents")'
                    '| where Timestamp >= startUtc and (DeviceName =~ server or DeviceName startswith strcat(server, "."))'
                    '| summarize Events = count(), FirstObservedUtc = min(Timestamp), LastObservedUtc = max(Timestamp) by DeviceId, DeviceName, Table'
                )
                Source = 'IceTriage telemetry check (no indicators), with the server line of the NemesIIS queries'
                Tags = @(
                    'unreachable'
                    'strong'
                )
                Title = 'One server: does Defender for Endpoint see it (telemetry per table since the campaign start)'
                Use = 'For a server IceTriage could not collect, or before trusting zero rows from ES-Q01..Q04 for it.'
            }
        )
        # Hunt campaign: no rules.ps1; hunt rules and the indicators they use are data.
        Rules    = $null
        HuntRules  = @(
            @{
                Condition = @{
                    Algorithm = 'SHA256'
                    Facts = @(
                        @{
                            Array = 'Files'
                            Probe = 'hunt.staging'
                        }
                    )
                    IndicatorIds = @(
                        'ES-IOC-01'
                        'ES-IOC-11'
                    )
                    Predicate = 'ExactFileHash'
                    RequireReadState = 'OK'
                    RequireStableRead = $true
                }
                EvidenceText = 'Exact source-verified file hash; execution not established'
                EvidenceType = 'FILE_HASH'
                Limitations = 'Only candidate files are hashed; variants, deleted and in-memory payloads are not covered'
                RequiredCoverage = @(
                    'CompleteReadOfMatchedFile'
                )
                RuleId = 'ES-HASH-001'
                RuleVersion = '0.1.0'
                Sources = @(
                    @{
                        LookupDate = '2026-12-18'
                        SourceDate = '2026-12-17'
                        Url = 'https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/'
                    }
                    @{
                        LookupDate = '2026-12-18'
                        SourceDate = '2026-12-10'
                        Url = 'https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity'
                    }
                )
                Status = 'validated'
                Strength = 'strong'
                TestReference = @(
                    'ES-HASH-P01'
                    'ES-HASH-P02'
                    'ES-HASH-N01'
                    'ES-HASH-N02'
                    'ES-HASH-N03'
                    'ES-HASH-N04'
                )
                Title = 'Exact verified EtherSnake file hash'
                Validation = @{
                    Date = '2026-12-19'
                    ReportRef = 'Pilot 2026-12-19, build b6cb96c: 0 matches, no hunt.staging gaps, positive control over WinRM, Defender queries run; the full record is kept privately by the maintainer'
                }
            }
        )
        Indicators = @{
            'ES-IOC-01' = @{
                Id = 'ES-IOC-01'
                Status = 'validated'
                Type = 'SHA256'
                Value = 'de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728'
                VerificationStatus = 'source-verified'
            }
            'ES-IOC-11' = @{
                Id = 'ES-IOC-11'
                Status = 'validated'
                Type = 'SHA256'
                Value = '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9'
                VerificationStatus = 'source-verified'
            }
        }
        Catalog    = @{
            IndicatorsSha256 = 'badc667e13fbc357af622a3c506c5c3c3a436a56902f5008d6aec37f04ca1f63'
            IndicatorsVersion = '0.2.0'
            RulesSha256 = '31ff13472522beb4473051367a37888b3987726391340e93ec15a7130261bc00'
            RulesVersion = '0.2.1'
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

    # Probe inventory.iis 0.2.0: src/probes/inventory/Iis
function Get-IceInventoryIis {
    # Probe inventory.iis: IIS presence and version, installed web features, classic ASP.NET signals, sites, application
    # pools and running worker processes (w3wp.exe). Raw facts only: whether that makes a server exposed is decided by the
    # campaign rules on the scanning machine.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 ($Scan, IIS, classic ASP.NET and worker process parts).
    # Option Fast (-Fast): the slow feature query is skipped (FeatureQuery = 'SKIPPED', Features = $null) and the W3SVC
    # service and the InetStp key decide; it still runs on an IIS server without any ASP.NET signal in InetStp\Components
    # or the handlers, so "no ASP.NET" is never a guess (as NemesIIS Triage -Fast).
    param([hashtable]$Options)
    $fast = $Options -and [bool]$Options['Fast']
    $res = @{ Id = 'inventory.iis'; Version = '0.2.0'; State = 'OK'; Detail = ''; Data = @{} }
    $problems = New-Object System.Collections.Generic.List[string]
    $d = $res.Data
    try {
        # ---- Windows features ------------------------------------------------------------------------------------------
        # Features = the installed web/ASP.NET features (an empty array: none of them), or $null when the query failed.
        $d.Features = $null; $d.FeatureQuery = ''
        $queryFeatures = {
            $isServer = $true
            try { $isServer = [int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType -ne 1 } catch { $isServer = $true }
            try {
                if ($isServer -and (Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue)) {
                    $d.Features = @(Get-WindowsFeature -Name Web-Server, Web-Asp-Net, Web-Asp-Net45, NET-Framework-Core -ErrorAction Stop |
                            Where-Object { $_.Installed } | ForEach-Object { "$($_.Name)" })
                    $d.FeatureQuery = 'Get-WindowsFeature'
                }
                else {
                    $map = @{ 'IIS-WebServer' = 'Web-Server'; 'IIS-ASPNET' = 'Web-Asp-Net'; 'IIS-ASPNET45' = 'Web-Asp-Net45'; 'NetFx3' = 'NET-Framework-Core' }
                    # -ErrorAction Stop (NemesIIS: SilentlyContinue): a failed query, for example without elevation, must give
                    # "unknown" ($null), not "no features".
                    $d.Features = @(foreach ($k in $map.Keys) {
                            $f = Get-WindowsOptionalFeature -Online -FeatureName $k -ErrorAction Stop
                            if ($f -and "$($f.State)" -eq 'Enabled') { $map[$k] }
                        })
                    $d.FeatureQuery = 'Get-WindowsOptionalFeature'
                }
            }
            catch {
                $d.Features = $null; $d.FeatureQuery = ''
                $problems.Add("The feature inventory failed: $($_.Exception.Message)")
            }
        }
        if ($fast) { $d.FeatureQuery = 'SKIPPED' } else { & $queryFeatures }

        # ---- Service and InetStp ---------------------------------------------------------------------------------------
        $svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
        $d.ServicePresent = [bool]$svc
        $d.ServiceStatus = if ($svc) { "$($svc.Status)" } else { '' }
        $inetStp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
        $d.InetStpPresent = [bool]$inetStp
        $d.IisVersion = if ($inetStp) { '{0}.{1}' -f $inetStp.MajorVersion, $inetStp.MinorVersion } else { '' }
        $comp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
        $d.AspNetComponents = @(foreach ($c in 'ASPNET45', 'ASPNET') { if ($comp -and $comp.$c -eq 1) { $c } })

        $installed = $d.ServicePresent -or $d.InetStpPresent -or (@($d.Features) -contains 'Web-Server')

        # ---- IIS configuration: handlers, application pools, sites ----------------------------------------------------
        $d.ConfigRead = 'NOT INSTALLED'; $d.AspNetHandlers = $null; $d.Sites = @(); $d.AppPools = @()
        if ($installed) {
            $mwa = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
            if (-not (Test-Path -LiteralPath $mwa)) {
                $d.ConfigRead = 'ERROR'
                $problems.Add('Microsoft.Web.Administration.dll was not found: the IIS configuration could not be read.')
            }
            else {
                try {
                    [void][Reflection.Assembly]::LoadFrom($mwa)
                    $sm = New-Object Microsoft.Web.Administration.ServerManager
                    try {
                        $handlers = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/handlers').GetCollection()
                        $d.AspNetHandlers = @($handlers | Where-Object {
                                "$($_['type'])" -like 'System.Web.UI.PageHandlerFactory*' -or "$($_['scriptProcessor'])" -like '*aspnet_isapi.dll' }).Count
                        $d.AppPools = @(foreach ($p in $sm.ApplicationPools) {
                                $st = try { "$($p.State)" } catch { 'Unknown' }
                                [ordered]@{
                                    Name     = "$($p.Name)"
                                    Runtime  = if ($p.ManagedRuntimeVersion) { "$($p.ManagedRuntimeVersion)" } else { 'No Managed Code' }
                                    Pipeline = "$($p.ManagedPipelineMode)"
                                    Identity = "$($p.ProcessModel.IdentityType)"
                                    State    = $st
                                }
                            })
                        $d.Sites = @(foreach ($s in $sm.Sites) {
                                $st = try { "$($s.State)" } catch { 'Unknown' }
                                $root = $s.Applications['/']
                                $path = if ($root -and $root.VirtualDirectories['/']) { [Environment]::ExpandEnvironmentVariables("$($root.VirtualDirectories['/'].PhysicalPath)") } else { '' }
                                # Every virtual directory of every application, not only the root (apps can live elsewhere).
                                $allPaths = @(foreach ($a in $s.Applications) {
                                        foreach ($vd in $a.VirtualDirectories) {
                                            $vp = [Environment]::ExpandEnvironmentVariables("$($vd.PhysicalPath)")
                                            if ($vp) { $vp }
                                        }
                                    }) | Sort-Object -Unique
                                [ordered]@{
                                    Name         = "$($s.Name)"
                                    State        = $st
                                    Bindings     = @($s.Bindings | ForEach-Object { '{0} {1}' -f $_.Protocol, $_.BindingInformation })
                                    PhysicalPath = $path
                                    AllPaths     = @($allPaths)
                                    AppPools     = @($s.Applications | ForEach-Object { "$($_.ApplicationPoolName)" } | Sort-Object -Unique)
                                    LogDirectory = [Environment]::ExpandEnvironmentVariables("$($s.LogFile.Directory)")
                                }
                            })
                    }
                    finally { $sm.Dispose() }
                    $d.ConfigRead = 'OK'
                }
                catch {
                    $d.ConfigRead = 'ERROR'
                    $problems.Add("The IIS configuration could not be read: $($_.Exception.Message)")
                }
            }
        }

        # -Fast: IIS without any ASP.NET signal: ask the feature query after all.
        if ($fast -and $installed -and -not @($d.AspNetComponents).Count -and -not [int]$d.AspNetHandlers) { & $queryFeatures }

        # ---- Worker processes ------------------------------------------------------------------------------------------
        $d.Workers = @()
        if ($installed) {
            try {
                $d.Workers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction Stop | ForEach-Object {
                        $pool = if ("$($_.CommandLine)" -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '' }
                        [ordered]@{
                            ProcessId = [int]$_.ProcessId
                            AppPool   = $pool
                            Started   = if ($_.CreationDate) { ([DateTimeOffset][datetime]$_.CreationDate).ToString('o') } else { '' }
                        }
                    })
            }
            catch { $problems.Add("The w3wp.exe processes could not be listed: $($_.Exception.Message)") }
        }

        if (-not $installed -and $d.FeatureQuery -eq 'SKIPPED') {
            $res.State = 'NOT APPLICABLE'
            $res.Detail = 'IIS is not installed (no W3SVC service, no InetStp key; feature query skipped with -Fast).'
        }
        elseif (-not $installed -and $null -ne $d.Features) {
            $res.State = 'NOT APPLICABLE'
            $res.Detail = 'IIS is not installed (no W3SVC service, no InetStp key, no Web-Server feature).'
        }
        elseif ($problems.Count) {
            $res.State = 'LIMITED'
            $res.Detail = $problems -join ' '
        }
        if (-not $installed -and $null -eq $d.Features -and $d.FeatureQuery -ne 'SKIPPED') {
            $res.Detail = ("No W3SVC service and no InetStp key, but the feature inventory failed: IIS presence is not certain. $($res.Detail)").Trim()
        }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The IIS inventory failed: $($_.Exception.Message)"
    }
    $res
}

    # Probe inventory.dotnet 0.1.0: src/probes/inventory/DotNet
function Get-IceInventoryDotNet {
    # Probe inventory.dotnet: .NET Framework 4.x release, .NET 3.5, and the file version of every System.Web.dll in the
    # framework folders and the GAC. The file versions are the authoritative fix check for ASP.NET (they also show later
    # updates that superseded a KB). Raw facts only: families and fixed versions are matched by the campaign rules.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 ($Scan, .NET Framework and System.Web.dll parts).
    param()
    $res = @{ Id = 'inventory.dotnet'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $problems = New-Object System.Collections.Generic.List[string]
    $d = $res.Data
    try {
        $d.Net4Release = $null
        $full = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
        if ($full -and $null -ne $full.Release) { $d.Net4Release = [int]$full.Release }
        $n35 = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
        $d.Net35Installed = [bool]($n35 -and $n35.Install -eq 1)

        $paths = New-Object System.Collections.Generic.List[string]
        foreach ($arch in 'Framework', 'Framework64') {
            foreach ($rt in 'v2.0.50727', 'v4.0.30319') {
                $p = Join-Path $env:windir "Microsoft.NET\$arch\$rt\System.Web.dll"
                if (Test-Path -LiteralPath $p) { $paths.Add($p) }
            }
        }
        foreach ($g in 'assembly\GAC_32\System.Web', 'assembly\GAC_64\System.Web', 'Microsoft.NET\assembly\GAC_32\System.Web', 'Microsoft.NET\assembly\GAC_64\System.Web') {
            $p = Join-Path $env:windir $g
            if (-not (Test-Path -LiteralPath $p)) { continue }
            try {
                foreach ($f in @(Get-ChildItem -LiteralPath $p -Filter System.Web.dll -Recurse -File -ErrorAction Stop | Select-Object -First 50)) { $paths.Add($f.FullName) }
            }
            catch { $problems.Add("$p could not be listed: $($_.Exception.Message)") }
        }

        $d.SystemWeb = @(foreach ($p in @($paths | Sort-Object -Unique)) {
                try {
                    $vi = (Get-Item -LiteralPath $p -ErrorAction Stop).VersionInfo
                    [ordered]@{ Path = $p; Version = '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart }
                }
                catch { $problems.Add("The file version of $p could not be read.") }
            })
        if (-not $d.SystemWeb.Count) { $res.Detail = 'No System.Web.dll found.' }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = ("$($res.Detail) " + ($problems -join ' ')).Trim() }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The .NET inventory failed: $($_.Exception.Message)"
    }
    $res
}

    # Probe patch.updates 0.2.0: src/probes/patch/Updates
function Get-IcePatchUpdates {
    # Probe patch.updates: every update (KB) the server has a record of, with the newest time per source: Windows Update
    # history, System event 19 (WindowsUpdateClient), Setup event 2 (servicing), Get-HotFix (date only) and the CBS package
    # registry. The campaign rules look up the KBs they need and decide which time counts.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Bounded: at most
    # 5000 history entries and 3000 events per log. Errors are reported in State/Detail, never thrown.
    # Origin: NemesIIS Triage 1.1.1 ($Scan, update evidence: Get-HotFixList, Get-CbsPackages, $getEvidence).
    # Options Fast and FastSince (core -Fast): the Windows Update history and the two event logs are read only back to
    # FastSince (yyyy-MM-dd; core sets it 45 days before the earliest fix of the campaigns). Get-HotFix and the CBS
    # packages are always read (deviation from NemesIIS -Fast, which skipped them per KB when an exact time was found:
    # this probe does not know which KBs a campaign needs).
    param([hashtable]$Options)
    $res = @{ Id = 'patch.updates'; Version = '0.2.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        $since = $null
        if ($Options -and [bool]$Options['Fast'] -and "$($Options['FastSince'])") {
            $sd = [datetime]::MinValue
            if ([datetime]::TryParseExact("$($Options['FastSince'])", 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$sd)) { $since = $sd }
        }
        $d.Since = if ($since) { $since.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { '' }
        $sinceNote = if ($since) { "since $($d.Since) (-Fast)" } else { '' }
        $kbRx = 'KB\d{6,7}(?!\d)'
        $byKb = @{}
        $sources = New-Object System.Collections.Generic.List[object]
        # Records one source entry for every KB named in Text; per KB and source the newest time is kept.
        $add = {
            param([string]$Text, $When, [string]$Source, [bool]$DateOnly, [string]$Note, [bool]$UseTitle)
            $title = ''
            if ($UseTitle) {
                $title = (("$Text" -split "`n")[0] -replace '^Installation Successful: Windows successfully installed the following update: ', '').Trim()
                if ($title.Length -gt 200) { $title = $title.Substring(0, 200) }
            }
            $kbs = @([regex]::Matches("$Text", $kbRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToUpperInvariant() } | Sort-Object -Unique)
            foreach ($kb in $kbs) {
                if (-not $byKb.ContainsKey($kb)) { $byKb[$kb] = @{ Title = ''; Seen = @{} } }
                $entry = $byKb[$kb]
                if (-not $entry.Title -and $title) { $entry.Title = $title }
                $t = if ($null -ne $When) { [datetime]$When } else { $null }
                $prev = $entry.Seen[$Source]
                if (-not $prev -or ($null -ne $t -and ($null -eq $prev.At -or $t -gt $prev.At))) {
                    $entry.Seen[$Source] = @{ At = $t; DateOnly = $DateOnly; Note = $Note }
                }
            }
        }

        # ---- Windows Update agent history ------------------------------------------------------------------------------
        $src = [ordered]@{ Name = 'WU history'; State = 'OK'; Entries = 0; Detail = '' }
        try {
            $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
            $n = [int]$searcher.GetTotalHistoryCount()
            $take = [Math]::Min($n, 5000)
            $idx = 0; $stopped = $false
            # Newest first, in blocks of 100; with -Fast it stops after a block that is wholly older than FastSince.
            while ($idx -lt $take) {
                $batch = @($searcher.QueryHistory($idx, [Math]::Min(100, $take - $idx)))
                if (-not $batch.Count) { break }
                $newest = [datetime]::MinValue
                foreach ($h in $batch) {
                    $hd = ([datetime]$h.Date).ToLocalTime()
                    if ($hd -gt $newest) { $newest = $hd }
                    # Operation 1 = installation; ResultCode 2 = succeeded, 3 = succeeded with errors.
                    if ($h.Operation -eq 1 -and $h.ResultCode -in 2, 3) {
                        & $add "$($h.Title)" $hd 'WU history' $false '' $true
                        $src.Entries++
                    }
                }
                $idx += $batch.Count
                if ($since -and $newest -lt $since) { $stopped = $true; break }
            }
            if ($stopped) { $src.Detail = $sinceNote }
            elseif ($n -gt $take) { $src.State = 'LIMITED'; $src.Detail = "newest $take of $n history entries" }
        }
        catch { $src.State = 'ERROR'; $src.Detail = $_.Exception.Message }
        $sources.Add($src)

        # ---- Event logs: System 19 (WindowsUpdateClient) and Setup 2 (servicing) ---------------------------------------
        foreach ($spec in @(
                @{ Name = 'System event 19'; Filter = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 } },
                @{ Name = 'Setup event 2'; Filter = @{ LogName = 'Setup'; Id = 2 } })) {
            $src = [ordered]@{ Name = $spec.Name; State = 'OK'; Entries = 0; Detail = $sinceNote }
            try {
                $filter = $spec.Filter
                if ($since) { $filter['StartTime'] = $since }
                $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 3000 -ErrorAction Stop)
                foreach ($evt in $events) { & $add "$($evt.Message)" $evt.TimeCreated $spec.Name $false '' $true }
                $src.Entries = $events.Count
                if ($events.Count -ge 3000) { $src.State = 'LIMITED'; $src.Detail = ('newest 3000 events only ' + $sinceNote).Trim() }
            }
            catch {
                if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { $src.Detail = ('no events ' + $sinceNote).Trim() }
                else { $src.State = 'ERROR'; $src.Detail = $_.Exception.Message }
            }
            $sources.Add($src)
        }

        # ---- Get-HotFix (Win32_QuickFixEngineering): a date, no time ---------------------------------------------------
        $src = [ordered]@{ Name = 'Get-HotFix'; State = 'OK'; Entries = 0; Detail = '' }
        try {
            $hf = @(Get-HotFix -ErrorAction Stop)
            foreach ($x in $hf) { & $add "$($x.HotFixID)" $x.InstalledOn 'Get-HotFix' $true "$($x.Description)" $false }
            $src.Entries = $hf.Count
        }
        catch { $src.State = 'ERROR'; $src.Detail = $_.Exception.Message }
        $sources.Add($src)

        # ---- CBS package registry: install time of installed (112) or install-pending (96) packages ---------------------
        $src = [ordered]@{ Name = 'CBS package'; State = 'OK'; Entries = 0; Detail = '' }
        try {
            $cbsRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
            foreach ($k in @(Get-ChildItem -LiteralPath $cbsRoot -ErrorAction Stop)) {
                # RegistryKey.GetValue is much faster than Get-ItemProperty across thousands of packages.
                $text = '{0} {1} {2}' -f $k.PSChildName, $k.GetValue('InstallName'), $k.GetValue('InstallLocation')
                if ($text -notmatch $kbRx) { continue }
                $st = $k.GetValue('CurrentState')
                if ($st -notin 112, 96) { continue }
                $hi = $k.GetValue('InstallTimeHigh'); $lo = $k.GetValue('InstallTimeLow'); $t = $null
                if ($null -ne $hi -and $null -ne $lo) {
                    $uhi = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$hi), 0)
                    $ulo = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$lo), 0)
                    $t = [datetime]::FromFileTime(([int64]$uhi -shl 32) -bor [int64]$ulo)
                }
                & $add $text $t 'CBS package' $false $(if ($st -eq 96) { 'install pending' } else { 'installed' }) $false
                $src.Entries++
            }
        }
        catch { $src.State = 'ERROR'; $src.Detail = $_.Exception.Message }
        $sources.Add($src)

        $d.Sources = $sources.ToArray()
        $d.Updates = @(foreach ($kb in @($byKb.Keys | Sort-Object)) {
                $entry = $byKb[$kb]
                [ordered]@{
                    Kb    = $kb
                    Title = $entry.Title
                    Seen  = @(foreach ($s in @($entry.Seen.Keys | Sort-Object)) {
                            $x = $entry.Seen[$s]
                            [ordered]@{
                                Source   = $s
                                At       = if ($null -ne $x.At) { ([DateTimeOffset]$x.At).ToString('o') } else { '' }
                                DateOnly = [bool]$x.DateOnly
                                Note     = "$($x.Note)"
                            }
                        })
                }
            })

        $bad = @($sources | Where-Object { $_.State -ne 'OK' })
        if (@($sources | Where-Object { $_.State -eq 'ERROR' }).Count -eq $sources.Count) { $res.State = 'ERROR' }
        elseif ($bad.Count) { $res.State = 'LIMITED' }
        if ($bad.Count) { $res.Detail = (@($bad | ForEach-Object { '{0} {1}: {2}' -f $_.Name, $_.State, $_.Detail }) -join '; ') }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The update inventory failed: $($_.Exception.Message)"
    }
    $res
}

    # Probe inventory.roles 0.1.0: src/probes/inventory/Roles
function Get-IceInventoryRoles {
    # Probe inventory.roles: server roles that change the priority of a finding. Version 0.1.0 reads the roles NemesIIS
    # Triage reported (Exchange, SharePoint, container runtimes); a general list of Windows roles and features is planned.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 ($Scan, context part).
    param()
    $res = @{ Id = 'inventory.roles'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        # ---- Exchange (2013 and later write the v15 Setup key) -----------------------------------------------------------
        $ex = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue
        $d.Exchange = [bool]$ex
        $d.ExchangeVersion = ''
        if ($ex -and $null -ne $ex.MsiProductMajor) {
            $d.ExchangeVersion = '{0}.{1}.{2}.{3}' -f $ex.MsiProductMajor, $ex.MsiProductMinor, $ex.MsiBuildMajor, $ex.MsiBuildMinor
        }

        # ---- SharePoint: Web Server Extensions key per version (16.0 = 2016, 2019, Subscription Edition) ----------------
        # SharePoint keeps the NemesIIS meaning (the 16.0 key); SharePointVersions lists every version key found.
        $d.SharePointVersions = @(foreach ($v in '14.0', '15.0', '16.0') {
                if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\$v") { $v }
            })
        $d.SharePoint = @($d.SharePointVersions) -contains '16.0'

        # ---- Container runtimes ------------------------------------------------------------------------------------------
        $d.ContainerRuntimes = @(Get-Service -Name docker, containerd -ErrorAction SilentlyContinue | Where-Object { $_ } | ForEach-Object {
                [ordered]@{ Name = "$($_.Name)"; Status = "$($_.Status)" }
            })
        $d.ContainerHost = @($d.ContainerRuntimes).Count -gt 0
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The roles inventory failed: $($_.Exception.Message)"
    }
    $res
}

    # Probe config.aspnet 0.1.2: src/probes/config/AspNet
function Get-IceConfigAspNet {
    # Probe config.aspnet: Forms authentication per IIS site, static ASP.NET machine keys in web.config and machine.config,
    # and the rotation marker written by IIS2heal. Raw facts only: whether a site matches an exploitation condition, or a key
    # may need rotation, is decided by the campaign rules. The probe never returns a key value, only where a static key is
    # and when that file was last written.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks, bounded work. Errors
    # are reported in State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 ($Scan, Forms authentication, static
    # machine key and -KeyRotationCheck parts).
    param()
    $res = @{ Id = 'config.aspnet'; Version = '0.1.2'; State = 'OK'; Detail = ''; Data = @{} }
    $problems = New-Object System.Collections.Generic.List[string]
    $d = $res.Data
    $maxFiles = 5000
    # A static key: validationKey or decryptionKey with a hex value of 16+ characters (not AutoGenerate). Either quote style.
    $keyRx = '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*["'']((?!AutoGenerate)[0-9A-Fa-f]{16,})'
    $formsRx = '<authentication[^>]*mode\s*=\s*["'']Forms["'']'
    try {
        $d.IisConfig = 'NOT INSTALLED'; $d.Sites = @(); $d.FilesScanned = 0; $d.Unreadable = 0; $d.FileLimitReached = $false
        $d.PathsMissing = 0; $d.PathsUnreachable = 0
        $keyFiles = New-Object System.Collections.Generic.List[object]
        $unreadable = New-Object System.Collections.Generic.List[string]
        $missing = New-Object System.Collections.Generic.List[string]
        $unreachable = New-Object System.Collections.Generic.List[string]

        # ---- IIS sites and their physical paths ------------------------------------------------------------------------
        $installed = [bool](Get-Service -Name W3SVC -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp')
        $siteRoots = @()
        if ($installed) {
            try {
                if (-not ('Microsoft.Web.Administration.ServerManager' -as [type])) {
                    $mwa = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
                    if (-not (Test-Path -LiteralPath $mwa)) { throw 'Microsoft.Web.Administration.dll was not found' }
                    [void][Reflection.Assembly]::LoadFrom($mwa)
                }
                $sm = New-Object Microsoft.Web.Administration.ServerManager
                try {
                    # Read the configuration as inventory.iis does. With shared configuration (redirection.config) on a
                    # share, this can fail over WinRM while the site list still reads: then the site list is not
                    # trustworthy, so the configuration counts as not read (ERROR) even when sites are listed.
                    $sectionErr = ''
                    try { $null = $sm.GetApplicationHostConfiguration().GetSection('system.applicationHost/sites') }
                    catch { $sectionErr = $_.Exception.Message }
                    # Every virtual directory of every application, not only the root (apps can live elsewhere).
                    $siteRoots = @(foreach ($s in $sm.Sites) {
                            $paths = @(foreach ($a in $s.Applications) {
                                    foreach ($vd in $a.VirtualDirectories) {
                                        $vp = [Environment]::ExpandEnvironmentVariables("$($vd.PhysicalPath)")
                                        if ($vp) { $vp }
                                    }
                                }) | Sort-Object -Unique
                            [pscustomobject]@{ Name = "$($s.Name)"; Paths = @($paths) }
                        })
                }
                finally { $sm.Dispose() }
                if ($sectionErr) {
                    $d.IisConfig = 'ERROR'
                    $problems.Add("The IIS configuration could not be read: $sectionErr.")
                }
                else { $d.IisConfig = 'OK' }
            }
            catch {
                $d.IisConfig = 'ERROR'
                $problems.Add("The IIS site list could not be read: $($_.Exception.Message).")
            }
        }

        # ---- web.config in every virtual directory and up to 3 levels below ---------------------------------------------
        # Each file is read whole, so attributes split over several lines are found too. Inherited, location-based or
        # encrypted configuration can be missed: no hit is not proof.
        $d.Sites = @(foreach ($s in $siteRoots) {
                $formsFiles = New-Object System.Collections.Generic.List[string]
                foreach ($root in $s.Paths) {
                    if ($d.FileLimitReached) { break }
                    # A path that is not there is counted, never skipped in silence. Missing: a local folder proven absent
                    # (the nearest existing parent folder lists, and the next folder down is not in it): there is no
                    # web.config to miss and IIS cannot run code from it. Unreachable: anything else (a share that WinRM
                    # cannot reach, double hop; access denied; a drive that is not there): its web.config files are unknown.
                    if (-not (Test-Path -LiteralPath $root)) {
                        $isMissing = $false
                        $norm = $root.TrimEnd('\')
                        if ($norm -match '^[A-Za-z]:\\[^\\]') {
                            $parent = Split-Path -Path $norm -Parent
                            $child = Split-Path -Path $norm -Leaf
                            $up = 0
                            while ($parent -and $up -lt 32 -and -not (Test-Path -LiteralPath $parent)) {
                                $child = Split-Path -Path $parent -Leaf
                                $parent = Split-Path -Path $parent -Parent
                                $up++
                            }
                            if ($parent -and $child -notmatch '[\*\?]' -and (Test-Path -LiteralPath $parent)) {
                                try {
                                    $hit = @(Get-ChildItem -LiteralPath $parent -Filter $child -Force -ErrorAction Stop)
                                    $isMissing = $hit.Count -eq 0
                                }
                                catch { $isMissing = $false }
                            }
                        }
                        if ($isMissing) { $d.PathsMissing++; if ($missing.Count -lt 3) { $missing.Add($root) } }
                        else { $d.PathsUnreachable++; if ($unreachable.Count -lt 3) { $unreachable.Add($root) } }
                        continue
                    }
                    $gciErr = $null
                    $files = @(Get-ChildItem -LiteralPath $root -Filter web.config -Recurse -Depth 3 -File -ErrorAction SilentlyContinue -ErrorVariable gciErr)
                    foreach ($ge in @($gciErr)) { $d.Unreadable++; if ($unreadable.Count -lt 3) { $unreadable.Add("$($ge.TargetObject)") } }
                    foreach ($f in $files) {
                        if ($d.FilesScanned -ge $maxFiles) { $d.FileLimitReached = $true; break }
                        $d.FilesScanned++
                        $txt = $null
                        try { $txt = [IO.File]::ReadAllText($f.FullName) }
                        catch { $d.Unreadable++; if ($unreadable.Count -lt 3) { $unreadable.Add($f.FullName) }; continue }
                        if ([regex]::IsMatch($txt, $formsRx, 'IgnoreCase') -and -not $formsFiles.Contains($f.FullName)) { $formsFiles.Add($f.FullName) }
                        if ([regex]::IsMatch($txt, $keyRx, 'IgnoreCase') -and -not @($keyFiles | Where-Object { $_.Path -eq $f.FullName }).Count) {
                            $keyFiles.Add([ordered]@{ Path = $f.FullName; Scope = 'site'; Site = $s.Name; LastWrite = ([DateTimeOffset]$f.LastWriteTime).ToString('o') })
                        }
                    }
                }
                [ordered]@{ Name = $s.Name; Paths = @($s.Paths); Forms = $formsFiles.Count -gt 0; FormsFiles = $formsFiles.ToArray() }
            })

        # ---- .NET Framework 4 machine.config and root web.config --------------------------------------------------------
        $d.FrameworkConfigs = @(foreach ($fw in 'Framework', 'Framework64') {
                foreach ($cf in 'machine.config', 'web.config') {
                    $p = Join-Path $env:windir "Microsoft.NET\$fw\v4.0.30319\Config\$cf"
                    if (-not (Test-Path -LiteralPath $p)) { continue }
                    $state = 'OK'
                    try {
                        $txt = [IO.File]::ReadAllText($p)
                        if ([regex]::IsMatch($txt, $keyRx, 'IgnoreCase')) {
                            $w = (Get-Item -LiteralPath $p -ErrorAction Stop).LastWriteTime
                            $keyFiles.Add([ordered]@{ Path = $p; Scope = 'framework'; Site = ''; LastWrite = ([DateTimeOffset]$w).ToString('o') })
                        }
                    }
                    catch { $state = 'ERROR'; $d.Unreadable++; if ($unreadable.Count -lt 3) { $unreadable.Add($p) } }
                    [ordered]@{ Path = $p; Read = $state }
                }
            })
        $d.StaticKeyFiles = $keyFiles.ToArray()
        $d.UnreadableSample = $unreadable.ToArray()
        $d.PathsMissingSample = $missing.ToArray()
        $d.PathsUnreachableSample = $unreachable.ToArray()

        # ---- Rotation marker written by IIS2heal (Rotate-IISMachineKey.ps1) ---------------------------------------------
        # Present only on servers rotated with that script; anyone with admin rights can set it. RotatedAt is kept as read.
        $d.RotationMarker = [ordered]@{ Present = $false; RotatedAt = ''; KeyMode = ''; Error = '' }
        try {
            $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
            try {
                $mk = $hk.OpenSubKey('SOFTWARE\Axon\IISKeyRotate')
                if ($mk) {
                    $d.RotationMarker.Present = $true
                    $d.RotationMarker.RotatedAt = "$($mk.GetValue('RotatedAt'))"
                    $d.RotationMarker.KeyMode = "$($mk.GetValue('KeyMode'))"
                    $mk.Close()
                }
            }
            finally { $hk.Close() }
        }
        catch {
            $d.RotationMarker.Error = $_.Exception.Message
            $problems.Add("The rotation marker could not be read: $($_.Exception.Message).")
        }

        if ($d.Unreadable) { $problems.Add("$($d.Unreadable) configuration file(s) or folder(s) could not be read (for example $(@($unreadable) -join ', ')).") }
        if ($d.PathsUnreachable) { $problems.Add("$($d.PathsUnreachable) site path(s) could not be reached (for example $(@($unreachable) -join ', ')); their web.config files were not read.") }
        if ($d.FileLimitReached) { $problems.Add("The limit of $maxFiles web.config files was reached; later files were not read.") }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
        # A missing local path is a fact, not a gap: State stays as it is, Detail names it.
        if ($d.PathsMissing) {
            $note = "$($d.PathsMissing) site path(s) do not exist (for example $(@($missing) -join ', ')); nothing to read there."
            $res.Detail = (@($res.Detail, $note) | Where-Object { $_ }) -join ' '
        }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The ASP.NET configuration check failed: $($_.Exception.Message)"
    }
    $res
}

    # Probe hunt.defender 0.1.0: src/probes/hunt/Defender
function Get-IceHuntDefender {
    # Probe hunt.defender: the local Microsoft Defender Antivirus detections since the start of the hunt window, newest
    # first, bounded by MaxEvents. Raw facts only: which threat names are strong signals is decided by core on the
    # scanning machine. Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks.
    # Errors are reported in State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 (threat hunt, check 1).
    param([hashtable]$Options)
    $res = @{ Id = 'hunt.defender'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        if ($null -eq $Options) { $Options = @{} }
        $days = 14
        if ($Options['HuntDays'] -as [int]) { $days = [int]$Options['HuntDays'] }
        $since = [DateTimeOffset]::Now.AddDays(-$days)
        $parsed = [DateTimeOffset]::MinValue
        if ($Options['HuntSince'] -and [DateTimeOffset]::TryParse([string]$Options['HuntSince'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $since = $parsed }
        $max = 2000
        if ($Options['MaxEvents'] -as [int]) { $max = [int]$Options['MaxEvents'] }
        $d.Since = $since.ToString('o')
        $d.AntivirusEnabled = $null
        $d.RunningMode = ''
        $d.Count = 0
        $d.Limited = $false
        $d.Detections = @()

        if (-not (Get-Command -Name Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
            $res.State = 'UNAVAILABLE'
            $res.Detail = 'Defender detections not available: the Defender module is not present (Defender not installed, or another antivirus in use).'
            return $res
        }
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            $d.AntivirusEnabled = [bool]$st.AntivirusEnabled
            $d.RunningMode = "$($st.AMRunningMode)"
        }
        catch { $d.RunningMode = '' }

        $all = $null
        try { $all = @(Get-MpThreatDetection -ErrorAction Stop) }
        catch {
            $res.State = 'UNAVAILABLE'
            $res.Detail = "Defender detections not available (Defender not running or another antivirus in use): $($_.Exception.Message)"
            return $res
        }
        $inWindow = @($all | Where-Object { $_ -and $_.InitialDetectionTime -and ([DateTimeOffset]$_.InitialDetectionTime) -ge $since } |
                Sort-Object -Property InitialDetectionTime -Descending)
        $d.Count = $inWindow.Count
        if ($inWindow.Count -gt $max) { $d.Limited = $true; $inWindow = @($inWindow | Select-Object -First $max) }

        # Threat names: one Get-MpThreat call for all threat ids.
        $names = @{}
        $nameError = ''
        if ($inWindow.Count) {
            try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { if ($t) { $names["$($t.ThreatID)"] = "$($t.ThreatName)" } } }
            catch { $nameError = $_.Exception.Message }
        }
        $d.Detections = @(foreach ($x in $inWindow) {
                $resources = @($x.Resources | Where-Object { $_ } | ForEach-Object { "$_" })
                $text = (@($resources | Select-Object -First 20) -join '; ')
                if ($resources.Count -gt 20) { $text += ('; (+{0} more)' -f ($resources.Count - 20)) }
                [ordered]@{
                    Time        = ([DateTimeOffset]$x.InitialDetectionTime).ToString('o')
                    Threat      = $(if ($names.ContainsKey("$($x.ThreatID)")) { $names["$($x.ThreatID)"] } else { '' })
                    ThreatID    = "$($x.ThreatID)"
                    DetectionID = "$($x.DetectionID)"
                    Resources   = $text
                    Action      = "$($x.ActionSuccess)"
                    ProcessName = "$($x.ProcessName)"
                    User        = "$($x.DomainUser)"
                }
            })

        $problems = New-Object System.Collections.Generic.List[string]
        if ($d.Limited) { $problems.Add("Only the newest $max of $($d.Count) detections in the window were read (-MaxEvents).") }
        if ($nameError) { $problems.Add("The threat names could not be read (Get-MpThreat): $nameError") }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The Defender detections could not be read: $($_.Exception.Message)"
    }
    $res
}

    # Probe hunt.process 0.1.0: src/probes/hunt/Process
function Get-IceHuntProcess {
    # Probe hunt.process: process creation events whose parent is w3wp.exe, from the Security log (4688) and Sysmon (1),
    # since the start of the hunt window; up to 20000 events per log are read, as in NemesIIS Triage 1.1.1. Every child of
    # w3wp.exe is returned (up to MaxEvents): which ones are shells, recon tools or ASP.NET compiler runs is decided by core
    # on the scanning machine. Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks.
    # Errors are reported in State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 (threat hunt, check 2).
    param([hashtable]$Options)
    $res = @{ Id = 'hunt.process'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        if ($null -eq $Options) { $Options = @{} }
        $days = 14
        if ($Options['HuntDays'] -as [int]) { $days = [int]$Options['HuntDays'] }
        $since = [DateTimeOffset]::Now.AddDays(-$days)
        $parsed = [DateTimeOffset]::MinValue
        if ($Options['HuntSince'] -and [DateTimeOffset]::TryParse([string]$Options['HuntSince'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $since = $parsed }
        $maxChildren = 2000
        if ($Options['MaxEvents'] -as [int]) { $maxChildren = [int]$Options['MaxEvents'] }
        $maxPerLog = 20000
        $d.Since = $since.ToString('o')

        # IIS present: the W3SVC service or the InetStp key (without IIS there is no w3wp.exe to watch).
        $d.IisPresent = 'UNKNOWN'
        try {
            $svc = @(Get-Service -Name W3SVC -ErrorAction SilentlyContinue | Where-Object { $_ })
            $inetStp = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp'
            $d.IisPresent = if ($svc.Count -or $inetStp) { 'YES' } else { 'NO' }
        }
        catch { $d.IisPresent = 'UNKNOWN' }

        $children = New-Object System.Collections.Generic.List[object]
        $logs = New-Object System.Collections.Generic.List[object]
        $childCount = 0
        $specs = @(
            @{ Log = 'Security'; Id = 4688; Source = 'Security 4688'; Parent = 'ParentProcessName'; Image = 'NewProcessName'; Pid = 'NewProcessId'; PPid = 'ProcessId' }
            @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Source = 'Sysmon 1'; Parent = 'ParentImage'; Image = 'Image'; Pid = 'ProcessId'; PPid = 'ParentProcessId' }
        )
        foreach ($spec in $specs) {
            $row = [ordered]@{ Log = $spec.Log; EventId = $spec.Id; Source = $spec.Source; State = 'OK'; Count = 0; Detail = '' }
            $events = $null
            try {
                $events = @(Get-WinEvent -FilterHashtable @{ LogName = $spec.Log; Id = $spec.Id; StartTime = $since.LocalDateTime } -MaxEvents $maxPerLog -ErrorAction Stop)
            }
            catch {
                $row.State = 'UNAVAILABLE'
                $row.Detail = if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { 'No events in the window (audit policy off, Sysmon not installed, or the log rolled over).' }
                else { "The log could not be read: $($_.Exception.Message)" }
            }
            if ($null -ne $events) {
                $row.Count = $events.Count
                if ($events.Count -ge $maxPerLog) { $row.State = 'LIMITED'; $row.Detail = "Only the newest $maxPerLog events were read." }
                else { $row.Detail = 'Events in the window.' }
                foreach ($e in $events) {
                    $x = $null
                    try { $x = [xml]$e.ToXml() } catch { $x = $null }
                    if ($null -eq $x) { continue }
                    $f = @{}
                    foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $f[[string]$n.Name] = [string]$n.'#text' } }
                    if ("$($f[$spec.Parent])" -notmatch '\\w3wp\.exe$') { continue }
                    $childCount++
                    if ($children.Count -ge $maxChildren) { continue }
                    $user = if ($spec.Id -eq 4688) { '{0}\{1}' -f $f['SubjectDomainName'], $f['SubjectUserName'] } else { "$($f['User'])" }
                    $pool = if ("$($f['ParentCommandLine'])" -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '' }
                    $children.Add([ordered]@{
                            Time            = ([DateTimeOffset]$e.TimeCreated).ToString('o')
                            Source          = $spec.Source
                            Process         = "$($f[$spec.Image])"
                            CommandLine     = "$($f['CommandLine'])"
                            LogName         = $spec.Log
                            EventId         = $spec.Id
                            RecordId        = "$($e.RecordId)"
                            ProcessId       = "$($f[$spec.Pid])"
                            ParentProcessId = "$($f[$spec.PPid])"
                            User            = $user
                            AppPool         = $pool
                        })
                }
            }
            $logs.Add($row)
        }
        $d.Logs = $logs.ToArray()
        $d.Children = $children.ToArray()
        $d.ChildCount = $childCount
        $d.ChildrenLimited = $childCount -gt $children.Count

        $readable = @($logs | Where-Object { $_.State -ne 'UNAVAILABLE' }).Count
        $problems = New-Object System.Collections.Generic.List[string]
        if (-not $readable) { $res.State = 'UNAVAILABLE'; $problems.Add('No process creation events (Security 4688 or Sysmon 1) could be read in the window.') }
        else {
            foreach ($l in @($logs | Where-Object { $_.State -eq 'LIMITED' })) { $problems.Add("$($l.Source): only the newest $maxPerLog events were read.") }
            if ($d.ChildrenLimited) { $problems.Add("Only the first $maxChildren of $childCount w3wp.exe child processes are listed (-MaxEvents).") }
            if ($problems.Count) { $res.State = 'LIMITED' }
        }
        $res.Detail = $problems -join ' '
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The process creation events could not be read: $($_.Exception.Message)"
    }
    $res
}

    # Probe hunt.iismodules 0.1.0: src/probes/hunt/IisModules
function Get-IceHuntIisModules {
    # Probe hunt.iismodules: the IIS global (native) modules of applicationHost.config whose image is outside
    # %windir%\System32|SysWOW64\inetsrv and the .NET Framework folders, with what a hunter needs to judge the file (hash,
    # Authenticode signature, signer, issuer, file times), and the folders where Microsoft installs IIS add-ons
    # (%ProgramFiles%\IIS). Whether a module is a known Microsoft module is decided by core on the scanning machine.
    # Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks. Errors are reported in
    # State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 (threat hunt, check 3).
    param()
    $res = @{ Id = 'hunt.iismodules'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        $config = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
        $d.Config = $config
        $d.Total = 0
        $d.Modules = @()
        $d.AddOnRoots = @(@($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | ForEach-Object { Join-Path $_ 'IIS' } | Sort-Object -Unique)
        if (-not (Test-Path -LiteralPath $config -PathType Leaf)) {
            $res.State = 'NOT APPLICABLE'
            $res.Detail = 'No applicationHost.config: IIS is not installed.'
            return $res
        }
        $xml = $null
        try { $xml = [xml](Get-Content -LiteralPath $config -Raw -ErrorAction Stop) }
        catch {
            $res.State = 'UNAVAILABLE'
            $res.Detail = "IIS global modules could not be read: $($_.Exception.Message)"
            return $res
        }
        $all = @($xml.configuration.'system.webServer'.globalModules.add | Where-Object { $_ })
        $d.Total = $all.Count
        $d.Modules = @(foreach ($m in $all) {
                $img = [Environment]::ExpandEnvironmentVariables("$($m.image)")
                if (-not $img -or $img -match '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\inetsrv\\' -or $img -match '\\Microsoft\.NET\\Framework(64)?\\') { continue }
                $fi = Get-Item -LiteralPath $img -ErrorAction SilentlyContinue
                $sha = ''; $sigStatus = ''; $signer = ''; $issuer = ''
                if ($fi) {
                    try { $sha = (Get-FileHash -LiteralPath $img -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $sha = 'unreadable' }
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $img -ErrorAction Stop
                        $sigStatus = "$($sig.Status)"
                        if ($sig.SignerCertificate) { $signer = "$($sig.SignerCertificate.Subject)"; $issuer = "$($sig.SignerCertificate.Issuer)" }
                    }
                    catch { $sigStatus = 'unreadable' }
                }
                [ordered]@{
                    Name      = "$($m.name)"
                    Image     = $img
                    FileFound = [bool]$fi
                    SHA256    = $sha
                    Signature = $sigStatus
                    Signer    = $signer
                    Issuer    = $issuer
                    Created   = $(if ($fi) { ([DateTimeOffset]$fi.CreationTime).ToString('o') } else { '' })
                    Modified  = $(if ($fi) { ([DateTimeOffset]$fi.LastWriteTime).ToString('o') } else { '' })
                }
            })
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The IIS global modules could not be read: $($_.Exception.Message)"
    }
    $res
}

    # Probe hunt.weblogs 0.2.0: src/probes/hunt/WebLogs
function Get-IceHuntWebLogs {
    # Probe hunt.weblogs: the IIS site logs and the HTTP.sys error logs (HTTPERR) written in the hunt window, scanned for the
    # log patterns of the campaigns and -HuntPattern (option HuntPatterns). Streamed in blocks of 1 MB (one regex test per
    # block; only a matching block is split into lines) and bounded by MaxLogFiles (files, newest first) and MaxLogMB (per
    # file). Per file and pattern: hit count, first line, first and last hit (log time), the client addresses (c-ip), and
    # up to 20 hits with line number, time and the SHA256 of the line. Raw lines never leave the server. Hits from
    # HuntIgnoreClient addresses are counted apart. With Deep (-DeepHunt) a line counts once, for the first pattern that
    # matches (NemesIIS deep hunt 1); otherwise once per pattern (threat hunt check 4). Collect only: read-only (log files are opened for reading, shared with
    # IIS), Windows PowerShell 5.1, no script-scope variables, no output leaks; errors are reported in State/Detail, never
    # thrown. Origin: NemesIIS Triage 1.1.1 (threat hunt, check 4; deep hunt 1).
    param([hashtable]$Options)
    $res = @{ Id = 'hunt.weblogs'; Version = '0.2.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    $sha = $null
    try {
        if ($null -eq $Options) { $Options = @{} }
        $days = 14
        if ($Options['HuntDays'] -as [int]) { $days = [int]$Options['HuntDays'] }
        $since = [DateTimeOffset]::Now.AddDays(-$days)
        $parsed = [DateTimeOffset]::MinValue
        if ($Options['HuntSince'] -and [DateTimeOffset]::TryParse([string]$Options['HuntSince'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $since = $parsed }
        $maxFiles = 500
        if ($Options['MaxLogFiles'] -as [int]) { $maxFiles = [int]$Options['MaxLogFiles'] }
        $maxMB = 100
        if ($Options['MaxLogMB'] -as [int]) { $maxMB = [int]$Options['MaxLogMB'] }
        $byteCap = [int64]$maxMB * 1MB
        $d.Since = $since.ToString('o')
        $d.IisPresent = 'UNKNOWN'
        try { $d.IisPresent = if (@(Get-Service -Name W3SVC -ErrorAction SilentlyContinue | Where-Object { $_ }).Count -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp')) { 'YES' } else { 'NO' } } catch { $d.IisPresent = 'UNKNOWN' }

        # Patterns: Id, Label, Regex (case-insensitive). One combined regex tests each block.
        $opt = [Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [Text.RegularExpressions.RegexOptions]::Compiled
        $rules = New-Object System.Collections.Generic.List[object]
        foreach ($p in @($Options['HuntPatterns'] | Where-Object { $_ })) {
            $finding = if ("$($p.Finding)" -eq 'HTTP_SHORTNAME') { 'HTTP_SHORTNAME' } else { 'HTTP_PATTERN' }
            try { $rules.Add(@{ Id = "$($p.Id)"; Label = "$($p.Label)"; Regex = "$($p.Regex)"; Finding = $finding; Rx = (New-Object Text.RegularExpressions.Regex -ArgumentList "$($p.Regex)", $opt) }) }
            catch { $res.Detail = ("$($res.Detail) Pattern $($p.Id) is not a valid regular expression and was skipped.").Trim() }
        }
        $d.Rules = @(foreach ($r in $rules) { [ordered]@{ Id = $r.Id; Label = $r.Label; Regex = $r.Regex; Finding = $r.Finding } })
        $d.OnePerLine = [bool]$Options['Deep']
        $d.Roots = @(); $d.Candidates = 0; $d.Scanned = 0; $d.Unreadable = 0; $d.Limited = $false; $d.LimitReason = ''
        $d.Hits = @(); $d.IgnoredLines = 0; $d.IgnoreNoField = 0; $d.ClientCount = 0; $d.ClientAddresses = @(); $d.ClientsKnown = $true
        if (-not $rules.Count) { $res.State = 'NOT APPLICABLE'; $res.Detail = ("$($res.Detail) No log pattern in this build and no -HuntPattern.").Trim(); return $res }
        $all = New-Object Text.RegularExpressions.Regex -ArgumentList ((@($rules | ForEach-Object { '(?:' + $_.Regex + ')' })) -join '|'), $opt
        $ignore = @{}
        foreach ($a in @($Options['HuntIgnoreClient'] | Where-Object { $_ })) { $ignore["$a".Trim()] = $true }

        # Folders: the default IIS log folder, HTTPERR, and the log folders of the configuration (siteDefaults and sites).
        $roots = New-Object System.Collections.Generic.List[string]
        $roots.Add((Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'))
        $roots.Add((Join-Path $env:windir 'System32\LogFiles\HTTPERR'))
        $config = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path -LiteralPath $config -PathType Leaf) {
            try {
                $xml = [xml](Get-Content -LiteralPath $config -Raw -ErrorAction Stop)
                $sitesNode = $xml.configuration.'system.applicationHost'.sites
                $dirs = @($sitesNode.siteDefaults.logFile.directory) + @($sitesNode.site | ForEach-Object { $_.logFile.directory })
                foreach ($x in @($dirs | Where-Object { $_ })) { $roots.Add([Environment]::ExpandEnvironmentVariables("$x").TrimEnd('\')) }
            }
            catch { $res.Detail = ("$($res.Detail) The log folders of applicationHost.config could not be read; the default folders were scanned.").Trim() }
        }
        $rootList = @($roots | Sort-Object -Unique)

        $sha = [Security.Cryptography.SHA256]::Create()
        $buf = New-Object char[] 1048576
        $serverIps = @{}
        $hits = New-Object System.Collections.Generic.List[object]
        $rootRows = New-Object System.Collections.Generic.List[object]
        $cands = New-Object System.Collections.Generic.List[object]
        foreach ($root in $rootList) {
            $row = [ordered]@{ Path = $root; Exists = $false; TimeBase = $(if ($root -match '\\HTTPERR$') { 'local' } else { 'UTC' }); Candidates = 0; Scanned = 0; Unreadable = 0; Error = '' }
            if (Test-Path -LiteralPath $root -PathType Container) {
                $row.Exists = $true
                try {
                    foreach ($f in @(Get-ChildItem -LiteralPath $root -Filter *.log -Recurse -File -ErrorAction Stop | Where-Object { $_.LastWriteTime -ge $since.LocalDateTime })) {
                        $cands.Add(@{ File = $f; Root = $row }); $row.Candidates++
                    }
                }
                catch { $row.Error = "$($_.Exception.Message)" }
            }
            $rootRows.Add($row)
        }
        $d.Candidates = $cands.Count
        $ordered = @($cands | Sort-Object { $_.File.LastWriteTime } -Descending)
        if ($ordered.Count -gt $maxFiles) { $d.Limited = $true; $d.LimitReason = "MaxLogFiles: the newest $maxFiles of $($ordered.Count) files were read."; $ordered = @($ordered | Select-Object -First $maxFiles) }

        foreach ($c in $ordered) {
            $lf = $c.File; $rr = $c.Root
            $isUtc = $rr.TimeBase -eq 'UTC'
            $fs = $null; $sr = $null
            try {
                $fs = [IO.File]::Open($lf.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                $sr = New-Object IO.StreamReader -ArgumentList $fs
                # Fields of the log (W3C #Fields), for the time and the client address.
                $fieldsLine = ''
                $head = $sr.ReadLine(); $n = 0
                while ($null -ne $head -and $n -lt 50 -and $head.StartsWith('#')) { if ($head.StartsWith('#Fields:')) { $fieldsLine = $head; break }; $head = $sr.ReadLine(); $n++ }
                $null = $fs.Seek(0, [IO.SeekOrigin]::Begin); $sr.DiscardBufferedData()
                $names = @(); if ($fieldsLine) { $names = @(($fieldsLine -replace '^#Fields:\s*', '').Trim() -split '\s+') }
                $iDate = [array]::IndexOf($names, 'date'); $iTime = [array]::IndexOf($names, 'time'); $iIp = [array]::IndexOf($names, 'c-ip')
                if ($iDate -lt 0 -or $iTime -lt 0) { $iDate = 0; $iTime = 1 }
                if ($ignore.Count -and $iIp -lt 0) { $d.IgnoreNoField++ }
                if ($iIp -lt 0) { $d.ClientsKnown = $false }
                $perRule = @{}
                $lineBase = 0; $carry = ''
                $handle = {
                    param([string]$Text, [int]$No)
                    $t = $Text.TrimEnd([char]13)
                    $parts = $t.Trim() -split '\s+'
                    $ip = if ($iIp -ge 0 -and $parts.Count -gt $iIp -and $parts[$iIp] -ne '-') { $parts[$iIp] } else { '' }
                    if ($ip -and $ignore.ContainsKey($ip)) { $d.IgnoredLines++; return }
                    $when = ''
                    if ($parts.Count -gt [math]::Max($iDate, $iTime) -and $parts[$iDate] -match '^\d{4}-\d\d-\d\d$' -and $parts[$iTime] -match '^\d\d:\d\d:\d\d') { $when = '{0} {1}' -f $parts[$iDate], $parts[$iTime].Substring(0, 8) }
                    foreach ($r in $rules) {
                        if (-not $r.Rx.IsMatch($t)) { continue }
                        if (-not $perRule.ContainsKey($r.Id)) { $perRule[$r.Id] = @{ Rule = $r; Matches = 0; FirstLine = $No; First = ''; Last = ''; Ips = @{}; Samples = (New-Object System.Collections.Generic.List[object]) } }
                        $h = $perRule[$r.Id]
                        $h.Matches++
                        if ($when -and (-not $h.First -or [string]::CompareOrdinal($when, $h.First) -lt 0)) { $h.First = $when }
                        if ($when -and (-not $h.Last -or [string]::CompareOrdinal($when, $h.Last) -gt 0)) { $h.Last = $when }
                        if ($ip) { $h.Ips[$ip] = $true; $serverIps[$ip] = $true }
                        if ($h.Samples.Count -lt 20) {
                            $iso = ''
                            if ($when) {
                                $style = if ($isUtc) { [Globalization.DateTimeStyles]::AssumeUniversal } else { [Globalization.DateTimeStyles]::AssumeLocal }
                                $dt = [DateTimeOffset]::MinValue
                                if ([DateTimeOffset]::TryParseExact($when, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, $style, [ref]$dt)) { $iso = $dt.ToString('o') }
                            }
                            $digest = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)))).Replace('-', '').ToLowerInvariant()
                            $h.Samples.Add([ordered]@{ Line = $No; Time = $iso; Sha256 = $digest })
                        }
                        if ($d.OnePerLine) { break }
                    }
                }
                while (($read = $sr.Read($buf, 0, $buf.Length)) -gt 0) {
                    $text = $carry + [string]::new($buf, 0, $read)
                    $cut = $text.LastIndexOf([char]10)
                    if ($cut -lt 0) {
                        $carry = $text
                        if ($carry.Length -gt 200000) { $carry = ''; $d.Limited = $true; $d.LimitReason = ("$($d.LimitReason) A line longer than 200000 characters was skipped.").Trim() }
                        continue
                    }
                    $block = $text.Substring(0, $cut + 1); $carry = $text.Substring($cut + 1)
                    if ($all.IsMatch($block)) {
                        $i = 0
                        foreach ($ln in $block.Split([char]10)) {
                            $i++
                            if ($ln.Length -gt 50000) { continue }
                            if ($all.IsMatch($ln)) { & $handle $ln ($lineBase + $i) }
                        }
                    }
                    $lineBase += $block.Length - $block.Replace("`n", '').Length
                    if ($fs.Position -gt $byteCap) { $d.Limited = $true; $d.LimitReason = ("$($d.LimitReason) MaxLogMB: $($lf.Name) was read up to $maxMB MB.").Trim(); break }
                }
                if ($carry.Length -and $all.IsMatch($carry)) { & $handle $carry ($lineBase + 1) }
                foreach ($k in @($perRule.Keys | Sort-Object)) {
                    $h = $perRule[$k]
                    $hits.Add([ordered]@{
                            File = $lf.FullName; Rule = $h.Rule.Id; Label = $h.Rule.Label; Finding = $h.Rule.Finding; Matches = $h.Matches; FirstLine = $h.FirstLine
                            FirstHit = $h.First; LastHit = $h.Last; TimeBase = $rr.TimeBase
                            Clients = $(if ($iIp -ge 0) { $h.Ips.Count } else { $null }); ClientAddresses = @($h.Ips.Keys | Sort-Object | Select-Object -First 5)
                            Samples = $h.Samples.ToArray()
                        })
                }
                $rr.Scanned++; $d.Scanned++
            }
            catch { $rr.Unreadable++; $d.Unreadable++ }
            finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
        }
        $d.Roots = $rootRows.ToArray()
        $d.Hits = $hits.ToArray()
        $d.ClientCount = $serverIps.Count
        $d.ClientAddresses = @($serverIps.Keys | Sort-Object | Select-Object -First 5)

        $problems = New-Object System.Collections.Generic.List[string]
        if ($res.Detail) { $problems.Add($res.Detail) }
        if ($d.Limited) { $problems.Add($d.LimitReason) }
        if ($d.Unreadable) { $problems.Add("$($d.Unreadable) log file(s) could not be read (locked or access denied).") }
        foreach ($r in @($rootRows | Where-Object { $_.Error })) { $problems.Add("$($r.Path) could not be listed: $($r.Error)") }
        if ($d.Limited -or $d.Unreadable -or @($rootRows | Where-Object { $_.Error }).Count) { $res.State = 'LIMITED' }
        $res.Detail = $problems -join ' '
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The logs could not be scanned: $($_.Exception.Message)"
    }
    finally { if ($sha) { $sha.Dispose() } }
    $res
}

    # Probe hunt.webfiles 0.1.0: src/probes/hunt/WebFiles
function Get-IceHuntWebFiles {
    # Probe hunt.webfiles: files with a web extension (.aspx .ashx .asmx .asax .ascx .svc .config .cs .vb .dll) created or
    # changed since the start of the hunt window, in every physical path of every IIS virtual directory. The folders are
    # walked by hand: reparse points, node_modules and .git are skipped, and one unreadable folder does not stop the rest.
    # Bounded by MaxWebFiles; with Deep (-DeepHunt) the SHA256 of each file up to 20 MB. Collect only: read-only, Windows
    # PowerShell 5.1, no script-scope variables, no output leaks; errors are reported in State/Detail, never thrown.
    # Origin: NemesIIS Triage 1.1.1 (threat hunt, check 5; deep hunt 2).
    param([hashtable]$Options)
    $res = @{ Id = 'hunt.webfiles'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        if ($null -eq $Options) { $Options = @{} }
        $days = 14
        if ($Options['HuntDays'] -as [int]) { $days = [int]$Options['HuntDays'] }
        $since = [DateTimeOffset]::Now.AddDays(-$days)
        $parsed = [DateTimeOffset]::MinValue
        if ($Options['HuntSince'] -and [DateTimeOffset]::TryParse([string]$Options['HuntSince'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $since = $parsed }
        $sinceLocal = $since.LocalDateTime
        $max = 1000
        if ($Options['MaxWebFiles'] -as [int]) { $max = [int]$Options['MaxWebFiles'] }
        $hash = [bool]$Options['Deep']
        $d.Since = $since.ToString('o'); $d.Sites = 0; $d.Paths = @(); $d.Files = @(); $d.Count = 0; $d.Limited = $false; $d.Failures = 0; $d.Hashed = $hash
        $ext = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.svc', '.config', '.cs', '.vb', '.dll')

        $config = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
        if (-not (Test-Path -LiteralPath $config -PathType Leaf)) { $res.State = 'NOT APPLICABLE'; $res.Detail = 'No applicationHost.config: IIS is not installed.'; return $res }
        $xml = $null
        try { $xml = [xml](Get-Content -LiteralPath $config -Raw -ErrorAction Stop) }
        catch { $res.State = 'UNAVAILABLE'; $res.Detail = "The IIS sites could not be read: $($_.Exception.Message)"; return $res }

        # Every physical path of every virtual directory, once per site.
        $targets = New-Object System.Collections.Generic.List[object]
        $sites = @($xml.configuration.'system.applicationHost'.sites.site | Where-Object { $_ })
        $d.Sites = $sites.Count
        foreach ($s in $sites) {
            $paths = @($s.application | ForEach-Object { $_.virtualDirectory } | ForEach-Object { $_.physicalPath } | Where-Object { $_ } |
                    ForEach-Object { [Environment]::ExpandEnvironmentVariables("$_").TrimEnd('\') } | Sort-Object -Unique)
            foreach ($p in $paths) { $targets.Add(@{ Site = "$($s.name)"; Path = $p }) }
        }

        $files = New-Object System.Collections.Generic.List[object]
        $pathRows = New-Object System.Collections.Generic.List[object]
        $seen = @{}
        $stop = $false
        foreach ($tg in $targets) {
            $row = [ordered]@{ Site = $tg.Site; Path = $tg.Path; State = 'OK'; Files = 0; Failures = 0 }
            $pathRows.Add($row)
            if ($stop) { $row.State = 'NOT READ'; continue }
            if (-not (Test-Path -LiteralPath $tg.Path -PathType Container)) { $row.State = 'UNREACHABLE'; $row.Failures++; $d.Failures++; continue }
            $stack = New-Object System.Collections.Generic.Stack[string]
            $stack.Push($tg.Path)
            while ($stack.Count -and -not $stop) {
                $dir = $stack.Pop()
                try {
                    $di = New-Object IO.DirectoryInfo -ArgumentList $dir
                    foreach ($sub in $di.EnumerateDirectories()) {
                        if ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                        if ($sub.Name -in 'node_modules', '.git') { continue }
                        $stack.Push($sub.FullName)
                    }
                    foreach ($f in $di.EnumerateFiles()) {
                        if ($ext -notcontains $f.Extension.ToLowerInvariant()) { continue }
                        if (-not ($f.LastWriteTime -ge $sinceLocal -or $f.CreationTime -ge $sinceLocal)) { continue }
                        if ($seen.ContainsKey($f.FullName)) { continue }
                        $seen[$f.FullName] = $true
                        if ($files.Count -ge $max) { $d.Limited = $true; $stop = $true; break }
                        $digest = ''
                        if ($hash -and $f.Length -le 20MB) {
                            try { $digest = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
                            catch { $digest = 'unreadable'; $row.Failures++; $d.Failures++ }
                        }
                        $files.Add([ordered]@{
                                Site = $tg.Site; File = $f.FullName; Size = $f.Length; SHA256 = $digest
                                Created = ([DateTimeOffset]$f.CreationTime).ToString('o'); Modified = ([DateTimeOffset]$f.LastWriteTime).ToString('o')
                            })
                        $row.Files++
                    }
                }
                catch { $row.Failures++; $d.Failures++ }
            }
            if ($row.Failures -and $row.State -eq 'OK') { $row.State = 'INCOMPLETE' }
        }
        $d.Paths = $pathRows.ToArray()
        $d.Files = $files.ToArray()
        $d.Count = $files.Count

        $problems = New-Object System.Collections.Generic.List[string]
        if ($d.Limited) { $problems.Add("MaxWebFiles: the list stops at $max files; the rest was not walked.") }
        if ($d.Failures) { $problems.Add("$($d.Failures) path(s), folder(s) or file(s) could not be read.") }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The web files could not be listed: $($_.Exception.Message)"
    }
    $res
}

    # Probe hunt.aspnet 0.1.0: src/probes/hunt/AspNet
function Get-IceHuntAspNet {
    # Probe hunt.aspnet: ASP.NET event 1309 (unhandled web event, for example view state or deserialization errors) in the
    # Application log since the start of the hunt window, up to MaxEvents. Context only: normal application errors raise it
    # too. Collect only: read-only, Windows PowerShell 5.1, no script-scope variables, no output leaks; errors are reported
    # in State/Detail, never thrown. Origin: NemesIIS Triage 1.1.1 (threat hunt, event 1309; deep hunt 4).
    param([hashtable]$Options)
    $res = @{ Id = 'hunt.aspnet'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        if ($null -eq $Options) { $Options = @{} }
        $days = 14
        if ($Options['HuntDays'] -as [int]) { $days = [int]$Options['HuntDays'] }
        $since = [DateTimeOffset]::Now.AddDays(-$days)
        $parsed = [DateTimeOffset]::MinValue
        if ($Options['HuntSince'] -and [DateTimeOffset]::TryParse([string]$Options['HuntSince'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $since = $parsed }
        $max = 2000
        if ($Options['MaxEvents'] -as [int]) { $max = [int]$Options['MaxEvents'] }
        $d.Since = $since.ToString('o'); $d.Count = 0; $d.Limited = $false; $d.First = ''; $d.Last = ''
        $events = @()
        try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $since.LocalDateTime } -MaxEvents $max -ErrorAction Stop) }
        catch {
            # Get-WinEvent throws when nothing matches: that is a normal, clean result.
            if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*' -and $_.Exception.Message -notlike 'No events were found*') {
                $res.State = 'UNAVAILABLE'
                $res.Detail = "The Application log could not be read: $($_.Exception.Message)"
                return $res
            }
        }
        $d.Count = $events.Count
        if ($events.Count) {
            $times = @($events | ForEach-Object { $_.TimeCreated } | Sort-Object)
            $d.First = ([DateTimeOffset]$times[0]).ToString('o')
            $d.Last = ([DateTimeOffset]$times[$times.Count - 1]).ToString('o')
        }
        if ($events.Count -ge $max) { $d.Limited = $true; $res.State = 'LIMITED'; $res.Detail = "Only the newest $max events were read (-MaxEvents)." }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The ASP.NET events could not be read: $($_.Exception.Message)"
    }
    $res
}

    # Probe hunt.staging 0.1.0: src/probes/hunt/Staging
function Get-IceHuntStaging {
    # Probe hunt.staging: named child folders of the temp folders (the Windows temp folder and the temp folder of every
    # profile in ProfileList: users, systemprofile, LocalService, NetworkService, IIS app pool identities), and every
    # regular file in them with its SHA256. Generic: the folder names come from the hunt campaigns (option
    # HuntTempChildNames, manifest Hunt.Selectors.TempChildNames); the probe knows no event. A hash is given only for a
    # complete and stable read (size and change time equal before and after, every byte read); anything else is a state
    # with a reason, never a hash. Local fixed drives only: no network paths, no reparse points (in the path or below
    # it), no cloud or offline placeholders (reading one would download it), no alternate data streams. Bounded: 128
    # profiles, 256 folders, 512 files, 8 levels, 20 MiB per file, 128 MiB in all, 30 seconds. Collect only: read-only,
    # Windows PowerShell 5.1, no script-scope variables, no output leaks; errors are reported in State/Detail, never thrown.
    param([hashtable]$Options)
    $res = @{ Id = 'hunt.staging'; Version = '0.1.0'; State = 'OK'; Detail = ''; Data = @{} }
    $d = $res.Data
    try {
        if ($null -eq $Options) { $Options = @{} }
        $maxProfiles = 128; $maxFolders = 256; $maxFiles = 512; $maxDepth = 8; $maxFileBytes = 20MB; $maxTotalBytes = 128MB; $maxSeconds = 30
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $names = @(@($Options['HuntTempChildNames']) | Where-Object { $_ } | ForEach-Object { "$_" } |
                Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$' -and $_ -notmatch '\.\.' } | Sort-Object -Unique)
        $d.Names = $names; $d.Roots = @(); $d.Folders = @(); $d.Files = @(); $d.Count = 0; $d.Hashed = 0; $d.BytesRead = 0
        $d.DurationMs = 0; $d.LimitReason = ''
        $d.Limits = [ordered]@{ Profiles = $maxProfiles; Folders = $maxFolders; Files = $maxFiles; Depth = $maxDepth; FileBytes = $maxFileBytes; TotalBytes = $maxTotalBytes; Seconds = $maxSeconds }
        if (-not $names.Count) { $res.State = 'NOT APPLICABLE'; $res.Detail = 'No folder names to look for (option HuntTempChildNames).'; return $res }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $problems = New-Object System.Collections.Generic.List[string]
        $limits = New-Object System.Collections.Generic.List[string]
        # Offline 0x1000, ReparsePoint 0x400, RecallOnOpen 0x40000, RecallOnDataAccess 0x400000 (cloud files): never read.
        $placeholder = 0x1000 -bor 0x400 -bor 0x40000 -bor 0x400000

        # Why a path may not be read: '' when it is a plain path on a local fixed drive.
        $pathProblem = {
            param([string]$Path)
            if ($Path -notmatch '^[A-Za-z]:\\') { return 'not a local drive path' }
            if ($Path.Substring(2).Contains(':')) { return 'alternate data stream or device syntax' }
            if ($Path -match '\\\.{1,2}(\\|$)') { return 'relative path segment' }
            try { $drv = New-Object IO.DriveInfo -ArgumentList $Path.Substring(0, 1) } catch { return 'unknown drive' }
            if ($drv.DriveType -ne [IO.DriveType]::Fixed) { return "drive type $($drv.DriveType)" }
            ''
        }
        # Why the folders of a path may not be entered: a reparse point or a placeholder anywhere from the drive root down.
        $chainProblem = {
            param([string]$Path)
            $parts = $Path.TrimEnd('\').Split('\')
            $cur = $parts[0] + '\'
            for ($i = 1; $i -lt $parts.Count; $i++) {
                $cur = [IO.Path]::Combine($cur, $parts[$i])
                $a = [IO.File]::GetAttributes($cur)
                if ([int]$a -band 0x400) { return "reparse point at $cur" }
                if ([int]$a -band $placeholder) { return "offline or cloud placeholder at $cur" }
            }
            ''
        }
        $utc = { param([datetime]$Time) $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }

        # The temp roots: the Windows temp folder, then AppData\Local\Temp of every profile in ProfileList.
        $win = "$env:windir"; $sysDrive = "$env:SystemDrive"
        $roots = New-Object System.Collections.Generic.List[object]
        $roots.Add([ordered]@{ Kind = 'WindowsTemp'; Profile = ''; Path = [IO.Path]::Combine($win, 'Temp'); State = ''; Reason = ''; Folders = 0 })
        $profiles = @()
        try {
            $profiles = @(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*' -ErrorAction Stop |
                    Where-Object { $_.ProfileImagePath } |
                    ForEach-Object { ("$($_.ProfileImagePath)" -replace '(?i)%SystemRoot%|%windir%', $win.Replace('$', '$$') -replace '(?i)%SystemDrive%', $sysDrive.Replace('$', '$$')).TrimEnd('\') } |
                    Sort-Object -Unique)
        }
        catch { $problems.Add("The profile list could not be read ($($_.Exception.Message)); only the Windows temp folder was checked.") }
        if ($profiles.Count -gt $maxProfiles) { $limits.Add("profiles: only the first $maxProfiles of $($profiles.Count)"); $profiles = @($profiles[0..($maxProfiles - 1)]) }
        foreach ($p in $profiles) {
            $roots.Add([ordered]@{ Kind = 'ProfileTemp'; Profile = (Split-Path -Leaf $p); Path = [IO.Path]::Combine($p, 'AppData\Local\Temp'); State = ''; Reason = ''; Folders = 0 })
        }

        # The named folders in each root. A root that cannot be listed is a blind spot, not "no folder".
        $folders = New-Object System.Collections.Generic.List[object]
        foreach ($r in $roots) {
            $why = & $pathProblem $r.Path
            if ($why) { $r.State = 'SKIPPED'; $r.Reason = $why; continue }
            if (-not [IO.Directory]::Exists($r.Path)) {
                # Exists is false both for a missing folder and an unreadable parent: tell them apart.
                $parent = [IO.Path]::GetDirectoryName($r.Path)
                if ([IO.Directory]::Exists($parent)) {
                    try { $null = (New-Object IO.DirectoryInfo -ArgumentList $parent).GetDirectories('Temp'); $r.State = 'MISSING' }
                    catch { $r.State = 'DENIED'; $r.Reason = $_.Exception.Message }
                }
                else { $r.State = 'MISSING' }
                continue
            }
            try { $why = & $chainProblem $r.Path } catch { $why = "attributes unreadable: $($_.Exception.Message)" }
            if ($why) { $r.State = 'SKIPPED'; $r.Reason = $why; continue }
            try {
                $di = New-Object IO.DirectoryInfo -ArgumentList $r.Path
                foreach ($n in $names) {
                    foreach ($sub in @($di.GetDirectories($n) | Where-Object { $_.Name -eq $n })) {
                        $row = [ordered]@{ Path = $sub.FullName; Root = $r.Path; Name = $n; State = 'READ'; Reason = ''; Files = 0 }
                        if ($folders.Count -ge $maxFolders) { $limits.Add("folders: more than $maxFolders"); $row.State = 'NOT READ'; $row.Reason = 'folder limit' }
                        elseif ([int]$sub.Attributes -band $placeholder) { $row.State = 'SKIPPED'; $row.Reason = 'reparse point or placeholder: not entered' }
                        $folders.Add($row)
                        $r.Folders++
                    }
                }
                $r.State = 'READ'
            }
            catch { $r.State = 'DENIED'; $r.Reason = $_.Exception.Message }
        }

        # Every regular file of each folder, breadth first (the top level first), with a complete and stable SHA256.
        $files = New-Object System.Collections.Generic.List[object]
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            foreach ($fo in $folders) {
                if ($fo.State -ne 'READ') { continue }
                $queue = New-Object System.Collections.Generic.Queue[object]
                $queue.Enqueue(@($fo.Path, 0))
                while ($queue.Count) {
                    $item = $queue.Dequeue()
                    $dir = [string]$item[0]; $depth = [int]$item[1]
                    $dinfo = New-Object IO.DirectoryInfo -ArgumentList $dir
                    try { $subs = @($dinfo.GetDirectories()); $list = @($dinfo.GetFiles()) }
                    catch { $fo.State = 'LIMITED'; $fo.Reason = ("$($fo.Reason) $dir unreadable: $($_.Exception.Message)").Trim(); continue }
                    foreach ($s in $subs) {
                        if ([int]$s.Attributes -band $placeholder) { $fo.State = 'LIMITED'; $fo.Reason = ("$($fo.Reason) $($s.FullName): reparse point or placeholder not entered.").Trim(); continue }
                        if ($depth + 1 -gt $maxDepth) { $fo.State = 'LIMITED'; $limits.Add("depth: deeper than $maxDepth levels in $($fo.Path)"); continue }
                        $queue.Enqueue(@($s.FullName, ($depth + 1)))
                    }
                    foreach ($f in $list) {
                        if ($files.Count -ge $maxFiles) { $limits.Add("files: more than $maxFiles"); $fo.State = 'LIMITED'; break }
                        $row = [ordered]@{
                            Path = $f.FullName; Folder = $fo.Path; Size = $f.Length; CreationUtc = (& $utc $f.CreationTimeUtc); LastWriteUtc = (& $utc $f.LastWriteTimeUtc)
                            ReadState = ''; StableRead = $false; Sha256 = ''; ReadAtUtc = ''; Reason = ''
                        }
                        $files.Add($row)
                        $fo.Files++
                        if ([int]$f.Attributes -band $placeholder) { $row.ReadState = 'SKIPPED'; $row.Reason = 'reparse point or offline/cloud placeholder: not read'; continue }
                        if ($f.Length -gt $maxFileBytes) { $row.ReadState = 'TOO LARGE'; $row.Reason = "larger than $maxFileBytes bytes"; continue }
                        if ($d.BytesRead + $f.Length -gt $maxTotalBytes) { $row.ReadState = 'NOT READ'; $row.Reason = 'total byte limit'; $limits.Add("bytes: more than $maxTotalBytes in all"); continue }
                        if ($sw.Elapsed.TotalSeconds -gt $maxSeconds) { $row.ReadState = 'NOT READ'; $row.Reason = 'time limit'; $limits.Add("time: more than $maxSeconds seconds"); continue }
                        $len0 = $f.Length; $w0 = $f.LastWriteTimeUtc
                        $fs = $null
                        try {
                            $fs = New-Object IO.FileStream -ArgumentList $f.FullName, ([IO.FileMode]::Open), ([IO.FileAccess]::Read), ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete), 65536, ([IO.FileOptions]::SequentialScan)
                            $hash = $sha.ComputeHash($fs)
                            $readBytes = $fs.Position
                            $fs.Dispose(); $fs = $null
                            $f.Refresh()
                            $d.BytesRead += $readBytes
                            $row.ReadAtUtc = (& $utc ([datetime]::UtcNow))
                            if ($readBytes -eq $len0 -and $f.Length -eq $len0 -and $f.LastWriteTimeUtc -eq $w0) {
                                $row.ReadState = 'OK'; $row.StableRead = $true
                                $row.Sha256 = ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
                            }
                            else { $row.ReadState = 'CHANGED'; $row.Reason = 'the file changed during the read; no hash' }
                        }
                        catch [UnauthorizedAccessException] { $row.ReadState = 'DENIED'; $row.Reason = $_.Exception.Message }
                        catch [IO.IOException] { $row.ReadState = 'LOCKED'; $row.Reason = $_.Exception.Message }
                        catch { $row.ReadState = 'ERROR'; $row.Reason = $_.Exception.Message }
                        finally { if ($fs) { $fs.Dispose() } }
                    }
                    if ($files.Count -ge $maxFiles -and $queue.Count) { $limits.Add("files: more than $maxFiles"); $fo.State = 'LIMITED'; break }
                }
            }
        }
        finally { $sha.Dispose() }

        $d.Roots = $roots.ToArray(); $d.Folders = $folders.ToArray(); $d.Files = $files.ToArray()
        $d.Count = $files.Count
        $d.Hashed = @($files | Where-Object { $_.ReadState -eq 'OK' }).Count
        $d.DurationMs = [int]$sw.Elapsed.TotalMilliseconds
        $d.LimitReason = (@($limits | Sort-Object -Unique) -join '; ')
        $blindRoots = @($roots | Where-Object { $_.State -in 'DENIED', 'SKIPPED' })
        $blindFolders = @($folders | Where-Object { $_.State -ne 'READ' })
        $unread = @($files | Where-Object { $_.ReadState -ne 'OK' })
        if ($blindRoots.Count) { $problems.Add("$($blindRoots.Count) temp folder(s) not checked (denied or skipped).") }
        if ($blindFolders.Count) { $problems.Add("$($blindFolders.Count) named folder(s) not read completely.") }
        if ($unread.Count) { $problems.Add("$($unread.Count) file(s) without a hash (too large, locked, changed, denied or skipped).") }
        if ($d.LimitReason) { $problems.Add("Limit reached: $($d.LimitReason).") }
        if ($problems.Count) { $res.State = 'LIMITED'; $res.Detail = $problems -join ' ' }
    }
    catch {
        $res.State = 'ERROR'
        $res.Detail = "The temp folders could not be checked: $($_.Exception.Message)"
    }
    $res
}

function Invoke-IceProbeSet {
    # Runs on the target, inside the collect script block, after the probe functions. Read-only, Windows PowerShell 5.1,
    # no script-scope variables, no output leaks. Calls every probe in ProbeMap (probe id -> function name; an opt-in probe in OptIn only when its option is on), catches what
    # a probe throws, and returns the facts of this server as ONE compressed JSON string (Design section 6.2): JSON keeps
    # nested data intact over WinRM, and the facts look the same after a local run, a remote run or a re-read Facts.json.
    param(
        [System.Collections.IDictionary]$ProbeMap,
        [System.Collections.IDictionary]$OptIn = @{},
        [string]$OptionsJson = '',
        [string]$Transport = 'local',
        [string]$Target = ''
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
    foreach ($probeId in @($ProbeMap.Keys)) {
        # An opt-in probe (metadata OptIn, for example Hunt) runs only when its option is on, and leaves no fact otherwise.
        if ($OptIn -and $OptIn.Contains($probeId) -and -not $opt[[string]$OptIn[$probeId]]) { continue }
        $fn = [string]$ProbeMap[$probeId]
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $res = $null; $extra = 0
        try {
            $cmd = Get-Command -Name $fn -CommandType Function -ErrorAction Stop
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
        Error  = $null
    }
    ConvertTo-Json -InputObject $fact -Depth 16 -Compress
}

    $IceProbeMap = [ordered]@{
        'inventory.os' = 'Get-IceInventoryOs'
        'patch.reboot' = 'Get-IcePatchReboot'
        'inventory.iis' = 'Get-IceInventoryIis'
        'inventory.dotnet' = 'Get-IceInventoryDotNet'
        'patch.updates' = 'Get-IcePatchUpdates'
        'inventory.roles' = 'Get-IceInventoryRoles'
        'config.aspnet' = 'Get-IceConfigAspNet'
        'hunt.defender' = 'Get-IceHuntDefender'
        'hunt.process' = 'Get-IceHuntProcess'
        'hunt.iismodules' = 'Get-IceHuntIisModules'
        'hunt.weblogs' = 'Get-IceHuntWebLogs'
        'hunt.webfiles' = 'Get-IceHuntWebFiles'
        'hunt.aspnet' = 'Get-IceHuntAspNet'
        'hunt.staging' = 'Get-IceHuntStaging'
    }
    $IceProbeOptIn = @{
        'hunt.defender' = 'Hunt'
        'hunt.process' = 'Hunt'
        'hunt.iismodules' = 'Hunt'
        'hunt.weblogs' = 'Hunt'
        'hunt.webfiles' = 'Hunt'
        'hunt.aspnet' = 'Hunt'
        'hunt.staging' = 'Hunt'
    }
    Invoke-IceProbeSet -ProbeMap $IceProbeMap -OptIn $IceProbeOptIn -OptionsJson $OptionsJson -Transport $Transport -Target $Target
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
    # VERDICT (hunt campaigns only), or an incomplete -DeepHunt (HuntIncomplete), 0 = all clear.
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

    $view = Get-IceBaselineView $Server
    [pscustomobject][ordered]@{
        ComputerName  = Get-IceServerName $Server
        Target        = "$($Server.Meta.Target)"
        Action        = Get-IceMostUrgentAction $actions
        Campaigns     = $campaignVerdicts
        OS            = $view.OS
        Build         = $view.Build
        LastBoot      = $view.LastBoot
        RebootPending = $view.RebootPending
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
}

function Get-IceSortedVerdict {
    # Report order: most urgent action first; within INVESTIGATE the strongest hunt evidence first (independent signal
    # types, then number of signals, as NemesIIS Triage 1.1.1); then by name.
    param($Verdict)
    @($Verdict | Sort-Object @{ Expression = { Get-IceActionRank $_.Action } }, @{ Expression = { if ($_.Hunt) { [int]$_.Hunt.StrongTypes } else { 0 } }; Descending = $true }, @{ Expression = { if ($_.Hunt) { [int]$_.Hunt.Strong } else { 0 } }; Descending = $true }, ComputerName)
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
    @('OS', 'Build', 'LastBoot', 'RebootPending', 'HuntStatus', 'HuntEvidence', 'HuntGaps', 'HuntQueries', 'ProbesOk', 'ProbesNotOk', 'ManualChecks', 'ScanError', 'CollectedAt', 'Transport', 'Elevated', 'ScanSeconds', 'ScanTool')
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
        [void]$sb.AppendFormat('<div class="tile {0}" data-action="{1}"><strong>{2}</strong><span>{1}</span><small>{3}</small></div>', (Get-IceActionLevel $a), (ConvertTo-IceHtmlText $a), $n, (ConvertTo-IceHtmlText $IceActionHelp[$a]))
    }
    [void]$sb.Append('</div></section>')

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
        if ($huntRun) { [void]$sb.AppendFormat('<td data-sort="{0:D2}">{1}</td>', (Get-IceHuntStatusRank $v.HuntStatus), (Get-IceHuntCell $v)) }
        $rp = Get-IceYesNo $v.RebootPending
        $probeCell = if ($v.ProbesNotOk) { Get-IceBadge ('{0} of {1} not OK' -f $v.ProbesNotOk, ($v.ProbesOk + $v.ProbesNotOk)) 'warn' } elseif ($v.ProbesOk) { Get-IceBadge ('{0} OK' -f $v.ProbesOk) 'good' } else { Get-IceBadge 'none' 'mute' }
        [void]$sb.AppendFormat('<td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>',
            (ConvertTo-IceHtmlText $v.OS), (ConvertTo-IceHtmlText $v.Build), (ConvertTo-IceHtmlText $v.LastBoot),
            $(if ($rp -eq 'YES') { Get-IceBadge 'YES' 'warn' } else { ConvertTo-IceHtmlText $rp }), $probeCell, @($v.ManualChecks).Count)
    }
    [void]$sb.Append('</tbody></table></div></section>')

    # ---- Per-server details ----
    [void]$sb.Append('<section><h2>Server details</h2>')
    foreach ($v in $list) {
        $anchor = 'srv-' + (Get-IceSafeName $v.ComputerName)
        [void]$sb.AppendFormat('<details id="{0}"><summary>{1} <span>&middot; {2}</span></summary>', $anchor, (ConvertTo-IceHtmlText $v.ComputerName), (ConvertTo-IceHtmlText $v.Action))
        [void]$sb.AppendFormat('<div class="kv"><b>Reached as</b><span>{0}</span><b>Collected</b><span>{1}</span><b>Transport</b><span>{2}</span><b>Elevated</b><span>{3}</span><b>OS</b><span>{4}</span><b>Build</b><span>{5}</span><b>Last boot</b><span>{6}</span>',
            (ConvertTo-IceHtmlText $v.Target), (ConvertTo-IceHtmlText $v.CollectedAt), (ConvertTo-IceHtmlText $v.Transport), (ConvertTo-IceHtmlText (Get-IceYesNo $v.Elevated)),
            (ConvertTo-IceHtmlText $v.OS), (ConvertTo-IceHtmlText $v.Build), (ConvertTo-IceHtmlText $v.LastBoot))
        if ($v.ScanError) { [void]$sb.AppendFormat('<b>Error</b><span>{0}</span>', (ConvertTo-IceHtmlText $v.ScanError)) }
        [void]$sb.Append('</div>')
        if (@($v.Campaigns).Count) {
            [void]$sb.Append('<h3>Campaigns</h3><table><thead><tr><th>Campaign</th><th>Action</th><th>Exposure</th><th>States</th></tr></thead><tbody>')
            foreach ($cv in @($v.Campaigns)) {
                $states = @(foreach ($k in @($cv.States.Keys)) { '{0}: {1}' -f $k, $cv.States[$k] }) -join ', '
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>', (ConvertTo-IceHtmlText $cv.Id), (Get-IceBadge $cv.Action (Get-IceActionLevel $cv.Action)), (ConvertTo-IceHtmlText $cv.Exposure), (ConvertTo-IceHtmlText $states))
            }
            [void]$sb.Append('</tbody></table>')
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
    # Adds the items of one list to a Full\ table: one row per item, ComputerName first.
    param([Parameter(Mandatory = $true)][hashtable]$Tables, [Parameter(Mandatory = $true)][string]$Table, [string]$Computer, $Items, [hashtable]$Extra = @{})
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
Write-Host (Get-IceScanTool $IceBuild) -ForegroundColor Cyan
foreach ($c in @($IceCampaigns)) { Write-Host ('  Campaign {0} {1}{2}: {3}' -f $c.Id, $c.Manifest.Version, $(if (Test-IceHuntCampaign $c) { ' (hunt)' } else { '' }), $c.Manifest.Title) -ForegroundColor DarkCyan }
# A build with hunt campaigns only has nothing to decide without a hunt (Design 12): stop before anything is collected.
$iceHunt = $ThreatHunt.IsPresent -or $DeepHunt.IsPresent
$iceHuntOnly = -not @(@($IceCampaigns) | Where-Object { -not (Test-IceHuntCampaign $_) }).Count
if ($iceHuntOnly -and -not $iceHunt) { throw 'This build has hunt campaigns only (no patch verdicts): run it with -ThreatHunt or -DeepHunt.' }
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
    $probeText = if ($v.ProbesNotOk) { '{0} probe(s) not OK' -f $v.ProbesNotOk } else { 'probes OK' }
    Write-Host ('  {0,-28} {1,-30} {2,-40} {3}' -f $v.ComputerName, $v.Action, $v.OS, $probeText) -ForegroundColor $col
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
