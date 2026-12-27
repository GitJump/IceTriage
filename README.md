# IceTriage

PowerShell triage for Windows servers and **selected high-impact vulnerabilities**: is the affected product there and
exposed, is the fix installed and active, and are there signs of exploitation? One run checks many servers through
Active Directory and WinRM, or one server locally. What a script cannot determine is reported as UNKNOWN / CHECK
MANUALLY, never guessed.

IceTriage is published as **campaign releases**: one standalone script per event, named after it, with its own version,
folder, README and disclaimer. Each script holds everything it needs; it never downloads anything at run time.

## Releases

| Release | Folder | Covers | Script |
|---|---|---|---|
| IceTriage NemesIIS 1.0.1 (2026-12-19) | [NemesIIS](NemesIIS/) | CVE-2026-142748 (NemesIIS), CVE-2026-105519 (IIS access bypass), CVE-2026-145705 (iis2bleed), and a hunt for the EtherSnake backdoor seen after NemesIIS exploitation | `Invoke-IceTriage-NemesIIS.ps1` |
| IceTriage SmbGmac 1.1.0 (2026-12-27) | [SmbGmac](SmbGmac/) | CVE-2026-126983 (SMB AES-GMAC signing, Microsoft ADV260003): exposure and mitigations per SMB role; no Microsoft update yet. Also shows Windows support dates, Windows Firewall and audit settings as information | `Invoke-IceTriage-SmbGmac.ps1` |

Download the script from the release (tag `<release>-v<version>`, for example `nemesiis-v1.0.1`) or from its folder,
and **read the disclaimer in the release README before you use it**.

> [!WARNING]
> These are community tools, provided **"as is", without warranty of any kind** (MIT license), and not endorsed by
> Microsoft or any other vendor. A result is an indication, not a guarantee, and a threat hunt gives leads, not proof.
> The scripts only read, but run PowerShell remotely with administrator rights: **scan only servers you are authorised
> to scan**. Their output contains server names, findings and addresses: treat it as sensitive.

## Credits and thanks

IceTriage grows out of [NemesIIS Triage](https://github.com/GitJump/NemesIIS-Triage), which is based on
**[Invoke-NemesIISScan](https://github.com/peterschmidtdk/NemesIIS-Scan) 3.4 by
[Peter Schmidt](https://github.com/peterschmidtdk)** (MIT license). Thank you, Peter.

Developed by **Thomas Friis Poulsen ([GitJump](https://github.com/GitJump))**. Report problems in this repository, not
to Peter Schmidt.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Peter Schmidt (original work) and Thomas Friis Poulsen (extensions).
