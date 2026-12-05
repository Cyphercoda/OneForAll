# PSRecon — PowerShell Reconnaissance & Hardening Audit

![PowerShell](https://img.shields.io/badge/PowerShell-3.0%2B-5391FE?logo=powershell&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20WinRM-0078D4?logo=windows)
![Mode](https://img.shields.io/badge/mode-read--only%20enumeration-brightgreen)
![Use](https://img.shields.io/badge/use-authorized%20assessments%20only-red)

Single-file PowerShell script that enumerates a Windows host (or a remote host
over WinRM) and surfaces the misconfigurations that matter during an internal
penetration test, a hardening audit or incident response. Every check is
read-only; the optional port scanner is the only thing that touches the network.

## Usage

```powershell
.\PSRecon.ps1                            # full local check set
.\PSRecon.ps1 SRV01                      # same checks on a remote host via PowerShell Remoting
.\PSRecon.ps1 portscan 10.0.0.5 1 1024   # TCP connect scan
.\PSRecon.ps1 help

# Pick individual checks, blue-team colouring:
. .\PSRecon.ps1 help | Out-Null
Get-HostChecks -Defense
Get-PSLogging -Defense
```

Run from an elevated prompt for the admin-only checks (local admins, SMB,
GPP search on domain controllers).

## What it checks

```mermaid
mindmap
  root((PSRecon))
    Host
      Summary · OS · logon server
      IPv4 addresses
      Proxy settings
      Listening / established ports
    Identity
      Local users
      Local Administrators
      Domain Admins ·ADSI·
    Hardening
      PowerShell versions ·v2 downgrade·
      .NET versions
      Execution policy
      ScriptBlock · Transcription · Module logging
      SMBv1 enabled?
      SMB signing client/server
      LAPS present?
    Defenses
      AntiVirus products & RTP state
      EDR vendors ·registry·
    Secrets exposure
      Cached GPP cpassword in SYSVOL
      Unattended / sysprep answer files
    Network
      Mapped drives
      Shares + ACLs
      TCP connect port scan
```

## Flow

```mermaid
flowchart LR
    S([.\PSRecon.ps1 args]) --> A{argument?}
    A -- none --> L[Get-HostChecks<br/>+ domain · AV/EDR · SMB · proxy · ports]
    L --> E{elevated?}
    E -- yes --> G[GPP search on DCs]
    E -- no --> N[note: skipped]
    A -- hostname --> R[Invoke-Command -FilePath<br/>runs this script remotely]
    A -- portscan --> P[Invoke-PortScan]
    A -- help --> H[usage]
```

Each hardening check accepts `-Defense`, which flips the colouring: from the
attacker's view a missing control is plain output and a present control is a
warning; with `-Defense` it is the other way round.

## Requirements

- Windows PowerShell 3.0+ (CIM cmdlets, `$PSCommandPath`); PowerShell 7 works too.
- Administrative rights for some checks.
- Domain-joined host for the domain checks. The RSAT `ActiveDirectory` module is
  optional — Domain Admins are read through ADSI; the DC-wide GPP sweep needs
  the module and WinRM.

## Changelog (this release)

- Default run now executes the **full** check set (`Get-HostChecks`); previously
  most documented checks never ran.
- `Get-DomainAdmins` implemented (was an empty stub).
- Remote mode fixed: functions were not defined in the remote session, so
  `.\PSRecon.ps1 <host>` failed — the script now ships itself with
  `Invoke-Command -FilePath`.
- ScriptBlock-logging "Disabled" branch fixed (typo), and policy keys are read
  from both the native and Wow6432Node hives.
- EDR detection reads the Uninstall registry keys instead of `Win32_Product`
  (which triggers MSI repairs and is very slow); more vendors recognised.
- Windows 11 / Server 2019–2025 recognised for AV discovery.
- Graceful handling of non-domain-joined hosts and missing AD module.
- `help` argument, comment-based help, all unattended files reported (not just
  the last one).

## Disclaimer

Use only on systems you own or are explicitly authorized to assess.
