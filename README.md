# SMB Doctor

A Windows PowerShell module for diagnosing read-only NAS directory access from an ADF self-hosted integration runtime (SHIR) VM. It reports DNS, TCP 445, SMB session setup, and directory listing for the exact supplied path. It takes no test filename and records no directory entries.

## Run inside the network

Connect through Azure Bastion to your private jump server, then RDP into the SHIR VM. Run the command on the Windows host whose network path and account you want to test. Kudu is outside this workflow.

From an offline ZIP, extract the package and import its manifest. From a source checkout, use `./src/SmbDoctor/SmbDoctor.psd1` instead.

```powershell
Import-Module .\SmbDoctor\SmbDoctor.psd1
Invoke-SmbDoctor -NasHost 'nas.example.test' -Share 'transfers' -Folder 'inbound\partner-a' -OutputDirectory '.\smb-doctor-results'
```

Omit `-Folder` to list the share root. With `-Folder`, SMB session setup targets the share, then the listing targets only the folder. Use the approved service account's Windows logon for the clearest attribution. Where permitted, use `-Credential (Get-Credential 'EXAMPLE\svc-transfer')` for an explicit account. Windows can share SMB sessions within a logon, and identity inspection can require privileges. When explicit credentials are requested and existing sessions or mappings are detected, inspection fails, or the reported credential does not match, the command reports **Inconclusive** and skips listing. It uses a temporary PowerShell drive and does not persist a drive letter or forcibly disconnect existing mappings. Account names need to match the form Windows reports. Current-logon mode can still list when the SMB account is unavailable for inspection. In that case the report only identifies the process account.

## Interpret the report

| Stage | What it tells you |
|---|---|
| DNS | The NAS FQDN resolved from this Windows host. Optionally supply an exact permitted set using `-ExpectedAddress`. |
| TCP 445 | At least one resolved address accepted a connection. Set the per-address wait with `-TcpTimeoutMs`. TCP failure alone cannot identify an NSG, firewall, or route. |
| SMB | PowerShell opened the share root. Windows can surface errors for both session setup and accessing the root at this step. SMB uses the original FQDN, so its selected address may differ from the TCP probe. |
| Folder or share | The command could enumerate the requested directory, even if it is empty. There are no file reads, writes, or content comparisons. |

The command prints a summary and returns one structured PowerShell object. With `-OutputDirectory`, each run writes a unique JSON and HTML report. Relative paths resolve from your current PowerShell location. SMB failures include the error category, HRESULT, and Win32 code when available. Add `-Redact` before sharing results to remove hostnames, paths, addresses, and account names from report fields. The output directory path remains visible on the local console.

Verify ADF separately through the configured File System linked service and SHIR. Verify Logic Apps through the actual File System connector and its configured gateway, if applicable. Each result describes the environment and identity that performed it.

## Build and validate

The module targets Windows PowerShell 5.1. CI runs the mocked Pester suite and offline import smoke test under Windows PowerShell 5.1 and PowerShell 7.

```powershell
Invoke-Pester -CI
.\scripts\New-OfflinePackage.ps1
```

The ZIP lands in `dist`. Before releasing, verify the offline import and an empty directory, a denied folder, and an explicit-account conflict against an approved Windows test share. Publish the same tested module version to PowerShell Gallery and attach the ZIP to the tagged GitHub Release. Package publication is separate from merging changes.
