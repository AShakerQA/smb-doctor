Set-StrictMode -Version Latest

function Assert-Windows {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'SMB Doctor requires Windows. Run it from the SHIR VM or the Windows host whose network path you want to test.'
    }
}

function Get-ProcessIdentity {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { return $identity.Name } finally { $identity.Dispose() }
}

function Assert-SmbTarget {
    param($NasHost, $Share, $Folder)

    $labels = $NasHost.Split('.')
    $validLabels = $labels | Where-Object { $_ -notmatch '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$' }
    $ip = $null
    if ($NasHost.Length -gt 253 -or $labels.Count -lt 2 -or $validLabels -or
        [System.Net.IPAddress]::TryParse($NasHost, [ref]$ip)) {
        throw 'NasHost must be a fully qualified DNS name without a port or path.'
    }

    $segments = @($Share)
    if ($Folder) {
        $segments += $Folder.Split('\')
    }
    foreach ($segment in $segments) {
        if (!$segment -or $segment -in @('.', '..') -or $segment -match '[\x00-\x1f<>:"/\\|?*\[\]]' -or
            $segment -ne $segment.Trim() -or $segment.EndsWith('.')) {
            throw 'Share must be one name and Folder must be a relative path with valid, non-empty components.'
        }
    }
}

function New-CheckResult {
    param($Stage, $Status, $Code, $Detail, [long]$ElapsedMs = 0, $Failure)
    [pscustomobject][ordered]@{
        stage = $Stage
        status = $Status
        code = $Code
        detail = $Detail
        elapsedMs = $ElapsedMs
        error = $Failure
    }
}

function Get-SmbFailure {
    param([System.Management.Automation.ErrorRecord]$Record)

    $category = [string]$Record.CategoryInfo.Category
    $codes = @{
        1219 = 'CredentialConflict'
        1326 = 'LogonFailure'
        86   = 'LogonFailure'
        5    = 'AccessDenied'
        2    = 'NotFound'
        3    = 'NotFound'
        53   = 'NetworkPathNotFound'
        67   = 'ShareNotFound'
    }
    $exception = $Record.Exception
    $native = $null
    $hresult = $exception.HResult
    while ($exception) {
        if ($exception -is [ComponentModel.Win32Exception]) {
            $native = $exception.NativeErrorCode
            $hresult = $exception.HResult
            break
        }
        $value = $exception.HResult
        if ($null -eq $native -and (($value -shr 16) -band 0xffff) -eq 0x8007) {
            $native = $value -band 0xffff
            $hresult = $value
        }
        $exception = $exception.InnerException
    }

    $code = if ($null -ne $native -and $codes.ContainsKey($native)) {
        $codes[$native]
    } elseif ($category -eq 'ObjectNotFound') { 'NotFound' }
    elseif ($category -in @('PermissionDenied', 'SecurityError')) { 'AccessDenied' }
    else { 'SmbError' }

    [pscustomobject]@{
        code = $code
        category = $category
        nativeErrorCode = $native
        hresult = '0x{0:X8}' -f $hresult
    }
}

function Format-CheckDetail {
    param($Check)
    if (!$Check.error) { return $Check.detail }

    $errorInfo = $Check.error
    $diagnostic = "$($errorInfo.category), HRESULT $($errorInfo.hresult)"
    if ($null -ne $errorInfo.nativeErrorCode) {
        $diagnostic += ", Win32 $($errorInfo.nativeErrorCode)"
    }
    "$($Check.detail) [$diagnostic]"
}

function Resolve-NasAddress {
    param([string]$NasHost)
    [System.Net.Dns]::GetHostAddresses($NasHost)
}

function Test-NasTcp {
    param([System.Net.IPAddress]$Address, [int]$TimeoutMs)

    $client = [System.Net.Sockets.TcpClient]::new($Address.AddressFamily)
    try {
        $pending = $client.ConnectAsync($Address, 445)
        if (!$pending.Wait($TimeoutMs)) { return $false }
        return $client.Connected
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Get-TargetSmbConnections {
    param($NasHost, $Addresses)

    $names = @($NasHost, $NasHost.Split('.')[0]) + @($Addresses)
    Get-SmbConnection -ErrorAction Stop | Where-Object { $_.ServerName -in $names }
}

function Get-TargetSmbMappings {
    param($NasHost, $Addresses)

    $names = @($NasHost, $NasHost.Split('.')[0]) + @($Addresses)
    Get-SmbMapping -ErrorAction Stop | Where-Object {
        $_.RemotePath -match '^\\\\([^\\]+)\\' -and $Matches[1] -in $names
    }
}

function Invoke-PathListing {
    param([string]$Path)
    if (!(Get-Item -LiteralPath $Path -Force -ErrorAction Stop).PSIsContainer) { return $false }
    Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop |
        Select-Object -First 1 | Out-Null
    return $true
}

function Get-DirectoryCheck {
    param($Stage, $Path)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        if (!(Invoke-PathListing -Path $Path)) {
            return New-CheckResult $Stage Fail NotDirectory 'The path points to a file.' $timer.ElapsedMilliseconds
        }
        New-CheckResult $Stage Pass Listed 'Directory enumeration succeeded. No names were recorded.' $timer.ElapsedMilliseconds
    } catch {
        $failure = Get-SmbFailure $_
        New-CheckResult $Stage Fail $failure.code 'Directory enumeration failed.' $timer.ElapsedMilliseconds $failure
    }
}

function Write-SmbReport {
    param($Report, [string]$OutputDirectory)
    $provider = $null
    $drive = $null
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        $OutputDirectory, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'OutputDirectory must be a filesystem path.' }
    $directory = [IO.Directory]::CreateDirectory($path)
    $stem = 'smb-doctor-' + $Report.runId

    $jsonPath = Join-Path $directory.FullName ($stem + '.json')
    $htmlPath = Join-Path $directory.FullName ($stem + '.html')
    $utf8 = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText($jsonPath, ($Report | ConvertTo-Json -Depth 6), $utf8)

    $metadata = foreach ($name in 'timestampUtc', 'moduleVersion', 'machine', 'target', 'processIdentity', 'requestedAccount', 'observedAccount', 'credentialMode', 'firstBlockingStage') {
        '<dt>' + [Net.WebUtility]::HtmlEncode($name) + '</dt><dd>' + [Net.WebUtility]::HtmlEncode([string]$Report[$name]) + '</dd>'
    }
    $rows = foreach ($check in $Report.checks) {
        $cells = foreach ($value in $check.stage, $check.status, $check.code, (Format-CheckDetail $check), $check.elapsedMs) {
            '<td>' + [Net.WebUtility]::HtmlEncode([string]$value) + '</td>'
        }
        '<tr>' + ($cells -join '') + '</tr>'
    }
    $html = @"
<!doctype html>
<html lang="en"><meta charset="utf-8"><title>SMB Doctor report</title>
<style>
body{font:16px system-ui,sans-serif;max-width:70rem;margin:3rem auto;padding:0 1rem;color:#14243b;background:#f7f9fc}
dl{display:grid;grid-template-columns:minmax(10rem,auto) 1fr;gap:.4rem 1rem}dd{margin:0;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%;background:white;text-align:left}td,th{padding:.75rem;border-bottom:1px solid #d2dce8;vertical-align:top}
</style>
<h1>SMB Doctor</h1><p>Results describe the Windows host and SMB session tested.</p>
<dl>$($metadata -join '')</dl>
<table><thead><tr><th>Stage</th><th>Result</th><th>Code</th><th>Detail</th><th>ms</th></tr></thead>
<tbody>$($rows -join '')</tbody></table></html>
"@
    [IO.File]::WriteAllText($htmlPath, $html, $utf8)
    Write-Host "Reports written to $jsonPath and $htmlPath"
}

function Invoke-SmbDoctor {
    <#
    .SYNOPSIS
    Test read-only listing of a known NAS share and optional subfolder.
    .DESCRIPTION
    Run from the Windows host whose network path you need to verify. Returns one
    report object and optionally saves matching HTML and JSON. No file is opened.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$NasHost,
        [Parameter(Mandatory)][string]$Share,
        [string]$Folder,
        [pscredential]$Credential,
        [System.Net.IPAddress[]]$ExpectedAddress,
        [ValidateRange(100, 30000)][int]$TcpTimeoutMs = 3000,
        [string]$OutputDirectory,
        [switch]$Redact
    )

    Assert-SmbTarget $NasHost $Share $Folder
    Assert-Windows

    $root = "\\$NasHost\$Share"
    $target = if ($Folder) { "$root\$Folder" } else { $root }
    $processIdentity = Get-ProcessIdentity
    $requested = if ($Credential) { $Credential.UserName } else { $processIdentity }
    $mode = if ($Credential) { 'ExplicitCredential' } else { 'CurrentLogon' }
    $observed = $null
    $checks = [Collections.Generic.List[object]]::new()
    $driveName = 'SmbDoctor' + [guid]::NewGuid().ToString('N')
    $created = $false
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $addresses = @()

    try {
        $addresses = @(Resolve-NasAddress $NasHost | Select-Object -Unique)
    } catch {
        # Keep raw provider exceptions out of reports.
    }
    if (!$addresses.Count) {
        $checks.Add((New-CheckResult Dns Fail ResolutionFailed 'No address was resolved.' $timer.ElapsedMilliseconds))
    } elseif ($ExpectedAddress -and @($addresses | Where-Object { $_ -notin $ExpectedAddress }).Count) {
        $checks.Add((New-CheckResult Dns Fail AddressMismatch 'DNS returned an address outside the expected set.' $timer.ElapsedMilliseconds))
    } else {
        $detail = if ($Redact) { "Resolved $($addresses.Count) address(es)." } else { $addresses -join ', ' }
        $checks.Add((New-CheckResult Dns Pass Resolved $detail $timer.ElapsedMilliseconds))
        $timer.Restart()
        $reachable = @($addresses | Where-Object { Test-NasTcp -Address $_ -TimeoutMs $TcpTimeoutMs })
        $tcpStatus = if ($reachable.Count) { 'Pass' } else { 'Fail' }
        $tcpCode = if ($reachable.Count) { 'Reachable' } else { 'Unreachable' }
        $detail = "$($reachable.Count) of $($addresses.Count) addresses reachable on TCP 445."
        if (!$Redact -and $reachable.Count) {
            $detail += " Reachable: $($reachable -join ', ')."
        }
        $checks.Add((New-CheckResult Tcp445 $tcpStatus $tcpCode $detail $timer.ElapsedMilliseconds))
    }

    $resolvedNames = @($addresses | ForEach-Object { $_.ToString() })
    if ($checks[$checks.Count - 1].stage -eq 'Tcp445' -and $checks[$checks.Count - 1].status -eq 'Pass') {
        $timer.Restart()
        $message = $null
        $code = $null
        try {
            if ($Credential) {
                try {
                    $existing = @(Get-TargetSmbConnections $NasHost $resolvedNames)
                    $mappings = @(Get-TargetSmbMappings $NasHost $resolvedNames)
                    if ($existing.Count -or $mappings.Count) {
                        $code = 'ExistingSession'
                        $message = 'Existing SMB sessions or mappings found. Use a clean approved Windows logon to test another account.'
                    }
                } catch {
                    $code = 'SessionInspectionUnavailable'
                    $message = 'Could not inspect SMB sessions safely. Run as the service account to test its current logon.'
                }
            }
            if ($code) {
                $checks.Add((New-CheckResult Smb Inconclusive $code $message $timer.ElapsedMilliseconds))
            } else {
                $parameters = @{ Name = $driveName; PSProvider = 'FileSystem'; Root = $root; ErrorAction = 'Stop' }
                if ($Credential) { $parameters.Credential = $Credential }
                New-PSDrive @parameters | Out-Null
                $created = $true

                try {
                    $accounts = @(Get-TargetSmbConnections $NasHost $resolvedNames |
                        Where-Object { $_.ShareName -eq $Share } |
                        Select-Object -ExpandProperty Credential -Unique)
                    if ($accounts.Count -eq 1) { $observed = $accounts[0] }
                } catch {
                    # Current-logon listing remains useful with unknown SMB identity.
                }
                if ($Credential -and $observed -ne $requested) {
                    $checks.Add((New-CheckResult Smb Inconclusive IdentityUnverified 'Could not confirm the requested SMB identity. Listing was skipped.' $timer.ElapsedMilliseconds))
                } else {
                    $message = if (!$observed) {
                        'Connected using the current logon. Windows did not confirm the SMB account.'
                    } else { 'Connected. Windows reported an SMB account for this share.' }
                    $checks.Add((New-CheckResult Smb Pass Connected $message $timer.ElapsedMilliseconds))
                    $drivePath = "${driveName}:\"
                    if ($Folder) {
                        $checks.Add((Get-DirectoryCheck Folder ($drivePath + $Folder)))
                    } else {
                        $checks.Add((Get-DirectoryCheck Share $drivePath))
                    }
                }
            }
        } catch {
            $failure = Get-SmbFailure $_
            $status = if ($failure.code -eq 'CredentialConflict') { 'Inconclusive' } else { 'Fail' }
            $checks.Add((New-CheckResult Smb $status $failure.code 'Could not open the SMB share with the selected credential mode.' $timer.ElapsedMilliseconds $failure))
        } finally {
            if ($created) {
                try { Remove-PSDrive -Name $driveName -ErrorAction Stop } catch {
                    $checks.Add((New-CheckResult Cleanup Inconclusive DriveCleanupFailed 'Could not remove the temporary PowerShell drive. Check the current shell before retrying.'))
                }
            }
        }
    }

    $stages = @('Dns', 'Tcp445', 'Smb')
    if ($Folder) { $stages += 'Folder' } else { $stages += 'Share' }
    $orderedChecks = foreach ($stage in $stages) {
        $existing = $checks | Where-Object { $_.stage -eq $stage }
        if ($existing) { $existing } else {
            New-CheckResult $stage Skipped Prerequisite 'An earlier check blocked this stage.'
        }
    }
    $orderedChecks = @($orderedChecks) + @($checks | Where-Object { $_.stage -eq 'Cleanup' })
    $first = $orderedChecks | Where-Object { $_.status -in @('Fail', 'Inconclusive') } | Select-Object -First 1
    $report = [ordered]@{
        schemaVersion = 1
        moduleVersion = '0.1.0'
        runId = [guid]::NewGuid().ToString('N')
        timestampUtc = [DateTime]::UtcNow.ToString('o')
        machine = if ($Redact) { '[redacted]' } else { [Environment]::MachineName }
        target = if ($Redact) { '[redacted]' } else { $target }
        processIdentity = if ($Redact) { '[redacted]' } else { $processIdentity }
        requestedAccount = if ($Redact) { '[redacted]' } else { $requested }
        observedAccount = if ($Redact -and $observed) { '[redacted]' } else { $observed }
        credentialMode = $mode
        firstBlockingStage = if ($first) { $first.stage } else { $null }
        checks = $orderedChecks
    }

    foreach ($check in $orderedChecks) {
        Write-Host ('{0,-13} {1,-9} {2}' -f $check.status, $check.stage, (Format-CheckDetail $check))
    }
    if ($OutputDirectory) { Write-SmbReport -Report $report -OutputDirectory $OutputDirectory }
    [pscustomobject]$report
}

Export-ModuleMember -Function Invoke-SmbDoctor
