BeforeAll {
    Import-Module "$PSScriptRoot/../src/SmbDoctor/SmbDoctor.psd1" -Force
}

Describe 'Invoke-SmbDoctor' {
    BeforeEach {
        Mock Assert-Windows -ModuleName SmbDoctor {}
        Mock Get-ProcessIdentity -ModuleName SmbDoctor { 'EXAMPLE\operator' }
        Mock Resolve-NasAddress -ModuleName SmbDoctor { [ipaddress]'192.0.2.10' }
        Mock Test-NasTcp -ModuleName SmbDoctor { $true }
        Mock Get-TargetSmbConnections -ModuleName SmbDoctor {
            [pscustomobject]@{ ShareName = 'transfers'; Credential = 'EXAMPLE\operator' }
        }
        Mock Get-TargetSmbMappings -ModuleName SmbDoctor {}
        Mock New-PSDrive -ModuleName SmbDoctor {}
        Mock Remove-PSDrive -ModuleName SmbDoctor {}
        Mock Invoke-PathListing -ModuleName SmbDoctor { $true }
        $target = @{ NasHost = 'nas.example.test'; Share = 'transfers'; Folder = 'inbound\team' }
    }

    It 'lists the share and exact supplied folder without opening files' {
        $result = Invoke-SmbDoctor @target
        $result.target | Should -Be '\\nas.example.test\transfers\inbound\team'
        $result.checks.stage -join ',' | Should -Be 'Dns,Tcp445,Smb,Folder'
        @($result.checks | Where-Object status -ne Pass).Count | Should -Be 0
        Should -Invoke New-PSDrive -ModuleName SmbDoctor -Exactly 1 -ParameterFilter { $Root -eq '\\nas.example.test\transfers' -and !$Persist }
        Should -Invoke Invoke-PathListing -ModuleName SmbDoctor -Exactly 1 -ParameterFilter { $Path -like '*:\inbound\team' }
        Should -Invoke Remove-PSDrive -ModuleName SmbDoctor -Exactly 1 -ParameterFilter { $Name -like 'SmbDoctor*' -and !$Force }
        (Get-Command Invoke-SmbDoctor).Parameters.ContainsKey('TestFile') | Should -BeFalse
    }

    It 'blocks listing after a TCP failure' {
        Mock Test-NasTcp -ModuleName SmbDoctor { $false }
        $result = Invoke-SmbDoctor @target
        $result.firstBlockingStage | Should -Be 'Tcp445'
        $result.checks[-1].status | Should -Be 'Skipped'
        Should -Invoke New-PSDrive -ModuleName SmbDoctor -Exactly 0
    }

    It 'distinguishes lookup failure from an address mismatch' {
        Mock Resolve-NasAddress -ModuleName SmbDoctor { throw 'DNS error' }
        (Invoke-SmbDoctor @target).checks[0].code | Should -Be 'ResolutionFailed'
        Mock Resolve-NasAddress -ModuleName SmbDoctor { [ipaddress]'192.0.2.10' }
        (Invoke-SmbDoctor @target -ExpectedAddress '192.0.2.30').checks[0].code | Should -Be 'AddressMismatch'
        Should -Invoke Test-NasTcp -ModuleName SmbDoctor -Exactly 0
    }

    It 'does not enumerate the share root when a folder is supplied' {
        Mock Invoke-PathListing -ModuleName SmbDoctor { throw [UnauthorizedAccessException]::new() }
        $result = Invoke-SmbDoctor @target
        $result.checks[-1].code | Should -Be 'AccessDenied'
        Should -Invoke Invoke-PathListing -ModuleName SmbDoctor -Exactly 1
        Should -Invoke Invoke-PathListing -ModuleName SmbDoctor -Exactly 0 -ParameterFilter { $Path.EndsWith(':\') }
    }

    It 'lists the share root when no folder is supplied' {
        $result = Invoke-SmbDoctor -NasHost $target.NasHost -Share $target.Share
        $result.checks[-1].stage | Should -Be 'Share'
        Should -Invoke Invoke-PathListing -ModuleName SmbDoctor -Exactly 1 -ParameterFilter { $Path.EndsWith(':\') }
    }

    It 'avoids replacing an existing SMB session when an explicit account is supplied' {
        $secure = ConvertTo-SecureString 'fixture-only' -AsPlainText -Force
        $credential = [pscredential]::new('EXAMPLE\service', $secure)
        $result = Invoke-SmbDoctor @target -Credential $credential
        $result.checks[2].code | Should -Be 'ExistingSession'
        $result.checks[2].status | Should -Be 'Inconclusive'
        Should -Invoke Remove-PSDrive -ModuleName SmbDoctor -Exactly 0
        Should -Invoke New-PSDrive -ModuleName SmbDoctor -Exactly 0
    }

    It 'passes explicit credentials only to the temporary drive and verifies the observed account' {
        Mock Get-TargetSmbConnections -ModuleName SmbDoctor {
            if ($script:testDriveCreated) { [pscustomobject]@{ ShareName = 'transfers'; Credential = 'EXAMPLE\service' } }
        }
        InModuleScope SmbDoctor { $script:testDriveCreated = $false }
        Mock New-PSDrive -ModuleName SmbDoctor { $script:testDriveCreated = $true }
        $credential = [pscredential]::new('EXAMPLE\service', (ConvertTo-SecureString 'fixture-only' -AsPlainText -Force))
        $result = Invoke-SmbDoctor @target -Credential $credential
        $result.observedAccount | Should -Be 'EXAMPLE\service'
        $result.checks[-1].status | Should -Be 'Pass'
        Should -Invoke New-PSDrive -ModuleName SmbDoctor -Exactly 1 -ParameterFilter {
            $Credential.UserName -eq 'EXAMPLE\service' -and !$Persist
        }
    }

    It 'skips listing when Windows cannot confirm the explicit account' {
        Mock Get-TargetSmbConnections -ModuleName SmbDoctor {}
        $credential = [pscredential]::new('EXAMPLE\service', (ConvertTo-SecureString 'fixture-only' -AsPlainText -Force))
        $result = Invoke-SmbDoctor @target -Credential $credential
        $result.checks[2].code | Should -Be 'IdentityUnverified'
        Should -Invoke Invoke-PathListing -ModuleName SmbDoctor -Exactly 0
        Should -Invoke Remove-PSDrive -ModuleName SmbDoctor -Exactly 1
    }

    It 'rejects host paths, traversal and wildcard components' {
        { Invoke-SmbDoctor -NasHost 'nas.example.test:445' -Share 'transfers' } | Should -Throw
        { Invoke-SmbDoctor -NasHost 'nas.example.test' -Share 'transfers' -Folder '..\private' } | Should -Throw
        { Invoke-SmbDoctor -NasHost 'nas.example.test' -Share 'transfers*' } | Should -Throw
        Should -Invoke Resolve-NasAddress -ModuleName SmbDoctor -Exactly 0
    }

    It 'exports matching redacted JSON and HTML without host or account data' {
        $result = Invoke-SmbDoctor @target -Redact -OutputDirectory $TestDrive
        $json = Get-Content (Join-Path $TestDrive "smb-doctor-$($result.runId).json") -Raw
        $html = Get-Content (Join-Path $TestDrive "smb-doctor-$($result.runId).html") -Raw
        ($json | ConvertFrom-Json).checks.stage -join ',' | Should -Be ($result.checks.stage -join ',')
        $html | Should -Match '<td>Folder</td><td>Pass</td>'
        ($html + $json) | Should -Not -Match 'nas\.example\.test|192\.0\.2\.10|operator|inbound'
    }
}

Describe 'Listing and report regressions' {
    It 'rejects a regular file and accepts an empty directory' {
        $file = New-Item -Path (Join-Path $TestDrive 'file.txt') -ItemType File
        $folder = New-Item -Path (Join-Path $TestDrive 'empty') -ItemType Directory
        $module = Get-Module SmbDoctor
        (& $module { param($path) Get-DirectoryCheck Folder $path } $file.FullName).code | Should -Be 'NotDirectory'
        (& $module { param($path) Get-DirectoryCheck Folder $path } $folder.FullName).status | Should -Be 'Pass'
    }
}

Describe 'Report and SMB errors' {
    BeforeEach {
        Mock Assert-Windows -ModuleName SmbDoctor {}
        Mock Get-ProcessIdentity -ModuleName SmbDoctor { 'EXAMPLE\operator' }
        Mock Resolve-NasAddress -ModuleName SmbDoctor { [ipaddress]'192.0.2.10' }
        Mock Test-NasTcp -ModuleName SmbDoctor { $true }
    }

    It 'resolves relative output paths from the current PowerShell location' {
        Mock New-PSDrive -ModuleName SmbDoctor { throw 'Fixture failure' }
        Push-Location $TestDrive
        try {
            Invoke-SmbDoctor -NasHost 'nas.example.test' -Share transfers -OutputDirectory './reports' | Out-Null
            @(Get-ChildItem -LiteralPath (Join-Path $TestDrive 'reports')).Count | Should -Be 2
        } finally { Pop-Location }
    }

    It 'reports numeric SMB errors without including the raw exception message' {
        Mock New-PSDrive -ModuleName SmbDoctor {
            throw [IO.IOException]::new('fixture-private-message', [ComponentModel.Win32Exception]::new(1219))
        }
        $result = Invoke-SmbDoctor -NasHost 'nas.example.test' -Share transfers -Redact -OutputDirectory $TestDrive
        $smb = $result.checks[2]
        $smb.status | Should -Be 'Inconclusive'
        $smb.code | Should -Be 'CredentialConflict'
        $smb.error.nativeErrorCode | Should -Be 1219
        $smb.error.hresult | Should -Match '^0x[0-9A-F]{8}$'
        $html = Get-Content (Join-Path $TestDrive "smb-doctor-$($result.runId).html") -Raw
        $json = Get-Content (Join-Path $TestDrive "smb-doctor-$($result.runId).json") -Raw
        $html | Should -Match 'Win32 1219'
        ($json | ConvertFrom-Json).checks[2].error.nativeErrorCode | Should -Be 1219
        ($html + $json) | Should -Not -Match 'fixture-private-message'
    }
}
