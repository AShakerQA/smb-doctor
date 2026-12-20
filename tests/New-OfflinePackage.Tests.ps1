Describe 'New-OfflinePackage' {
    It 'writes the ZIP beneath the current PowerShell directory' {
        Push-Location $TestDrive
        try {
            $zip = & "$PSScriptRoot/../scripts/New-OfflinePackage.ps1" -OutputDirectory './offline'
            $zip.Directory.FullName | Should -Be (Join-Path $TestDrive 'offline')
            $zip.Name | Should -Be 'SmbDoctor-0.1.0.zip'
        } finally { Pop-Location }
    }

    It 'rejects a non-filesystem output provider' {
        { & "$PSScriptRoot/../scripts/New-OfflinePackage.ps1" -OutputDirectory 'Env:smbdoctor' } |
            Should -Throw '*filesystem path*'
    }
}
