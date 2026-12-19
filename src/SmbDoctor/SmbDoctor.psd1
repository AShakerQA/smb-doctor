@{
    RootModule = 'SmbDoctor.psm1'
    ModuleVersion = '0.1.0'
    GUID = '76d1ae52-c984-4082-aa66-d946d2e1d7a3'
    Author = 'AShakerQA'
    Description = 'Read-only NAS and SMB folder diagnostics from Windows integration hosts.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('Invoke-SmbDoctor')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{
        PSData = @{
            Tags = @('SMB', 'NAS', 'Diagnostics', 'Windows', 'ADF')
            ProjectUri = 'https://github.com/AShakerQA/smb-doctor'
        }
    }
}
