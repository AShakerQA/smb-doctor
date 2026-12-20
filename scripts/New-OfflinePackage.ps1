[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '../dist'))

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '../src/SmbDoctor'
$manifest = Test-ModuleManifest (Join-Path $source 'SmbDoctor.psd1')
$provider = $null
$drive = $null
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $OutputDirectory, [ref]$provider, [ref]$drive)
if ($provider.Name -ne 'FileSystem') { throw 'OutputDirectory must be a filesystem path.' }
$destination = [IO.Directory]::CreateDirectory($path)
$archive = Join-Path $destination.FullName ('SmbDoctor-{0}.zip' -f $manifest.Version)
Compress-Archive -LiteralPath $source -DestinationPath $archive -Force
Get-Item -LiteralPath $archive
