[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '../dist'))

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '../src/SmbDoctor'
$manifest = Test-ModuleManifest (Join-Path $source 'SmbDoctor.psd1')
$destination = [IO.Directory]::CreateDirectory($OutputDirectory)
$archive = Join-Path $destination.FullName ('SmbDoctor-{0}.zip' -f $manifest.Version)
Compress-Archive -LiteralPath $source -DestinationPath $archive -Force
Get-Item -LiteralPath $archive
