[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$source = Join-Path $projectRoot 'CypherVault.py'
$launcher = Join-Path $projectRoot 'Windows\cyphervault.cmd'
$readme = Join-Path $projectRoot 'packaging\windows\README.txt'
$payloadDir = Join-Path $projectRoot 'payload'
$payloadSource = Join-Path $payloadDir 'CypherVault.py'
$packagesDir = Join-Path $projectRoot 'packages'

$versionLine = Select-String -LiteralPath $source -Pattern '^VERSION = "([^"]+)"$' | Select-Object -First 1
if (-not $versionLine) { throw 'Could not read VERSION from CypherVault.py.' }
$version = $versionLine.Matches[0].Groups[1].Value
$zipName = "CypherVault-$version-windows.zip"
$zipPath = Join-Path $packagesDir $zipName

New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
Copy-Item -LiteralPath $source -Destination $payloadSource -Force
New-Item -ItemType Directory -Path $packagesDir -Force | Out-Null

$stage = Join-Path $env:TEMP ("cyphervault-win-stage-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    Copy-Item -LiteralPath $source -Destination (Join-Path $stage 'CypherVault.py')
    Copy-Item -LiteralPath $launcher -Destination (Join-Path $stage 'cyphervault.cmd')
    Copy-Item -LiteralPath $readme -Destination (Join-Path $stage 'README.txt')
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash
    [pscustomobject]@{
        Package = $zipPath
        Version = $version
        Bytes = (Get-Item -LiteralPath $zipPath).Length
        SHA256 = $hash
    }
}
finally {
    if (Test-Path -LiteralPath $stage) {
        $resolved = (Resolve-Path -LiteralPath $stage).Path
        $tempRoot = (Resolve-Path -LiteralPath $env:TEMP).Path
        if ($resolved.StartsWith($tempRoot + [IO.Path]::DirectorySeparatorChar) -and (Split-Path -Leaf $resolved).StartsWith('cyphervault-win-stage-')) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
