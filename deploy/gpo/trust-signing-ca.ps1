<#
.SYNOPSIS
  Makes this machine trust code signed by your own signing CA
  (scripts/internal-ca.sh; docs/deploy/internal-signing.md).

.DESCRIPTION
  Imports the root certificate into the machine's Trusted Root Certification
  Authorities and the code-signing certificate into Trusted Publishers, so the
  signed agent and installer show a valid publisher and are accepted by
  Windows and Defender. Run it as administrator on each machine, or as a GPO
  computer startup script or an Intune script. Safe to run again.

  The root is imported only when its SHA-256 fingerprint is the one you pass.
  Nothing is trusted on the strength of a file that merely sits in a share.

  NOT RUN ON A WINDOWS MACHINE. It was written against the documented
  Import-Certificate and certificate-store behaviour; try it on one machine
  first.

.PARAMETER RootCertPath
  root.crt from scripts/internal-ca.sh (the public half).

.PARAMETER SignerCertPath
  signing.crt from scripts/internal-ca.sh (the public half).

.PARAMETER ExpectedRootSha256
  The root's SHA-256 fingerprint, as the script printed it (hex, colons or
  spaces allowed). Required.

.PARAMETER Remove
  Take both certificates out again.

.EXAMPLE
  .\trust-signing-ca.ps1 -RootCertPath \\corp\netlogon\root.crt `
      -SignerCertPath \\corp\netlogon\signing.crt `
      -ExpectedRootSha256 96A0124EE2AFC6A5...
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RootCertPath,
    [Parameter(Mandatory)][string]$SignerCertPath,
    [Parameter(Mandatory)][string]$ExpectedRootSha256,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'

function Get-Sha256([System.Security.Cryptography.X509Certificates.X509Certificate2]$cert) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($cert.RawData) | ForEach-Object { $_.ToString('X2') }) }
    finally { $sha.Dispose() }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this as administrator: it changes the machine certificate stores.'
}

$root = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($RootCertPath)
$signer = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($SignerCertPath)

$want = ($ExpectedRootSha256 -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
$have = Get-Sha256 $root
if ($have -ne $want) {
    throw "The root certificate's SHA-256 is $have, not the $want you expected. Nothing was changed."
}
if ($signer.Issuer -ne $root.Subject) {
    throw "The signing certificate was not issued by this root (issuer '$($signer.Issuer)', root '$($root.Subject)'). Nothing was changed."
}

$rootStore = 'Cert:\LocalMachine\Root'
$publisherStore = 'Cert:\LocalMachine\TrustedPublisher'

if ($Remove) {
    foreach ($pair in @(@($rootStore, $root), @($publisherStore, $signer))) {
        $path = Join-Path $pair[0] $pair[1].Thumbprint
        if (Test-Path $path) { Remove-Item $path; Write-Host "Removed $($pair[1].Subject) from $($pair[0])" }
    }
    return
}

foreach ($pair in @(@($rootStore, $root, $RootCertPath), @($publisherStore, $signer, $SignerCertPath))) {
    if (Test-Path (Join-Path $pair[0] $pair[1].Thumbprint)) {
        Write-Host "Already trusted: $($pair[1].Subject) in $($pair[0])"
    } else {
        Import-Certificate -FilePath $pair[2] -CertStoreLocation $pair[0] | Out-Null
        Write-Host "Trusted: $($pair[1].Subject) in $($pair[0])"
    }
}
