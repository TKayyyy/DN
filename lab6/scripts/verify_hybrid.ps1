param(
  [string]$HybridFile = "artifacts\certs\hybrid_migration_demo.json"
)

$ErrorActionPreference = "Stop"

Write-Host "~~ Lab 6 Hybrid Verify ~~"

$lab6Root = (Resolve-Path ".").Path
$hybridPath = (Resolve-Path $HybridFile).Path
$hybrid = Get-Content $hybridPath -Raw | ConvertFrom-Json

function Resolve-FromLab6 {
  param([string]$PathText)
  if ([System.IO.Path]::IsPathRooted($PathText)) {
    return $PathText
  }
  return [System.IO.Path]::GetFullPath((Join-Path $lab6Root $PathText))
}

function Require-File {
  param(
    [string]$Label,
    [string]$PathText
  )
  if (-not (Test-Path $PathText)) {
    throw "$Label not found: $PathText"
  }
  Write-Host "[OK] $Label`: $PathText"
}

function First-Existing {
  param([string[]]$Candidates)
  foreach ($candidate in $Candidates) {
    $full = Resolve-FromLab6 $candidate
    if (Test-Path $full) {
      return $full
    }
  }
  throw "Cannot find executable. Tried: $($Candidates -join ', ')"
}

$ecdsaPub = Resolve-FromLab6 $hybrid.lab5_ecdsa_public_key
$ecdsaSig = Resolve-FromLab6 $hybrid.lab5_ecdsa_signature
$ecdsaMsg = Resolve-FromLab6 $(if ($hybrid.lab5_ecdsa_message) { $hybrid.lab5_ecdsa_message } else { "..\lab5\artifacts\messages\msg.txt" })
$pqcCert = Resolve-FromLab6 $hybrid.lab6_pqc_certificate
$caPub = Resolve-FromLab6 $hybrid.lab6_ca_public_key

Require-File "ECDSA public key" $ecdsaPub
Require-File "ECDSA signature" $ecdsaSig
Require-File "ECDSA message" $ecdsaMsg
Require-File "ML-DSA certificate" $pqcCert
Require-File "ML-DSA CA public key" $caPub

$sigtool = First-Existing @("..\lab5\build\sigtool.exe", "..\lab5\build\Release\sigtool.exe")
$pqtool = First-Existing @(".\build\Release\pqtool.exe", ".\build\pqtool.exe")

Write-Host ""
Write-Host "~~ Verify classical branch: ECDSA-P256 ~~"
& $sigtool verify --algo ecdsa-p256 --pub $ecdsaPub --in $ecdsaMsg --sig $ecdsaSig --hash sha256 --encode der
if ($LASTEXITCODE -ne 0) {
  throw "ECDSA branch failed"
}

Write-Host ""
Write-Host "~~ Verify post-quantum branch: ML-DSA-44 certificate ~~"
& $pqtool cert-verify --algo mldsa-44 --cert $pqcCert --ca-pub $caPub
if ($LASTEXITCODE -ne 0) {
  throw "ML-DSA certificate branch failed"
}

Write-Host ""
Write-Host "HYBRID VALID"
