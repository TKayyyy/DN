param(
  [string]$Out = "key.bin",
  [int]$Bytes = 32
)

Write-Host "~~ Lab 1 Key Generator Windows ~~"
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$buf = New-Object byte[] $Bytes
$rng.GetBytes($buf)
[System.IO.File]::WriteAllBytes($Out, $buf)
Write-Host "Bytes: $Bytes"
Write-Host "Saved: $Out"
