# M1 step 0: fetch the EMBER2024 subset FoolProof trains on (precomputed features, no binaries).
#   powershell -ExecutionPolicy Bypass -File scripts\m1_fetch.ps1
# Data goes to $env:FOOLPROOF_DATA (default: ..\ember_data, outside the repo).
# Only the chosen weekly chunks are downloaded (parallel HTTP range requests, ~650 MB).
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$data = if ($env:FOOLPROOF_DATA) { $env:FOOLPROOF_DATA } else { Join-Path (Split-Path -Parent $repo) 'ember_data' }
New-Item -ItemType Directory -Force $data | Out-Null
$py = Join-Path $repo '.venv\Scripts\python.exe'
Push-Location $repo
try {
    $ch = Join-Path $data 'challenge.zip'
    if (-not (Test-Path $ch)) {
        curl.exe -L --retry 5 -C - -o $ch 'https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/challenge.zip'
    }
    # Test: the first 2 of 12 official Win64 test weeks.
    & $py -u -m foolproof.fetch_members --file Win64_test.zip --members 0,1 `
        --out (Join-Path $data 'Win64_test_partial.zip')
    # Train: 7 of 52 Win64 train weeks spread over the year (week 51 = newest = validation).
    & $py -u -m foolproof.fetch_members --file Win64_train.zip --members 0,8,17,26,34,43,51 `
        --out (Join-Path $data 'Win64_train_weeks.zip')
} finally { Pop-Location }
