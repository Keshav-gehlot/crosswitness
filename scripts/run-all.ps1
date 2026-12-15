# Runs the CROSSWITNESS pipeline end to end on synthetic data and writes every log to ..\logs\<timestamp>\.
# Nothing here creates or changes cloud resources: the collector runs without --execute (dry run), and
# the only cloud call is the read-only "aws sts get-caller-identity".
# Usage (from anywhere):  powershell -ExecutionPolicy Bypass -File <repo>\scripts\run-all.ps1
$ErrorActionPreference = "Continue"
$env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")
$env:PYTHONIOENCODING = "utf-8"
$repo = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format "yyyy-MM-dd_HHmmss"
$logs = Join-Path (Split-Path -Parent $repo) "logs\$stamp"
$run = Join-Path $repo "run\$stamp"
New-Item -ItemType Directory -Force -Path $logs, $run | Out-Null
$py = Join-Path $repo ".venv\Scripts\python.exe"
Set-Location $repo

function Step($name, [scriptblock]$cmd) {
    $file = Join-Path $logs "$name.log"
    $t0 = Get-Date
    "=== $name  started $t0" | Out-File $file -Encoding utf8
    $global:LASTEXITCODE = 0
    & $cmd *>&1 | ForEach-Object { "$_" } | Out-File $file -Append -Encoding utf8
    $code = $global:LASTEXITCODE
    "=== exit $code  took $([math]::Round(((Get-Date) - $t0).TotalSeconds,1)) s" | Out-File $file -Append -Encoding utf8
    "{0,-22} exit {1}" -f $name, $code | Tee-Object -FilePath (Join-Path $logs "SUMMARY.txt") -Append
}

"CROSSWITNESS run $stamp  commit $(git rev-parse --short HEAD)  branch $(git rev-parse --abbrev-ref HEAD)" | Tee-Object -FilePath (Join-Path $logs "SUMMARY.txt")
Step "01-environment"     { & $py --version; & $py -m pip show crosswitness; terraform version; aws --version }
Step "02-tests"           { & $py -m pytest -v --junitxml (Join-Path $logs "tests-junit.xml") }
Step "03-evaluate-synth"  { & $py -m crosswitness.evaluate synth "$run\results" }
Step "04-evaluate-run"    { & $py -m crosswitness.evaluate run "$run\results" "$run\out" }
Step "05-console-build"   { & $py -m crosswitness.console build "$run\results" "$run\console.html" }
Step "06-collect-init"    { & $py -m crosswitness.collect init "$run\S2-A-001.json" }
Step "07-collect-dryrun"  { $plannedT0 = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"); & $py -m crosswitness.collect check "$run\S2-A-001.json"; & $py -m crosswitness.collect markers "$run\S2-A-001.json" --planned-t0 $plannedT0 }
Step "08-campaign-size"   { & $py (Join-Path $repo "scripts\campaign_size.py") }
Step "09-terraform-aws"   { Push-Location "$repo\infra\aws"; terraform fmt -check -recursive; terraform validate -no-color; Pop-Location }
Step "10-terraform-azure" { Push-Location "$repo\infra\azure"; terraform fmt -check -recursive; terraform validate -no-color; Pop-Location }
Step "11-aws-identity"    { aws sts get-caller-identity --profile crosswitness --output json }
Get-ChildItem -Recurse $run | Select-Object FullName, Length | Format-Table -AutoSize | Out-String -Width 300 | Out-File (Join-Path $logs "12-outputs.log") -Encoding utf8
Compress-Archive -Path "$logs\*" -DestinationPath "$logs.zip" -Force
"logs: $logs  (zip: $logs.zip)  outputs: $run"
