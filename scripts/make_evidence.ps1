# 重新生成 evidence/ 下的全部日志（在仓库根目录执行）。
# 用法：pwsh -File scripts/make_evidence.ps1 -Repo . -Terraform <terraform.exe> -PluginCache <provider 缓存目录>
param(
  [string]$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
  [string]$Terraform = 'terraform',
  [string]$PluginCache = ''
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PYTHONIOENCODING = 'utf-8'
if ($PluginCache -ne '') { $env:TF_PLUGIN_CACHE_DIR = $PluginCache }
$ev = Join-Path $Repo 'evidence'
$modDir = Join-Path $Repo 'modules\kms'
$devDir = Join-Path $Repo 'envs\dev'
New-Item -ItemType Directory -Force -Path $ev | Out-Null
function Save([string]$p, [string]$t) { [IO.File]::WriteAllText($p, $t, (New-Object System.Text.UTF8Encoding($false))) }
function Now() { (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK') }
$NL = [char]10
$ver = (& $Terraform version 2>&1 | Out-String).Trim()
'terraform=' + $Terraform + ' repo=' + $Repo

$out = (& $Terraform fmt -check -recursive $Repo 2>&1 | Out-String); $code = $LASTEXITCODE
Save (Join-Path $ev '01-fmt-check.log') ("# command: terraform fmt -check -recursive <repo>" + $NL + "# generated: " + (Now) + $NL + "# " + ($ver -replace $NL, ' | ') + $NL + $out + "FMT_EXIT=" + $code + $NL)
'01 fmt exit=' + $code

$env:TF_DATA_DIR = Join-Path $env:TEMP 'tf-kms-module-data'
$init = (& $Terraform ('-chdir=' + $modDir) init -backend=false -input=false -no-color 2>&1 | Out-String)
$val = (& $Terraform ('-chdir=' + $modDir) validate -no-color 2>&1 | Out-String); $code = $LASTEXITCODE
Save (Join-Path $ev '02-validate-module.log') ("# command: terraform -chdir=modules/kms init -backend=false; terraform -chdir=modules/kms validate" + $NL + "# generated: " + (Now) + $NL + "# INIT" + $NL + $init + "# VALIDATE" + $NL + $val + "VALIDATE_EXIT=" + $code + $NL)
'02 module validate exit=' + $code

$env:TF_DATA_DIR = Join-Path $env:TEMP 'tf-kms-dev-data'
$init = (& $Terraform ('-chdir=' + $devDir) init -backend=false -input=false -no-color 2>&1 | Out-String)
$val = (& $Terraform ('-chdir=' + $devDir) validate -no-color 2>&1 | Out-String); $code = $LASTEXITCODE
Save (Join-Path $ev '03-validate-dev.log') ("# command: terraform -chdir=envs/dev init -backend=false; terraform -chdir=envs/dev validate" + $NL + "# generated: " + (Now) + $NL + "# INIT" + $NL + $init + "# VALIDATE" + $NL + $val + "VALIDATE_EXIT=" + $code + $NL)
'03 dev validate exit=' + $code

# 离线 plan：合成凭据 + -refresh=false + 空 state，只做 diff，不调用任何创建接口。
$env:ALICLOUD_ACCESS_KEY = 'offline-plan-synthetic'; $env:ALICLOUD_SECRET_KEY = 'offline-plan-synthetic'; $env:ALICLOUD_REGION = 'cn-hangzhou'
$out = (& $Terraform ('-chdir=' + $devDir) plan -input=false -no-color -refresh=false 2>&1 | Out-String); $code = $LASTEXITCODE
Save (Join-Path $ev '04-plan-offline.log') ("# command: terraform -chdir=envs/dev plan -input=false -no-color -refresh=false" + $NL + "# env: ALICLOUD_ACCESS_KEY=offline-plan-synthetic ALICLOUD_SECRET_KEY=offline-plan-synthetic ALICLOUD_REGION=cn-hangzhou" + $NL + "# note: 合成凭据（非任何真实账号），-refresh=false 且 state 为空，资源全部是 create-only，plan 阶段不发起创建调用，不 apply" + $NL + "# generated: " + (Now) + $NL + $out + "PLAN_EXIT=" + $code + $NL)
'04 plan exit=' + $code
Remove-Item Env:ALICLOUD_ACCESS_KEY, Env:ALICLOUD_SECRET_KEY -ErrorAction SilentlyContinue

$steps = @(
  @('05-plan-semantics.log', 'plan_semantics_check.py'),
  @('06-ram-boundary.log', 'ram_boundary_check.py'),
  @('08-render-policies.log', 'render_policies.py')
)
foreach ($step in $steps) {
  $script = Join-Path $Repo ('scripts\' + $step[1])
  $out = (& python $script --root $Repo 2>&1 | Out-String); $code = $LASTEXITCODE
  Save (Join-Path $ev $step[0]) ("# command: python scripts/" + $step[1] + $NL + "# generated: " + (Now) + $NL + $out + "CHECK_EXIT=" + $code + $NL)
  ('    ' + $step[1] + ' exit=' + $code)
}

# AC2 / AC3 请求级调用取证（本地协议网关），以及真实端点探测与反向对照。
$out = (& python (Join-Path $Repo 'scripts\ac_cloud_call.py') --root $Repo --mode stub 2>&1 | Out-String); $code = $LASTEXITCODE
'10/11 ac stub exit=' + $code
$out = (& python (Join-Path $Repo 'scripts\ac_cloud_call.py') --root $Repo --probe 2>&1 | Out-String); $code = $LASTEXITCODE
'12 cloud probe exit=' + $code
$out = (& python (Join-Path $Repo 'scripts\ac_cloud_call.py') --root $Repo --negative-control 2>&1 | Out-String); $code = $LASTEXITCODE
'13 negative control exit=' + $code

$out = (& python (Join-Path $Repo 'scripts\write_manifest.py') --root $Repo 2>&1 | Out-String); $code = $LASTEXITCODE
'manifest exit=' + $code

Push-Location $Repo
$out = (& python -m unittest discover -s tests -v 2>&1 | Out-String); $code = $LASTEXITCODE
Pop-Location
Save (Join-Path $ev '07-unittest.log') ("# command: python -m unittest discover -s tests -v" + $NL + "# generated: " + (Now) + $NL + $out + "UNITTEST_EXIT=" + $code + $NL)
'07 unittest exit=' + $code

$out = (& python (Join-Path $Repo 'scripts\write_evidence_manifest.py') --root $Repo 2>&1 | Out-String); $code = $LASTEXITCODE
'evidence manifest exit=' + $code
Get-ChildItem $ev -File | ForEach-Object { $_.Name + ' ' + $_.Length }
