$ErrorActionPreference='Stop'
$env:LOCALAPPDATA=Join-Path $env:RUNNER_TEMP 'cmx-test'
$fakeUsers=@{}
$fakeRoutes=@{'admin@example.org'=$true}
$passSet=@{}
$mode='normal'
function Get-ChildItem { [pscustomobject]@{HasPrivateKey=$true;NotAfter=(Get-Date).AddDays(1);Issuer='Cloudflare'} }
function Read-Host {
    param($Prompt,[switch]$AsSecureString)
    if ($AsSecureString) { return (ConvertTo-SecureString 'fake' -AsPlainText -Force) }
    '0'*32
}
function Invoke-RestMethod {
    param($Uri,$Method,$Headers,$Body,$Certificate,$Authentication,$Token,$TimeoutSec,$MaximumRedirection,$ContentType)
    $p=if($Body){ConvertFrom-Json $Body}
    if ($Uri -like 'https://api.cloudflare.com/*') {
        if ($Certificate -or $Headers -or !$Token) {throw 'Mixed credentials'}
        if ($Uri.EndsWith('/catch_all')) {return @{success=$true;result=@{enabled=($mode -eq 'catch');actions=@(@{type='worker'})}}}
        if ($Method -eq 'POST') {
            $email=$p.matchers[0].value
            if ($fakeRoutes[$email] -or !$fakeUsers[$email] -or $p.matchers[0].type -ne 'literal' -or $p.actions[0].value[0] -ne 'cmx') { throw 'Wrong route' }
            $fakeRoutes[$email]=$true
            return @{success=$true}
        }
        $all=@(foreach($k in $fakeRoutes.Keys){@{enabled=$true;matchers=@(@{field='to';type='literal';value=$k});actions=@(@{type='worker';value=@('cmx')})}})
        if ($mode -eq 'conflict') {
            $all+=@{enabled=$true;matchers=@(@{field='to';type='literal';value='test-04@example.org'});actions=@(@{type='forward';value=@('elsewhere@example.org')})}
        }
        return @{success=$true;result=$all}
    }
    if (!$Certificate -or $Token -or $Uri -notlike 'https://amails.example.org/api/*'){throw 'Incorrect CMX request'}
    switch -Wildcard ($Uri) {
        '*/login' {return @{code=200;data=@{token='test'}}}
        '*/logout' {return @{code=200}}
        '*/role/list' {return @{code=200;data=@(@{roleId=2;name='user';permIds=@(10);isDefault=1},@{roleId=3;name='admin';permIds=@(11);isDefault=0})}}
        '*/role/tree' {return @{code=200;data=@(@{children=@(@{permId=10;permKey=$(if ($mode -eq 'unsafe') {'user:add'} else {'account:query'})})})}}
        '*/user/list*' {return @{code=200;data=@{list=@($fakeUsers.Values);total=$fakeUsers.Count}}}
        '*/user/add' {
            if ($p.type -ne 2 -or $fakeUsers[$p.email] -or $passSet[$p.password] -or $p.password.Length -ne 30){throw 'Invalid creation'}
            $passSet[$p.password]=$true
            $fakeUsers[$p.email]=@{email=$p.email;type=2;isDel=0;status=0;accountCount=1}
            return @{code=200}
        }
        default {throw 'Unexpected endpoint'}
    }
}
function Test-RunBatch { & "$PSScriptRoot/New-CmxBatch.ps1" -Domain example.org -Prefix 'test-' -DesktopCsv }
$mode='catch'
try { Test-RunBatch; throw 'Allowed catch-all' } catch { if ($_.Exception.Message -notlike 'Check catch-all*'){throw} }
$mode='unsafe'
try { Test-RunBatch; throw 'Allowed privileged role' } catch { if ($_.Exception.Message -notlike 'Review the default role*'){throw} }
if ($fakeUsers.Count -or $fakeRoutes.Count -ne 1) {throw 'Unexpected writes'}
$mode='conflict'
$desktop=[Environment]::GetFolderPath('DesktopDirectory','Create')
function Test-Export($expected) {
    $file=[IO.Directory]::GetFiles($desktop,'CMX-Passwords-*.csv') | Sort-Object | Select-Object -Last 1
    $rows=@(Import-Csv -LiteralPath $file)
    if ($rows.Count -ne $expected) {throw 'Wrong export count'}
    foreach ($row in $rows) {
        if (!$fakeUsers[$row.Username] -or !$passSet[$row.Password]) {throw 'Bad credential export'}
    }
    Remove-Item -LiteralPath $file
}
Test-RunBatch
if ($fakeUsers.Count -ne 29 -or $fakeUsers['test-04@example.org'] -or $fakeRoutes['test-04@example.org']) {throw 'Conflict was not preserved'}
Test-Export 29
$mode='normal'
Test-RunBatch
Test-Export 30
Test-RunBatch
Test-Export 30
if ($fakeUsers.Count -ne 30 -or $fakeRoutes.Count -ne 31 -or $passSet.Count -ne 30) {throw 'Incorrect totals'}
foreach($k in $fakeUsers.Keys){
    $cred=Import-Clixml "$env:LOCALAPPDATA\CMX\example.org\$k.xml"
    if (!$passSet[$cred.GetNetworkCredential().Password]) {throw 'Credential round trip'}
}
Write-Host 'Passed Windows simulation'
