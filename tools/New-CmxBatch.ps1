#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$')][string]$Domain,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]*-$')][string]$Prefix,
    [switch]$DesktopCsv,
    [ValidateRange(1,30)][int]$CopyPassword
)
$ErrorActionPreference='Stop'
if (!$IsWindows) {throw 'Run under your normal Windows user on the approved PC.'}
$Domain=$Domain.ToLowerInvariant()
$Prefix=$Prefix.ToLowerInvariant()
$folder=Join-Path $env:LOCALAPPDATA "CMX\$Domain"
$admin="admin@$Domain"
$site="https://amails.$Domain/api"
$names=@(1..30 | ForEach-Object { '{0}{1:00}@{2}' -f $Prefix,$_,$Domain })
if ($CopyPassword) {
    $addr=$names[$CopyPassword-1]
    $cred=Import-Clixml -LiteralPath "$folder\$addr.xml"
    if ($cred.UserName -ne $addr) { throw 'Credential mismatch' }
    Set-Clipboard -Value $cred.GetNetworkCredential().Password
    Write-Host "Password for $addr copied. Paste into a password manager and clear your clipboard."
    return
}

function Invoke-CmxRequest($Path,$Body=$null,$Method='GET') {
    $params=@{Uri="$site/$Path";Certificate=$cert;Headers=$session;MaximumRedirection=0;TimeoutSec=35}
    if ($null -ne $Body) {
        $Method='POST'
        $params.Body=ConvertTo-Json $Body -Compress
        $params.ContentType='application/json'
    }
    $r=Invoke-RestMethod @params -Method $Method
    if ($r.code -ne 200) {throw "CMX refused $Path (code $($r.code)). Check login, mailbox conflicts and permissions."}
    return $r.data
}
function Invoke-CmxRouting($Suffix,$Body=$null) {
    $params=@{Uri="$rulesUrl$Suffix";Authentication='Bearer';Token=$token;MaximumRedirection=0;TimeoutSec=35;Method='GET'}
    if ($null -ne $Body) {
        $params.Method='POST'
        $params.ContentType='application/json'
        $params.Body=ConvertTo-Json $Body -Depth 6 -Compress
    }
    $r=Invoke-RestMethod @params
    if ($r.success -ne $true) {throw 'Routing request failed. Check the zone and Email Routing Rules permission.'}
    return $r
}
function Get-CmxRoutes {
    $catch=(Invoke-CmxRouting '/catch_all').result
    if (!$catch -or ($catch.enabled -and $catch.actions[0].type -ne 'drop')) {throw 'Check catch-all. Must be off or Drop.'}
    $seen=@{}
    for ($page=1;$page -le 20;$page++) {
        $r=Invoke-CmxRouting "?page=$page&per_page=50"
        foreach ($rule in $r.result) {
            foreach ($m in $rule.matchers) {
                if ($m.type -ne 'literal' -or $m.field -ne 'to') {continue}
                $addr=$m.value
                if ($addr -ne $admin -and $addr -notin $names) {continue}
                if ($seen.ContainsKey($addr) -or !$rule.enabled -or $rule.actions.Count -ne 1 -or
                    $rule.actions[0].type -ne 'worker' -or $rule.actions[0].value[0] -cne 'cmx') {
                    $seen[$addr]=$false
                    Write-Warning "Skipped $addr (existing or duplicate rule, enabled=$($rule.enabled), action=$($rule.actions[0].type))."
                    continue
                }
                $seen[$addr]=$true
            }
        }
        if ($r.result_info.total_pages -and $page -ge $r.result_info.total_pages) {break}
        if (!$r.result_info.total_pages -and $r.result.Count -lt 50) {break}
        if ($page -eq 20) {throw 'Too many rule pages'}
    }
    if (!$seen[$admin]) {throw 'Cannot verify the existing admin route to cmx. Check Zone ID.'}
    return $seen
}
function Get-CmxUsers {
    $data=Invoke-CmxRequest "user/list?email=$Prefix&size=50&num=1"
    if ($null -eq $data.total -or $data.total -gt 50) {throw 'Cannot verify user list'}
    $seen=@{}
    foreach ($u in $data.list) {
        if ($u.email -in $names) {
            if ($u.isDel -ne 0 -or $u.status -ne 0 -or $u.accountCount -lt 1 -or $u.type -ne $role.roleId) {
                $seen[$u.email]=$false
                Write-Warning "Skipping existing user requiring review: $($u.email)"
                continue
            }
            $seen[$u.email]=$true
        }
    }
    return $seen
}
function Get-CmxLocalCredential($addr) {
    $path="$folder\$addr.xml"
    if (!(Test-Path -LiteralPath $path)) {
        $random=[Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(15))
        $secret=ConvertTo-SecureString $random -AsPlainText -Force
        [pscredential]::new($addr,$secret) | Export-Clixml -LiteralPath $path -NoClobber
    }
    $record=Import-Clixml -LiteralPath $path
    if ($record.UserName -ne $addr) {throw 'Unexpected credential file'}
    return $record
}
function Start-CmxProvision {
    $routes=Get-CmxRoutes
    $defaults=@(Invoke-CmxRequest 'role/list' | Where-Object { $_.isDefault -eq 1 })
    if ($defaults.Count -ne 1) {throw "Expected one default mailbox role, found $($defaults.Count). Check CMX role settings."}
    $role=$defaults[0]
    $perms=@(Invoke-CmxRequest 'role/tree' | ForEach-Object { $_.children } | Where-Object { $_.permId -in $role.permIds })
    $allowed=@('account:query','account:add','account:delete','email:delete','my:delete','folder:add')
    if ($role.roleId -lt 1 -or $role.key -match 'admin' -or $role.name -match 'admin|管理员' -or !$perms.Count -or
        $perms.Count -ne $role.permIds.Count -or
        ($perms | Where-Object { $_.permKey -notin $allowed }) -or
        ($role.availDomain.Count -and $Domain -notin $role.availDomain) -or '*' -in $role.banEmail) {
        throw 'Review the default role. Use a regular mailbox role without admin access.'
    }
    $users=Get-CmxUsers
    $null=New-Item -ItemType Directory -Path $folder -Force
    $eligible=@()
    foreach ($addr in $names) {
        if (($routes.ContainsKey($addr) -and !$routes[$addr]) -or
            ($users.ContainsKey($addr) -and !$users[$addr])) {continue}
        if ($users[$addr] -and !$routes[$addr] -and !(Test-Path -LiteralPath "$folder\$addr.created")) {
            Write-Warning "Existing user without a confirmed batch record. Skipping $addr"
            continue
        }
        if (!$users[$addr] -and $routes[$addr]) {
            Write-Warning "Existing CMX route without a user. Skipping $addr"
            continue
        }
        if (!$users[$addr]) {
            $record=Get-CmxLocalCredential $addr
            $null=Invoke-CmxRequest 'user/add' @{email=$addr;password=$record.GetNetworkCredential().Password;type=$role.roleId}
            Set-Content -LiteralPath "$folder\$addr.created" -Value 'created'
            Write-Host "Created $addr"
        }
        $eligible+=$addr
    }
    $users=Get-CmxUsers
    foreach ($addr in $eligible) {
        if (!$users[$addr]) { throw "Could not verify user $addr. Rerun after checking CMX." }
        if (!$routes[$addr]) {
            $null=Invoke-CmxRouting '' @{enabled=$true;matchers=@(@{type='literal';field='to';value=$addr});actions=@(@{type='worker';value=@('cmx')})}
            Write-Host "Routed $addr"
        }
    }
    $routes=Get-CmxRoutes
    $verified=@($eligible | Where-Object { $routes[$_] -and $users[$_] })
    Write-Host "Verified $($verified.Count) of 30 accounts and routes. No password resets."
    if ($DesktopCsv) {
        $rows=@(foreach ($addr in $verified) {
            $path="$folder\$addr.xml"
            if (!(Test-Path -LiteralPath $path) -or !(Test-Path -LiteralPath "$folder\$addr.created")) {
                Write-Warning "Password not available locally for $addr"
                continue
            }
            $saved=Import-Clixml -LiteralPath $path
            if ($saved.UserName -ne $addr) {throw 'Credential mismatch'}
            $value=$saved.GetNetworkCredential().Password
            if ($value -cnotmatch '^[A-F0-9]{30}$') {throw 'Unexpected saved password format'}
            [pscustomobject]@{Username=$addr;Password=$value}
        })
        if (!$rows.Count) {Write-Warning 'No confirmed local passwords to export.'; return}
        $desktop=[Environment]::GetFolderPath('DesktopDirectory')
        if (!$desktop) {throw 'Desktop unavailable'}
        $csv=Join-Path $desktop "CMX-Passwords-$(Get-Date -Format yyyyMMdd-HHmmss-fff).csv"
        # Restrict local read access before writing any passwords.
        $null=New-Item -ItemType File -Path $csv -ErrorAction Stop
        $acl=Get-Acl -LiteralPath $csv
        $acl.SetAccessRuleProtection($true,$false)
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
        Set-Acl -LiteralPath $csv -AclObject $acl
        $rows | Export-Csv -NoTypeInformation -LiteralPath $csv -Encoding utf8BOM
        Write-Host "Exported $($rows.Count) original passwords to $csv. Plaintext: move to your password manager and delete the CSV."
    }
}
$certs=@(Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.Issuer -like '*Cloudflare*'
})
if (!$certs.Count) {throw 'No active Cloudflare client certificate found in Current User / Personal.'}
$cert=$certs[0]
if ($certs.Count -gt 1) {
    $fp=(Read-Host 'Enter your approved SHA256 fingerprint').Replace(':','').Trim()
    $cert=$certs | Where-Object { $_.GetCertHashString('SHA256') -eq $fp } | Select-Object -First 1
    if (!$cert) {throw 'Certificate not found'}
}
$zone=(Read-Host "Cloudflare Zone ID for $Domain").Trim()
if ($zone -notmatch '^[a-f0-9]{32}$') {throw 'Expected a 32-character Zone ID'}
$rulesUrl="https://api.cloudflare.com/client/v4/zones/$zone/email/routing/rules"
$token=Read-Host 'Temporary Cloudflare Email Routing Rules Edit token' -AsSecureString
$session=@{}
try {
    $pw=Read-Host "CMX password for $admin" -AsSecureString
    $login=Invoke-CmxRequest 'login' @{email=$admin;password=[pscredential]::new($admin,$pw).GetNetworkCredential().Password}
    if (!$login.token) {throw 'Login failed'}
    $session.Authorization=$login.token
    Start-Sleep -Seconds 2
    Start-CmxProvision
} finally {
    if ($session.Authorization) {
        try { $null=Invoke-CmxRequest 'logout' $null 'DELETE' } catch { Write-Warning 'CMX session logout failed.' }
    }
    $session.Clear()
    $token.Dispose()
    if ($pw) {$pw.Dispose()}
}
