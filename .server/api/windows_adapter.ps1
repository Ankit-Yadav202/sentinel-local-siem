$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$r = [Console]::In.ReadToEnd() | ConvertFrom-Json
# Only this fixed script is executed; alert content is data, never PowerShell code.
function Account-State {
    $u = Get-LocalUser -Name $r.target
    $self = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($u.SID.Value -eq $self -or $u.SID.Value -match '-(500|501|503|504)$') { throw 'Protected current or built-in account' }
    $groups = @(Get-LocalGroup | ForEach-Object {
        $g = $_
        if (@(Get-LocalGroupMember -Group $g -ErrorAction Stop | Where-Object { $_.SID.Value -eq $u.SID.Value }).Count) { $g.Name }
    })
    # Do not disable administrators; configure a dedicated standard test/managed account.
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if ($groups -contains $admins.Name) { throw 'Administrator accounts are protected' }
    @{ sid=$u.SID.Value; enabled=[bool]$u.Enabled; groups=$groups }
}
function Rules {
    @(Get-NetFirewallRule -Name ($script:ruleName + '*') -ErrorAction SilentlyContinue | ForEach-Object {
        $f = $_; $a = $f | Get-NetFirewallAddressFilter; $p = $f | Get-NetFirewallPortFilter
        @{ name=$f.Name; direction=[string]$f.Direction; action=[string]$f.Action; enabled=[string]$f.Enabled; remote=@($a.RemoteAddress); port=@($p.LocalPort); protocol=[string]$p.Protocol }
    })
}
try {
    $code = [string]$r.code; $phase = [string]$r.phase
    if ($code -like 'IAM-*') {
        if ($code -eq 'IAM-03') { throw 'Windows force logout requires the local WTS adapter; this operation is unavailable' }
        $s = Account-State
        if ($phase -eq 'prepare') { $data=$s }
        else {
            if ($s.sid -ne $r.receipt.sid) { throw 'Account SID changed' }
            if ($phase -eq 'apply') {
                if ($s.enabled -ne $r.receipt.enabled) { throw 'Account state changed after preparation' }
                switch ($code) {
                    'IAM-01' { Disable-LocalUser -SID $s.sid }
                    'IAM-02' { Enable-LocalUser -SID $s.sid }
                    'IAM-05' { Disable-LocalUser -SID $s.sid }
                    'IAM-06' { $u=[ADSI]('WinNT://./'+$r.target+',user'); $u.PasswordExpired=1; $u.SetInfo() }
                    'IAM-07' { if ($s.groups -contains $r.parameters.role) { Remove-LocalGroupMember -Group $r.parameters.role -Member $s.sid } }
                    default { throw 'Unsupported account operation' }
                }
                $data=@{ account=$r.target; operation=$code; scope='Local Windows account only; disabling does not terminate existing sessions' }
            } elseif ($phase -eq 'rollback') {
                if ($code -in @('IAM-01','IAM-02','IAM-05')) {
                    $expected = $code -eq 'IAM-02'
                    if ($s.enabled -ne $expected) { throw 'Account no longer matches postcondition' }
                    if ($r.receipt.enabled) { Enable-LocalUser -SID $s.sid } else { Disable-LocalUser -SID $s.sid }
                } elseif ($code -eq 'IAM-07') {
                    if ($r.receipt.groups -contains $r.parameters.role) { Add-LocalGroupMember -Group $r.parameters.role -Member $s.sid }
                } else { throw 'Irreversible action' }
                $data=@{restored=$r.target}
            } else {
                $s=Account-State
                if ($code -eq 'IAM-06') { $u=[ADSI]('WinNT://./'+$r.target+',user'); $ok=[bool]$u.PasswordExpired.Value }
                elseif ($code -eq 'IAM-07') { $expected=($phase -eq 'verify_rollback' -and ($r.receipt.groups -contains $r.parameters.role)); $ok=(($s.groups -contains $r.parameters.role) -eq $expected) }
                else { $expected=if($phase -eq 'verify_rollback'){[bool]$r.receipt.enabled}else{$code -eq 'IAM-02'}; $ok=$s.enabled -eq $expected }
                $data=@{verified=[bool]$ok}
            }
        }
    } elseif ($code -in @('NET-01','NET-02','NET-05')) {
        $sha=[System.Security.Cryptography.SHA256]::Create()
        $key=if($code -eq 'NET-05'){'port:'+ $r.parameters.protocol + ':' + $r.target}else{'ip:'+ $r.target}
        $hex=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($key)))).Replace('-','').Substring(0,24)
        $script:ruleName='SIEM-LOCAL-'+$hex+'-'
        if (@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count) { throw 'All Windows firewall profiles must be enabled' }
        $before=@(Rules)
        if ($phase -eq 'prepare') { $data=@{rules=$before; name=$script:ruleName} }
        elseif ($phase -eq 'apply' -or $phase -eq 'rollback') {
            if ($phase -eq 'apply' -and (ConvertTo-Json @($before) -Depth 8 -Compress) -ne (ConvertTo-Json @($r.receipt.rules) -Depth 8 -Compress)) { throw 'Firewall state changed after preparation' }
            if ($phase -eq 'rollback') {
                # Restore only the dedicated, resource-scoped rules captured in the receipt.
                Get-NetFirewallRule -Name ($script:ruleName+'*') -ErrorAction SilentlyContinue | Remove-NetFirewallRule
                foreach ($f in @($r.receipt.rules)) {
                    New-NetFirewallRule -Name $f.name -DisplayName $f.name -Group 'Local SIEM' -Direction $f.direction -Action $f.action -Enabled $f.enabled -Profile Any -RemoteAddress $f.remote -Protocol $f.protocol -LocalPort $f.port | Out-Null
                }
            } elseif ($code -eq 'NET-02') {
                Get-NetFirewallRule -Name ($script:ruleName+'*') -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            } else {
                foreach ($dir in @('Inbound','Outbound')) {
                    $name=$script:ruleName+$dir
                    if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
                        $args=@{Name=$name;DisplayName=$name;Group='Local SIEM';Direction=$dir;Action='Block';Enabled='True';Profile='Any'}
                        if ($code -eq 'NET-05') { $args.Protocol=$r.parameters.protocol; $args.LocalPort=[int]$r.target } else { $args.RemoteAddress=[string]$r.target }
                        New-NetFirewallRule @args | Out-Null
                    }
                }
            }
            $data=@{rule_prefix=$script:ruleName;scope='Dedicated local firewall rules; other products may also block traffic'}
        } else {
            $actual=@(Rules)
            if($phase -eq 'verify_rollback') { $ok=(ConvertTo-Json @($actual) -Depth 8 -Compress) -eq (ConvertTo-Json @($r.receipt.rules) -Depth 8 -Compress) }
            elseif($code -eq 'NET-02') {$ok=$actual.Count -eq 0}
            else {$ok=$actual.Count -eq 2 -and @($actual|Where-Object {$_.action -ne 'Block' -or $_.enabled -ne 'True'}).Count -eq 0
                foreach($f in $actual) { if($code -eq 'NET-05'){$ok=$ok -and ($f.port -contains [string]$r.target)}else{$ok=$ok -and ($f.remote -contains [string]$r.target)} }
            }
            $data=@{verified=[bool]$ok}
        }
    } elseif ($code -in @('END-04','END-06')) {
        $s=Get-Service -Name $r.target
        if ($s.Name -ne $r.target -or $s.Status -notin @('Running','Stopped')) { throw 'Exact, stable service required' }
        if ($phase -eq 'prepare') {$data=@{before=[string]$s.Status;name=$s.Name}}
        elseif ($phase -eq 'apply') {
            if ([string]$s.Status -ne $r.receipt.before) {throw 'Service state changed'}
            if ($code -eq 'END-04') {Stop-Service -Name $s.Name} else {Restart-Service -Name $s.Name}
            $data=@{service=$s.Name}
        } elseif ($phase -eq 'rollback') {
            if ($code -ne 'END-04') {throw 'Restart is irreversible'}
            if ($s.Status -ne 'Stopped') {throw 'Service postcondition changed'}
            if ($r.receipt.before -eq 'Running') {Start-Service -Name $s.Name}
            $data=@{restored=$s.Name}
        } else {
            $expected=if($phase -eq 'verify_rollback'){$r.receipt.before}elseif($code -eq 'END-04'){'Stopped'}else{'Running'}
            $s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::$expected,[TimeSpan]::FromSeconds(10))
            $data=@{verified=$true}
        }
    } elseif ($code -eq 'END-01') {
        $p=Get-Process -Id ([int]$r.target) -ErrorAction SilentlyContinue
        if ($phase -eq 'verify') { $data=@{verified=(-not $p -or [string]$p.StartTime.ToUniversalTime().Ticks -ne [string]$r.receipt.start)} }
        else {
            if (-not $p -or $p.Id -le 4 -or $p.Id -eq $PID) {throw 'Protected or absent process'}
            $start=[string]$p.StartTime.ToUniversalTime().Ticks
            if ($start -ne [string]$r.parameters.process_start) {throw 'Process start identity does not match evidence'}
            if ($phase -eq 'prepare') {$data=@{start=$start;path=$p.Path}}
            elseif($phase -eq 'apply') {
                if ($p.Path -ne $r.receipt.path) {throw 'Executable changed'}
                # Kill on the inspected Process object, not a second PID lookup.
                $p.Kill();$p.WaitForExit(10000)|Out-Null;$data=@{pid=$r.target}
            } else {throw 'Irreversible process action'}
        }
    } else { throw 'Unsupported local Windows operation' }
    @{ok=$true;data=$data}|ConvertTo-Json -Depth 12 -Compress
} catch {
    # Do not include command stderr or arbitrary secret-bearing script diagnostics.
    @{ok=$false;error='Windows adapter refused or failed the operation; inspect the local OS and permissions'}|ConvertTo-Json -Compress
}
