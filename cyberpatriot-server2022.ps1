#Requires -Version 5.1
param([switch]$AuditOnly)
# Windows Server 2022 helper. Run in elevated 64-bit Windows PowerShell.
# Every session starts in preview. Domain-controller users are audit-only.
$ErrorActionPreference = 'Stop'
$script:Preview = $true
$script:State = ''
$script:IsDC = $false
$script:CurrentSID = ''
$script:RecoverySID = ''
$script:AuthorizedUsers = @()
$script:AuthorizedAdmins = @()
$script:RegistrySaved = @{}

function Say([string]$Text) { Write-Host $Text }
function Warn([string]$Text) { Write-Host "NOTICE: $Text" -ForegroundColor Yellow }
function Read-Key([string]$Prompt) {
    Write-Host $Prompt -NoNewline
    $key = [Console]::ReadKey($true)
    Write-Host ''
    return $key.KeyChar.ToString().ToUpperInvariant()
}
function Confirm([string]$Prompt) { return ((Read-Key "$Prompt [y/N] ") -eq 'Y') }
function Read-Text([string]$Prompt, [string]$Default = '') {
    $text = Read-Host $Prompt
    if ([string]::IsNullOrWhiteSpace($text)) { return $Default }
    return $text.Trim()
}
function Read-Number([string]$Prompt, [int]$Minimum, [int]$Maximum, [int]$Default) {
    $text = Read-Text "$Prompt [$Default]" "$Default"
    $number = 0
    if (-not [int]::TryParse($text, [ref]$number) -or $number -lt $Minimum -or $number -gt $Maximum) {
        throw "Enter a whole number from $Minimum through $Maximum."
    }
    return $number
}
function Write-Log([string]$Text) {
    if (-not $script:State) { throw 'Session log is unavailable.' }
    Add-Content -LiteralPath (Join-Path $script:State 'actions.log') -Value "$(Get-Date -Format o) $Text" -Encoding UTF8
}
function Invoke-Change([string]$Description, [scriptblock]$Action) {
    if ($script:Preview) { Say "PREVIEW: $Description"; return }
    Write-Log "BEGIN $Description"
    try {
        & $Action
        Write-Log "DONE $Description"
    } catch {
        try { Write-Log "ERROR $Description : $($_.Exception.Message)" } catch { }
        Warn 'The action stopped. Any changes already completed were not automatically undone.'
        throw
    }
}
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $application = Get-Command -Name $Exe -CommandType Application -ErrorAction Stop
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = $null
        $output = & $application.Source @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    $output | ForEach-Object { Write-Host "$_" }
    if ($null -eq $code -or $code -ne 0) { throw "$Exe did not complete successfully (exit code: $code)." }
}
function Save-Data([string]$Name, $Object) {
    $safeName = $Name -replace '[^A-Za-z0-9_.-]', '_'
    $path = Join-Path $script:State "$safeName-$([guid]::NewGuid().ToString('N')).xml"
    $Object | Export-Clixml -LiteralPath $path -Depth 6 -Encoding UTF8
    if (-not (Test-Path -LiteralPath $path) -or (Get-Item -LiteralPath $path).Length -eq 0) {
        throw "Could not save $Name."
    }
    Write-Log "SAVED $path"
}
function Save-RegistryValue([string]$Path, [string]$Name) {
    $id = "$Path|$Name"
    if ($script:RegistrySaved.ContainsKey($id)) { return }
    $keyExists = Test-Path -LiteralPath $Path
    $exists = $false; $value = $null; $kind = $null
    if ($keyExists) {
        $key = Get-Item -LiteralPath $Path
        $exists = $key.GetValueNames() -contains $Name
        if ($exists) { $value = $key.GetValue($Name); $kind = $key.GetValueKind($Name).ToString() }
    }
    Save-Data 'registry-before' ([pscustomobject]@{
        Path=$Path; Name=$Name; KeyExisted=$keyExists; ValueExisted=$exists; Value=$value; Kind=$kind
    })
    $script:RegistrySaved[$id] = $true
}
function Set-RegistryDword([string]$Path, [string]$Name, [int]$Value) {
    Save-RegistryValue $Path $Name
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
    if ((Get-ItemPropertyValue -LiteralPath $Path -Name $Name) -ne $Value) {
        throw "Registry verification failed for $Name."
    }
}
function New-PrivateSession {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidText)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $path = Join-Path $env:ProgramData "CyberPatriot-Server2022-$([guid]::NewGuid().ToString('N'))"
    if (Test-Path -LiteralPath $path) { throw 'Session path already exists.' }
    [IO.Directory]::CreateDirectory($path, $acl) | Out-Null
    $script:State = $path
    Write-Log 'Started in PREVIEW mode'
}
function Show-Audit {
    Say '=== Server identity and role ==='
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,ProductType | Format-List | Out-Host
    Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain,DomainRole | Format-List | Out-Host
    Say '=== Installed server roles ==='
    Get-WindowsFeature | Where-Object Installed | Format-Table Name,DisplayName -AutoSize | Out-Host
    if (-not $script:IsDC) {
        Get-LocalUser | Format-Table Name,Enabled,PasswordRequired,PasswordExpires,SID -AutoSize | Out-Host
        Get-LocalGroupMember -SID 'S-1-5-32-544' | Format-Table Name,ObjectClass,SID -AutoSize | Out-Host
    } else { Show-DomainUsers }
    Say '=== Listening TCP ports ==='
    Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Format-Table LocalAddress,LocalPort,OwningProcess -AutoSize | Out-Host
    Say '=== Firewall effective profiles ==='
    Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction -AutoSize | Out-Host
    Say '=== Running services, including service accounts ==='
    Get-CimInstance Win32_Service | Where-Object State -eq 'Running' | Format-Table Name,StartMode,StartName -AutoSize | Out-Host
    Say '=== Scheduled tasks: review unexpected principals/actions ==='
    Get-ScheduledTask | Select-Object TaskPath,TaskName,@{N='RunAs';E={$_.Principal.UserId}} | Format-Table -AutoSize | Out-Host
    Say '=== Installed software (registry inventory) ==='
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object DisplayName | Sort-Object DisplayName | Format-Table DisplayName,DisplayVersion -AutoSize | Out-Host
    Say '=== Local account policy ==='
    if (-not $script:IsDC) { Invoke-Native 'net.exe' @('accounts') }
    Say '=== Applied computer Group Policy ==='
    Invoke-Native 'gpresult.exe' @('/Scope','Computer','/R')
    Say '=== Recent installed hotfixes (not a complete update inventory) ==='
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 12 | Format-Table -AutoSize | Out-Host
    Warn 'Review findings against the README. Reports do not identify every vulnerability or prove a score.'
}
function Export-SecurityPolicy([string]$Path) {
    Invoke-Native 'secedit.exe' @('/export','/cfg',$Path,'/areas','SECURITYPOLICY','/quiet')
    if (-not (Test-Path -LiteralPath $Path) -or (Get-Item -LiteralPath $Path).Length -eq 0) {
        throw 'Security policy export failed.'
    }
}
function Show-PasswordPolicy {
    if ($script:IsDC) { Warn 'Domain password policy is audit-only here; review domain GPO and fine-grained policies.'; Show-DomainUsers; return }
    Invoke-Native 'net.exe' @('accounts')
    Warn 'Local policy affects local accounts. Domain GPO may override it; existing passwords are not strengthened automatically.'
    $choice = Read-Key '[P]assword rules [L]ockout rules [B]ack: '
    $settings = [ordered]@{}
    if ($choice -eq 'P') {
        $settings.MinimumPasswordLength = Read-Number 'Minimum length (1-14)' 1 14 14
        $settings.MinimumPasswordAge = Read-Number 'Minimum age in days' 0 998 1
        $settings.MaximumPasswordAge = Read-Number 'Maximum age in days' 1 999 90
        if ($settings.MinimumPasswordAge -ge $settings.MaximumPasswordAge) {
            throw 'Minimum age must be less than maximum age.'
        }
        $settings.PasswordHistorySize = Read-Number 'Remember previous passwords' 0 24 24
        $settings.PasswordComplexity = 1
        $settings.ClearTextPassword = 0
        Warn 'A shorter maximum age can expire existing passwords. Service credentials and per-user exceptions need review.'
    } elseif ($choice -eq 'L') {
        $settings.LockoutBadCount = Read-Number 'Failed attempts before lockout (0=disabled)' 0 999 10
        if ($settings.LockoutBadCount -gt 0) {
            $settings.LockoutDuration = Read-Number 'Lockout duration, minutes (no indefinite lockout here)' 1 99999 15
            $settings.ResetLockoutCount = Read-Number 'Reset failed-attempt counter after minutes' 1 $settings.LockoutDuration ([Math]::Min(15, $settings.LockoutDuration))
        }
        Warn 'Lockout can interrupt required logins and services. Keep a working console administrator available.'
    } else { return }
    $settings | Format-Table -AutoSize | Out-Host
    if (-not (Confirm 'Apply/preview exactly these local settings?')) { return }
    Invoke-Change 'Apply selected local password/account-lockout policy' {
        $token = [guid]::NewGuid().ToString('N')
        $before = Join-Path $script:State "policy-before-$token.inf"
        Export-SecurityPolicy $before
        $template = Join-Path $script:State "policy-request-$token.inf"
        $lines = @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[System Access]')
        foreach ($entry in $settings.GetEnumerator()) { $lines += "$($entry.Key) = $($entry.Value)" }
        $lines | Set-Content -LiteralPath $template -Encoding Unicode
        Invoke-Native 'secedit.exe' @('/validate',$template)
        Invoke-Native 'secedit.exe' @('/configure','/db',(Join-Path $script:State "policy-$token.sdb"),'/cfg',$template,'/areas','SECURITYPOLICY','/log',(Join-Path $script:State "policy-$token.log"),'/quiet')
        $after = Join-Path $script:State "policy-after-$token.inf"
        Export-SecurityPolicy $after
        $effective = Get-Content -LiteralPath $after
        foreach ($entry in $settings.GetEnumerator()) {
            $pattern = '^\s*' + [regex]::Escape($entry.Key) + '\s*=\s*' + [regex]::Escape("$($entry.Value)") + '\s*$'
            if (-not ($effective -match $pattern)) { Warn "Requested $($entry.Key) was not confirmed; review policy/GPO." }
        }
    }
}
function Show-SecurityOptions {
    Say 'Each option is separate. Some settings need a restart; this script never restarts automatically.'
    if (Confirm 'Enable UAC with administrator consent on the secure desktop?') {
        Invoke-Change 'Enable UAC and secure-desktop consent' {
            $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            foreach ($name in @('EnableLUA','ConsentPromptBehaviorAdmin','PromptOnSecureDesktop')) { Save-RegistryValue $path $name }
            Set-RegistryDword $path 'EnableLUA' 1
            Set-RegistryDword $path 'ConsentPromptBehaviorAdmin' 2
            Set-RegistryDword $path 'PromptOnSecureDesktop' 1
            Warn 'An EnableLUA change requires a restart to take full effect.'
        }
    }
    if (Confirm 'Restrict blank-password local accounts to console logon?') {
        Invoke-Change 'Restrict blank-password network logons' { Set-RegistryDword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LimitBlankPasswordUse' 1 }
    }
    if (Confirm 'Disable WDigest cleartext credential caching for future logons?') {
        Invoke-Change 'Disable WDigest credential caching' { Set-RegistryDword 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 }
    }
    if (Confirm 'Disable AutoRun on all drive types?') {
        Invoke-Change 'Disable AutoRun' { Set-RegistryDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 }
    }
    Warn 'These settings do not repair custom user rights, ACLs, domain policy, or existing sessions.'
}
function Show-AuditPolicy {
    Invoke-Native 'auditpol.exe' @('/get','/category:*')
    Say 'Optional: enable success/failure auditing for Logon, User Account Management and Credential Validation.'
    if (-not (Confirm 'Apply/preview these audit settings?')) { return }
    Invoke-Change 'Enable selected advanced audit subcategories' {
        $backup = Join-Path $script:State "audit-before-$([guid]::NewGuid().ToString('N')).csv"
        Invoke-Native 'auditpol.exe' @('/backup',"/file:$backup")
        if (-not (Test-Path -LiteralPath $backup) -or (Get-Item $backup).Length -eq 0) { throw 'Audit policy backup failed.' }
        Set-RegistryDword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
        foreach ($guid in @('0cce9215-69ae-11d9-bed3-505054503030','0cce9235-69ae-11d9-bed3-505054503030','0cce923f-69ae-11d9-bed3-505054503030')) {
            Invoke-Native 'auditpol.exe' @('/set',"/subcategory:{$guid}",'/success:enable','/failure:enable')
            Invoke-Native 'auditpol.exe' @('/get',"/subcategory:{$guid}")
        }
        Warn 'Domain policy can overwrite local auditing. Review the effective output and GPO.'
    }
}
function Show-Defender {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { Warn 'Defender cmdlets unavailable; review installed antivirus manually.'; return }
    $status = Get-MpComputerStatus
    $status | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,IsTamperProtected | Format-List | Out-Host
    Get-MpPreference | Select-Object DisableRealtimeMonitoring,ExclusionPath,ExclusionProcess,ExclusionExtension | Format-List | Out-Host
    if ($status.AMRunningMode -ne 'Normal') { Warn 'Defender is not in normal active mode. Review third-party antivirus and managed policy before changing it.'; return }
    if (Confirm 'Enable Defender real-time monitoring?') {
        Invoke-Change 'Enable Defender real-time monitoring' {
            Save-Data 'defender-before' (Get-MpPreference)
            Set-MpPreference -DisableRealtimeMonitoring $false
            if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { Warn 'Real-time protection is not confirmed enabled; review policy/tamper protection.' }
        }
    }
    if (Confirm 'Download Defender signature updates?') { Invoke-Change 'Update Defender signatures' { Update-MpSignature } }
    if (Confirm 'Run a quick scan? It may quarantine files; complete forensic questions first.') {
        Invoke-Change 'Start Defender quick scan' { Start-MpScan -ScanType QuickScan }
    }
}
function Show-ServiceMenu {
    Get-Service | Where-Object Status -eq 'Running' | Format-Table Name,DisplayName -AutoSize | Out-Host
    if ($script:IsDC) { Warn 'Service changes are audit-only on domain controllers in this helper.'; return }
    Say 'Optional services: Spooler, RemoteRegistry, SSDPSRV, upnphost, W3SVC, FTPSVC, WinRM.'
    Warn 'Printing, websites, FTP and remote administration can be required. Check the README.'
    $name = Read-Text 'Exact service name (blank cancels)'
    if (-not $name) { return }
    if (@('Spooler','RemoteRegistry','SSDPSRV','upnphost','W3SVC','FTPSVC','WinRM') -notcontains $name) { throw 'Service is outside the optional-service list.' }
    $service = Get-Service -Name $name
    $service | Format-List Name,Status,DependentServices | Out-Host
    if (-not (Confirm "Does the README allow stopping/disabling $name, and are you at the VM console?")) { return }
    Invoke-Change "Stop and disable service $name" {
        Save-Data 'service-before' (Get-CimInstance Win32_Service | Where-Object Name -eq $name)
        Stop-Service -Name $name
        Set-Service -Name $name -StartupType Disabled
        Get-Service -Name $name | Format-Table Name,Status | Out-Host
    }
}
function Show-FileSearch {
    Say 'Report only: search for media and archives. File type alone does not prove prohibited content.'
    $path = Read-Text 'Directory to inspect [C:\Users]' 'C:\Users'
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw 'Directory does not exist.' }
    $extensions = @('.mp3','.mp4','.avi','.mkv','.wav','.flac','.torrent','.zip','.7z')
    $errors = @()
    $files = @(Get-ChildItem -LiteralPath $path -File -Recurse -ErrorAction SilentlyContinue -ErrorVariable +errors |
        Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() } | Select-Object FullName,Length,LastWriteTime)
    $file = Join-Path $script:State "file-report-$([guid]::NewGuid().ToString('N')).csv"
    $files | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8
    $files | Format-Table -AutoSize | Out-Host
    Say "Report: $file | Inaccessible paths/errors: $($errors.Count). No files deleted."
}
function Toggle-Mode {
    if (-not $script:Preview) { $script:Preview = $true; Say 'Preview enabled.'; return }
    Say 'APPLY mode performs selected changes. User E/L/R acts immediately on the displayed account.'
    if (-not (Confirm 'Are you at a working VM console, with the README and forensic questions reviewed?')) { return }
    if (-not $script:IsDC -and -not $script:RecoverySID) {
        $script:RecoverySID = Select-RecoveryAdmin
        if (-not $script:RecoverySID) { return }
    }
    if ((Read-Text 'Type APPLY to enable changes') -ceq 'APPLY') {
        Write-Log 'Enabling APPLY mode'
        $script:Preview = $false
    }
}
function Start-Helper {
    if (-not [Environment]::Is64BitProcess) { throw 'Open 64-bit Windows PowerShell.' }
    if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Right-click Windows PowerShell and choose Run as administrator.' }
    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.BuildNumber -ne '20348' -or [int]$os.ProductType -notin @(2,3)) { throw 'This helper targets Windows Server 2022 (build 20348) only.' }
    $computer = Get-CimInstance Win32_ComputerSystem
    $script:IsDC = [int]$computer.DomainRole -in @(4,5)
    $script:CurrentSID = $identity.User.Value
    if (-not $script:IsDC) { Import-Module Microsoft.PowerShell.LocalAccounts }
    if (-not $AuditOnly -and $Host.Name -ne 'ConsoleHost') { throw 'Use the normal Windows PowerShell console; single-key menus are not supported in ISE.' }
    New-PrivateSession
    Say "Server 2022 helper | Reports and snapshots: $script:State"
    Say "Domain controller: $script:IsDC | Domain joined: $($computer.PartOfDomain)"
    if ($computer.PartOfDomain) { Warn 'Domain Group Policy may override local settings. This helper does not edit domain GPOs.' }
    if ($AuditOnly) { Show-Audit; return }
    while ($true) {
        Say ''
        if ($script:Preview) { Say 'MODE: PREVIEW' } else { Say 'MODE: APPLY' }
        Say '1 Audit  2 README users  3 Users E/L/R  4 Password/lockout policy'
        Say '5 Firewall  6 RDP  7 SMB  8 Security options  9 Audit logging'
        Say 'D Defender  S Services  F File search  U Update guidance'
        Say 'M Preview/apply  B Snapshot information  Q Quit'
        try {
            switch (Read-Key 'Choice: ') {
                '1' { Show-Audit }
                '2' { Set-ReadmeUsers }
                '3' { Show-UsersMenu }
                '4' { Show-PasswordPolicy }
                '5' { Show-FirewallMenu }
                '6' { Show-RdpMenu }
                '7' { Show-SmbMenu }
                '8' { Show-SecurityOptions }
                '9' { Show-AuditPolicy }
                'D' { Show-Defender }
                'S' { Show-ServiceMenu }
                'F' { Show-FileSearch }
                'U' {
                    Say 'Use Settings > Update & Security > Windows Update, or sconfig on Server Core.'
                    Say 'Review WSUS/domain policy and restart requirements. Get-WindowsUpdate is not a built-in cmdlet.'
                    Say 'No updates, third-party modules, or automatic restarts are installed by this helper.'
                }
                'M' { Toggle-Mode }
                'B' {
                    Say "Private files: $script:State"
                    Say 'Registry XML records original types/values; .wfw, .inf, CSV and account metadata cover selected actions.'
                    Warn 'These are not a full-system backup. Account deletion cannot be undone by recreating the name: the SID/password are not restored.'
                    Say 'Profiles are retained. Review snapshots before restoring settings; no global undo is provided.'
                }
                'Q' { Say "Finished. Reports: $script:State"; return }
                default { Say 'Choose a displayed key.' }
            }
        } catch { Warn $_.Exception.Message }
    }
}

function Get-DirectLocalGroups($User) {
    $sid = $User.SID.Value
    foreach ($group in @(Get-LocalGroup -ErrorAction Stop)) {
        $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
        if (@($members | Where-Object { $_.SID.Value -eq $sid }).Count) { $group }
    }
}

function Get-ExactLocalUser([string]$Name) {
    $found = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -eq $Name })
    if ($found.Count -ne 1) { throw 'Enter one exact local username, without a domain prefix.' }
    return $found[0]
}

function Test-ProtectedLocalUser($User) {
    $sid = $User.SID.Value
    $rid = [long]($sid.Split('-')[-1])
    return ($rid -lt 1000 -or $sid -eq $script:CurrentSID -or $sid -eq $script:RecoverySID)
}

function Save-UserMetadata($User) {
    $fresh = Get-LocalUser -SID $User.SID -ErrorAction Stop
    $groups = @(Get-DirectLocalGroups $fresh | Select-Object Name, SID)
    $record = [pscustomobject]@{
        Captured = Get-Date; Computer = $env:COMPUTERNAME
        User = $fresh; DirectGroups = $groups
        Note = 'Metadata only: cannot restore a deleted SID or its password.'
    }
    $path = Join-Path $script:State ('user-' + [guid]::NewGuid().ToString('N') + '.xml')
    $record | Export-Clixml -LiteralPath $path -Depth 5 -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path -ErrorAction Stop).Length -eq 0) {
        throw 'Account metadata export failed or is empty.'
    }
}

function Set-ReadmeUsers {
    if ($script:IsDC) { Warn 'DC account management is read-only in this helper.'; return }
    Say 'Enter usernames separated by commas. Include admins in the full authorized-user list.'
    $all = Read-Text 'All authorized local usernames (blank clears)' ''
    $admins = Read-Text 'Authorized administrators (subset, comma separated)' ''
    $users = @($all.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $adminList = @($admins.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($name in $adminList) {
        if ($name -notin $users) { throw "Administrator '$name' must also be in the authorized-user list." }
    }
    $script:AuthorizedUsers = $users
    $script:AuthorizedAdmins = $adminList
    $existing = @(Get-LocalUser -ErrorAction Stop | Select-Object -ExpandProperty Name)
    foreach ($name in $users) {
        if ($name -notin $existing) { Warn "Expected local user missing: $name. Review and create manually if required." }
    }
    Say 'Lists provide labels and protect authorized users from removal. They do not change accounts.'
}

function Select-RecoveryAdmin {
    if ($script:IsDC) { return '' }
    $local = @(Get-LocalUser -ErrorAction Stop)
    $current = @($local | Where-Object { $_.SID.Value -eq $script:CurrentSID })
    $default = ''
    if ($current.Count -eq 1) { $default = $current[0].Name }
    $name = Read-Text 'Local administrator to protect (verified working login)' $default
    $user = Get-ExactLocalUser $name
    $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
    if (-not $user.Enabled -or -not @($members | Where-Object { $_.SID.Value -eq $user.SID.Value }).Count) {
        throw 'Choose an enabled local user that is a direct member of Administrators.'
    }
    Say ("Protecting {0}\{1}, SID {2}" -f $env:COMPUTERNAME, $user.Name, $user.SID.Value)
    if (-not (Confirm 'Have you tested that account can sign in and open an elevated PowerShell window?')) {
        throw 'Recovery administrator not verified; staying in preview.'
    }
    return $user.SID.Value
}

function Assert-LocalUserUnused($User) {
    $sid = $User.SID.Value
    $qualified = $env:COMPUTERNAME + '\' + $User.Name
    $names = @($qualified, ('.\' + $User.Name), $User.Name, $sid)
    $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { $_.SID -eq $sid -and $_.Loaded })
    if ($profiles.Count) { throw 'The user profile is loaded. Sign out normally and review use before removal.' }
    $account = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND SID='$sid'" -ErrorAction Stop)
    if ($account.Count -ne 1) { throw 'Cannot establish the local account identity; removal blocked.' }
    $sessions = @(Get-CimAssociatedInstance -InputObject $account[0] -Association Win32_LoggedOnUser -ResultClassName Win32_LogonSession -ErrorAction Stop)
    if ($sessions.Count) { throw 'Windows reports logon sessions for this user. Review/sign out before removal.' }
    $services = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartName -in $names })
    if ($services.Count) { throw ('A service uses this account: ' + (($services.Name) -join ', ')) }
    $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.Principal.UserId -in $names })
    if ($tasks.Count) { throw ('A scheduled task uses this account: ' + (($tasks.TaskName) -join ', ')) }
}

function Show-LocalUserDetails($User) {
    $label = 'README list not entered'
    if (@($script:AuthorizedUsers).Count) {
        $label = 'NOT on your entered authorized-user list: review README'
        if ($User.Name -in $script:AuthorizedUsers) { $label = 'Authorized user' }
        if ($User.Name -in $script:AuthorizedAdmins) { $label = 'Authorized administrator' }
    }
    Say ("`n===== {0}\{1} | {2} =====" -f $env:COMPUTERNAME, $User.Name, $label)
    Say ("SID: {0} | Enabled: {1} | Password last set: {2}" -f $User.SID.Value, $User.Enabled, $User.PasswordLastSet)
    Say ('Direct local groups: ' + ((@(Get-DirectLocalGroups $User | Select-Object -ExpandProperty Name)) -join ', '))
    if (Test-ProtectedLocalUser $User) { Say 'PROTECTED: current/recovery or built-in account; change manually if required.' }
}

function Invoke-LocalUserChoice([string]$Choice, $User) {
    if ($script:IsDC) { throw 'Domain controller account management is read-only in this helper.' }
    $user = Get-LocalUser -SID $User.SID -ErrorAction Stop
    if (Test-ProtectedLocalUser $user) { Warn 'Protected account; skipped.'; return }
    switch ($Choice) {
        'E' {
            $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
            $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
            if (@($members | Where-Object { $_.SID.Value -eq $user.SID.Value }).Count) { Say 'Already a direct administrator.'; return }
            Invoke-Change "Add local $($user.Name) to Administrators" {
                Save-UserMetadata $user
                Add-LocalGroupMember -Group $group -Member $user -Confirm:$false -ErrorAction Stop
                $verified = @(Get-LocalGroupMember -Group $group -ErrorAction Stop | Where-Object { $_.SID.Value -eq $user.SID.Value })
                if ($verified.Count -ne 1) { throw 'Administrator membership verification failed; review the account.' }
            }
        }
        'L' {
            $privileged = @('S-1-5-32-544','S-1-5-32-547','S-1-5-32-548','S-1-5-32-549','S-1-5-32-550','S-1-5-32-551')
            $groups = @(Get-DirectLocalGroups $user | Where-Object { $_.SID.Value -in $privileged })
            if (-not $groups.Count) { Say 'No listed privileged direct memberships to remove.'; return }
            Say ('Selected groups: ' + (($groups.Name) -join ', '))
            Invoke-Change "Remove listed privileged direct memberships for $($user.Name)" {
                Save-UserMetadata $user
                foreach ($group in $groups) {
                    Remove-LocalGroupMember -Group $group -Member $user -Confirm:$false -ErrorAction Stop
                }
                $remaining = @(Get-DirectLocalGroups (Get-LocalUser -SID $user.SID -ErrorAction Stop) | Where-Object { $_.SID.Value -in $privileged })
                if ($remaining.Count) { throw ('Privileged memberships remain: ' + (($remaining.Name) -join ', ')) }
            }
            Say 'Lowering affects listed direct memberships only. Nested groups, user rights, ACLs and existing sessions still need review.'
        }
        'R' {
            if ($user.Name -in $script:AuthorizedUsers) { Warn 'User is on your authorized list. Correct the list first if needed.'; return }
            Say 'Removal checks loaded profiles, reported logon sessions, services and scheduled tasks. Review other application dependencies manually.'
            Assert-LocalUserUnused $user
            Invoke-Change "DELETE local account $($user.Name); retain profile files" {
                Assert-LocalUserUnused $user
                Save-UserMetadata $user
                Remove-LocalUser -InputObject $user -Confirm:$false -ErrorAction Stop
                $remaining = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -eq $user.SID.Value })
                if ($remaining.Count) { throw 'Account deletion verification failed; the original SID still exists.' }
            }
            Say 'Profile files are not deleted. A recreated username gets a different SID; exported metadata cannot undo account deletion.'
        }
        'P' {
            Say 'An administrator password RESET can affect encrypted files, saved credentials, services and tasks.'
            if (-not (Confirm 'Have you reviewed those dependencies and want to reset this password?')) { return }
            Invoke-Change "Reset password for local $($user.Name)" {
                Save-UserMetadata $user
                $password = Read-Host 'New unique password (hidden)' -AsSecureString
                try {
                    if ($password.Length -eq 0) { throw 'Blank passwords are refused.' }
                    Set-LocalUser -InputObject $user -Password $password -ErrorAction Stop
                } finally { if ($null -ne $password) { $password.Dispose() } }
            }
        }
    }
    if ($Choice -in @('E','L')) {
        Say 'A new sign-in is needed for group changes. This script does not terminate existing sessions.'
        Show-LocalUserDetails (Get-LocalUser -SID $user.SID -ErrorAction Stop)
    }
}

function Show-DomainUsers {
    Say 'DOMAIN CONTROLLER: user management is READ-ONLY. This helper does not alter Active Directory users, groups or policy.'
    if (-not (Get-Module -ListAvailable ActiveDirectory)) {
        Say 'ActiveDirectory module unavailable. Review users and password policies with the appropriate AD administration tools.'
        return
    }
    Import-Module ActiveDirectory -ErrorAction Stop
    try {
        Get-ADUser -Filter * -Properties Enabled,PasswordLastSet,ServicePrincipalName -ErrorAction Stop |
            Select-Object SamAccountName,Enabled,PasswordLastSet,SID,DistinguishedName |
            Format-Table -AutoSize | Out-Host
    } catch { Warn ('Domain user inventory failed: ' + $_.Exception.Message) }
    try {
        Say 'Default domain password policy:'
        Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop |
            Select-Object MinPasswordLength,ComplexityEnabled,PasswordHistoryCount,MinPasswordAge,MaxPasswordAge,LockoutThreshold,LockoutDuration,LockoutObservationWindow |
            Format-List | Out-Host
    } catch { Warn ('Default domain password policy query failed: ' + $_.Exception.Message) }
    try {
        $policies = @(Get-ADFineGrainedPasswordPolicy -Filter * -Properties AppliesTo -ErrorAction Stop)
        if ($policies.Count) {
            Say 'Fine-grained password policies (may override the domain default for particular users):'
            $policies | Select-Object Name,Precedence,MinPasswordLength,ComplexityEnabled,PasswordHistoryCount,MaxPasswordAge,LockoutThreshold,AppliesTo |
                Format-List | Out-Host
        } else { Say 'No fine-grained password policies were returned.' }
    } catch { Warn ('Fine-grained password policy query failed: ' + $_.Exception.Message) }
    Say 'Use Active Directory administration tools for README-specific changes. Review each account''s effective policy and group privileges before changing it.'
}

function Show-UsersMenu {
    if ($script:IsDC) { Show-DomainUsers; return }
    Say 'E=elevate, L=lower, R=remove account/keep profile, P=password, S=skip, Q=back.'
    Say 'In APPLY mode, E/L/R act on the displayed account immediately, without Enter or another confirmation.'
    Say 'Removal cannot be undone by recreating the username. Account exports are metadata, not complete account backups.'
    $choice = Read-Key '[A]ll local accounts, [O]ne username, [B]ack'
    $users = @()
    if ($choice -eq 'A') { $users = @(Get-LocalUser -ErrorAction Stop | Sort-Object Name) }
    elseif ($choice -eq 'O') { $users = @(Get-ExactLocalUser (Read-Text 'Exact local username' '')) }
    else { return }
    foreach ($user in $users) {
        Show-LocalUserDetails $user
        $action = Read-Key '[E]levate [L]ower [R]emove [P]assword [S]kip [Q]back'
        if ($action -eq 'Q') { return }
        if ($action -in @('E','L','R','P')) {
            try { Invoke-LocalUserChoice $action $user }
            catch { Warn $_.Exception.Message }
        } else { Say 'Skipped.' }
    }
}

function Save-CPFirewallState {
    $file = Join-Path $script:State ('firewall-before-' + [guid]::NewGuid().ToString('N') + '.wfw')
    Invoke-Native "$env:SystemRoot\System32\netsh.exe" @('advfirewall', 'export', $file)
    if (-not (Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file -ErrorAction Stop).Length -eq 0) {
        throw 'Firewall export is missing or empty. No firewall changes will be made.'
    }
    Save-Data 'firewall-effective-before' @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
}

function Get-CPFirewallRules {
    @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)
    @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)
}

function Show-FirewallMenu {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    $profiles | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, AllowLocalFirewallRules | Format-Table -AutoSize | Out-Host
    Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize | Out-Host
    Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize | Out-Host
    Say 'Existing firewall rules remain. Explicit block rules and Group Policy can override local allow rules.'
    if ($script:IsDC) {
        Warn 'Domain controller: this menu is audit-only. AD/DNS/RPC need a role-specific firewall plan.'
        return
    }
    Say 'Enter every required inbound port as number/tcp or number/udp, separated by spaces.'
    Say 'Examples only: 3389/tcp for default RDP, 80/tcp 443/tcp for web, 445/tcp for SMB.'
    Say 'Check actual listeners and the README. Enter none for no new allow rules; blank cancels.'
    $inputText = Read-Text 'Required ports' ''
    if ([string]::IsNullOrWhiteSpace($inputText)) { return }
    $wanted = @()
    if ($inputText.Trim() -ine 'none') {
        foreach ($entry in ($inputText.Trim() -split '[,\s]+')) {
            if ($entry -notmatch '^(?<port>[0-9]{1,5})/(?<protocol>tcp|udp)$') { throw "Invalid port: $entry" }
            $port = [int]$Matches.port
            if ($port -lt 1 -or $port -gt 65535) { throw "Port out of range: $entry" }
            $protocol = $Matches.protocol.ToUpperInvariant()
            $name = 'CPHelper-Allow-{0}-{1}' -f $protocol, $port
            if (@($wanted | Where-Object { $_.Name -eq $name }).Count -eq 0) {
                $wanted += [pscustomobject]@{ Name = $name; Protocol = $protocol; Port = $port }
            }
        }
    }
    $existing = @(Get-CPFirewallRules)
    foreach ($rule in $wanted) {
        if (@($existing | Where-Object { $_.Name -eq $rule.Name }).Count) {
            throw "Rule name already exists: $($rule.Name). Inspect it manually; this menu will not overwrite it."
        }
    }
    $wanted | Format-Table Protocol, Port, Name -AutoSize | Out-Host
    Say 'PLAN: add the listed allow rules, then enable Domain/Private/Public firewall profiles with default inbound Block and outbound Allow.'
    if (-not (Confirm 'Are you at a working VM console and have you checked all required services/ports?')) { return }
    Invoke-Change 'Configure the selected inbound firewall rules and profile defaults' {
        Save-CPFirewallState
        $currentRules = @(Get-CPFirewallRules)
        foreach ($rule in $wanted) {
            if (@($currentRules | Where-Object { $_.Name -eq $rule.Name }).Count) { throw "Rule appeared since preview: $($rule.Name). Stopped." }
        }
        foreach ($rule in $wanted) {
            New-NetFirewallRule -Name $rule.Name -DisplayName $rule.Name -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol $rule.Protocol -LocalPort $rule.Port -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
        }
        Set-NetFirewallProfile -Name Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -ErrorAction Stop
        $after = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $after | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize | Out-Host
        if (@($after | Where-Object { [string]$_.Enabled -ne 'True' -or [string]$_.DefaultInboundAction -ne 'Block' -or [string]$_.DefaultOutboundAction -ne 'Allow' }).Count) {
            throw 'Effective firewall profile values differ from the request. Review Group Policy; earlier changes were not undone.'
        }
        Say 'Test every required connection now. The .wfw backup can be imported manually from the VM console if recovery is needed.'
    }
}

function Show-RdpMenu {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tcp = "$base\WinStations\RDP-Tcp"
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $deny = Get-ItemPropertyValue -LiteralPath $base -Name fDenyTSConnections -ErrorAction Stop
    $nla = Get-ItemPropertyValue -LiteralPath $tcp -Name UserAuthentication -ErrorAction Stop
    $port = [int](Get-ItemPropertyValue -LiteralPath $tcp -Name PortNumber -ErrorAction Stop)
    if ($port -lt 1 -or $port -gt 65535) { throw 'Unexpected RDP port. Inspect the configuration manually.' }
    Say "Local RDP settings: deny connections=$deny; require NLA=$nla; TCP port=$port."
    Get-Service -Name TermService -ErrorAction Stop | Format-Table Name, Status, StartType -AutoSize | Out-Host
    $managedDeny = $null; $managedNla = $null
    if (Test-Path -LiteralPath $policy) {
        $key = Get-Item -LiteralPath $policy -ErrorAction Stop
        $managedDeny = $key.GetValue('fDenyTSConnections', $null)
        $managedNla = $key.GetValue('UserAuthentication', $null)
        Say "Configured RDP policy values: deny=$managedDeny; require NLA=$managedNla."
    }
    Say 'Group Policy can override local settings. No service restarts or reboots are performed.'
    $choice = Read-Key '[N] Require NLA  [E] Enable RDP with NLA  [D] Disable RDP  [B] Back'
    if ($choice -notin @('N', 'E', 'D')) { return }
    if (($choice -in @('E','D') -and $null -ne $managedDeny) -or ($choice -in @('N','E') -and $null -ne $managedNla)) {
        Warn 'A Group Policy configures the requested option. Edit the governing policy instead; no local changes made.'
        return
    }
    if (-not (Confirm 'Are you at a working VM console and does this choice match the README?')) { return }
    if ($choice -in @('N','E')) {
        if (-not (Confirm 'Do all required RDP clients support Network Level Authentication?')) { return }
    }
    if ($choice -eq 'E') {
        $ruleName = "CPHelper-RDP-TCP-$port"
        $rules = @(Get-CPFirewallRules)
        if (@($rules | Where-Object { $_.Name -eq $ruleName }).Count) { throw "Rule $ruleName already exists; inspect manually. No existing rule is overwritten." }
        Invoke-Change "Allow TCP $port and enable RDP with NLA" {
            Save-CPFirewallState
            Save-RegistryValue $base 'fDenyTSConnections'
            Save-RegistryValue $tcp 'UserAuthentication'
            $fresh = @(Get-CPFirewallRules)
            if (@($fresh | Where-Object { $_.Name -eq $ruleName }).Count) { throw 'The RDP rule appeared since preview; stopped.' }
            New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP -LocalPort $port -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
            Set-RegistryDword $tcp 'UserAuthentication' 1
            Set-RegistryDword $base 'fDenyTSConnections' 0
            Say 'RDP settings saved. A stopped/disabled TermService, logon rights or firewall policy can still prevent access. Test a new connection.'
        }
    } elseif ($choice -eq 'N') {
        Invoke-Change 'Require Network Level Authentication for RDP' { Set-RegistryDword $tcp 'UserAuthentication' 1 }
    } else {
        Invoke-Change 'Disable new RDP connections in the local configuration' { Set-RegistryDword $base 'fDenyTSConnections' 1 }
    }
}

function Show-SmbMenu {
    if (-not (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue)) { Warn 'SMB server cmdlets are unavailable.'; return }
    $config = Get-SmbServerConfiguration -ErrorAction Stop
    $config | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, EnableSecuritySignature, RequireSecuritySignature, EncryptData | Format-List | Out-Host
    Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description | Format-Table -AutoSize | Out-Host
    Say 'Keep required file shares. Signing and protocol changes can break incompatible clients or interrupt their sessions.'
    $choice = Read-Key '[S] Require SMB server signing  [1] Disable SMB1 server protocol  [B] Back'
    if ($choice -eq 'S') {
        if (-not (Confirm 'Does the README permit requiring SMB signing, and do required clients support it?')) { return }
        Invoke-Change 'Require SMB server signing' {
            Save-Data 'smb-server-before-signing' (Get-SmbServerConfiguration -ErrorAction Stop)
            Set-SmbServerConfiguration -RequireSecuritySignature $true -Confirm:$false -ErrorAction Stop
            if (-not (Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature) { throw 'SMB signing requirement did not verify.' }
            Say 'Signing requirement saved. Test required file-share access with each client.'
        }
    } elseif ($choice -eq '1') {
        if (-not (Confirm 'Have you checked that no required client or application needs SMB1?')) { return }
        Invoke-Change 'Disable the SMB1 server protocol; keep SMB2/3 unchanged' {
            Save-Data 'smb-server-before-smb1' (Get-SmbServerConfiguration -ErrorAction Stop)
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Confirm:$false -ErrorAction Stop
            if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { throw 'Disabling SMB1 did not verify.' }
            Say 'SMB1 server protocol disabled. SMB client features were not uninstalled; test required shares.'
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try { Start-Helper } catch { Warn $_.Exception.Message; exit 1 }
}