#Requires -Version 5.1
param()
# Windows Server 2022 helper. Run in elevated 64-bit Windows PowerShell.
# Read the image README and finish forensic questions before making changes.
$ErrorActionPreference = 'Stop'
$script:State = ''
$script:IsDC = $false
$script:CurrentSID = ''
$script:RecoverySID = ''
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
    Write-Log 'Session started'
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
    Say ''
    Say '  P  Password rules                L  Lockout rules'
    Say '  B  Back'
    $choice = Read-Key 'Select: '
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
    if (-not (Confirm 'Apply exactly these local settings?')) { return }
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
    if (-not (Confirm 'Apply these audit settings?')) { return }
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
function Show-IisReview {
    if (-not (Get-Module -ListAvailable WebAdministration)) {
        Warn 'The IIS administration module is unavailable.'
        return
    }
    Import-Module WebAdministration -ErrorAction Stop
    $sites = @(Get-Website | Sort-Object Name)
    if (-not $sites.Count) { Say 'No IIS sites found.'; return }
    for ($i = 0; $i -lt $sites.Count; $i++) {
        Say ('  {0}  {1} [{2}]' -f ($i+1), $sites[$i].Name, $sites[$i].State)
    }
    $number = Read-Text 'Site number (blank goes back)'
    if (-not $number) { return }
    $index = 0
    if (-not [int]::TryParse($number, [ref]$index) -or $index -lt 1 -or $index -gt $sites.Count) { return }
    $site = $sites[$index-1]
    $psPath = 'MACHINE/WEBROOT/APPHOST'
    $filter = 'system.webServer/directoryBrowse'
    $previous = Get-WebConfigurationProperty -PSPath $psPath -Location $site.Name -Filter $filter -Name enabled
    Say ("Directory browsing at the site root: {0}" -f $previous.Value)
    if (-not $previous.Value) { return }
    if (-not (Confirm "Disable directory browsing for IIS site '$($site.Name)'? Check whether any required workflow uses it.")) { return }
    Invoke-Change "Disable IIS directory browsing for $($site.Name)" {
        Save-Data 'iis-directory-browse-before' ([pscustomobject]@{Site=$site.Name; Enabled=$previous.Value})
        $backup = 'CyberPatriot-' + [guid]::NewGuid().ToString('N')
        Invoke-Native "$env:SystemRoot\System32\inetsrv\appcmd.exe" @('add','backup',$backup)
        Write-Log "Created IIS configuration backup $backup"
        Set-WebConfigurationProperty -PSPath $psPath -Location $site.Name -Filter $filter -Name enabled -Value $false
        if ((Get-WebConfigurationProperty -PSPath $psPath -Location $site.Name -Filter $filter -Name enabled).Value -ne $false) {
            throw 'Could not verify directory browsing is disabled.'
        }
        Say 'Site root verified. Check applications and nested paths for their own settings.'
    }
}

function Show-ShareReview {
    $shares = @(Get-SmbShare | Where-Object { -not $_.Special -and $_.Name -notin @('SYSVOL','NETLOGON') } | Sort-Object Name)
    if (-not $shares.Count) { Say 'No custom SMB shares found.'; return }
    $shares | Format-Table Name,ScopeName,Path -AutoSize | Out-Host
    $name = Read-Text 'Exact share name (blank goes back)'
    if (-not $name) { return }
    $selected = @($shares | Where-Object Name -eq $name)
    if ($selected.Count -ne 1) { throw 'Select one unambiguous custom share.' }
    $share = $selected[0]
    if ($share.ScopeName -ne '*' -and $share.ScopeName) { throw 'Review clustered or scoped shares with their management tools.' }
    $acl = @(Get-SmbShareAccess -Name $share.Name)
    $acl | Format-Table AccountName,AccessControlType,AccessRight -AutoSize | Out-Host
    Say 'Share permissions and NTFS folder permissions both control access.'
    if ($script:IsDC) { return }
    Say '  G Grant access     R Revoke an allow entry     D Stop sharing     B Back'
    $choice = Read-Key 'Select: '
    if ($choice -eq 'D') {
        if (-not (Confirm "Stop sharing '$($share.Name)'? This removes network access and keeps the folder.")) { return }
        Invoke-Change "Stop sharing $($share.Name)" {
            $current = Get-SmbShare -Name $share.Name
            if ($current.Path -ne $share.Path -or $current.Special) { throw 'Share changed during review.' }
            $root = $share.Path.TrimEnd('\') + '\'
            if (@(Get-SmbOpenFile | Where-Object {
                $_.Path -eq $share.Path -or ($_.Path -and $_.Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase))
            }).Count) { throw 'Open network files found under this folder. Close them normally and retry.' }
            Save-Data 'share-before' ([pscustomobject]@{Share=$current; Access=@(Get-SmbShareAccess -Name $share.Name)})
            Remove-SmbShare -Name $share.Name -Confirm:$false
            if (@(Get-SmbShare | Where-Object Name -eq $share.Name).Count) { throw 'The share is still present.' }
        }
    } elseif ($choice -in @('G','R')) {
        $trustee = Read-Text 'Exact user or group (blank goes back)'
        if (-not $trustee) { return }
        $identity = New-Object System.Security.Principal.NTAccount($trustee)
        $sid = $identity.Translate([Security.Principal.SecurityIdentifier])
        $trustee = $sid.Translate([Security.Principal.NTAccount]).Value
        $access = 'Read'
        if ($choice -eq 'G') {
            if ($sid.Value -in @('S-1-1-0','S-1-5-7','S-1-5-11','S-1-5-32-546')) { throw 'Choose a specific authorized user or group.' }
            if (@($acl | Where-Object AccountName -eq $trustee).Count) { throw 'An entry already exists for that identity. Review it before replacing it.' }
            $access = Read-Text 'Permission (Read, Change, Full)' 'Read'
            if ($access -notin @('Read','Change','Full')) { throw 'Choose Read, Change, or Full.' }
            $description = "Grant $access share access to $trustee on $($share.Name)"
        } else {
            if (-not @($acl | Where-Object { $_.AccountName -eq $trustee -and $_.AccessControlType -eq 'Allow' }).Count) {
                throw 'No direct share allow entry exists for that identity.'
            }
            $description = "Revoke direct share allow access for $trustee on $($share.Name)"
        }
        if (-not (Confirm "$description? Check the README and required users first.")) { return }
        Invoke-Change $description {
            $current = Get-SmbShare -Name $share.Name
            if ($current.Path -ne $share.Path -or $current.Special) { throw 'Share changed during review.' }
            Save-Data 'share-access-before' @(Get-SmbShareAccess -Name $share.Name)
            if ($choice -eq 'G') {
                Grant-SmbShareAccess -Name $share.Name -AccountName $trustee -AccessRight $access -Confirm:$false | Out-Null
            } else {
                Revoke-SmbShareAccess -Name $share.Name -AccountName $trustee -Confirm:$false | Out-Null
            }
            $after = @(Get-SmbShareAccess -Name $share.Name)
            $after | Format-Table AccountName,AccessControlType,AccessRight -AutoSize | Out-Host
            $entries = @($after | Where-Object { $_.AccountName -eq $trustee -and $_.AccessControlType -eq 'Allow' })
            if (($choice -eq 'R' -and $entries.Count) -or ($choice -eq 'G' -and $access -notin $entries.AccessRight)) {
                throw 'The requested share entry did not verify.'
            }
        }
    }
}

function Get-NetworkLogonAssignments([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'User rights export missing.' }
    $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_ -match '^\s*SeNetworkLogonRight\s*=' })
    if ($lines.Count -ne 1) { throw 'Could not determine the current list of network logon assignments.' }
    $lines[0].Split('=',2)[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }
}

function Show-NetworkLogonReview {
    if ($script:IsDC) { Warn 'Review network logon rights through the domain controller policy.'; return }
    $token = [guid]::NewGuid().ToString('N')
    $before = Join-Path $script:State "network-right-before-$token.inf"
    Invoke-Native 'secedit.exe' @('/export','/cfg',$before,'/areas','USER_RIGHTS','/quiet')
    $previous = @(Get-NetworkLogonAssignments $before)
    Say ('Network logon assignments: ' + ($previous -join ', '))
    $everyone = 'S-1-1-0'
    $names = @($everyone, "*$everyone", ([Security.Principal.SecurityIdentifier]::new($everyone).Translate([Security.Principal.NTAccount]).Value))
    $keep = @($previous | Where-Object { $_ -notin $names })
    if ($keep.Count -eq $previous.Count) { Say 'Everyone has no direct assignment.'; return }
    if (-not $keep.Count) { throw 'No other assignment remains. Set the intended users or groups manually first.' }
    Warn 'Changing this right can block SMB and other remote access. Group Policy may override local settings.'
    if (-not (Confirm 'Remove only Everyone from Access this computer from the network? Verify required users and console access first.')) { return }
    Invoke-Change 'Remove Everyone from the local network logon right' {
        $fresh = Join-Path $script:State "network-right-recheck-$token.inf"
        Invoke-Native 'secedit.exe' @('/export','/cfg',$fresh,'/areas','USER_RIGHTS','/quiet')
        if (($previous -join ',') -ne (@(Get-NetworkLogonAssignments $fresh) -join ',')) { throw 'Network logon assignments changed during review.' }
        $request = Join-Path $script:State "network-right-request-$token.inf"
        @('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[Privilege Rights]',
            ('SeNetworkLogonRight = ' + ($keep -join ','))) | Set-Content -LiteralPath $request -Encoding Unicode
        Invoke-Native 'secedit.exe' @('/validate',$request)
        Invoke-Native 'secedit.exe' @('/configure','/db',(Join-Path $script:State "network-right-$token.sdb"),'/cfg',$request,'/areas','USER_RIGHTS','/quiet')
        $after = Join-Path $script:State "network-right-after-$token.inf"
        Invoke-Native 'secedit.exe' @('/export','/cfg',$after,'/areas','USER_RIGHTS','/quiet')
        $current = @(Get-NetworkLogonAssignments $after)
        if (Compare-Object -ReferenceObject $keep -DifferenceObject $current) { throw 'The expected network logon assignments did not verify.' }
        Say 'Local assignments verified. Test required shares and remote access.'
    }
}

function Show-ApplicationReview {
    Say 'Relevant registered apps. Portable copies may be absent.'
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match 'Notepad\+\+|WinSCP|Hashcat|HTTP File Server|^HFS\b|Space Cadet|TeamViewer' } |
        Format-Table DisplayName,DisplayVersion,Publisher -AutoSize | Out-Host
    Say 'Use Settings > Apps to uninstall a confirmed prohibited app. Review portable files separately.'
    Say 'Use Windows Update or sconfig for OS updates.'
    if (-not (Get-Command winget.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Say 'WinGet is unavailable. Use the approved vendor installer or update method for Notepad++ and WinSCP.'
        return
    }
    Say '  N Update Notepad++    W Update WinSCP    T Uninstall TeamViewer    B Back'
    $choice = Read-Key 'Select: '
    if ($choice -eq 'T') {
        Invoke-Native 'winget.exe' @('list','--id','TeamViewer.TeamViewer','--exact','--source','winget')
        if (Confirm 'Uninstall this exact TeamViewer package only if the README prohibits it?') {
            Invoke-Change 'Uninstall the selected TeamViewer package' {
                Invoke-Native 'winget.exe' @('uninstall','--id','TeamViewer.TeamViewer','--exact','--source','winget','--interactive')
            }
        }
        return
    }
    $id = switch ($choice) { 'N' { 'Notepad++.Notepad++' }; 'W' { 'WinSCP.WinSCP' }; default { return } }
    if (-not $id -or -not (Confirm "Use WinGet to update the installed app $id? Review the source and save open work first.")) { return }
    Invoke-Change "Update $id through WinGet" {
        Invoke-Native 'winget.exe' @('upgrade','--id',$id,'--exact','--source','winget','--interactive')
    }
}

function Remove-DefenderExeExclusion {
    $preferences = Get-MpPreference
    $target = @($preferences.ExclusionExtension | Where-Object { $_ -in @('exe','.exe') })
    if (-not $target.Count) { Say 'No exact EXE extension exclusion found.'; return }
    if (-not (Confirm 'Remove the Defender EXE extension exclusion? Confirm the README allows it.')) { return }
    Invoke-Change 'Remove exact Defender EXE extension exclusion' {
        Save-Data 'defender-exclusions-before' $preferences
        Remove-MpPreference -ExclusionExtension $target
        if (@((Get-MpPreference).ExclusionExtension | Where-Object { $_ -in @('exe','.exe') }).Count) {
            throw 'The EXE exclusion remains. Check managed policy or tamper protection.'
        }
        Say 'Verified that the exact EXE exclusion was removed.'
    }
}

function Show-Defender {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { Warn 'Defender cmdlets unavailable; review installed antivirus manually.'; return }
    $status = Get-MpComputerStatus
    $status | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,IsTamperProtected | Format-List | Out-Host
    Get-MpPreference | Select-Object DisableRealtimeMonitoring,ExclusionPath,ExclusionProcess,ExclusionExtension | Format-List | Out-Host
    if ($status.AMRunningMode -ne 'Normal') { Warn 'Defender is not in normal active mode. Review third-party antivirus and managed policy before changing it.'; return }
    Remove-DefenderExeExclusion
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
    Say ''
    Say 'File review'
    Say '  F  Media, archives & filename clues    W  Web scripts in an IIS folder'
    Say '  D  Defender scan of a file or folder    B  Back'
    $choice = Read-Key 'Select: '
    if ($choice -notin @('F','W','D')) { return }
    $default = if ($choice -eq 'W') { Join-Path $env:SystemDrive 'inetpub\wwwroot' } else { Join-Path $env:SystemDrive 'Users' }
    if ($choice -eq 'D') {
        if (-not (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) { Warn 'Defender scanning is unavailable.'; return }
        $target = Read-Text 'Exact file or folder to scan (blank goes back)'
        if (-not $target) { return }
        $item = Get-Item -LiteralPath $target -Force
        if ($item.PSProvider.Name -ne 'FileSystem' -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Choose an ordinary file or folder for the scan.'
        }
        if (Confirm "Scan $($item.FullName) with Defender? It can quarantine detections. Finish forensics first.") {
            Invoke-Change "Scan $($item.FullName) with Defender" {
                Start-MpScan -ScanType CustomScan -ScanPath $item.FullName
            }
        }
        return
    }
    if ($choice -eq 'W') { Say 'Use the physical root of the relevant IIS site or application.' }
    $path = Read-Text "Directory to inspect [$default]" $default
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw 'Directory does not exist.' }
    $extensions = if ($choice -eq 'W') { @('.aspx','.ashx','.asmx','.asp','.php','.cgi') } else {
        @('.mp3','.mp4','.avi','.mkv','.wav','.flac','.torrent','.zip','.7z','.rar')
    }
    $errors = @()
    $files = @(Get-ChildItem -LiteralPath $path -File -Recurse -ErrorAction SilentlyContinue -ErrorVariable +errors |
        Where-Object {
            -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (
                $_.Extension -in $extensions -or ($choice -eq 'F' -and (
                    ($_.Extension -eq '.txt' -and $_.BaseName -match 'pass(?:word|wd|phrase)|credential|secret') -or
                    $_.BaseName -match 'sharphound|hashcat|teamviewer|^hfs$'
                ))
            )
        } | Select-Object FullName,Length,LastWriteTime)
    $file = Join-Path $script:State "file-report-$([guid]::NewGuid().ToString('N')).csv"
    $files | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8
    $files | Select-Object -First 15 | Format-Table -AutoSize | Out-Host
    Say "Matches: $($files.Count) | Read errors: $($errors.Count) | Full report: $file"
    Say 'Review these leads against the README. The report lists names and metadata only.'
}

function Show-ExtraHardening {
    Say ''
    Say 'Extra hardening'
    Say '  L  Disable LLMNR                 S  Require SMB client signing'
    Say '  P  PowerShell logging            F  Firewall logging'
    Say '  I  IIS directory browsing        N  Network logon rights'
    Say '  B  Back'
    switch (Read-Key 'Select: ') {
        'I' { Show-IisReview }
        'N' { Show-NetworkLogonReview }
        'L' {
            if (Confirm 'Disable LLMNR on this machine after checking required DNS names?') {
                Invoke-Change 'Disable LLMNR' {
                    Set-RegistryDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
                    Say 'Policy value saved. Test name resolution for required services.'
                }
            }
        }
        'S' {
            Say 'Older or guest-only shares may stop working.'
            Get-SmbClientConfiguration | Select-Object RequireSecuritySignature | Format-List | Out-Host
            if (Confirm 'Require SMB client signing after checking that required file servers support it?') {
                Invoke-Change 'Require outbound SMB signing' {
                    Save-Data 'smb-client-before' (Get-SmbClientConfiguration)
                    Set-SmbClientConfiguration -RequireSecuritySignature $true -Confirm:$false
                    if (-not (Get-SmbClientConfiguration).RequireSecuritySignature) {
                        throw 'The SMB client signing requirement did not verify.'
                    }
                    Say 'Signing requirement verified. Test new connections to required shares.'
                }
            }
        }
        'P' {
            Say 'Script block logging records script contents, which can include secrets.'
            if (Confirm 'Enable Windows PowerShell script block logging after checking log access and handling of secrets?') {
                Invoke-Change 'Enable Windows PowerShell script block logging' {
                    Set-RegistryDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
                    Say 'Policy value saved. Check event 4104 in Microsoft-Windows-PowerShell/Operational from a new session.'
                }
            }
        }
        'F' {
            Get-NetFirewallProfile -PolicyStore ActiveStore |
                Format-Table Name,LogBlocked,LogFileName,LogMaxSizeKilobytes -AutoSize | Out-Host
            if (Confirm 'Log dropped packets on Domain, Private and Public profiles? This increases log traffic.') {
                Invoke-Change 'Enable Windows Firewall dropped-packet logging' {
                    Save-CPFirewallState
                    Set-NetFirewallProfile -PolicyStore PersistentStore -Name Domain,Private,Public -LogBlocked True
                    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
                    if ($profiles.Count -ne 3 -or @($profiles | Where-Object { [string]$_.LogBlocked -ne 'True' }).Count) {
                        throw 'Dropped-packet logging did not verify for all three effective profiles. Review Group Policy.'
                    }
                    $profiles | Format-Table Name,LogBlocked,LogFileName,LogMaxSizeKilobytes -AutoSize | Out-Host
                }
            }
        }
    }
}

function Show-MainMenu {
    Write-Host @'

CyberPatriot | Windows Server 2022

  Review
    3  Users                         1  System inventory
    F  Find files

  Hardening
    2  Extra hardening               4  Password & lockout
    5  Firewall                      6  Remote Desktop
    7  File sharing (SMB)            8  Security options
    9  Audit logging                 D  Defender
    S  Services                      U  App & OS updates

    B  Backups                       Q  Quit

'@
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
    if ($Host.Name -ne 'ConsoleHost') { throw 'Use the normal Windows PowerShell console; single-key menus are not supported in ISE.' }
    New-PrivateSession
    Say "Server 2022 helper | Reports and snapshots: $script:State"
    Say 'Press a key to select. Follow the image README.'
    Say "Domain controller: $script:IsDC | Domain joined: $($computer.PartOfDomain)"
    if ($computer.PartOfDomain) { Warn 'Domain Group Policy may override local settings. This helper does not edit domain GPOs.' }
    while ($true) {
        Show-MainMenu
        try {
            switch (Read-Key 'Select: ') {
                '1' { Show-Audit }
                '2' { Show-ExtraHardening }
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
                'U' { Show-ApplicationReview }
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

function Invoke-LocalUserChoice([string]$Choice, $User) {
    if ($script:IsDC) { throw 'Domain controller account management is read-only in this helper.' }
    $user = Get-LocalUser -SID $User.SID -ErrorAction Stop
    if (Test-ProtectedLocalUser $user) { Warn 'Protected account; choose Keep or Skip.'; return $false }
    switch ($Choice) {
        'E' {
            $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
            $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
            if (@($members | Where-Object { $_.SID.Value -eq $user.SID.Value }).Count) { Say 'Already a direct administrator.'; return $true }
            if (-not (Confirm "Give $($user.Name) administrator access as allowed by the README?")) { return $false }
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
            if (-not $groups.Count) { Say 'No listed privileged direct memberships to remove.'; return $true }
            Say ('Selected groups: ' + (($groups.Name) -join ', '))
            if (-not (Confirm "Remove these privileged groups from $($user.Name)? This can cut access to required tools.")) { return $false }
            if (-not (Protect-RecoveryAdmin $user)) { return $false }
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
            Say 'Removal checks loaded profiles, reported logon sessions, services and scheduled tasks. Review other application dependencies manually.'
            if (-not (Confirm "Delete local account $($user.Name) and retain its profile? Confirm the README and account dependencies.")) { return $false }
            Assert-LocalUserUnused $user
            if (-not (Protect-RecoveryAdmin $user)) { return $false }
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
            if (-not (Confirm "Reset the password for $($user.Name) after reviewing those dependencies?")) { return $false }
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
    return $true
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

function Protect-RecoveryAdmin($Target) {
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544')
    $candidates = @(Get-LocalUser | Where-Object {
        $sid = $_.SID.Value
        $_.Enabled -and $sid -ne $Target.SID.Value -and $sid -in @($members | ForEach-Object { $_.SID.Value })
    } | Sort-Object @{E={ $_.SID.Value -eq $script:CurrentSID };Descending=$true}, Name)
    foreach ($candidate in $candidates) {
        if ($candidate.SID.Value -eq $script:RecoverySID -or
            (Confirm "Have you tested that $($candidate.Name) can sign in at the console and open elevated PowerShell?")) {
            $script:RecoverySID = $candidate.SID.Value
            return $true
        }
    }
    Warn 'Verify a different local administrator before lowering or removing this account.'
    return $false
}

function Show-LocalUserDetails($User) {
    $groups = @(Get-DirectLocalGroups $User | Select-Object -ExpandProperty Name)
    $groupLabel = if ($groups.Count) { $groups -join ', ' } else { 'None' }
    $status = if ($User.Enabled) { 'Enabled' } else { 'Disabled' }
    Say ("`nAccount: {0}\{1} ({2})" -f $env:COMPUTERNAME, $User.Name, $status)
    Say "Direct groups: $groupLabel"
    if (Test-ProtectedLocalUser $User) { Say 'Protected account' }
}

function Show-UsersMenu {
    if ($script:IsDC) { Show-DomainUsers; return }
    Say 'Review users against the README. Keep records your decision.'
    $users = @(Get-LocalUser | Sort-Object Name)
    if (-not $users.Count) { Say 'No local accounts found.'; return }
    foreach ($user in $users) {
        try { Show-LocalUserDetails $user }
        catch { Warn "Could not review $($user.Name): $($_.Exception.Message)"; continue }
        $nextUser = $false
        while (-not $nextUser) {
            Say '  K Keep     S Skip      V Details'
            Say '  E Elevate  L Lower     R Remove'
            Say '  P Password             Q Back'
            $action = Read-Key 'Action: '
            if ($action -eq 'V') {
                $user | Select-Object SID,PasswordLastSet,PasswordExpires | Format-List | Out-Host
                continue
            }
            if ($action -eq 'Q') { return }
            if ($action -eq 'K') { Write-Log "REVIEW kept account $($user.Name) ($($user.SID.Value))"; break }
            if ($action -eq 'S') { break }
            if ($action -in @('E','L','R','P')) {
                try { $nextUser = Invoke-LocalUserChoice $action $user }
                catch { Warn $_.Exception.Message }
            } else { Say 'Choose one of the displayed keys.' }
        }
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
            if (@($currentRules | Where-Object { $_.Name -eq $rule.Name }).Count) { throw "Rule appeared during review: $($rule.Name). Stopped." }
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
    Say ''
    Say '  N  Require NLA                   E  Enable Remote Desktop with NLA'
    Say '  D  Disable Remote Desktop        B  Back'
    $choice = Read-Key 'Select: '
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
            if (@($fresh | Where-Object { $_.Name -eq $ruleName }).Count) { throw 'The RDP rule appeared during review; stopped.' }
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
    Say ''
    Say '  S  Require SMB server signing    1  Disable SMB1 server protocol'
    Say '  M  Review individual shares       B  Back'
    $choice = Read-Key 'Select: '
    if ($choice -eq 'M') { Show-ShareReview; return }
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