#!/bin/bash
# CyberPatriot Linux Mint 21.x helper.
# Run: sudo bash cyberpatriot-mint21.sh
# A runs the default pass immediately. R sets optional cleanup and inbound ports.
# References: Ripper1004/CyberPatriot-Toolkit (Linux), Minagera/CyberPatriot
# (Linux password/firewall examples), ansible-lockdown/UBUNTU22-CIS (Jammy).
# Read the image README and finish forensic questions before making changes.

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 077
set -o pipefail

STATE=''
ROUND_REMOVE_SOFTWARE=0
ROUND_STOP_FTP=0
ROUND_QUARANTINE_MP3=0
BATCH_UFW_PORTS=''
OPERATOR=${SUDO_USER:-}
RECOVERY=''
UID_MIN=1000
PRIV_GROUPS=(sudo admin wheel root docker lxd incus incus-admin disk shadow)

say() { printf '%s\n' "$*"; }
warn() { printf 'NOTICE: %s\n' "$*" >&2; }
key() {
    printf '%s' "$1"
    IFS= read -r -n 1 KEY || return 1
    printf '\n'
    KEY=${KEY,,}
}
confirm() { key "$1 [y/N] " && [[ $KEY == y ]]; }
prompt() {
    local reply
    printf '%s' "$2"
    IFS= read -r reply || return 1
    printf -v "$1" '%s' "${reply:-${3:-}}"
}
pause() { key 'Press any key to return. ' || return 1; }
log() {
    [[ -n $STATE ]] || return 0
    printf '%s %s\n' "$(date -Is)" "$*" >> "$STATE/actions.log"
}
run() {
    local printable rc
    printf -v printable '%q ' "$@"
    log "RUN $printable" || { warn 'Cannot write log; stopped.'; return 1; }
    "$@"
    rc=$?
    (( rc == 0 )) || warn "Command failed (exit $rc); check output before continuing."
    if ! log "EXIT $rc: $printable"; then
        warn "Command completed with exit $rc, but its result could not be logged. Effects were not undone."
        (( rc != 0 )) || return 1
    fi
    return "$rc"
}
backup() {
    local p=$1 saved stage dest
    [[ $p == /* && $p != *'/../'* ]] || return 1
    for saved in "$STATE/backups"/item-*; do
        if [[ -f $saved/COMPLETE && -f $saved/path.txt ]] &&
           [[ $(cat "$saved/path.txt") == "$p" ]]; then return 0; fi
    done
    stage=$(mktemp -d "$STATE/backups/.pending-XXXXXXXX") || return 1
    if ! printf '%s\n' "$p" > "$stage/path.txt"; then
        rm -rf -- "$stage"; return 1
    fi
    if [[ -e $p || -L $p ]]; then
        if ! cp -a -- "$p" "$stage/original"; then
            rm -rf -- "$stage"; warn "Backup failed: $p"; return 1
        fi
    else
        : > "$stage/ABSENT" || { rm -rf -- "$stage"; return 1; }
    fi
    : > "$stage/COMPLETE" || { rm -rf -- "$stage"; return 1; }
    dest=$STATE/backups/item-${stage##*/.pending-}
    mv -- "$stage" "$dest" || { rm -rf -- "$stage"; return 1; }
    log "BACKUP $p -> $dest" || return 1
}
account_backup() {
    local f
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/subuid /etc/subgid /etc/sudoers /etc/sudoers.d; do
        backup "$f" || return 1
    done
}
local_user() {
    awk -F: -v u="$1" '$1==u {found=1} END {exit !found}' /etc/passwd
}
valid_name() { [[ $1 =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]]; }
eligible_user() {
    local uid
    valid_name "$1" && local_user "$1" || return 1
    uid=$(awk -F: -v u="$1" '$1==u {print $3}' /etc/passwd)
    [[ $uid =~ ^[0-9]+$ ]] && (( uid >= UID_MIN && uid < 65534 ))
}
in_list() {
    local wanted=$1 item; shift
    for item in "$@"; do [[ $item == "$wanted" ]] && return 0; done
    return 1
}
group_member() {
    id -nG -- "$1" | tr ' ' '\n' | grep -Fxq -- "$2"
}
protected_user() {
    ! eligible_user "$1" || [[ $1 == "$OPERATOR" || $1 == "$RECOVERY" ]]
}
human_users() {
    awk -F: -v min="$UID_MIN" '$3>=min && $3<65534 {print $1}' /etc/passwd
}
sudo_review() {
    local u=$1
    say "Effective sudo policy for $u:"
    if command -v sudo >/dev/null; then
        sudo -n -l -U "$u"
        say 'Read the policy above. Other grants, aliases, polkit and existing sessions need review.'
    else warn 'sudo is not installed.'; fi
}
elevate_user() {
    local u=$1
    eligible_user "$u" || {
        warn 'Only local regular accounts can be changed here.'
        return 1
    }
    getent group sudo >/dev/null || {
        warn 'No sudo group. Review sudo setup manually.'
        return 1
    }
    if ! command -v visudo >/dev/null || ! visudo -c; then
        warn 'sudoers validation failed or visudo missing.'
        return 1
    fi
    account_backup && run usermod -aG sudo -- "$u" || return 1
    group_member "$u" sudo || { warn "Could not verify sudo membership for $u."; return 1; }
    sudo_review "$u"
    say 'Adding sudo membership preserves other groups. A new login is needed for group changes.'
}
lower_user() {
    local u=$1 g primary failed=0 changed=0
    protected_user "$u" && {
        warn 'Protected or system account; skipped.'
        return 1
    }
    primary=$(id -gn -- "$u") || return 1
    if in_list "$primary" "${PRIV_GROUPS[@]}"; then
        warn "Primary group is privileged ($primary). Choose a suitable primary group manually first; no groups changed."
        return 1
    fi
    account_backup || return 1
    for g in "${PRIV_GROUPS[@]}"; do
        if group_member "$u" "$g"; then
            if ! run gpasswd -d "$u" "$g" || group_member "$u" "$g"; then
                warn "Could not verify removal of $u from $g."
                failed=1
            fi
            changed=1
        fi
    done
    (( changed )) || say 'No listed privileged supplementary groups to remove.'
    sudo_review "$u"
    warn 'Lower removes listed groups only. Remaining sudo rules require visudo; existing sessions keep old privileges until ended.'
    return "$failed"
}
remove_user() {
    local u=$1 uid hook
    protected_user "$u" && {
        warn 'Protected or system account; skipped.'
        return 1
    }
    uid=$(id -u -- "$u") || return 1
    if pgrep -u "$uid" >/dev/null || pgrep -U "$uid" >/dev/null; then
        warn 'This user has running processes. Review sessions/processes manually; no forced deletion.'
        return 1
    fi
    if awk '!/^[[:space:]]*#/ && $1=="USERDEL_CMD" && NF>1 {found=1} END {exit !found}' /etc/login.defs; then
        warn 'USERDEL_CMD is configured; inspect its deletion behavior first. Removal skipped.'
        return 1
    fi
    for hook in /etc/shadow-maint/userdel-pre.d /etc/shadow-maint/userdel-post.d; do
        if [[ -d $hook ]] && [[ -n $(find "$hook" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
            warn "Deletion hooks exist in $hook. Review manually first; removal skipped."
            return 1
        fi
    done
    account_backup || return 1
    if command -v crontab >/dev/null; then
        crontab -l -u "$u" > "$STATE/cron-$u.txt" 2>&1
    fi
    awk -F: -v u="$u" '$1==u {print}' /etc/passwd > "$STATE/removed-$u.txt" || return 1
    run userdel -- "$u" || return 1
    if local_user "$u"; then warn "Account $u still exists."; return 1; fi
    say 'Account removal requested without -r or -f; home/mail files are retained.'
    warn "Review retained files, scheduled jobs and sudoers references for $u; avoid reusing UID $uid before reviewing ownership."
}

show_user() {
    local u=$1 uid=$2 status groups
    status=$(passwd -S -- "$u" | awk '{print $2}')
    case $status in
        P) status='Set';;
        L) status='Locked';;
        NP) status='No password';;
        *) status='Unknown';;
    esac
    groups=$(id -nG -- "$u") || groups='Unavailable'
    say ''
    say "Account: $u (UID $uid)"
    say "Groups: $groups"
    say "Password: $status"
    if protected_user "$u"; then say 'Protected account'; fi
}

show_user_details() {
    local u=$1
    awk -F: -v u="$u" '$1==u {printf "Home: %s\nShell: %s\n",$6,$7}' /etc/passwd
    chage -l -- "$u"
    sudo_review "$u"
}

protect_recovery_admin() {
    local target=$1 candidate
    for candidate in "$RECOVERY" "$OPERATOR"; do
        if [[ -n $candidate && $candidate != "$target" ]] &&
            eligible_user "$candidate" && group_member "$candidate" sudo; then
            if [[ $candidate == "$RECOVERY" ]] ||
                confirm "Have you tested that $candidate can sign in at the console and run sudo?"; then
                RECOVERY=$candidate
                return 0
            fi
        fi
    done
    while IFS= read -r candidate; do
        [[ $candidate != "$target" && $candidate != "$OPERATOR" ]] || continue
        eligible_user "$candidate" && group_member "$candidate" sudo || continue
        if confirm "Have you tested that $candidate can sign in at the console and run sudo?"; then
            RECOVERY=$candidate
            return 0
        fi
    done < <(human_users)
    warn 'Verify a different administrator can sign in and run sudo before lowering or removing this account.'
    return 1
}

users_menu() {
    local u uid
    local -a users=()
    mapfile -t users < <(human_users)
    if (( ! ${#users[@]} )); then say 'No regular local accounts found.'; return; fi
    say 'Review users against the README. Keep records your decision.'
    for u in "${users[@]}"; do
        eligible_user "$u" || continue
        uid=$(id -u -- "$u") || continue
        show_user "$u" "$uid"
        while :; do
            say '  K Keep     S Skip      V Details'
            say '  E Elevate  L Lower     R Remove'
            say '  P Password A Aging     D Disable login'
            say '  Q Back'
            key 'Action: ' || return
            case $KEY in
                k) log "REVIEW kept account $u (UID $uid)"; break;;
                s) break;;
                v) show_user_details "$u";;
                q) return;;
                e)
                    confirm "Give $u sudo administrator access as allowed by the README?" || continue
                    elevate_user "$u" && break
                    ;;
                l)
                    if protected_user "$u"; then warn 'This account is protected.'; continue; fi
                    say "Groups checked: ${PRIV_GROUPS[*]}"
                    confirm "Remove privileged group memberships from $u? This can cut access to required tools." || continue
                    protect_recovery_admin "$u" && lower_user "$u" && break
                    ;;
                r)
                    if protected_user "$u"; then warn 'This account is protected.'; continue; fi
                    confirm "Delete local account $u (UID $uid) and retain its home? Confirm the README and account dependencies." || continue
                    protect_recovery_admin "$u" && remove_user "$u" && break
                    ;;
                d) disable_local_login "$u" && break;;
                a) password_age_user "$u" && break;;
                p)
                    confirm "Change the password for $u? Check services and scheduled jobs that use it." || continue
                    eligible_user "$u" && account_backup && run passwd -- "$u" && break
                    ;;
                *) say 'Choose one of the displayed keys.';;
            esac
        done
    done
}

audit() {
    say '=== Local accounts (ALL UIDs; no password hashes) ==='
    awk -F: '{printf "%-22s UID=%-6s GID=%-6s shell=%s home=%s\n",$1,$3,$4,$7,$6}' /etc/passwd
    say '=== UID 0 accounts (normally only root) ==='
    awk -F: '$3==0 {print $1}' /etc/passwd
    say '=== Duplicate local UIDs ==='
    awk -F: '{names[$3]=names[$3]" "$1; n[$3]++} END {for(i in n) if(n[i]>1) print i,names[i]}' /etc/passwd
    say '=== Empty password fields (names only) ==='
    awk -F: '$2=="" {print $1}' /etc/shadow
    say '=== Privileged groups ==='
    local g
    for g in "${PRIV_GROUPS[@]}"; do getent group "$g"; done
    say '=== Sudo configuration validity ==='
    command -v visudo >/dev/null && visudo -c
    say '=== Listening network sockets ==='
    command -v ss >/dev/null && ss -lntup
    say '=== Running services and sockets ==='
    command -v systemctl >/dev/null && systemctl --no-pager --type=service --state=running
    command -v systemctl >/dev/null && systemctl --no-pager --type=socket --state=active
    say '=== Firewall ==='
    command -v ufw >/dev/null && ufw status verbose
    say '=== Account-file permissions ==='
    stat -c '%a %U:%G %n' /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d 2>/dev/null
    say '=== Password/PAM settings requiring review ==='
    grep -E '^[[:space:]]*(PASS_|UMASK)' /etc/login.defs
    grep -nE '^[[:space:]]*[^#].*(pam_permit|pam_unix|pam_pwquality|pam_faillock|pam_exec|pam_script|nullok)' /etc/pam.d/common-* 2>/dev/null
    say 'pam_permit can be legitimate in Ubuntu/Mint stacks; interpret control flow before editing PAM.'
    say '=== Startup / cron / polkit inventory ==='
    ls -ld /etc/cron* /var/spool/cron/crontabs /etc/rc.local /etc/polkit-1/rules.d /etc/sudoers.d 2>/dev/null
    say '=== Desktop login configuration ==='
    if command -v lightdm >/dev/null; then lightdm --show-config 2>&1; fi
    say '=== Passwordless graphical-login paths to review ==='
    getent group nopasswdlogin
    grep -nE '^[[:space:]]*[^#].*(pam_succeed_if|pam_permit|nullok)' /etc/pam.d/lightdm /etc/pam.d/lightdm-autologin 2>/dev/null
    say 'PAM rules may be legitimate. Disabling automatic login does not remove passwordless PAM rules or group membership.'
    say '=== Package source configuration ==='
    grep -hE '^[[:space:]]*(deb |URIs:|Suites:|Components:|Trusted:)' /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null
    warn 'Review low-UID logins, custom sudo/polkit rules, keys, cron, services and repositories manually. Audit output is not a clean bill of health.'
    return 0
}
audit_menu() {
    local report
    report=$(mktemp "$STATE/audit-XXXXXX.txt") || return
    audit 2>&1 | tee "$report"
    say "Report: $report"
    pause
}

permissions_menu() {
    local f
    say 'Set account database permissions: passwd/group root:root 644; shadow/gshadow root:shadow 640; sudoers root:root 440; sudoers.d root:root 755.'
    say 'Only these paths are changed, without recursively changing sudoers snippets or home directories.'
    confirm 'Apply these permissions?' || return
    getent group shadow >/dev/null || {
        warn 'shadow group missing; stopped.'
        return
    }
    for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d; do
        [[ -e $f ]] || continue
        [[ ! -L $f ]] || {
            warn "Symlink requires manual review: $f"
            return 1
        }
        backup "$f" || return 1
    done
    for f in /etc/passwd /etc/group; do
        run chown root:root "$f" && run chmod 0644 "$f" || return 1
    done
    for f in /etc/shadow /etc/gshadow; do
        run chown root:shadow "$f" && run chmod 0640 "$f" || return 1
    done
    if [[ -f /etc/sudoers ]]; then
        run chown root:root /etc/sudoers && run chmod 0440 /etc/sudoers || return 1
    fi
    if [[ -d /etc/sudoers.d ]]; then
        run chown root:root /etc/sudoers.d && run chmod 0755 /etc/sudoers.d || return 1
    fi
    command -v visudo >/dev/null && visudo -c
}

valid_port() {
    local p=${1%/*}
    [[ $1 =~ ^[0-9]{1,5}/(tcp|udp)$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 ))
}
firewall_menu() {
    local text port
    local -a ports=()
    command -v ufw >/dev/null || {
        warn 'Install ufw using the packages menu first if appropriate.'
        return
    }
    say 'UFW changes can block required services. Use the VM console, not a remote-only session.'
    say 'This preserves existing rules and does not disable IPv6. Existing allow/deny rules still need review.'
    ufw status numbered
    command -v ss >/dev/null && ss -lntup
    say 'Use the README and actual listeners. Examples only: SSH 22/tcp, web 80/tcp 443/tcp, SMB 445/tcp.'
    say 'FTP, Samba, DNS and other services can need more ports. Enter all required inbound ports explicitly.'
    prompt text 'Ports as number/tcp or number/udp separated by spaces (blank cancels): ' || return
    [[ -n $text ]] || return
    if [[ $text == none ]]; then
        confirm 'No inbound services required: use default-deny incoming with no new allow rules?' || return
    else
        read -r -a ports <<< "$text"
        for port in "${ports[@]}"; do
            valid_port "$port" || { warn "Invalid port: $port"; return 1; }
        done
    fi
    say "PLAN: preserve existing rules; add allow rules for: ${ports[*]:-(none)}; deny incoming by default; allow outgoing; enable UFW."
    confirm 'Are you at a working VM console and have you checked every required service/port?' || return
    backup /etc/ufw && backup /etc/default/ufw || return 1
    for port in "${ports[@]}"; do run ufw allow "$port" || return 1; done
    run ufw default allow outgoing && run ufw default deny incoming && run ufw enable || return 1
    ufw status verbose
    say 'Test required services immediately. If connectivity breaks, run sudo ufw disable at the console, then review the saved rules.'
}

services_menu() {
    local unit action
    command -v systemctl >/dev/null || {
        warn 'systemd unavailable.'
        return
    }
    say 'Use the README: SSH, web, file sharing, databases and scoring services may be required.'
    systemctl --no-pager --type=service --state=running
    say 'Enter ftp to review common FTP services, or enter one exact unit, such as apache2.service or vsftpd.service. No packages are removed.'
    prompt unit 'Unit name, or ftp to review FTP units (blank goes back): ' || return
    [[ -n $unit ]] || return
    if [[ $unit == ftp ]]; then ftp_review; return; fi
    [[ $unit =~ ^[a-zA-Z0-9_@.:-]+\.(service|socket)$ && $unit != -* ]] || {
        warn 'Invalid unit name.'
        return 1
    }
    case ${unit,,} in
        *cyber*|*score*|*ccs*|*network*|*dbus*|*systemd*|*udev*|*polkit*|*display-manager*|*lightdm*|*gdm*|*sddm*|*ssh*)
            warn 'Core, login, SSH, network or potential scoring unit: review it manually.'
            return 1
            ;;
    esac
    systemctl --no-pager cat -- "$unit" || return 1
    systemctl --no-pager status -- "$unit"
    key '[D]isable and stop, [E]nable and start, [B]ack: ' || return
    case $KEY in d) action=disable;; e) action=enable;; *) return;; esac
    say "PLAN: systemctl $action --now $unit. Socket/path/timer activation and dependencies can restart services."
    confirm 'Does this match the README requirements?' || return
    { systemctl is-enabled "$unit"; systemctl is-active "$unit"; :; } > "$STATE/service-$unit.before" || return 1
    run systemctl "$action" --now "$unit"
}

packages_menu() {
    local package
    command -v apt-get >/dev/null || return
    say ''
    say 'Updates & packages'
    say '  U  Refresh package list          G  Upgrade installed packages'
    say '  T  Check browser, SSH & sudo      R  Review unwanted software'
    say '  I  Install a security tool       B  Back'
    key 'Select: ' || return
    case $KEY in
        u)
            confirm 'Refresh package indexes from the currently configured repositories?' && run apt-get update
            ;;
        g)
            say 'Review the simulation below. Updates can restart services; no dist-upgrade, autoremove or automatic reboot is used.'
            apt-get --simulate --no-remove upgrade || return 1
            confirm 'Proceed to apt-get upgrade (APT also asks before applying)?' || return
            backup /etc/apt || return 1
            run apt-get --no-remove upgrade
            ;;
        t) review_package_change upgrade;;
        r) review_package_change remove;;
        i)
            say 'Allowed choices: ufw, libpam-pwquality, auditd, apparmor, apparmor-utils, unattended-upgrades, lynis'
            prompt package 'One package (blank cancels): ' || return
            case $package in
                ufw|libpam-pwquality|auditd|apparmor|apparmor-utils|unattended-upgrades|lynis) ;;
                *) return;;
            esac
            say 'Installing can change configuration, activate PAM profiles or start services. Review APT output.'
            apt-get --simulate --no-remove install "$package" || return 1
            confirm "Install $package from your configured repositories?" || return
            backup /etc/pam.d && backup /etc/security && backup /etc/apt && backup /var/lib/pam || return 1
            run apt-get --no-remove install "$package"
            ;;
        *) return;;
    esac
}

disable_local_login() {
    local user=$1 uid
    if protected_user "$user"; then warn 'This account is protected.'; return 1; fi
    confirm "Disable login for $user by locking its password and expiring the account? Check service dependencies." || return 1
    protect_recovery_admin "$user" && account_backup || return 1
    uid=$(id -u -- "$user") || return 1
    if pgrep -u "$uid" >/dev/null || pgrep -U "$uid" >/dev/null; then
        warn 'This account has running processes. Sign it out normally before changing access.'
        return 1
    fi
    run usermod --lock --expiredate 1970-01-02 -- "$user" || return 1
    if ! awk -F: -v name="$user" '$1==name && $2 ~ /^!/ && $8==1 {found=1} END {exit !found}' /etc/shadow; then
        warn 'Account lock and expiration could not both be verified.'
        return 1
    fi
    say 'Password lock and account expiration verified. Review access outside the system login stack separately.'
}

review_package_change() {
    local action=$1 package plan installed
    local -a candidates=()
    if [[ $action == upgrade ]]; then
        candidates=(sudo openssh-server openssh-client chromium chromium-browser)
    else
        candidates=(ettercap-common ettercap-graphical ettercap-text-only freeciv freeciv-client-gtk freeciv-client-gtk3 freeciv-client-gtk3.22 freeciv-client-qt freeciv-client-sdl freeciv-client-sdl2 freeciv-server freeciv-data)
    fi
    say 'Installed APT packages in this category:'
    local -a available=()
    for package in "${candidates[@]}"; do
        installed=$(dpkg-query -W -f='${db:Status-Status}' -- "$package" 2>/dev/null) || continue
        if [[ $installed == installed ]]; then
            available+=("$package")
            say "  ${#available[@]}  $package"
        fi
    done
    if (( ! ${#available[@]} )); then say 'None found in APT. Check Flatpak, Snap, and portable apps separately.'; return; fi
    local selection
    prompt selection 'Package number (blank goes back): ' || return
    [[ $selection =~ ^[1-9][0-9]?$ ]] && (( selection <= ${#available[@]} )) || return
    package=${available[selection-1]}
    if [[ $action == upgrade ]]; then
        apt-cache policy "$package" || return 1
        apt-get --simulate --no-remove --only-upgrade install "$package" || return 1
        confirm "Apply the APT upgrade for $package? Package updates can restart services." || return
        run apt-get --no-remove --only-upgrade install "$package"
    else
        plan=$(apt-get --simulate --no-auto-remove remove "$package") || return 1
        say "$plan"
        if ! awk -v package="$package" '
            $1=="Inst" || $1=="Conf" {bad=1}
            $1=="Remv" {name=$2; sub(/:.*/, "", name); if(name!=package) bad=1; else selected=1}
            END {exit (bad || !selected)}
        ' <<< "$plan"; then
            warn 'The plan affects another package or does not remove the selected package. Review it manually.'
            return 1
        fi
        confirm "Remove $package only if the README prohibits it?" || return
        # Keep APT's own transaction prompt even for a single-package removal.
        run apt-get --no-auto-remove -o APT::Get::Assume-Yes=false remove "$package" || return 1
        if [[ $(dpkg-query -W -f='${db:Status-Status}' -- "$package" 2>/dev/null) == installed ]]; then
            warn "$package remains installed."
            return 1
        fi
        say "Verified: $package is no longer installed."
    fi
}

ftp_review() {
    local unit sel
    local -a units=()
    command -v systemctl >/dev/null || return
    say 'Installed FTP units:'
    for unit in vsftpd.service proftpd.service pure-ftpd.service pure-ftpd-mysql.service inetutils-ftpd.service vsftpd.socket proftpd.socket; do
        [[ $(systemctl show -p LoadState --value "$unit" 2>/dev/null) == loaded ]] || continue
        units+=("$unit")
        printf '  %s  %s (%s)\n' "${#units[@]}" "$unit" "$(systemctl is-active "$unit" 2>/dev/null)"
    done
    if (( ! ${#units[@]} )); then say 'No known FTP units found. Check listeners for manually installed FTP servers.'; return; fi
    prompt sel 'FTP unit number (blank goes back): ' || return
    [[ $sel =~ ^[1-9]$ ]] && (( sel <= ${#units[@]} )) || return
    unit=${units[sel-1]}
    systemctl --no-pager status "$unit"
    if confirm "Stop and disable $unit? Check that FTP is not required by the README."; then
        { systemctl is-enabled "$unit"; systemctl is-active "$unit"; :; } > "$STATE/service-$unit.before" || return 1
        run systemctl disable --now "$unit" || return 1
        local state
        state=$(systemctl is-enabled "$unit" 2>/dev/null)
        if systemctl is-active --quiet "$unit" || [[ $state != disabled && $state != masked ]]; then
            warn 'Check dependent sockets or units. FTP was not verified inactive and disabled.'
            return 1
        fi
        say "$unit is inactive and $state."
    fi
}

quarantine_mp3() {
    local target
    command -v python3 >/dev/null || { warn 'Python 3 is unavailable.'; return 1; }
    say 'Use only for an MP3 the README prohibits. Finish any forensic questions first.'
    prompt target 'Exact MP3 path under /home (blank goes back): ' || return
    [[ $target == /home/* && ${target,,} == *.mp3 ]] || return
    printf 'Quarantine: %q\n' "$target"
    confirm 'Move this file to the private session folder?' || return
    quarantine_mp3_path "$target"
}

quarantine_mp3_path() {
    local target=$1
    run python3 -I - "$target" "$STATE" <<'PYTHON'
import json
import os
from pathlib import PurePosixPath
import stat
import sys
import tempfile

raw, state = sys.argv[1:]
path = PurePosixPath(raw)
if path.parts[:2] != ("/", "home") or ".." in path.parts or path.suffix.lower() != ".mp3":
    raise SystemExit("Expected an exact MP3 path under /home.")
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
source = os.open("/", flags)
try:
    for part in path.parts[1:-1]:
        next_fd = os.open(part, flags, dir_fd=source)
        os.close(source)
        source = next_fd
    info = os.stat(path.name, dir_fd=source, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SystemExit("Only regular files with one link can be quarantined.")
    if info.st_dev != os.stat(state).st_dev:
        raise SystemExit("Different filesystems. Move the file manually after checking the README.")
    folder = tempfile.mkdtemp(prefix="quarantine-", dir=state)
    dest = os.open(folder, flags)
    try:
        with open(os.path.join(folder, "origin.json"), "x", encoding="utf-8") as record:
            json.dump({"original": raw, "saved_as": "file", "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}, record)
        os.rename(path.name, "file", src_dir_fd=source, dst_dir_fd=dest)
        moved = os.stat("file", dir_fd=dest, follow_symlinks=False)
        if (moved.st_dev, moved.st_ino) != (info.st_dev, info.st_ino):
            raise SystemExit("File changed during the move. Inspect the quarantine folder and original directory.")
        print("Quarantined in " + folder)
    finally:
        os.close(dest)
finally:
    os.close(source)
PYTHON
}

install_hardening_dropin() {
    local target=$1 contents=$2 directory=${1%/*} staged
    if [[ -L $directory || -L $target || ( -e $target && ! -f $target ) ]]; then
        warn "Unexpected configuration path: $target."
        return 1
    fi
    backup "$target" || return 1
    if [[ ! -d $directory ]]; then
        run install -d -o root -g root -m 0755 -- "$directory" || return 1
    fi
    staged=$(mktemp "$directory/.cyberpatriot-XXXXXXXX") || return 1
    if ! printf '%s\n' "$contents" > "$staged" ||
        ! chmod 0644 -- "$staged" ||
        ! run mv -fT -- "$staged" "$target"; then
        rm -f -- "$staged"
        return 1
    fi
}

harden_kernel_setting() {
    local setting=$1 value=$2 target=$3 current
    current=$(sysctl -n "$setting") || return 1
    if [[ $setting == kernel.yama.ptrace_scope && ( $current == 2 || $current == 3 ) ]]; then
        say "$setting is already stricter ($current)."
        return
    fi
    say "$setting is currently $current. Requested value: $value."
    confirm "Set $setting=$value now and at boot?" || return
    printf '%s=%s\n' "$setting" "$current" >> "$STATE/kernel-before.log" || return 1
    install_hardening_dropin "$target" "$setting=$value" || return 1
    if ! run sysctl -w "$setting=$value" || [[ $(sysctl -n "$setting") != "$value" ]]; then
        warn "Runtime change failed or did not verify. Review $target and its backup; the on-disk setting was saved."
        return 1
    fi
    say 'Runtime value verified. Later system configuration can override it at boot.'
}

persistent_journal() {
    local target=/etc/systemd/journald.conf.d/90-cyberpatriot-storage.conf effective
    command -v systemd-analyze >/dev/null && command -v journalctl >/dev/null || return 1
    say 'Persistent journald storage retains logs across reboots and uses disk space.'
    journalctl --disk-usage
    confirm 'Configure persistent systemd journal storage?' || return
    install_hardening_dropin "$target" $'[Journal]\nStorage=persistent' || return 1
    effective=$(systemd-analyze cat-config systemd/journald.conf | awk '
        /^[[:space:]]*\[/ { section=$0; gsub(/[[:space:]]/,"",section) }
        section=="[Journal]" && /^[[:space:]]*Storage[[:space:]]*=/ {
            sub(/^[^=]*=/,""); gsub(/[[:space:]]/,""); value=$0
        }
        END { print value }
    ') || return 1
    if [[ $effective != persistent ]]; then
        warn "A later journal setting overrides $target. Review the merged configuration before restarting journald."
        return 1
    fi
    say 'Persistent storage is set in the merged configuration.'
    if confirm 'Restart systemd-journald and flush logs to disk now?'; then
        run systemctl restart systemd-journald.service && run journalctl --flush || return 1
        journalctl --disk-usage
    fi
}

extra_hardening_menu() {
    say ''
    say 'Extra hardening'
    say '  Y  Debugger restrictions         J  Keep logs across restarts'
    say '  I  Block broadcast ping          F  Firewall logging'
    say '  T  Protect shared temp files     B  Back'
    key 'Select: ' || return
    case $KEY in
        y)
            say 'This limits debugger attachment and may affect development tools.'
            harden_kernel_setting kernel.yama.ptrace_scope 1 /etc/sysctl.d/90-cyberpatriot-ptrace.conf
            ;;
        i) harden_kernel_setting net.ipv4.icmp_echo_ignore_broadcasts 1 /etc/sysctl.d/90-cyberpatriot-icmp.conf;;
        t)
            say 'Applications sharing files through public directories may be affected.'
            harden_kernel_setting fs.protected_regular 2 /etc/sysctl.d/90-cyberpatriot-regular.conf
            harden_kernel_setting fs.protected_fifos 2 /etc/sysctl.d/90-cyberpatriot-fifos.conf
            ;;
        j) persistent_journal;;
        f)
            command -v ufw >/dev/null || { warn 'UFW is unavailable.'; return 1; }
            ufw status verbose
            if confirm 'Set UFW logging to low? This logs blocked traffic at a limited rate when UFW is active.'; then
                backup /etc/ufw && run ufw logging low || return 1
                ufw status verbose
            fi
            ;;
    esac
}

sysctl_menu() {
    local conf=/etc/sysctl.d/60-cyberpatriot-local.conf tmp
    local -a keys=(kernel.randomize_va_space kernel.kptr_restrict fs.suid_dumpable fs.protected_hardlinks fs.protected_symlinks)
    local -a values=(2 2 0 1 1)
    say 'Optional kernel settings: ASLR=2, restrict kernel pointer exposure=2, disable privileged core dumps, protect hardlinks/symlinks.'
    say 'These may affect debugging or unusual applications. Network forwarding and IPv6 are left to README-specific review.'
    confirm 'Apply these five settings?' || return
    command -v sysctl >/dev/null || return
    local i
    for i in "${!keys[@]}"; do sysctl "${keys[$i]}" || return 1; done
    backup "$conf" || return 1
    tmp=$(mktemp "$STATE/sysctl-XXXXXX.conf") || return 1
    : > "$tmp"
    for i in "${!keys[@]}"; do
        printf '%s=%s\n' "${keys[$i]}" "${values[$i]}" >> "$tmp" || return 1
    done
    sysctl "${keys[@]}" > "$STATE/sysctl-before-$(date +%s%N).txt" || return 1
    run install -o root -g root -m 0644 "$tmp" "$conf" && run sysctl -p "$conf" || return 1
    say 'Runtime values applied. Check other sysctl.d files for later overrides at boot.'
}

file_audit_menu() {
    local target report
    say 'File review'
    say '  S  Search files                    M  Quarantine a prohibited MP3'
    say '  B  Back'
    key 'Select: ' || return
    case $KEY in m) quarantine_mp3; return;; s) ;; *) return;; esac
    say 'Scans stay on one filesystem; scan separate mounts individually if needed.'
    prompt target 'Absolute directory to inspect [/home]: ' /home || return
    [[ $target == /* && -d $target ]] || {
        warn 'Directory does not exist or is not absolute.'
        return
    }
    report=$(mktemp "$STATE/files-XXXXXX.txt") || return
    {
        say '=== Media / archives (not proof of prohibited content) ==='
        find "$target" -xdev -type f \( -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.avi' -o -iname '*.mkv' -o -iname '*.wav' -o -iname '*.ogg' -o -iname '*.flac' -o -iname '*.zip' -o -iname '*.torrent' \) -ls
        say '=== SUID/SGID files (many are legitimate) ==='
        find "$target" -xdev -type f -perm /6000 -ls
        say '=== World-writable files / non-sticky world-writable directories ==='
        find "$target" -xdev \( \( -type f -perm -0002 \) -o \( -type d -perm -0002 ! -perm -1000 \) \) -ls
        say '=== Files without a known owner or group ==='
        find "$target" -xdev \( -nouser -o -nogroup \) -ls
        say '=== SSH authorized-key files ==='
        find "$target" -xdev -type f -name authorized_keys -ls
    } > "$report" 2>&1
    say "Saved: $report (find -ls escapes unusual filenames)."
    confirm 'Display report now?' && cat "$report"
}

logging_menu() {
    local unit
    say 'Review security logging and AppArmor. Enabling enforcement or adding audit rules needs application-specific testing.'
    command -v aa-status >/dev/null && aa-status
    command -v journalctl >/dev/null && journalctl --no-pager -p warning -n 30
    command -v systemctl >/dev/null || return
    for unit in rsyslog.service auditd.service apparmor.service; do
        if [[ $(systemctl show -p LoadState --value "$unit" 2>/dev/null) == loaded ]]; then
            systemctl --no-pager status "$unit"
            confirm "Enable/start installed $unit?" && run systemctl enable --now "$unit"
        fi
    done
}


mint_supported() {
    local release_file=${1:-/etc/os-release}
    [[ -f $release_file ]] &&
    grep -Eq '^ID="?linuxmint"?$' "$release_file" &&
    grep -Eq '^VERSION_ID="?21(\.[0-9]+)?"?$' "$release_file" &&
    grep -Eq '^UBUNTU_CODENAME="?jammy"?$' "$release_file"
}

# Restrict this transaction to the installed Mint release and signed Jammy archives.
# Mint 21's Software Sources writes official-package-repositories.list; other layouts
# are left to the operator. Files under /etc/apt are not rewritten by this action.
batch_update_packages() (
    local sources=/etc/apt/sources.list.d/official-package-repositories.list
    local codename workdir outstanding plan
    local -a updates=()
    if [[ ! -r $sources || ! -x /usr/bin/python3 ]] ||
        ! /usr/bin/python3 -I -c 'import apt, apt_pkg' 2>/dev/null; then
        warn 'Mint Software Sources or python3-apt is unavailable. Check Update Manager.'
        return 2
    fi
    codename=$(awk -F= '$1=="VERSION_CODENAME" {gsub(/"/,"",$2);print $2}' /etc/os-release)
    case $codename in vanessa|vera|victoria|virginia) ;; *) warn 'Unknown Mint 21 release; review updates in Update Manager.'; return 2;; esac
    outstanding=$(dpkg --audit) || return 1
    if [[ -n $outstanding ]]; then warn 'dpkg reports unfinished package work. Repair the package database first.'; return 2; fi

    workdir=$(mktemp -d /var/tmp/mint-security-updates.XXXXXXXX) || return 1
    trap 'rm -rf -- "$workdir"' EXIT
    mkdir -p "$workdir/lists" "$workdir/parts" || return 1
    chmod 0755 "$workdir" "$workdir/lists" "$workdir/parts" || return 1
    # Use the configured mirror URLs, with each distribution explicitly bound to
    # its archive keyring or signing-key fingerprint. Ignore PPAs and backports.
    /usr/bin/python3 -I - "$sources" "$codename" "$workdir/sources.list" <<'PY' || return 2
import pathlib
import re
import sys
from urllib.parse import urlsplit

source_file, codename, output = sys.argv[1:]
mint_key = "302F0738F465C1535761F965A6616109451BBBF2"
ubuntu_keyring = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
if not pathlib.Path(ubuntu_keyring).is_file():
    sys.exit("Ubuntu archive keyring missing. Review updates in Update Manager.")
lines = []
suites = set()
for raw in pathlib.Path(source_file).read_text().splitlines():
    line = raw.partition("#")[0].strip()
    match = re.fullmatch(r"deb\s+(?:\[([^\]]+)\]\s+)?(\S+)\s+(\S+)\s+(.+)", line)
    if not match:
        continue
    options, uri, suite, components = match.groups()
    if suite not in {"jammy", "jammy-updates", "jammy-security", codename}:
        continue
    # Never silently change explicit source restrictions, including arch=.
    if options:
        sys.exit("Custom APT source options detected. Review updates in Update Manager.")
    parsed = urlsplit(uri)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        sys.exit("Unsupported APT mirror URL. Review Software Sources.")
    allowed = {"main", "universe", "multiverse", "restricted"}
    key = ubuntu_keyring
    if suite == codename:
        allowed = {"main", "upstream", "import", "backport"}
        key = mint_key
    components = [value for value in components.split() if value in allowed]
    if components:
        lines.append(f"deb [signed-by={key}] {uri} {suite} {' '.join(components)}")
        suites.add(suite)
if not {codename, "jammy", "jammy-security"}.issubset(suites):
    sys.exit("Incomplete Mint/Jammy security sources. Review Software Sources.")
pathlib.Path(output).write_text("\n".join(lines) + "\n")
PY
    chmod 0644 "$workdir/sources.list" || return 1
    local -a options=(
        -o "Dir::Etc::sourcelist=$workdir/sources.list"
        -o "Dir::Etc::sourceparts=$workdir/parts"
        -o "Dir::State::lists=$workdir/lists"
        -o 'Dir::Cache::pkgcache=' -o 'Dir::Cache::srcpkgcache='
        -o APT::Update::Error-Mode=any
        -o APT::Get::AllowUnauthenticated=false
        -o Acquire::AllowInsecureRepositories=false
        -o Acquire::AllowDowngradeToInsecureRepositories=false
        -o Acquire::Check-Valid-Until=true
        -o Acquire::Retries=1 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20
        -o Acquire::Languages=none -o DPkg::Lock::Timeout=25
    )
    run apt-get "${options[@]}" update || return 1
    /usr/bin/python3 -I - "$workdir" "$codename" > "$workdir/targets" <<'PY' || return 1
import pathlib
import sys
import apt
import apt_pkg

workdir, codename = sys.argv[1:]
for key, value in {
    "Dir::Etc::sourcelist": f"{workdir}/sources.list",
    "Dir::Etc::sourceparts": f"{workdir}/parts",
    "Dir::State::lists": f"{workdir}/lists",
    "Dir::Cache::pkgcache": "",
    "Dir::Cache::srcpkgcache": "",
}.items():
    apt_pkg.config.set(key, value)
cache = apt.Cache()
for package in cache:
    current, candidate = package.installed, package.candidate
    if not current or not candidate or not package.is_upgradable or package._pkg.selected_state == apt_pkg.SELSTATE_HOLD:
        continue
    # A superseding Jammy update can contain a fix originally shipped in the
    # security pocket. Keep APT's newer candidate in that case.
    security = any(
        apt_pkg.version_compare(version.version, current.version) > 0
        and apt_pkg.version_compare(version.version, candidate.version) <= 0
        and any(o.trusted and o.origin == "Ubuntu" and o.archive == "jammy-security" for o in version.origins)
        for version in package.versions
    )
    targeted = candidate.source_name in {"chromium", "openssh", "sudo", "firefox", "thunderbird"}
    if (security or targeted) and any(
        o.trusted and (o.origin == "Ubuntu" and o.archive in {"jammy", "jammy-security", "jammy-updates"}
                       or o.origin.lower() == "linuxmint" and o.archive == codename)
        for o in candidate.origins
    ):
        name = package.shortname if candidate.architecture == "all" else package.fullname
        print(f"{name}={candidate.version}")
PY
    mapfile -t updates < "$workdir/targets"
    if (( ! ${#updates[@]} )); then say 'No eligible installed security or target-app updates found in the signed archives.'; return 0; fi
    plan=$(mktemp "$STATE/apt-plan-XXXXXXXX") || return 1
    options+=(--no-remove --no-install-recommends --only-upgrade
        -o APT::Get::allow-downgrades=false -o APT::Get::allow-change-held-packages=false
        -o Dpkg::Options::=--force-confold)
    apt-get "${options[@]}" --simulate install "${updates[@]}" > "$plan" || { cat "$plan"; return 1; }
    say "Selected ${#updates[@]} installed package update(s). Transaction details: $plan"
    run env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l UCF_FORCE_CONFFOLD=1 \
        apt-get "${options[@]}" --assume-yes install "${updates[@]}" </dev/null || return 1
    local target observed
    for target in "${updates[@]}"; do
        observed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' -- "${target%%=*}") || return 1
        [[ $observed == "installed ${target#*=}" ]] || { warn "Could not verify $target."; return 1; }
    done
    if [[ -e /var/run/reboot-required ]]; then say 'The system reports a reboot is needed. Schedule it after checking required services.'; fi
    return 0
)

batch_apps() {
    batch_step 'Install signed security and target-app updates' batch_update_packages
}

# Build a policy candidate in deterministic order. Additional pwquality snippets
# contribute stronger limits but their unrelated directives stay in their files.
batch_policy_candidate() {
    local kind=$1 main=$2
    shift 2
    awk -v mode="$kind" -v main="$main" '
        BEGIN {
            if (mode=="aging") {
                count=split("PASS_MAX_DAYS PASS_MIN_DAYS PASS_WARN_AGE", keys)
                bound["PASS_MAX_DAYS"]=90; bound["PASS_MIN_DAYS"]=1; bound["PASS_WARN_AGE"]=7
            } else {
                count=split("minlen minclass dcredit ucredit lcredit ocredit enforcing", keys)
                bound["minlen"]=14; bound["minclass"]=3; bound["enforcing"]=1
                bound["dcredit"]=0; bound["ucredit"]=0; bound["lcredit"]=0; bound["ocredit"]=0
            }
        }
        {
            line=$0; sub(/#.*/, "", line); gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
            fields=split(line,a, /[[:space:]=]+/); key=(mode=="quality" ? tolower(a[1]) : a[1])
            if (!(key in bound)) { if(FILENAME==main) print; next }
            if (fields!=2 || a[2] !~ /^-?[0-9]+$/) { bad=1; next }
            n=a[2]+0
            if (key=="PASS_MAX_DAYS") { if(n>=0 && n<bound[key]) bound[key]=n }
            else if (key ~ /credit$/) { if(n<bound[key]) bound[key]=n }
            else if (n>bound[key]) bound[key]=n
        }
        END {
            if(bad || (mode=="aging" && bound["PASS_MIN_DAYS"]>bound["PASS_MAX_DAYS"]) ||
               (mode=="quality" && (bound["minclass"]>4 || bound["enforcing"]!=1))) exit 2
            for(i=1;i<=count;i++) {
                key=keys[i]; print key (mode=="aging" ? " " : " = ") bound[key]
            }
        }
    ' "$@" "$main"
}

batch_install_candidate() {
    local candidate=$1 target=$2
    if ! cmp -s -- "$candidate" "$target"; then
        atomic_config_install "$candidate" "$target" || return 1
    fi
    cmp -s -- "$candidate" "$target" || return 1
}

batch_aging_defaults() {
    local target=/etc/login.defs candidate rc
    [[ -f $target && ! -L $target ]] || { warn 'Unexpected login.defs file.'; return 2; }
    candidate=$(mktemp "$STATE/aging-XXXXXXXX") || return 1
    batch_policy_candidate aging "$target" > "$candidate" || {
        rc=$?; warn 'Review malformed or conflicting password-aging defaults.'; return "$rc"
    }
    batch_install_candidate "$candidate" "$target"
}

# Accept the local pam-auth-update stack, including optional desktop keyrings.
# Custom controls and delegated/domain stacks need an administrator to check
# whether another module can bypass the local password check.
batch_pam_shape() {
    awk '
        { sub(/#.*/, ""); if (!NF) next }
        $1!="password" {bad=1; next}
        $2~/^(requisite|required)$/ && $3 ~ /(^|\/)pam_pwquality\.so$/ {
            if(stage!=0 || quality++) bad=1
            for(i=4;i<=NF;i++) if(tolower($i) ~ /^(conf|minlen|minclass|[dulo]credit|enforcing)=/) bad=1
            next
        }
        $2=="[success=1" && $3=="default=ignore]" && $4=="pam_unix.so" {
            if(stage!=0) bad=1
            token=0; for(i=5;i<=NF;i++) if($i=="use_authtok") token=1
            if(quality && !token) bad=1
            stage=1; next
        }
        $2=="requisite" && $3=="pam_deny.so" && stage==1 {stage=2; next}
        $2=="required" && $3=="pam_permit.so" && stage==2 {stage=3; next}
        $2=="optional" && stage==3 {next}
        {bad=1}
        END {if(bad || stage!=3) exit 2; print (quality ? "quality" : "unix")}
    ' "$1"
}

batch_password_quality() {
    local pam=/etc/pam.d/common-password target=/etc/security/pwquality.conf candidate rc file
    local -a snippets=()
    [[ -f $pam && ! -L $pam ]] || { warn 'The local password stack is unavailable.'; return 2; }
    candidate=$(mktemp "$STATE/password-policy-XXXXXXXX") || return 1
    local shape
    shape=$(batch_pam_shape "$pam") || { warn 'Custom or incomplete PAM stack. Review password policy manually.'; return 2; }
    if [[ $shape == quality ]]; then
        local module
        module=$(dpkg-query -L libpam-pwquality 2>/dev/null | awk '/\/pam_pwquality\.so$/ {print; exit}')
        if [[ ! -f $module ]]; then warn 'The configured PAM quality module is missing.'; return 2; fi
        [[ -f $target && ! -L $target && ! -L /etc/security/pwquality.conf.d ]] || return 2
        for file in /etc/security/pwquality.conf.d/*.conf; do
            [[ -e $file || -L $file ]] || continue
            [[ -f $file && ! -L $file ]] || { warn "Review unusual pwquality policy: $file"; return 2; }
            snippets+=("$file")
        done
        batch_policy_candidate quality "$target" "${snippets[@]}" > "$candidate" || {
            rc=$?; warn 'Review malformed or conflicting password-quality values.'; return "$rc"
        }
        batch_install_candidate "$candidate" "$target"
    else
        # The standard Mint common-password stack can enforce length through
        # pam_unix even when the optional pwquality module is absent.
        if ! awk '
            /^[[:space:]]*password[[:space:]]+\[success=1[[:space:]]+default=ignore\][[:space:]]+pam_unix\.so([[:space:]]|$)/ {
                found++; comment=""; line=$0
                pos=index(line,"#"); if(pos) { comment=substr(line,pos); line=substr(line,1,pos-1) }
                fields=split(line,args,/[[:space:]]+/); seen=0; obscure=0; hash=0
                for (i=1;i<=fields;i++) {
                    if (args[i] ~ /^minlen=/) {
                        value=substr(args[i],8)
                        if (seen++ || value !~ /^[0-9]+$/) bad=1
                        else if (value+0<14) sub(/minlen=[0-9]+/,"minlen=14",line)
                    }
                    if(args[i]=="obscure") obscure=1
                    if(args[i] ~ /^(yescrypt|sha512|sha256)$/) hash=1
                }
                if(!hash) bad=1
                sub(/[[:space:]]+$/, "", line)
                if(!obscure) line=line " obscure"
                if(!seen) line=line " minlen=14"
                print line (comment ? " " comment : ""); next
            }
            /^[[:space:]]*password[[:space:]]/ && /pam_unix\.so/ {bad=1}
            {print}
            END {exit (found!=1 || bad)}
        ' "$pam" > "$candidate"; then
            warn 'Review the custom PAM password stack. No supported enforcing profile found.'
            return 2
        fi
        batch_install_candidate "$candidate" "$pam" || return 1
        say 'Minimum password length enforced by pam_unix for ordinary local password changes; pwquality is not active.'
    fi
}

batch_account_permissions() {
    local path gid owner mode allowed wanted target_gid rc=0 shadow_gid metadata
    shadow_gid=$(getent group shadow | cut -d: -f3)
    [[ $shadow_gid =~ ^[0-9]+$ ]] || return 2
    for path in /etc/{passwd,group,shadow,gshadow}{,-} /etc/sudoers; do
        if [[ -L $path || ( -e $path && ! -f $path ) ]]; then
            warn "Review nonregular file: $path"; rc=1; continue
        fi
        [[ -e $path ]] || continue
        metadata=$(stat -c '%u %g %a' -- "$path") || return 1
        read -r owner gid mode <<< "$metadata" || return 1
        target_gid=0
        case $path in
            /etc/shadow*|/etc/gshadow*)
                allowed=0640
                # A root-only group is at least as restrictive as the shadow group.
                [[ $gid == 0 ]] || target_gid=$shadow_gid
                ;;
            /etc/sudoers) allowed=0440;;
            *) allowed=0644;;
        esac
        printf -v wanted '%o' "$((8#$mode & allowed))"
        if [[ $owner != 0 || $gid != "$target_gid" || $mode != "$wanted" ]]; then
            backup "$path" || return 1
            run chown "0:$target_gid" -- "$path" && run chmod "$wanted" -- "$path" || return 1
            [[ $(stat -c '%u:%g:%a' -- "$path") == "0:$target_gid:$wanted" ]] || return 1
        fi
    done
    if [[ -f /etc/sudoers ]]; then
        command -v visudo >/dev/null && visudo -c >/dev/null || { warn 'Review sudoers validation errors.'; return 1; }
    fi
    return "$rc"
}

batch_kernel_defaults() {
    local target=/etc/sysctl.d/90-cyberpatriot-batch.conf marker='# CyberPatriot Mint baseline'
    local configuration=$marker key value previous before i
    local -a keys=(kernel.randomize_va_space kernel.kptr_restrict fs.suid_dumpable fs.protected_hardlinks fs.protected_symlinks net.ipv4.icmp_echo_ignore_broadcasts)
    local -a values=(2 2 0 1 1 1) observed=()
    # Keep stronger runtime restrictions where Mint already supplies them.
    # Optional interfaces vary with the kernel and its security modules.
    local item minimum
    for item in kernel.yama.ptrace_scope:1 fs.protected_fifos:1 fs.protected_regular:1; do
        key=${item%:*}; minimum=${item#*:}
        [[ -e /proc/sys/${key//./\/} ]] || continue
        previous=$(sysctl -n "$key") || return 1
        [[ $previous =~ ^[0-3]$ ]] || { warn "Unexpected current value for $key."; return 2; }
        keys+=("$key")
        if (( previous > minimum )); then values+=("$previous"); else values+=("$minimum"); fi
    done
    if [[ -L $target || ( -e $target && ! -f $target ) ]]; then return 2; fi
    if [[ -e $target ]] && ! grep -Fxq "$marker" "$target"; then
        warn "Existing unrecognized policy file: $target"; return 2
    fi
    before=$(mktemp "$STATE/kernel-runtime-before-XXXXXXXX") || return 1
    for i in "${!keys[@]}"; do
        key=${keys[i]}; value=${values[i]}
        previous=$(sysctl -n "$key") || return 1
        observed+=("$previous")
        printf '%s=%s\n' "$key" "$previous" >>"$before" || return 1
        configuration+=$'\n'"$key=$value"
    done
    for i in "${!keys[@]}"; do
        if [[ ${observed[i]} != "${values[i]}" ]]; then
            run sysctl -q -w "${keys[i]}=${values[i]}" || { warn "Partial kernel changes; previous values: $before"; return 1; }
        fi
        [[ $(sysctl -n "${keys[i]}") == "${values[i]}" ]] || return 1
    done
    if ! cmp -s "$target" <(printf '%s\n' "$configuration"); then
        install_hardening_dropin "$target" "$configuration" || { warn "Live settings applied but persistence failed: $target"; return 1; }
    fi
}

batch_journal() {
    local target=/etc/systemd/journald.conf.d/90-cyberpatriot-storage.conf content effective journal_dir
    content=$'[Journal]\nStorage=persistent'
    systemctl is-active --quiet systemd-journald.service || { warn 'journald is inactive.'; return 2; }
    if [[ -L $target || ( -e $target && ! -f $target ) ]]; then return 2; fi
    if [[ -f $target ]] && ! cmp -s "$target" <(printf '%s\n' "$content"); then
        warn "Existing custom configuration in $target; review manually."; return 2
    fi
    if [[ ! -f $target ]]; then install_hardening_dropin "$target" "$content" || return 1; fi
    effective=$(systemd-analyze cat-config systemd/journald.conf | awk '
        /^[[:space:]]*\[/ { section=$0; gsub(/[[:space:]]/,"",section) }
        section=="[Journal]" && /^[[:space:]]*Storage[[:space:]]*=/ {
            sub(/^[^=]*=/,""); gsub(/[[:space:]]/,""); value=$0
        }
        END { print value }
    ') || return 1
    [[ $effective == persistent ]] || { warn 'A later journal policy overrides persistent storage.'; return 2; }
    journal_dir="/var/log/journal/$(cat /etc/machine-id)"
    # Check the active journal file, not just the configuration or an old
    # on-disk journal left behind by a previous boot.
    local pid
    pid=$(systemctl show --property=MainPID --value systemd-journald.service) || return 1
    if [[ $pid =~ ^[1-9][0-9]*$ ]] && find "/proc/$pid/fd" -maxdepth 1 -type l -lname "$journal_dir/system*.journal" -print -quit 2>/dev/null | grep -q .; then
        return 0
    fi
    run systemctl restart systemd-journald.service && run journalctl --flush || return 1
    pid=$(systemctl show --property=MainPID --value systemd-journald.service) || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] && find "/proc/$pid/fd" -maxdepth 1 -type l -lname "$journal_dir/system*.journal" -print -quit | grep -q . || { warn 'Could not verify an active persistent system journal.'; return 1; }
}

batch_installed_logger() {
    local unit=$1 state enabled
    state=$(systemctl show --property=LoadState --value "$unit") || return 1
    [[ $state == loaded ]] || { say "$unit is $state."; return 2; }
    enabled=$(systemctl is-enabled "$unit" 2>/dev/null) || :
    case $enabled in
        enabled) ;;
        disabled)
            printf '%s: %s, %s\n' "$unit" "$enabled" "$(systemctl is-active "$unit")" >> "$STATE/logging-before.txt" || return 1
            run systemctl enable "$unit" || return 1;;
        *) warn "$unit has a custom activation state: $enabled"; return 2;;
    esac
    if ! systemctl is-active --quiet "$unit"; then run systemctl start "$unit" || return 1; fi
    [[ $(systemctl is-enabled "$unit") == enabled ]] && systemctl is-active --quiet "$unit" || return 1
}

batch_disallow_blank_passwords() {
    local target=/etc/pam.d/common-auth candidate
    [[ -f $target && ! -L $target && -r /etc/shadow ]] || { warn 'Local authentication policy is unavailable.'; return 2; }
    candidate=$(mktemp "$STATE/common-auth-XXXXXXXX") || return 1
    # Edit only the pam_unix argument on the standard local-authentication line.
    # Keep PAM jump counts, other modules, comments and unrelated arguments.
    if ! awk '
        { text=$0; sub(/#.*/, "", text) }
        text ~ /^[[:space:]]*auth[[:space:]]/ && text ~ /(^|[[:space:]\/])pam_unix\.so([[:space:]]|$)/ {
            entries++
            if (text !~ /^[[:space:]]*auth[[:space:]]+\[success=1[[:space:]]+default=ignore\][[:space:]]+pam_unix\.so([[:space:]]|$)/) bad=1
            comment=substr($0,length(text)+1)
            while (match(text, /[[:space:]]+nullok(_secure)?([[:space:]]|$)/)) {
                text=substr(text,1,RSTART-1) " " substr(text,RSTART+RLENGTH)
            }
            print text comment; next
        }
        { print }
        END { if (bad || entries!=1) exit 2 }
    ' "$target" > "$candidate"; then
        warn 'Review the custom authentication stack for blank-password grants.'
        return 2
    fi
    if cmp -s "$target" "$candidate"; then return 0; fi
    if ! awk -F: '$2=="" {blank=1} END {exit blank}' /etc/shadow; then
        warn 'At least one local account has a blank password. Review users under 3, then rerun A.'
        return 2
    fi
    batch_install_candidate "$candidate" "$target"
}

batch_apparmor() {
    if [[ ! -r /sys/module/apparmor/parameters/enabled ]] ||
        ! grep -qx Y /sys/module/apparmor/parameters/enabled; then
        warn 'AppArmor is disabled at the kernel level. Review boot policy before enabling it.'
        return 2
    fi
    if [[ ! -r /sys/kernel/security/apparmor/profiles ]] ||
        ! grep -q ' (enforce)$' /sys/kernel/security/apparmor/profiles; then
        warn 'No enforce-mode profiles could be verified. Review AppArmor policies before loading them.'
        return 2
    fi
    batch_installed_logger apparmor.service
}

batch_os() {
    batch_step 'Block blank passwords in local PAM authentication' batch_disallow_blank_passwords
    batch_step 'Password length and quality' batch_password_quality
    batch_step 'Aging defaults for new accounts' batch_aging_defaults
    batch_step 'Account database and sudoers permissions' batch_account_permissions
    batch_step 'Kernel and filesystem protections' batch_kernel_defaults
    batch_step 'Persistent system journal' batch_journal
    batch_step 'System logging service' batch_installed_logger rsyslog.service
    batch_step 'Audit logging service' batch_installed_logger auditd.service
    batch_step 'AppArmor service and loaded profiles' batch_apparmor
}

batch_cleanup_packages() {
    local inventory="$BATCH_DIR/software-inventory.tsv" plan="$BATCH_DIR/software-removal-plan.txt"
    local name source status wanted essential protected before_version
    local -a targets=()
    # Restrict candidates to binary packages built from these two specific source packages.
    dpkg-query -W -f='${binary:Package}|${source:Package}|${db:Status-Status}|${db:Status-Want}|${Essential}|${Protected}|${Version}\n' |
        awk -F '|' '$3 == "installed" &&
          (($2 == "freeciv" && $1 ~ /^freeciv(:|[-]|$)/) ||
           ($2 == "ettercap" && $1 ~ /^ettercap(:|[-]|$)/)) {print}' > "$inventory" || return 1
    if [[ ! -s $inventory ]]; then say 'No installed Freeciv or Ettercap APT packages found.'; return 0; fi
    say "Installed candidates (name, source, state, selection, essential, protected, version):"
    cat -- "$inventory" || return 1
    [[ ${ROUND_REMOVE_SOFTWARE:-0} == 1 ]] || { say 'Check the README before removing either product.'; return 2; }
    while IFS='|' read -r name source status wanted essential protected before_version; do
        if [[ $wanted != install || $essential == yes || $protected == yes ]]; then
            warn "$name is held, protected, essential or pending a different operation. Review manually."
            return 2
        fi
        targets+=("$name")
    done < "$inventory"
    # APT's resolver may propose dropping another package to satisfy dependencies.
    # Require an exact plan, then use dpkg to remove precisely the reviewed names.
    # dpkg checks current dependencies under its lock and does not resolve conflicts
    # by silently removing a newly installed dependent.
    apt-get --simulate --no-auto-remove remove "${targets[@]}" > "$plan" || return 1
    if ! awk -F '|' 'NR==FNR {n=$1; sub(/:.*/, "", n); desired[n]=1; next}
        {split($0,a,/[[:space:]]+/); if(a[1]=="Inst" || a[1]=="Conf" || a[1]=="Purg") bad=1;
         if(a[1]=="Remv") {n=a[2]; sub(/:.*/, "", n); if(!(n in desired)) bad=1; seen[n]=1}}
        END {for(n in desired) if(!(n in seen)) bad=1; exit bad}' "$inventory" "$plan"; then
        warn "The APT plan differs from the approved package set. Review $plan."
        return 2
    fi
    run env DEBIAN_FRONTEND=noninteractive dpkg --no-act --remove "${targets[@]}" || return 1
    run env DEBIAN_FRONTEND=noninteractive dpkg --remove "${targets[@]}" || return 1
    # dpkg retains config-files records; packages without conffiles can disappear.
    local remaining
    remaining=$(dpkg-query -W -f='${binary:Package}|${db:Status-Status}\n') || return 1
    for name in "${targets[@]}"; do
        if awk -F '|' -v pkg="$name" '$1==pkg && $2!="config-files" && $2!="not-installed" {bad=1} END {exit !bad}' <<< "$remaining"; then
            warn "Removal did not verify for $name."
            return 1
        fi
    done
    say "Verified removal of ${#targets[@]} approved package(s)."
}

batch_cleanup_ftp() {
    local unit state load id enabled active related properties definition after
    local result=0 found=0
    local -a units=(vsftpd.socket proftpd.socket vsftpd.service proftpd.service pure-ftpd.service
                    pure-ftpd-mysql.service pure-ftpd-postgresql.service pure-ftpd-ldap.service inetutils-ftpd.service)
    if ! systemctl show --property=Version --value >/dev/null 2>&1; then
        warn 'Cannot query the running systemd manager for FTP services.'
        return 2
    fi
    local inventory="$BATCH_DIR/ftp-units.tsv"
    printf 'Unit\tState\tStartup\n' > "$inventory" || return 1
    for unit in "${units[@]}"; do
        properties=$(systemctl show -p LoadState -p Id -p ActiveState -p UnitFileState \
            -p ConsistsOf -p BoundBy -p RequiredBy -p PropagatesStopTo "$unit") || {
            [[ $properties == *'LoadState=not-found'* ]] && continue
            warn "Could not inspect $unit."; return 1
        }
        load=$(sed -n 's/^LoadState=//p' <<< "$properties")
        [[ $load != not-found ]] || continue
        active=$(sed -n 's/^ActiveState=//p' <<< "$properties")
        enabled=$(sed -n 's/^UnitFileState=//p' <<< "$properties")
        id=$(sed -n 's/^Id=//p' <<< "$properties")
        printf '%s\t%s\t%s\n' "$unit" "$active" "$enabled" >> "$inventory" || return 1
        if [[ $active == inactive && ( $enabled == disabled || $enabled == masked ) ]]; then continue; fi
        found=1
        say "$unit: $active, startup ${enabled:-unknown}"
        if [[ ${ROUND_STOP_FTP:-0} != 1 ]]; then result=2; continue; fi
        if [[ $load != loaded || $id != "$unit" || ! $enabled =~ ^(enabled|enabled-runtime|disabled)$ ]]; then
            warn "Review $unit manually (alias, generated, static, masked or unknown unit state)."
            result=2; continue
        fi
        definition=$(systemctl cat -- "$unit") || return 1
        related=$(sed -nE 's/^(ConsistsOf|BoundBy|RequiredBy|PropagatesStopTo)=(.+)/\2/p' <<< "$properties")
        # "Also=" in an [Install] section can disable other units as a side effect.
        if [[ -n $related ]] || grep -Eq '^[[:space:]]*Also[[:space:]]*=[[:space:]]*[^[:space:]]' <<< "$definition"; then
            warn "Other units may be affected by stopping/disabling $unit. Review manually."
            result=2; continue
        fi
        if [[ $enabled == enabled-runtime ]]; then
            run systemctl --runtime disable --now "$unit" || return 1
        else
            run systemctl disable --now "$unit" || return 1
        fi
        after=$(systemctl show -p ActiveState -p UnitFileState "$unit") || return 1
        grep -Fxq 'ActiveState=inactive' <<< "$after" &&
            grep -Eq '^UnitFileState=(disabled|masked)$' <<< "$after" || {
                warn "FTP state did not verify for $unit."; return 1
            }
    done
    if (( ! found )); then say 'No enabled or active known standalone FTP service/socket found.'; fi
    return "$result"
}

batch_cleanup_media() {
    local list="$BATCH_DIR/media-paths.nul" report="$BATCH_DIR/mp3-review.txt" path
    local count=0 moved=0 failed=0
    [[ -d /home && ! -L /home ]] || { warn 'Expected a local /home directory.'; return 2; }
    # Capture one complete inventory before the first move. NUL handles all filenames.
    if ! find -P /home -xdev -type f -iname '*.mp3' -print0 > "$list"; then
        warn 'MP3 inventory did not finish. Review skipped paths.'
        return 1
    fi
    : > "$report" || return 1
    while IFS= read -r -d '' path; do
        printf '%q\n' "$path" >> "$report" || return 1
        ((count+=1))
    done < "$list"
    if (( ! count )); then say 'No MP3 files found on the /home filesystem.'; return 0; fi
    say "Found $count MP3 file(s) on the /home filesystem. Inventory: $report"
    [[ ${ROUND_QUARANTINE_MP3:-0} == 1 ]] || return 2
    command -v python3 >/dev/null || { warn 'Python 3 is required for quarantine.'; return 2; }
    while IFS= read -r -d '' path; do
        if quarantine_mp3_path "$path"; then ((moved+=1)); else ((failed+=1)); fi
    done < "$list"
    say "Quarantined $moved of $count file(s). Original paths are recorded in each quarantine directory."
    (( ! failed ))
}

batch_cleanup() {
    batch_step 'Ettercap and Freeciv packages' batch_cleanup_packages
    batch_step 'Standalone FTP services and sockets' batch_cleanup_ftp
    batch_step 'MP3 files in local home directories' batch_cleanup_media
}

batch_ssh_empty_passwords() {
    local target=/etc/ssh/sshd_config current before proposed service_state
    command -v sshd >/dev/null || { say 'OpenSSH server is absent.'; return 2; }
    [[ -f $target && ! -L $target ]] || { say "Review $target manually."; return 2; }
    sshd -t -f "$target" || { warn 'Existing sshd configuration cannot be validated.'; return 1; }
    current=$(sshd -T -f "$target") || return 1
    if grep -qx 'permitemptypasswords no' <<< "$current"; then
        say 'Global SSH policy already rejects empty passwords. Review Match exceptions separately.'
        return 0
    fi
    service_state=$(systemctl show -p ActiveState --value ssh.service) || return 1
    case $service_state in active|inactive|failed) ;; *) say 'SSH service is transitioning. Retry after it settles.'; return 2;; esac
    before=$(mktemp "$STATE/sshd-before-XXXXXXXX") || return 1
    cp -a -- "$target" "$before" || return 1
    proposed=$(mktemp "$STATE/sshd-proposed-XXXXXXXX") || return 1
    # OpenSSH uses the first global value. Preserve includes, Match blocks and other settings.
    { printf '%s\n' 'PermitEmptyPasswords no' && cat -- "$before"; } > "$proposed" || return 1
    sshd -t -f "$proposed" && current=$(sshd -T -f "$proposed") &&
        grep -qx 'permitemptypasswords no' <<< "$current" || return 1
    cmp -s -- "$target" "$before" || { warn 'SSH configuration changed during review.'; return 1; }
    if atomic_config_install "$proposed" "$target" &&
       sshd -t -f "$target" && current=$(sshd -T -f "$target") &&
       grep -qx 'permitemptypasswords no' <<< "$current" &&
       { [[ $service_state != active ]] || run systemctl reload ssh.service; }; then
        say 'Verified the global SSH empty-password policy. Review Match exceptions separately.'
        return 0
    fi
    warn "SSH change failed. Restoring the previous configuration from $before."
    if ! atomic_config_install "$before" "$target" || ! sshd -t -f "$target"; then
        warn "Restore failed. Inspect $target and $before at the console."
    elif [[ $service_state == active ]]; then
        run systemctl reload ssh.service || warn 'Restored SSH configuration needs a manual reload.'
    fi
    return 1
}

batch_lightdm_guest_disabled() {
    local values=$1
    grep -qx 'allow-guest=false' <<< "$values" &&
        ! grep -Eq '^(autologin-guest|greeter-allow-guest)=true$' <<< "$values"
}

batch_lightdm_guest() {
    local config normalized seat
    command -v lightdm >/dev/null || { say 'LightDM is absent.'; return 2; }
    if [[ ! -r /etc/X11/default-display-manager ]] ||
        ! grep -Eq '/lightdm$' /etc/X11/default-display-manager; then
        say 'LightDM is not the configured display manager.'; return 2
    fi
    config=$(env -u XDG_CONFIG_DIRS -u XDG_DATA_DIRS lightdm --show-config 2>&1) || return 1
    normalized=$(lightdm_normalize <<< "$config") &&
        lightdm_single_seat <<< "$normalized" || { say 'Custom LightDM seat configuration. Use D to review.'; return 2; }
    seat=$(lightdm_seat_values <<< "$normalized") || return 1
    if grep -qx 'autologin-guest=true' <<< "$seat"; then
        say 'Guest autologin is configured. Verify the README, then use D to change it.'; return 2
    fi
    if batch_lightdm_guest_disabled "$seat"; then say 'LightDM guest sessions are disabled.'; return 0; fi
    # Use the same candidate validation, atomic update and rollback as menu D.
    lightdm_menu guest-only || return 1
    config=$(env -u XDG_CONFIG_DIRS -u XDG_DATA_DIRS lightdm --show-config 2>&1) &&
        normalized=$(lightdm_normalize <<< "$config") &&
        lightdm_single_seat <<< "$normalized" &&
        seat=$(lightdm_seat_values <<< "$normalized") && batch_lightdm_guest_disabled "$seat" || {
        warn 'Guest policy did not verify. Review the LightDM configuration under D.'
        return 2
    }
}

batch_has_external_listener() {
    # ss -H -n -l -t -u: Netid State Recv-Q Send-Q LocalEndpoint PeerEndpoint.
    # Treat any unrecognized local endpoint as externally reachable.
    awk 'NF && $5 !~ /^127\.[0-9]+\.[0-9]+\.[0-9]+(%[^:]*)?:[0-9]+$/ && $5 !~ /^\[::1(%[^]]*)?\]:[0-9]+$/ {found=1}
        END {exit !found}'
}

batch_ufw() {
    local status sockets tool rules forwarding v6forwarding plan=${BATCH_UFW_PORTS:-} port
    local -a ports=()
    command -v ufw >/dev/null || { say 'UFW is absent. Install it under 8 if required.'; return 2; }
    status=$(ufw status) || return 1
    if grep -qx 'Status: active' <<< "$status"; then
        status=$(ufw status verbose) || return 1
        local inbound_policy=restrictive configured
        if ! grep -Eq '^Default: (deny|reject) \(incoming\)' <<< "$status"; then
            if ! grep -Eq '^Default: allow \(incoming\)' <<< "$status"; then
                warn 'Unrecognized UFW inbound policy. Review under 6.'; return 2
            fi
            if [[ -z $plan || -n ${SSH_CONNECTION:-}${SSH_CLIENT:-} ]]; then
                warn 'Inbound default is allow. From the VM console set required ports under R and rerun A.'
                return 2
            fi
            inbound_policy=permissive
        fi
        if [[ -n $plan && $plan != none ]]; then
            read -r -a ports <<< "$plan"
            for port in "${ports[@]}"; do valid_port "$port" || return 1; done
            configured=$(ufw show added) || return 1
            for port in "${ports[@]}"; do
                grep -Fxq "ufw allow $port" <<< "$configured" && continue
                backup /etc/ufw || return 1
                run ufw allow "$port" || return 1
            done
        fi
        if [[ $inbound_policy == permissive ]]; then
            backup /etc/ufw && backup /etc/default/ufw || return 1
            run ufw default deny incoming || return 1
            status=$(ufw status verbose) && grep -Eq '^Default: deny \(incoming\)' <<< "$status" || return 1
        fi
        say 'UFW is active with a restrictive incoming default. Test required connectivity after any rule changes.'
        return 0
    fi
    grep -qx 'Status: inactive' <<< "$status" || { warn 'Unrecognized UFW status.'; return 1; }
    if [[ -n ${SSH_CONNECTION:-}${SSH_CLIENT:-} ]]; then say 'Run from the VM console to activate UFW.'; return 2; fi
    forwarding=$(sysctl -n net.ipv4.ip_forward) || return 1
    v6forwarding=0
    if [[ -e /proc/sys/net/ipv6/conf/all/forwarding ]]; then
        v6forwarding=$(sysctl -n net.ipv6.conf.all.forwarding) || return 1
    fi
    if [[ $forwarding != 0 || $v6forwarding != 0 ]]; then
        say 'Forwarding is active. Review routed traffic under 6.'; return 2
    fi
    for tool in nft iptables-save ip6tables-save; do
        command -v "$tool" >/dev/null || continue
        if [[ $tool == nft ]]; then
            rules=$(nft list ruleset) || return 1
            if [[ -n $rules ]]; then say 'An nftables ruleset exists. Review firewall ownership under 6.'; return 2; fi
        else
            rules=$("$tool") || return 1
            if grep -Eq '^(-A |:[^ ]+ (DROP|REJECT|-))' <<< "$rules"; then
                say 'Existing packet-filter rules require review under 6.'; return 2
            fi
        fi
    done
    if [[ -z $plan ]]; then
        sockets=$(ss -H -lntu) || return 1
        if batch_has_external_listener <<< "$sockets"; then
            say 'Network services are listening. Set required ports under R and rerun A, or configure UFW under 6.'
            return 2
        fi
    elif [[ $plan != none ]]; then
        [[ $plan != *$'\n'* ]] || { warn 'Specify UFW ports on one line.'; return 1; }
        read -r -a ports <<< "$plan"
        (( ${#ports[@]} )) || { warn 'Empty UFW port list. Use none for a confirmed workstation-only image.'; return 1; }
        for port in "${ports[@]}"; do valid_port "$port" || { warn "Invalid approved UFW port: $port"; return 1; }; done
    fi
    if ! grep -Eq '^DEFAULT_OUTPUT_POLICY="ACCEPT"$' /etc/default/ufw ||
       ! grep -Eq '^DEFAULT_INPUT_POLICY="(DROP|REJECT)"$' /etc/default/ufw; then
        say 'Nonstandard firewall defaults. Review the intended policy under 6.'; return 2
    fi
    backup /etc/ufw && backup /etc/default/ufw || return 1
    for port in "${ports[@]}"; do
        run ufw allow "$port" || { warn 'One or more rules may already be saved. Review under 6.'; return 1; }
    done
    run ufw --force enable || { warn 'Activation failed. Verify UFW state and saved rules under 6.'; return 1; }
    status=$(ufw status) || return 1
    grep -qx 'Status: active' <<< "$status" || { warn 'UFW activation did not verify.'; return 1; }
    say 'UFW is active. Test required connectivity from another machine.'
}

batch_firewall_logging() {
    local status
    command -v ufw >/dev/null || { say 'UFW is absent.'; return 2; }
    status=$(ufw status verbose) || return 1
    if ! grep -qx 'Status: active' <<< "$status"; then say 'Enable UFW before configuring its logging.'; return 2; fi
    if grep -Eq '^Logging: on([[:space:]]|$)' <<< "$status"; then return 0; fi
    grep -qx 'Logging: off' <<< "$status" || { warn 'Unrecognized UFW logging state.'; return 2; }
    backup /etc/ufw && run ufw logging low || return 1
    status=$(ufw status verbose) && grep -Eq '^Logging: on([[:space:]]|$)' <<< "$status" || return 1
}

batch_network() {
    batch_step 'SSH empty passwords (global policy)' batch_ssh_empty_passwords
    batch_step 'Mint guest sessions (LightDM)' batch_lightdm_guest
    batch_step 'Firewall (UFW)' batch_ufw
    batch_step 'Firewall logging' batch_firewall_logging
}

# Round-specific decisions persist only while this menu is open.
round_settings() {
    local ports port
    local -a port_list=()
    while :; do
        say ''
        say 'Round settings | choose only what this image README permits'
        printf '  1  Remove installed Ettercap and Freeciv APT packages   [%s]\n' "$(batch_toggle_label "$ROUND_REMOVE_SOFTWARE")"
        printf '  2  Stop and disable dedicated FTP services              [%s]\n' "$(batch_toggle_label "$ROUND_STOP_FTP")"
        printf '  3  Quarantine all MP3s under /home after forensics      [%s]\n' "$(batch_toggle_label "$ROUND_QUARANTINE_MP3")"
        printf '  4  Required inbound ports                              [%s]\n' "${BATCH_UFW_PORTS:-detect conflicts}"
        say '  B  Back to main menu'
        key 'Select: ' || return
        case $KEY in
            1) ROUND_REMOVE_SOFTWARE=$((1 - ROUND_REMOVE_SOFTWARE));;
            2) ROUND_STOP_FTP=$((1 - ROUND_STOP_FTP));;
            3) ROUND_QUARANTINE_MP3=$((1 - ROUND_QUARANTINE_MP3));;
            4)
                say 'At the VM console, list every required inbound port, e.g. 22/tcp 443/tcp.'
                say 'This authorizes A to allow those ports before applying a default-deny inbound policy.'
                say 'Use none if the README requires no inbound ports, or auto to reset.'
                prompt ports 'Ports (blank keeps current setting): ' || return
                case $ports in
                    '') continue;;
                    auto) BATCH_UFW_PORTS='';;
                    none) BATCH_UFW_PORTS=none;;
                    *)
                        read -r -a port_list <<< "$ports"
                        if (( ! ${#port_list[@]} )); then continue; fi
                        for port in "${port_list[@]}"; do
                            if ! valid_port "$port"; then warn "Invalid port: $port"; continue 2; fi
                        done
                        BATCH_UFW_PORTS="${port_list[*]}"
                        ;;
                esac;;
            b|q) return;;
        esac
    done
}

batch_toggle_label() {
    if (( $1 )); then printf 'approved'; else printf 'review only'; fi
}

batch_step() {
    local label=$1 detail status result=0 reason=''
    shift
    ((batch_number+=1))
    printf -v detail '%s/%02d.log' "$BATCH_DIR" "$batch_number"
    printf '  %2d. %s ... ' "$batch_number" "$label"
    if ! (umask 077; : > "$detail"); then
        warn 'Could not open step log; action skipped.'
        ((batch_failed+=1)); return 1
    fi
    if ! log "BEGIN $label ($detail)"; then
        warn 'Could not open action log; action skipped.'
        ((batch_failed+=1)); return 1
    fi
    # A batch action never borrows input from the menu. Its exit code and
    # diagnostic output are recorded before moving on to independent actions.
    ( "$@" ) </dev/null >"$detail" 2>&1 || result=$?
    case $result in
        0) status=DONE; ((batch_done+=1));;
        2) status=REVIEW; ((batch_review+=1));;
        *) status=FAILED; ((batch_failed+=1));;
    esac
    printf '%s\n' "$status"
    if [[ $status != DONE ]]; then
        reason=$(tail -n 1 "$detail" | LC_ALL=C tr '\t\r' '  ' | cat -v | cut -c 1-220)
        [[ -z $reason ]] || printf '      %s\n' "$reason"
        printf '      Details: %s\n' "$detail"
    fi
    printf '%s\t%s\t%s\t%s\n' "$status" "$label" "${detail##*/}" "$reason" >> "$BATCH_DIR/results.tsv" &&
        log "$status $label (exit $result)" || { warn "Could not record final outcome: $label"; ((batch_failed+=1)); return 1; }
    return 0
}

batch_cron_permissions() {
    local path mode owner allowed=0 review=0
    for path in /etc/crontab /etc/cron.d /etc/cron.{hourly,daily,weekly,monthly}; do
        [[ -e $path || -L $path ]] || continue
        if [[ -L $path || ( $path == /etc/crontab && ! -f $path ) || ( $path != /etc/crontab && ! -d $path ) ]]; then
            warn "Unusual cron path: $path"; review=1; continue
        fi
        read -r owner mode < <(stat -c '%u %a' -- "$path") || return 1
        if [[ $owner != 0 ]]; then warn "Review non-root owner before trusting $path."; review=1; continue; fi
        if (( 8#$mode & 0022 )); then
            # Only change the mode of this inode, so record metadata instead of
            # copying an entire directory of potentially untrusted jobs.
            printf '%s\t%s\n' "$path" "$mode" >>"$BATCH_DIR/cron-modes-before.tsv" || return 1
            run chmod go-w -- "$path" || return 1
            mode=$(stat -c %a -- "$path") || return 1
            (( (8#$mode & 0022) == 0 )) || return 1
        fi
        ((allowed+=1))
    done
    say "Checked $allowed root-owned cron paths."
    if (( review )); then warn 'Unusual cron paths require manual review; see this log.'; return 2; fi
}

batch_audit() {
    batch_step 'Protect system cron schedules from unprivileged writes' batch_cron_permissions
    batch_step 'Inventory listeners, startup settings and local policy' audit
}

run_default_pass() {
    local BATCH_DIR batch_done=0 batch_review=0 batch_failed=0 batch_number=0
    BATCH_DIR=$(mktemp -d "$STATE/pass-XXXXXXXX") || { warn 'Could not create the run report.'; return 1; }
    printf 'Status\tTask\tLog\tReason\n' > "$BATCH_DIR/results.tsv" || return 1
    log "Default pass: $BATCH_DIR; remove-software=$ROUND_REMOVE_SOFTWARE; stop-ftp=$ROUND_STOP_FTP; quarantine-mp3=$ROUND_QUARANTINE_MP3; UFW ports=${BATCH_UFW_PORTS:-auto}" || return 1
    say "Running Mint defaults. Logs: $BATCH_DIR"
    say 'Software updates run last and can restart services. Each step prints its result.'
    batch_os
    batch_cleanup
    batch_network
    batch_audit
    batch_apps
    printf '\nDone: %d   Review: %d   Failed: %d\n' "$batch_done" "$batch_review" "$batch_failed"
    say "Results: $BATCH_DIR/results.tsv"
    if [[ -e /run/reboot-required ]]; then say 'A package requested a reboot. Schedule it after checking required services.'; fi
    (( batch_failed == 0 ))
}

show_main_menu() {
    cat <<'MENU'

CyberPatriot | Linux Mint 21

    A  Run default hardening now     R  Round settings
       Applies local policy, networking, logging and software updates.

  Review
    3  Users                         1  System inventory
    F  Find files

  Hardening
    2  Extra hardening               4  Password policy
    5  SSH                           6  Firewall
    7  Services                      8  Updates & packages
    9  File permissions              D  Desktop login
    K  Kernel settings               J  Logging & AppArmor

    B  Backups                       Q  Quit

MENU
}

main() {
    local arg
    for arg in "$@"; do
        case $arg in
            --help|-h)
                say 'Usage: sudo bash cyberpatriot-mint21.sh'
                say 'Press A to run default hardening. R sets optional README-specific cleanup and required ports.'
                return 0
                ;;
            *) warn "Unknown option: $arg"; return 2;;
        esac
    done
    (( EUID == 0 )) || {
        warn 'Run with sudo bash cyberpatriot-mint21.sh'
        return 1
    }
    if ! mint_supported /etc/os-release; then
        warn 'This script requires Linux Mint 21.x with the Ubuntu Jammy base; no changes made.'
        return 1
    fi
    local dependency
    for dependency in awk grep sed cp mktemp getent id pgrep flock; do
        command -v "$dependency" >/dev/null || {
            warn "Missing dependency: $dependency"
            return 1
        }
    done
    local configured_min
    configured_min=$(awk '$1=="UID_MIN" {v=$2} END {print v}' /etc/login.defs)
    [[ $configured_min =~ ^[0-9]+$ ]] && (( configured_min >= 1000 )) && UID_MIN=$configured_min
    [[ -t 0 && -t 1 ]] || {
        warn 'Interactive mode requires a terminal.'
        return 1
    }

    if [[ ! -e /run/cyberpatriot-helper ]]; then
        mkdir -m 0700 /run/cyberpatriot-helper || return 1
    fi
    if [[ -L /run/cyberpatriot-helper || ! -d /run/cyberpatriot-helper || $(stat -c '%u:%a' /run/cyberpatriot-helper) != 0:700 ]]; then
        warn 'Unexpected lock-directory ownership/type/mode.'
        return 1
    fi
    [[ ! -L /run/cyberpatriot-helper/session.lock ]] || return 1
    exec 9>/run/cyberpatriot-helper/session.lock || return 1
    flock -n 9 || {
        warn 'Another helper is already running.'
        return 1
    }
    [[ -d /var/backups && ! -L /var/backups ]] || {
        warn '/var/backups is unavailable.'
        return 1
    }
    STATE=$(mktemp -d /var/backups/cyberpatriot-XXXXXXXX) || return 1
    mkdir -m 0700 "$STATE/backups" || return 1
    log 'Session started' || return 1
    trap 'printf "\nStopped. Backups and logs: %s\n" "$STATE"; exit 130' INT TERM
    say "Linux Mint 21.x helper | backups and reports: $STATE"
    say 'Press a key to select. Follow the image README.'
    while :; do
        show_main_menu
        key 'Select: ' || break
        case $KEY in
            a) run_default_pass;;
            r) round_settings;;
            1) audit_menu;;
            2) extra_hardening_menu;;
            3) users_menu;;
            4) password_menu;;
            5) ssh_menu;;
            6) firewall_menu;;
            7) services_menu;;
            8) packages_menu;;
            9) permissions_menu;;
            d) lightdm_menu;;
            k) sysctl_menu;;
            f) file_audit_menu;;
            j) logging_menu;;
            b)
                say "Backups: $STATE/backups | actions: $STATE/actions.log"
                say 'Each backup item-* folder has path.txt and original (or ABSENT). These are first-seen originals per path.'
                say 'SSH and LightDM also keep copies from immediately before each edit.'
                say 'No automatic global restore. Restoring files does not undo packages, live firewall/kernel state or account side effects.'
                ;;
            q) break;;
            *) say 'Choose one of the displayed keys.';;
        esac
    done
    say "Finished. Backups and reports: $STATE"
}

atomic_config_install() {
    local candidate=$1 target=$2 staged
    if [[ ! -f "$candidate" || -L "$candidate" || ! -f "$target" || -L "$target" ]]; then
        warn 'Atomic configuration installation requires regular, non-symlink files.'
        return 1
    fi
    backup "$target" || {
        warn "Backup failed; $target left unchanged."
        return 1
    }
    staged=$(mktemp "${target%/*}/.cyberpatriot-config.XXXXXXXX") || return 1
    if ! cp -a -- "$target" "$staged" || ! cat "$candidate" > "$staged"; then
        warn "Could not stage $target; original left unchanged."
        rm -f -- "$staged"
        return 1
    fi
    if ! run mv -f -- "$staged" "$target"; then
        warn "Could not install $target; inspect it before continuing."
        rm -f -- "$staged"
        return 1
    fi
}

ssh_menu() {
    local target=/etc/ssh/sshd_config
    local begin='# BEGIN CYBERPATRIOT HELPER SSH'
    local end='# END CYBERPATRIOT HELPER SSH'
    local additions='' candidate rollback effective key expected actual failed=0 active=0
    if [[ ! -x /usr/sbin/sshd || ! -f "$target" || -L "$target" ]]; then
        warn 'OpenSSH server or its regular configuration file is unavailable. This menu does not install it.'
        return
    fi
    say 'SSH changes can break required access. Use the VM local console and read its README first.'
    say 'Existing helper settings are retained; selected settings replace their previous values.'
    confirm 'I have working local console access and have checked the required SSH access' || return
    confirm 'Disable root SSH login (PermitRootLogin no)?' && additions+=$'PermitRootLogin no\n'
    confirm 'Disallow empty SSH passwords (PermitEmptyPasswords no)?' && additions+=$'PermitEmptyPasswords no\n'
    confirm 'Disable SSH X11 forwarding (may break required graphical forwarding)?' && additions+=$'X11Forwarding no\n'
    confirm 'Disable SSH TCP forwarding? This can break tunnels or SSH jump hosts.' && additions+=$'AllowTcpForwarding no\n'
    confirm 'Limit SSH authentication attempts per connection to 3?' && additions+=$'MaxAuthTries 3\n'
    if confirm 'Disable password AND keyboard-interactive SSH authentication?'; then
        say 'This can lock out authorized users without working SSH keys. Existing sessions do not prove a new login will work.'
        if confirm 'I have successfully tested a NEW key-based login for every required SSH user'; then
            additions+=$'PasswordAuthentication no\nKbdInteractiveAuthentication no\n'
        fi
    fi
    [[ -n "$additions" ]] || {
        say 'No SSH settings selected.'
        return
    }
    candidate=$(mktemp /tmp/cyberpatriot-ssh.XXXXXXXX) || return

    if ! awk -v begin="$begin" -v end="$end" -v additions="$additions" '
        BEGIN {
            n=split(additions, selected, "\n")
            for(i=1;i<=n;i++) {
                split(selected[i], words, /[[:space:]]+/)
                chosen[tolower(words[1])]=1
            }
        }
        $0==begin {
            if(inside || seen++) { bad=1; exit 1 }
            inside=1
            next
        }
        $0==end {
            if(!inside) { bad=1; exit 1 }
            inside=0
            next
        }
        inside {
            if(!chosen[tolower($1)]) old=old $0 "\n"
            next
        }
        { body=body $0 "\n" }
        END {
            if(bad || inside) exit 1
            print begin
            printf "%s", additions
            printf "%s", old
            print end
            printf "%s", body
        }
    ' "$target" > "$candidate"; then
        warn 'Malformed or duplicate helper SSH block; inspect the file manually.'
        rm -f -- "$candidate"
        return
    fi
    say 'Proposed SSH configuration changes:'
    diff -u -- "$target" "$candidate" || :
    say 'Match sections can override global options. Review per-user exceptions separately.'
    confirm 'Apply this SSH change?' || {
        rm -f -- "$candidate"
        return
    }
    if ! /usr/sbin/sshd -t -f "$target"; then
        warn 'The existing SSH configuration fails validation. Repair it before using this menu.'
        rm -f -- "$candidate"
        return
    fi
    if ! /usr/sbin/sshd -t -f "$candidate"; then
        warn 'Proposed SSH configuration failed validation; original left unchanged.'
        rm -f -- "$candidate"
        return
    fi
    effective=$(/usr/sbin/sshd -T -f "$candidate") || {
        warn 'Could not inspect effective SSH settings; original left unchanged.'
        rm -f -- "$candidate"
        return
    }
    while read -r key expected; do
        [[ -n "$key" ]] || continue
        actual=$(awk -v key="${key,,}" '$1==key {print $2; exit}' <<< "$effective")
        [[ "$actual" == "$expected" ]] || {
            warn "SSH effective value mismatch for $key; original left unchanged."
            failed=1
        }
    done <<< "$additions"
    (( failed == 0 )) || { rm -f -- "$candidate"; return; }
    backup "$target" || { rm -f -- "$candidate"; return; }
    rollback=$(mktemp "$STATE/ssh-before.XXXXXXXX") || {
        rm -f -- "$candidate"
        return
    }
    if ! cp -a -- "$target" "$rollback"; then
        warn 'Could not create the immediate SSH rollback copy.'
        rm -f -- "$candidate" "$rollback"
        return
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh.service; then
        active=1
    fi
    if ! atomic_config_install "$candidate" "$target"; then
        warn 'SSH installation failed; inspect the configuration before proceeding.'
        rm -f -- "$candidate"
        return
    fi
    if ! /usr/sbin/sshd -t || ! effective=$(/usr/sbin/sshd -T); then failed=1; fi
    if (( failed == 0 && active )); then
        run systemctl reload ssh.service || failed=1
    fi
    if (( failed )); then
        warn 'SSH validation or reload failed. Restoring the exact file from before this action.'
        if cp -a -- "$rollback" "$target" && /usr/sbin/sshd -t; then
            if (( active )); then
                run systemctl reload ssh.service || warn 'Original restored, but SSH reload failed; inspect ssh.service from the console.'
            fi
        else
            warn "Automatic SSH restoration failed. Recovery copy: $rollback"
        fi
    else
        say 'SSH configuration saved and validated. Effective global settings:'
        awk '$1 ~ /^(permitrootlogin|permitemptypasswords|x11forwarding|maxauthtries|passwordauthentication|kbdinteractiveauthentication)$/ {print}' <<< "$effective"
        (( active )) || say 'SSH was not active under systemd; it has not been started. Validate any manually launched SSH service separately.'
        say 'Test a NEW SSH login while keeping the local console available.'
    fi
    rm -f -- "$candidate"
}

password_age_user() {
    local user=$1 minimum maximum warning
    eligible_user "$user" || return 1
    chage -l -- "$user" || return 1
    say 'A lower maximum can immediately expire an old password and break required logins or scheduled jobs.'
    prompt minimum 'Minimum password age in days [1]: ' 1 || return 1
    prompt maximum 'Maximum password age in days [90]: ' 90 || return 1
    prompt warning 'Warning days before expiry [7]: ' 7 || return 1
    if [[ ! "$minimum" =~ ^[0-9]{1,5}$ || ! "$maximum" =~ ^[0-9]{1,5}$ || ! "$warning" =~ ^[0-9]{1,5}$ ]]; then
        warn 'Enter whole numbers from 0 through 99999.'
        return
    fi
    minimum=$((10#$minimum))
    maximum=$((10#$maximum))
    warning=$((10#$warning))
    if (( maximum < 1 || minimum > maximum || warning > maximum )); then
        warn 'Maximum must be positive; minimum and warning must not exceed maximum.'
        return
    fi
    confirm "Apply min=$minimum, max=$maximum, warning=$warning to $user?" || return 1
    account_backup || return 1
    run chage -m "$minimum" -M "$maximum" -W "$warning" -- "$user" || return 1
    chage -l -- "$user"
}

password_menu() {
    local minimum maximum warning length candidate target override
    say ''
    say 'Password policy'
    say '  F  Aging for new accounts        Q  Password quality'
    say '  B  Back'
    key 'Select: ' || return
    case $KEY in
        f)
            target=/etc/login.defs
            [[ -f "$target" && ! -L "$target" ]] || {
                warn 'login.defs must be a regular, non-symlink file.'
                return
            }
            say 'These defaults affect newly created accounts. Existing accounts need the separate aging action.'
            prompt minimum 'Minimum password age in days (0 allows changes at any time) [1]: ' 1 || return
            prompt maximum 'Maximum password age in days [90]: ' 90 || return
            prompt warning 'Warning days before expiry [7]: ' 7 || return
            if [[ ! "$minimum" =~ ^[0-9]{1,5}$ || ! "$maximum" =~ ^[0-9]{1,5}$ || ! "$warning" =~ ^[0-9]{1,5}$ ]]; then
                warn 'Enter whole numbers from 0 through 99999.'
                return
            fi
            minimum=$((10#$minimum))
            maximum=$((10#$maximum))
            warning=$((10#$warning))
            if (( maximum < 1 || minimum > maximum || warning > maximum )); then
                warn 'Maximum must be positive; minimum and warning must not exceed maximum.'
                return
            fi
            candidate=$(mktemp /tmp/cyberpatriot-aging.XXXXXXXX) || return
            if ! awk -v minimum="$minimum" -v maximum="$maximum" -v warning="$warning" '
                BEGIN {
                    value["PASS_MIN_DAYS"]=minimum
                    value["PASS_MAX_DAYS"]=maximum
                    value["PASS_WARN_AGE"]=warning
                }
                $1 in value {
                    if(!seen[$1]++) print $1 "\t" value[$1]
                    next
                }
                {print}
                END {
                    for(key in value) if(!seen[key]) print key "\t" value[key]
                }
            ' "$target" > "$candidate"; then
                rm -f -- "$candidate"
                return
            fi
            diff -u -- "$target" "$candidate" || :
            if confirm 'Apply these future-account password-aging defaults?'; then
                atomic_config_install "$candidate" "$target" || warn 'Could not update login.defs.'
            fi
            rm -f -- "$candidate"
            ;;
        q)
            target=/etc/security/pwquality.conf
            if [[ ! -f "$target" || -L "$target" ]] || ! awk '
                $1=="password" && ($2=="requisite" || $2=="required") &&
                $3 ~ /(^|\/)pam_pwquality\.so$/ {found=1}
                END {exit !found}
            ' /etc/pam.d/common-password; then
                warn 'An enforcing pam_pwquality entry and its standard configuration are required before using this action.'
                say 'If the README permits it, install libpam-pwquality using the package menu, then review the packaged profile with pam-auth-update.'
                say 'This script does not replace custom PAM stacks.'
                return
            fi
            override=$(awk '
                $0 !~ /^[[:space:]]*#/ && /pam_pwquality\.so/ {
                    for(i=1;i<=NF;i++)
                        if(tolower($i) ~ /^(conf|minlen|dcredit|ucredit|lcredit|ocredit|enforcing)=/)
                            print $i
                }
            ' /etc/pam.d/common-password)
            if [[ -n "$override" ]]; then
                warn 'PAM contains inline pwquality options that can override this configuration. Review them manually first.'
                printf '%s\n' "$override"
                return
            fi
            say 'Quality rules apply to future password changes. They do not strengthen existing passwords.'
            say 'The proposed rule requires upper/lowercase letters, a digit, and a symbol, and applies to root-initiated changes too.'
            prompt length 'Minimum password length (8 through 128) [12]: ' 12 || return
            if [[ ! "$length" =~ ^[0-9]{1,3}$ ]]; then
                warn 'Enter a length from 8 through 128.'
                return
            fi
            length=$((10#$length))
            if (( length < 8 || length > 128 )); then
                warn 'Enter a length from 8 through 128.'
                return
            fi
            candidate=$(mktemp /tmp/cyberpatriot-quality.XXXXXXXX) || return
            if ! awk -v desired_length="$length" '
                BEGIN {
                    value["minlen"]=desired_length
                    value["dcredit"]=-1
                    value["ucredit"]=-1
                    value["lcredit"]=-1
                    value["ocredit"]=-1
                    value["enforcing"]=1
                }
                {
                    key=tolower($0)
                    sub(/^[[:space:]]*/, "", key)
                    sub(/[[:space:]=].*$/, "", key)
                    if(key in value) {
                        if(!seen[key]++) print key " = " value[key]
                        next
                    }
                    if(key=="enforce_for_root") {
                        if(!rootseen++) print "enforce_for_root"
                        next
                    }
                    print
                }
                END {
                    for(key in value) if(!seen[key]) print key " = " value[key]
                    if(!rootseen) print "enforce_for_root"
                }
            ' "$target" > "$candidate"; then
                rm -f -- "$candidate"
                return
            fi
            diff -u -- "$target" "$candidate" || :
            if confirm 'Apply these password-quality rules?'; then
                atomic_config_install "$candidate" "$target" || warn 'Could not update password-quality configuration.'
            fi
            rm -f -- "$candidate"
            ;;
        b|'') return;;
        *) warn 'Unknown password-menu choice.';;
    esac
}

lightdm_normalize() {
    # --show-config writes source-tagged settings to stderr, then a source map.
    awk '
        /^Sources:/ {exit}
        /^[[:space:]]*$/ {next}
        {
            sub(/^[A-Z0-9]+[[:space:]]+/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
            if($0 ~ /^\[[^]]+\]$/ || $0 ~ /^[a-zA-Z][a-zA-Z0-9-]*=/) print
            else bad=1
        }
        END {exit bad}
    '
}
lightdm_single_seat() {
    awk '/^\[Seat/ {if($0!="[Seat:*]") bad=1; n++} END {exit (bad || n!=1)}'
}
lightdm_seat_values() {
    awk '/^\[/ {seat=($0=="[Seat:*]"); next} seat {print}'
}
lightdm_menu() {
    local target=/etc/lightdm/lightdm.conf current normalized candidate before after
    local guest=0 autologin=0 existed=0 failed=0 expected setting staged
    command -v lightdm >/dev/null || {
        warn 'LightDM is not installed; skipped.'
        return
    }
    [[ -d /etc/lightdm && ! -L /etc/lightdm ]] || {
        warn 'LightDM configuration directory needs manual review.'
        return
    }
    if [[ -f /etc/X11/default-display-manager ]] &&
       ! grep -Eq '/lightdm$' /etc/X11/default-display-manager; then
        warn 'The configured display manager is not LightDM; skipped.'
        return
    fi
    [[ ! -L $target && ( ! -e $target || -f $target ) ]] || {
        warn 'LightDM configuration is not a regular file.'
        return
    }
    current=$(env -u XDG_DATA_DIRS -u XDG_CONFIG_DIRS lightdm --show-config 2>&1) || {
        warn "$current"
        return
    }
    printf '%s\n' "$current"
    normalized=$(lightdm_normalize <<< "$current") || {
        warn 'LightDM reported errors or an unfamiliar configuration format; inspect manually.'
        return
    }
    lightdm_single_seat <<< "$normalized" || {
        warn 'This action supports one [Seat:*] configuration. Specialized or missing seats need manual review.'
        return
    }
    say 'Optional login-screen settings. Confirm the README does not require guest or automatic login.'
    say 'No graphical-session restart is performed. Changes take effect when LightDM next starts.'
    say 'Passwordless PAM rules and nopasswdlogin membership need separate review in the audit.'
    if [[ ${1:-} == guest-only ]]; then
        guest=1
    else
        confirm 'Disable guest sessions?' && guest=1
        confirm 'Disable automatic user login?' && autologin=1
        (( guest || autologin )) || return
        confirm 'Have you tested a normal password login for an authorized administrator?' || return
    fi

    candidate=$(mktemp "$STATE/lightdm-candidate-XXXXXXXX") || return 1
    before=$(mktemp "$STATE/lightdm-before-XXXXXXXX") || {
        rm -f -- "$candidate"
        return 1
    }
    if [[ -f $target ]]; then
        existed=1
        cp -a -- "$target" "$before" || {
            rm -f -- "$candidate" "$before"
            return 1
        }
    fi
    expected='autologin-guest=false'
    (( guest )) && expected+=$'\nallow-guest=false\ngreeter-allow-guest=false'
    (( autologin )) && expected+=$'\nautologin-user=\nautologin-user-timeout=0'

    if ! awk -v desired="$expected" '
        BEGIN {
            n=split(desired,lines,"\n")
            for(i=1;i<=n;i++) {
                split(lines[i],pair,"=")
                chosen[pair[1]]=1
            }
        }
        function flush() {
            if(seat) {
                print desired
                emitted=1
                seat=0
            }
        }
        {
            trimmed=$0
            sub(/^[[:space:]]*/,"",trimmed)
            sub(/[[:space:]]*$/,"",trimmed)
            if(trimmed ~ /^\[/) {
                flush()
                seat=(trimmed=="[Seat:*]" || trimmed=="[SeatDefaults]")
                if(seat && seen++) {bad=1; exit 1}
            }
            key=trimmed
            sub(/[[:space:]=].*$/,"",key)
            if(seat && key in chosen) next
            print
        }
        END {
            if(bad) exit 1
            flush()
            if(!emitted) print "\n[Seat:*]\n" desired
        }
    ' "$before" > "$candidate"; then
        warn 'Multiple seat sections in the main file; inspect manually.'
        rm -f -- "$candidate"
        return 1
    fi
    diff -u -- "$before" "$candidate" || :
    current=$(env -u XDG_DATA_DIRS -u XDG_CONFIG_DIRS lightdm --show-config --config "$candidate" 2>&1) || failed=1
    normalized=$(lightdm_normalize <<< "$current") || failed=1
    lightdm_single_seat <<< "$normalized" || failed=1
    while IFS= read -r setting; do
        lightdm_seat_values <<< "$normalized" | grep -Fxq -- "$setting" || failed=1
    done <<< "$expected"
    (( ! failed )) || {
        warn 'Candidate did not produce the requested LightDM settings; original unchanged.'
        rm -f -- "$candidate"
        return 1
    }
    if [[ ${1:-} != guest-only ]] && ! confirm 'Save these login-screen changes?'; then
        rm -f -- "$candidate"
        return
    fi
    backup "$target" || {
        rm -f -- "$candidate"
        return 1
    }
    if (( existed )); then
        atomic_config_install "$candidate" "$target" || {
            rm -f -- "$candidate"
            return 1
        }
    else
        staged=$(mktemp /etc/lightdm/.cyberpatriot-config-XXXXXXXX) || return 1
        if ! run install -o root -g root -m 0644 "$candidate" "$staged" ||
           ! run mv -- "$staged" "$target"; then
            rm -f -- "$staged" "$candidate"
            return 1
        fi
    fi
    after=$(env -u XDG_DATA_DIRS -u XDG_CONFIG_DIRS lightdm --show-config 2>&1) || failed=1
    normalized=$(lightdm_normalize <<< "$after") || failed=1
    lightdm_single_seat <<< "$normalized" || failed=1
    while IFS= read -r setting; do
        lightdm_seat_values <<< "$normalized" | grep -Fxq -- "$setting" || failed=1
    done <<< "$expected"
    if (( failed )); then
        warn 'Effective LightDM verification failed; restoring the pre-action state.'
        if (( existed )); then
            atomic_config_install "$before" "$target" || warn "Restore failed; recovery file: $before"
        else
            run rm -- "$target" || warn 'Could not remove the new LightDM file; inspect from the console.'
        fi
    else
        say 'Saved and checked effective LightDM settings. The running desktop was not restarted.'
    fi
    rm -f -- "$candidate"
    (( ! failed ))
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
