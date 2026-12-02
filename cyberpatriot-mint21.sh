#!/bin/bash
# CyberPatriot Linux Mint 21.x helper.
# Run: sudo bash cyberpatriot-mint21.sh
# Read the image README and finish forensic questions before making changes.

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 077
set -o pipefail

STATE=''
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
    run python3 - "$target" "$STATE" <<'PYTHON'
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

show_main_menu() {
    cat <<'MENU'

CyberPatriot | Linux Mint 21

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
                say 'Opens the interactive hardening menu.'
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
    confirm 'Disable guest sessions?' && guest=1
    confirm 'Disable automatic user login?' && autologin=1
    (( guest || autologin )) || return
    confirm 'Have you tested a normal password login for an authorized administrator?' || return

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
    confirm 'Save these login-screen changes?' || {
        rm -f -- "$candidate"
        return
    }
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
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
