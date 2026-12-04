#!/bin/bash
# CyberPatriot Linux Mint 21.x helper.
# Run: sudo bash cyberpatriot-mint21.sh
# A runs the default pass immediately. P restores pass changes. R sets exceptions and required ports.
# References: Ripper1004/CyberPatriot-Toolkit (Linux), Minagera/CyberPatriot
# (Linux password/firewall examples), ansible-lockdown/UBUNTU22-CIS (Jammy).
# Read the image README and finish forensic questions before making changes.

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 077
set -o pipefail

STATE=''
ROUND_REMOVE_SOFTWARE=1
ROUND_STOP_FTP=1
ROUND_QUARANTINE_MP3=1
ROUND_KEEP_SMB1=0
ROUND_KEEP_ANON_FTP=0
ROUND_KEEP_AUTOLOGIN=0
ROUND_KEEP_LEGACY=0
ROUND_KEEP_WEB_INDEX=0
ROUND_KEEP_SSH_TRANSPORT=0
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
    run python3 -I - "$target" "${2:-$STATE}" <<'PYTHON'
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
            parent = os.fstat(source)
            json.dump({"original": raw, "saved_as": "file", "uid": info.st_uid, "gid": info.st_gid,
                       "mode": stat.S_IMODE(info.st_mode), "parent": [parent.st_dev, parent.st_ino],
                       "identity": [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                                    info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]}, record)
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
    /usr/bin/python3 -I - "$workdir" "$codename" "$BATCH_DIR/package-upgrades.tsv" > "$workdir/targets" <<'PY' || return 1
import pathlib
import sys
import apt
import apt_pkg

workdir, codename, report = sys.argv[1:]
versions = ["Package\tBefore\tRequested\n"]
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
    if any(
        o.trusted and (o.origin == "Ubuntu" and o.archive in {"jammy", "jammy-security", "jammy-updates"}
                       or o.origin.lower() == "linuxmint" and o.archive == codename)
        for o in candidate.origins
    ):
        name = package.shortname if candidate.architecture == "all" else package.fullname
        print(f"{name}={candidate.version}")
        versions.append(f"{name}\t{current.version}\t{candidate.version}\n")
if len(versions) > 1:
    pathlib.Path(report).write_text("".join(versions))
PY
    mapfile -t updates < "$workdir/targets"
    if (( ! ${#updates[@]} )); then say 'Installed packages have no eligible upgrades in the signed Mint and Ubuntu archives.'; return 0; fi
    plan=$(mktemp "$STATE/apt-plan-XXXXXXXX") || return 1
    options+=(--no-remove --no-install-recommends --only-upgrade
        -o APT::Get::allow-downgrades=false -o APT::Get::allow-change-held-packages=false
        -o Dpkg::Options::=--force-confold)
    apt-get "${options[@]}" --simulate install "${updates[@]}" > "$plan" || { cat "$plan"; return 1; }
    say "Selected ${#updates[@]} installed package update(s). Transaction details: $plan"
    run env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l UCF_FORCE_CONFFOLD=1 \
        apt-get "${options[@]}" --assume-yes install "${updates[@]}" </dev/null || return 1
    # Query the package database once for the entire upgrade, including multiarch.
    dpkg-query -W -f='${Package}:${Architecture}\t${db:Status-Status}\t${Version}\n' > "$workdir/installed" || return 1
    /usr/bin/python3 -I - "$BATCH_DIR/package-upgrades.tsv" "$workdir/installed" <<'PY' || return 1
from pathlib import Path
import sys

plan, status = map(Path, sys.argv[1:])
installed = {}
for line in status.read_text().splitlines():
    name, state, version = line.split("\t")
    if state == "installed":
        installed[name.removesuffix(":all")] = version
missed = []
for line in plan.read_text().splitlines()[1:]:
    name, _, requested = line.split("\t")
    if installed.get(name) != requested:
        missed.append(name)
if missed:
    sys.exit("Upgrade did not verify for: " + ", ".join(missed))
PY
    if [[ -e /var/run/reboot-required ]]; then say 'The system reports a reboot is needed. Schedule it after checking required services.'; fi
    return 0
)

batch_apps() {
    batch_step 'Upgrade installed packages from signed Mint and Ubuntu archives' batch_update_packages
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

# Each cleanup record belongs to the pass that changed the machine.
penalty_restore_media() {
    local pass=$1
    run python3 -I - "$pass" "${2:-all}" <<'PY'
import ctypes
import errno
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
rename = ctypes.CDLL(None, use_errno=True).renameat2
rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
mode = sys.argv[2]
entries = sorted(Path(sys.argv[1]).glob("quarantine-*"))
if mode not in {"list", "all"} and (not mode.isascii() or not mode.isdecimal() or int(mode) not in range(1, len(entries) + 1)):
    raise SystemExit("Choose a listed file number.")
restored = skipped = 0
for number, entry in enumerate(entries, 1):
    if mode not in {"list", "all", str(number)}:
        continue
    try:
        if entry.is_symlink() or not entry.is_dir():
            raise ValueError("invalid quarantine directory")
        if (entry / "RESTORED").is_file():
            if mode == str(number):
                raise ValueError("already restored")
            continue
        with (entry / "origin.json").open(encoding="utf-8") as stream:
            record = json.load(stream)
        path = PurePosixPath(record["original"])
        if path.parts[:2] != ("/", "home") or ".." in path.parts or path.suffix.lower() != ".mp3":
            raise ValueError("invalid original path")
        if mode == "list":
            if (entry / "file").is_file():
                print(f"  {number}  {ascii(str(path))}")
            continue
        parent = os.open("/", flags)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
            info = os.fstat(parent)
            if [info.st_dev, info.st_ino] != record["parent"]:
                raise ValueError("original parent directory changed")
            store = os.open(entry, flags)
            try:
                info = os.stat("file", dir_fd=store, follow_symlinks=False)
                fingerprint = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                               info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or fingerprint != record["identity"]:
                    raise ValueError("quarantined file changed")
                # RENAME_NOREPLACE makes the final existence check atomic.
                if rename(store, b"file", parent, os.fsencode(path.name), 1) != 0:
                    err = ctypes.get_errno()
                    if err == errno.EEXIST:
                        raise ValueError("destination already exists")
                    raise OSError(err, os.strerror(err))
                (entry / "RESTORED").touch(exist_ok=True)
                print("Restored", ascii(str(path)))
                restored += 1
            finally:
                os.close(store)
        finally:
            os.close(parent)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Review {entry.name}: {ascii(str(exc))}", file=sys.stderr)
        skipped += 1
if mode == "list":
    sys.exit(0)
print(f"Media restored: {restored}. Conflicts or incomplete records: {skipped}.")
sys.exit(bool(skipped))
PY
}

penalty_choose_media() {
    local pass=$1 entry count=0 choice=all
    for entry in "$pass"/quarantine-*; do
        [[ -f $entry/file && ! -f $entry/RESTORED ]] && ((count+=1))
    done
    if (( ! count )); then say 'No quarantined MP3s remain in this pass.'; return 0; fi
    penalty_restore_media "$pass" list || return 1
    if (( count > 1 )); then
        prompt choice 'File number, A for all, or Enter to go back: ' || return
        case ${choice,,} in
            a) choice=all;;
            '') return 0;;
            *) [[ $choice =~ ^[1-9][0-9]{0,7}$ ]] || { warn 'Choose a listed file number.'; return 1; };;
        esac
    fi
    confirm 'Return the selected MP3s to their original paths?' && penalty_restore_media "$pass" "$choice"
}

penalty_ftp_state() {
    local unit=$1 props live startup
    props=$(systemctl show -p ActiveState -p UnitFileState "$unit") || return 1
    live=$(sed -n 's/^ActiveState=//p' <<< "$props")
    startup=$(sed -n 's/^UnitFileState=//p' <<< "$props")
    [[ $live =~ ^(active|inactive)$ && $startup =~ ^(enabled|enabled-runtime|disabled)$ ]] || return 1
    printf '%s %s\n' "$live" "$startup"
}

penalty_record_ftp_post() {
    local base=$1 unit=$2 current
    current=$(penalty_ftp_state "$unit") || return 1
    printf '%s\n' "$current" > "$base.post.tmp" && mv -T -- "$base.post.tmp" "$base.post"
}

penalty_disable_ftp() {
    local unit=$1 active=$2 enabled=$3 definition=$4 base="$BATCH_DIR/ftp-$1" rc=0 digest
    local -a scope=()
    [[ $active == active || $active == inactive ]] || { warn "Transitional state on $unit; review manually."; return 2; }
    digest=$(printf '%s' "$definition" | sha256sum) || return 1
    printf '%s %s %s\n' "$active" "$enabled" "${digest%% *}" > "$base.before" || return 1
    [[ $enabled != enabled-runtime ]] || scope=(--runtime)
    run systemctl "${scope[@]}" disable --now "$unit" || rc=$?
    penalty_record_ftp_post "$base" "$unit" || { warn "Review $unit manually using $base.before."; return 1; }
    return "$rc"
}

penalty_restore_ftp() {
    local pass=$1 base unit before_live before_start digest definition current live startup post rc=0
    local -a scope
    for base in "$pass"/ftp-*.before; do
        [[ -f $base && ! -L $base ]] || continue
        base=${base%.before}
        [[ ! -f $base.restored ]] || continue
        unit=${base##*/ftp-}
        case $unit in
            vsftpd.socket|proftpd.socket|vsftpd.service|proftpd.service|pure-ftpd.service|pure-ftpd-mysql.service|pure-ftpd-postgresql.service|pure-ftpd-ldap.service|inetutils-ftpd.service) ;;
            *) warn "Unexpected FTP unit record: $unit"; rc=1; continue;;
        esac
        if ! read -r before_live before_start digest < "$base.before" ||
           [[ ! $before_live =~ ^(active|inactive)$ || ! $before_start =~ ^(enabled|disabled|enabled-runtime)$ ]] ||
           [[ ! -f $base.post ]] || ! IFS= read -r post < "$base.post"; then
            warn "Incomplete record for $unit. Inspect $base.before."; rc=1; continue
        fi
        if ! definition=$(systemctl cat -- "$unit") ||
           ! current=$(printf '%s' "$definition" | sha256sum) || [[ ${current%% *} != "$digest" ]] ||
           ! current=$(penalty_ftp_state "$unit"); then
            warn "Unit definition or state changed for $unit. Review manually."; rc=1; continue
        fi
        if [[ $current == "$before_live $before_start" ]]; then
            touch -- "$base.restored" || rc=1
            say "$unit already has its original state."; continue
        fi
        if [[ $current != "$post" ]]; then
            warn "$unit changed after this pass. Current: $current. Recorded: $post."; rc=1; continue
        fi
        read -r live startup <<< "$current"
        if [[ $startup != "$before_start" ]]; then
            scope=(); [[ $before_start != enabled-runtime ]] || scope=(--runtime)
            if [[ $startup != disabled || $before_start == disabled ]] ||
               ! run systemctl "${scope[@]}" enable "$unit"; then
                warn "Could not restore startup for $unit."; rc=1; continue
            fi
            penalty_record_ftp_post "$base" "$unit" || { rc=1; continue; }
        fi
        if [[ $live != "$before_live" ]]; then
            if [[ $before_live != active ]] || ! run systemctl start "$unit"; then
                warn "Could not restore running state for $unit."; rc=1; continue
            fi
        fi
        if [[ $(penalty_ftp_state "$unit") == "$before_live $before_start" ]]; then
            touch -- "$base.restored" || rc=1
            say "Restored $unit ($before_live, $before_start)."
        else
            warn "Inspect the current state of $unit."; rc=1
        fi
    done
    return "$rc"
}

# Keep verified binaries for an offline reinstall before removing these packages.
penalty_save_packages() {
    local pass=$1 inventory=$2
    run python3 -I - "$pass" "$inventory" <<'PY'
import hashlib
import os
from pathlib import Path
import re
import shutil
import sys

def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()

try:
    import apt
    cache = apt.Cache()
    store = Path(sys.argv[1], "package-archives")
    store.mkdir(mode=0o700, exist_ok=True)
    rows = []
    for row in Path(sys.argv[2]).read_text().splitlines():
        name, source, _, _, _, _, version = row.split("|")
        if not re.fullmatch(r"(?:freeciv|ettercap)(?:-[a-z0-9+.-]+)?(?::[a-z0-9-]+)?", name):
            raise ValueError("unexpected binary package")
        pkg = cache[name]
        installed = pkg.installed
        if not installed or installed.version != version or installed.source_name != source:
            raise ValueError(f"{name} changed during inventory")
        # python-apt uses the first origin to obtain both the binary and its hash.
        origin = installed.origins[0]
        mint = origin.origin.lower() == "linuxmint" and origin.codename in {"vanessa", "vera", "victoria", "virginia"}
        ubuntu = origin.origin == "Ubuntu" and origin.codename == "jammy"
        if not origin.trusted or not (ubuntu or mint) or not re.fullmatch("[0-9a-f]{64}", installed.sha256):
            raise ValueError(f"{name}={version} has no authenticated Mint 21/Jammy archive")
        expected = installed.sha256
        target = store / (name + ".deb")
        short_name = name.partition(":")[0]
        cached = (path for path in Path("/var/cache/apt/archives").glob(short_name + "_*.deb")
                  if not path.is_symlink() and path.is_file() and digest(path) == expected)
        previous = next(cached, None)
        if previous:
            shutil.copyfile(previous, target)
        else:
            fetched = Path(installed.fetch_binary(str(store), allow_unauthenticated=False))
            os.replace(fetched, target)
        if digest(target) != expected:
            raise ValueError(f"archived binary failed verification for {name}")
        rows.append("|".join([name, version, "auto" if pkg.is_auto_installed else "manual", expected]))
    (store / "packages.tmp").write_text("\n".join(rows) + "\n")
    (store / "packages.tmp").replace(store / "packages.tsv")
except Exception as exc:
    raise SystemExit(f"Recovery archive unavailable; package removal skipped. {exc}")
PY
}

penalty_package_states() {
    dpkg-query -W -f='${binary:Package}|${db:Status-Status}|${db:Status-Want}|${Version}\n'
}

penalty_package_row() {
    local db=$1 name=$2
    awk -F '|' -v name="$name" '$1==name {print $2"|"$3"|"$4; found=1; exit} END {if (!found) print "absent||"}' <<< "$db"
}

penalty_record_package_post() {
    local pass=$1 kind=$2 db name version mark digest row store="$1/package-archives"
    db=$(penalty_package_states) || return 1
    : > "$store/post.tmp" || return 1
    while IFS='|' read -r name version mark digest; do
        row=$(penalty_package_row "$db" "$name") || return 1
        case ${row%%|*} in
            absent|config-files|not-installed) printf '%s|%s\n' "$name" "$row" >> "$store/post.tmp" || return 1;;
            installed) ;;
            *) warn "Incomplete $kind for $name ($row); inspect dpkg manually.";;
        esac
    done < "$store/packages.tsv"
    mv -T -- "$store/post.tmp" "$store/removed.tsv"
}

penalty_restore_packages() {
    local store="$1/package-archives" db name version mark digest post current binary checksum
    local -a archives=() automatic=() manual=() pending=()
    [[ -s $store/removed.tsv ]] || { say 'No verified package removals recorded for this pass.'; return 0; }
    db=$(penalty_package_states) || return 1
    while IFS='|' read -r name version mark digest; do
        [[ -z $name ]] && continue
        [[ $name =~ ^(freeciv|ettercap)(-[a-z0-9+.-]+)?(:[a-z0-9-]+)?$ && $digest =~ ^[a-f0-9]{64}$ ]] || return 1
        [[ ! -f $store/$name.restored ]] || continue
        post=$(awk -F '|' -v p="$name" '$1==p {print $2"|"$3"|"$4; exit}' "$store/removed.tsv") || return 1
        [[ -n $post ]] || continue
        current=$(penalty_package_row "$db" "$name") || return 1
        if [[ $current == "installed|install|$version" && ! -f $store/$name.restoring ]]; then
            say "$name=$version is already installed."; continue
        fi
        if [[ $current != "$post" && !( $current == "installed|install|$version" && -f $store/$name.restoring ) ]]; then
            warn "$name changed after cleanup ($current); review package state before recovery."; return 1
        fi
        if [[ $current == "$post" ]]; then
            binary="$store/$name.deb"
            if [[ ! -f $binary || -L $binary ]] || ! checksum=$(sha256sum -- "$binary") || [[ ${checksum%% *} != "$digest" ]]; then
                warn "Archive for $name=$version failed verification. Reinstall that version from a trusted source."; return 1
            fi
            archives+=("$binary")
        fi
        case $mark in
            auto) automatic+=("$name");;
            manual) manual+=("$name");;
            *) return 1;;
        esac
        pending+=("$name")
    done < "$store/packages.tsv"
    if (( ${#archives[@]} )); then
        run env DEBIAN_FRONTEND=noninteractive dpkg --no-act --install "${archives[@]}" || return 1
        for name in "${pending[@]}"; do touch -- "$store/$name.restoring" || return 1; done
        run env DEBIAN_FRONTEND=noninteractive dpkg --force-confold --install "${archives[@]}" || {
            warn 'Inspect dpkg --audit and the archived binaries before retrying.'; return 1
        }
    fi
    db=$(penalty_package_states) || return 1
    while IFS='|' read -r name version mark digest; do
        [[ -f $store/$name.restoring && ! -f $store/$name.restored ]] || continue
        [[ $(penalty_package_row "$db" "$name") == "installed|install|$version" ]] || {
            warn "Reinstallation of $name=$version did not verify."; return 1
        }
    done < "$store/packages.tsv"
    if (( ${#automatic[@]} )); then run apt-mark auto "${automatic[@]}" || return 1; fi
    if (( ${#manual[@]} )); then run apt-mark manual "${manual[@]}" || return 1; fi
    for name in "${pending[@]}"; do mv -T -- "$store/$name.restoring" "$store/$name.restored" || return 1; done
    say "Restored ${#pending[@]} package(s) to their recorded versions and APT marks."
}

penalty_cleanup_menu() {
    local pass=$1
    while :; do
        say ''
        say 'Cleanup recovery   M  MP3 files   F  FTP units   T  Removed packages   B  Back'
        key 'Choose: ' || return
        case $KEY in
            m) penalty_choose_media "$pass";;
            f) confirm 'Restore the previous running and startup states of affected FTP units?' && penalty_restore_ftp "$pass";;
            t) confirm 'Reinstall this pass’s removed packages from verified saved binaries?' && penalty_restore_packages "$pass";;
            b|q) return 0;;
        esac
    done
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
    penalty_save_packages "$BATCH_DIR" "$inventory" || {
        warn 'Skipped removal because exact-version recovery archives could not be verified.'; return 2
    }
    local remove_rc=0
    run env DEBIAN_FRONTEND=noninteractive dpkg --remove "${targets[@]}" || remove_rc=$?
    penalty_record_package_post "$BATCH_DIR" removal || { warn 'Removal status unknown. Review the archived binaries.'; return 1; }
    (( remove_rc == 0 )) || return 1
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
        penalty_disable_ftp "$unit" "$active" "$enabled" "$definition" || return $?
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
        if quarantine_mp3_path "$path" "$BATCH_DIR"; then ((moved+=1)); else ((failed+=1)); fi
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
    local config normalized seat mode=batch-login
    [[ ${ROUND_KEEP_AUTOLOGIN:-0} == 1 ]] && mode=guest-only
    command -v lightdm >/dev/null || { say 'LightDM is absent.'; return 2; }
    if [[ ! -r /etc/X11/default-display-manager ]] ||
        ! grep -Eq '/lightdm$' /etc/X11/default-display-manager; then
        say 'LightDM is not the configured display manager.'; return 2
    fi
    config=$(env -u XDG_CONFIG_DIRS -u XDG_DATA_DIRS lightdm --show-config 2>&1) || return 1
    normalized=$(lightdm_normalize <<< "$config") &&
        lightdm_single_seat <<< "$normalized" || { say 'Custom LightDM seat configuration. Use D to review.'; return 2; }
    seat=$(lightdm_seat_values <<< "$normalized") || return 1
    if [[ $mode == guest-only ]] && grep -qx 'autologin-guest=true' <<< "$seat"; then
        say 'Round exception preserves guest automatic login.'; return 2
    fi
    if batch_lightdm_guest_disabled "$seat" &&
       { [[ $mode == guest-only ]] || ! grep -Eq '^autologin-user=.+' <<< "$seat"; }; then
        say 'Graphical login meets the selected policy.'; return 0
    fi
    lightdm_menu "$mode" || return 1
    config=$(env -u XDG_CONFIG_DIRS -u XDG_DATA_DIRS lightdm --show-config 2>&1) &&
        normalized=$(lightdm_normalize <<< "$config") &&
        lightdm_single_seat <<< "$normalized" &&
        seat=$(lightdm_seat_values <<< "$normalized") && batch_lightdm_guest_disabled "$seat" &&
        { [[ $mode == guest-only ]] || ! grep -Eq '^autologin-user=.+' <<< "$seat"; } || {
        warn 'Guest policy did not verify. Review the LightDM configuration under D.'
        return 2
    }
}

# Select existing public service listeners using the kernel's executable path and
# the package's system location. This runs only before tightening inbound policy.
batch_detect_service_ports() {
    local listeners
    listeners=$(ss -H -lntup) || return 1
    /usr/bin/python3 -I -c '
import ipaddress
import os
import re
import sys

services = {
    "/usr/sbin/sshd": {"tcp": None},
    "/usr/sbin/apache2": {"tcp": {80, 443}},
    "/usr/sbin/nginx": {"tcp": {80, 443}},
    "/usr/sbin/smbd": {"tcp": {139, 445}},
    "/usr/sbin/nmbd": {"udp": {137, 138}},
    "/usr/sbin/cupsd": {"tcp": {631}},
    "/usr/sbin/avahi-daemon": {"udp": {5353}},
    "/usr/sbin/named": {"tcp": {53}, "udp": {53}},
    "/usr/sbin/vsftpd": {"tcp": {21}},
    "/usr/sbin/proftpd": {"tcp": {21}},
    "/usr/sbin/pure-ftpd": {"tcp": {21}},
}
ports = set()
for row in sys.stdin:
    columns = row.split(None, 6)
    if len(columns) < 6:
        continue
    protocol, endpoint = columns[0], columns[4]
    host, _, port_text = endpoint.rpartition(":")
    try:
        port = int(port_text)
        if host != "*" and ipaddress.ip_address(host.strip("[]").split("%")[0]).is_loopback:
            continue
    except ValueError:
        continue
    if not 1 <= port <= 65535:
        continue
    for pid in re.findall(r"\bpid=(\d+)\b", row):
        try:
            executable = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            continue
        rules = services.get(executable, {})
        if protocol in rules and (rules[protocol] is None or port in rules[protocol]):
            ports.add((port, protocol))
            break
    else:
        print(f"No automatic inbound exemption for {port}/{protocol}. Add it under R if required.", file=sys.stderr)
for port, protocol in sorted(ports):
    print(f"{port}/{protocol}")
' <<< "$listeners"
}

batch_ufw() {
    local status tool rules forwarding v6forwarding plan=${BATCH_UFW_PORTS:-} port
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
            if [[ -n ${SSH_CONNECTION:-}${SSH_CLIENT:-} ]]; then
                warn 'Inbound default is allow. Rerun A from the VM console to tighten the firewall.'
                return 2
            fi
            if [[ -z $plan ]]; then
                plan=$(batch_detect_service_ports) || return 1
                plan=${plan//$'\n'/ }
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
        plan=$(batch_detect_service_ports) || return 1
        plan=${plan//$'\n'/ }
        say "Detected inbound exemptions: ${plan:-none}."
    fi
    if [[ -n $plan && $plan != none ]]; then
        [[ $plan != *$'\n'* ]] || { warn 'Specify UFW ports on one line.'; return 1; }
        read -r -a ports <<< "$plan"
        (( ${#ports[@]} )) || { warn 'Empty UFW port list. Use none for a confirmed workstation-only image.'; return 1; }
        for port in "${ports[@]}"; do valid_port "$port" || { warn "Invalid approved UFW port: $port"; return 1; }; done
    fi
    if ! grep -Eq '^DEFAULT_INPUT_POLICY="(ACCEPT|DROP|REJECT)"$' /etc/default/ufw; then
        say 'Unrecognized inbound UFW policy. Review it under 6.'; return 2
    fi
    backup /etc/ufw && backup /etc/default/ufw || return 1
    for port in "${ports[@]}"; do
        run ufw allow "$port" || { warn 'One or more rules may already be saved. Review under 6.'; return 1; }
    done
    if grep -Fxq 'DEFAULT_INPUT_POLICY="ACCEPT"' /etc/default/ufw; then
        run ufw default deny incoming || return 1
    fi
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
    batch_step 'Guest sessions and automatic graphical login (LightDM)' batch_lightdm_guest
    batch_step 'Firewall (UFW)' batch_ufw
    batch_step 'Firewall logging' batch_firewall_logging
}

# Round-specific decisions persist only while this menu is open.
batch_temp_permissions() {
    local path uid mode
    for path in /tmp /var/tmp; do
        if [[ -L $path || ! -d $path ]]; then warn "Review unusual shared directory $path."; return 2; fi
        read -r uid mode < <(stat -c '%u %a' -- "$path") || return 1
        if [[ $uid != 0 ]]; then warn "Review the non-root owner of $path."; return 2; fi
        if (( (8#$mode & 0002) && !(8#$mode & 01000) )); then
            run chmod +t -- "$path" || return 1
            mode=$(stat -c %a -- "$path") && (( 8#$mode & 01000 )) || return 1
        fi
    done
}

batch_file_evidence() {
    local path rc=0
    # Limit inventory to executable search paths, service definitions and web roots.
    # Keep filenames escaped and never execute or print the contents of a suspect file.
    for path in /usr/local/bin /usr/local/sbin /etc/systemd/system /etc/cron.d /var/www; do
        [[ -d $path && ! -L $path ]] || continue
        find -P "$path" -xdev \( -type f -o -type d \) \( -perm /0022 -o -perm /6000 -o -nouser -o -nogroup \) -ls || rc=1
    done
    say 'Package integrity check for installed critical tools (configuration edits can be legitimate):'
    local -a packages=()
    for path in sudo openssh-server openssh-client login passwd libpam-modules; do
        if [[ $(dpkg-query -W -f='${db:Status-Status}' -- "$path" 2>/dev/null) == installed ]]; then packages+=("$path"); fi
    done
    if (( ${#packages[@]} )); then dpkg --verify "${packages[@]}" || rc=1; fi
    return "$rc"
}

# Record uptime independently from the recovery engine. A later outage is a lead
# for the operator; the snapshot alone cannot establish what caused it.
mint_service_baseline() {
    local dest=$1
    systemctl --no-pager --no-legend --plain --type=service --state=active list-units 2>/dev/null |
        awk '$1 ~ /^[a-zA-Z0-9@_.:-]+\.service$/ {print $1}' > "$dest"
}

penalty_service_changes() {
    local pass=$1 active missing
    [[ -s $pass/services-before.txt ]] || return 0
    active=$(mint_service_baseline /dev/stdout) || return 0
    missing=$(comm -23 <(sort -u "$pass/services-before.txt") <(sort -u <<< "$active")) || return 0
    if [[ -n $missing ]]; then
        say 'Previously active services currently stopped (includes intentional shutdowns):'
        printf '%s\n' "$missing" | sed 's/^/    /'
        say 'For an FTP shutdown, choose C then F. For other required services, match the service to a task below.'
    fi
}

batch_ssh_transport() {
    local target=/etc/ssh/sshd_config before candidate effective root_policy
    command -v sshd >/dev/null || { say 'OpenSSH server is absent.'; return 0; }
    [[ ${ROUND_KEEP_SSH_TRANSPORT:-0} != 1 ]] || { say 'Kept current root and forwarding policy under R.'; return 0; }
    role_prepare "$target" || return $?
    role_ssh_validate "$target" && effective=$(sshd -T -f "$target") || return 1
    root_policy=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective")
    case $root_policy in yes|no|forced-commands-only|prohibit-password|without-password) ;;
        *) warn 'Unknown effective root SSH policy.'; return 2;;
    esac
    {
        [[ $root_policy != yes ]] || printf '%s\n' 'PermitRootLogin prohibit-password'
        grep -Fxq 'x11forwarding no' <<< "$effective" || printf '%s\n' 'X11Forwarding no'
        grep -Fxq 'allowtcpforwarding no' <<< "$effective" || printf '%s\n' 'AllowTcpForwarding no'
        cat -- "$before"
    } > "$candidate" || return 1
    role_ssh_validate "$candidate" && effective=$(sshd -T -f "$candidate") || return 1
    grep -Eq '^permitrootlogin (no|forced-commands-only|prohibit-password|without-password)$' <<< "$effective" &&
        grep -Fxq 'x11forwarding no' <<< "$effective" && grep -Fxq 'allowtcpforwarding no' <<< "$effective" || return 1
    role_commit "$target" "$before" "$candidate" ssh.service role_ssh_validate
}

batch_etc_permissions() {
    local path=$1 owner mode
    case $path in /etc|/etc/apt|/etc/apt/sources.list.d|/etc/apt/preferences.d) ;; *) return 1;; esac
    [[ -e $path || -L $path ]] || return 0
    [[ -d $path && ! -L $path ]] || { warn "Review the configuration directory $path."; return 2; }
    read -r owner mode < <(stat -c '%u %a' -- "$path") || return 1
    [[ $owner == 0 ]] || { warn "Review the owner of $path."; return 2; }
    if (( 8#$mode & 0022 )); then
        run chmod go-w -- "$path" || return 1
        mode=$(stat -c %a -- "$path") && (( !(8#$mode & 0022) )) || return 1
    fi
    return 0
}

# A configuration may live on a symlinked or shared directory. A privileged
# write is appropriate here only when every directory is a private writer boundary.
mint_root_config_directory() {
    local dir=$1 owner mode metadata
    while [[ $dir != / ]]; do
        [[ -d $dir && ! -L $dir ]] || return 1
        metadata=$(stat -c '%u %a' -- "$dir") || return 1
        read -r owner mode <<< "$metadata"
        [[ $owner == 0 ]] && (( (8#$mode & 0022) == 0 )) || return 1
        dir=${dir%/*}
        [[ -n $dir ]] || dir=/
    done
}

# Accept an existing helper file only if its text and ownership match.
mint_owned_policy() {
    local path=$1 content=$2 mode=$3
    mint_root_config_directory "${path%/*}" || return 1
    [[ -f $path && ! -L $path ]] &&
        [[ $(stat -c '%u:%g:%a:%h' -- "$path") == "0:0:$mode:1" ]] &&
        cmp -s -- "$path" <(printf '%s\n' "$content")
}

batch_core_limits() {
    local target=/etc/security/limits.d/97-cyberpatriot-core.conf
    local content=$'# CyberPatriot login-session core limits\n* hard core 0\nroot hard core 0'
    mint_root_config_directory "${target%/*}" || { warn 'Review the PAM limits directory and its ownership.'; return 2; }
    if [[ -e $target || -L $target ]]; then
        mint_owned_policy "$target" "$content" 644 || { warn "Review existing policy $target."; return 2; }
    else
        install_hardening_dropin "$target" "$content" || return 1
        mint_owned_policy "$target" "$content" 644 || return 1
    fi
    say 'Installed zero hard core-size limits for new PAM sessions that load pam_limits. Existing sessions and application-specific overrides require separate review.'
}

batch_sudo_audit() {
    local target=/etc/sudoers.d/99-cyberpatriot-audit staged validation
    local content=$'# CyberPatriot sudo command auditing\nDefaults use_pty,log_allowed,log_denied'
    command -v visudo >/dev/null || { say 'sudo policy tools unavailable.'; return 2; }
    mint_root_config_directory /etc/sudoers.d || { warn 'Review sudoers.d ownership, mode and location.'; return 2; }
    validation=$(visudo -c) || { warn 'Existing sudoers configuration fails validation.'; return 2; }
    if [[ -e $target || -L $target ]]; then
        mint_owned_policy "$target" "$content" 440 &&
            grep -Fxq "$target: parsed OK" <<< "$validation" || {
                warn "Existing sudo drop-in is different or is not included: $target"; return 2
            }
        say 'sudoers includes the command auditing policy.'
        return 0
    fi
    if ! grep -Eq '^[[:space:]]*([@#]includedir)[[:space:]]+"?/etc/sudoers\.d/?"?[[:space:]]*($|#)' /etc/sudoers; then
        warn 'Custom sudoers include layout. Review this policy in visudo.'
        return 2
    fi
    # Dot-containing staging names are ignored by sudo's includedir directive.
    staged=$(mktemp /etc/sudoers.d/.cyberpatriot-audit.XXXXXXXX) || return 1
    if ! printf '%s\n' "$content" > "$staged" || ! chmod 0440 "$staged" ||
       ! visudo -cf "$staged" || ! backup "$target" || ! run ln -- "$staged" "$target"; then
        rm -f -- "$staged"
        return 1
    fi
    rm -f -- "$staged" || return 1
    if ! validation=$(visudo -c) || ! grep -Fxq "$target: parsed OK" <<< "$validation"; then
        if mint_owned_policy "$target" "$content" 440; then
            run rm -- "$target" && visudo -c || warn 'Rollback validation failed. Review sudoers from the console.'
        fi
        warn 'Combined sudo policy did not verify.'
        return 1
    fi
    say 'sudoers accepted the PTY and allowed/denied command logging defaults.'
}

batch_network_kernel() {
    local target=/etc/sysctl.d/97-cyberpatriot-network.conf syncookies=1 key value current
    local content saved expected i
    local -a keys=(net.ipv4.tcp_syncookies net.ipv4.icmp_ignore_bogus_error_responses
        net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route)
    local -a previous=() values=()
    mint_root_config_directory /etc/sysctl.d || { warn 'Review the sysctl policy directory.'; return 2; }
    for key in "${keys[@]}"; do
        current=$(sysctl -n "$key") || { warn "IPv4 control is unavailable: $key"; return 2; }
        [[ $current =~ ^[012]$ ]] || { warn "Unexpected value for $key."; return 2; }
        previous+=("$current")
    done
    if [[ -e $target || -L $target ]]; then
        [[ ! -L $target && -f $target ]] || { warn "Unexpected policy at $target."; return 2; }
        # Reconstruct the two permitted versions before touching runtime state.
        saved=$(sed -n 's/^net\.ipv4\.tcp_syncookies=\([12]\)$/\1/p' "$target")
        [[ $saved =~ ^[12]$ ]] || { warn "Review custom sysctl file $target."; return 2; }
        printf -v expected '# CyberPatriot IPv4 policy\n%s=%s\n%s=1\n%s=0\n%s=0' "${keys[0]}" "$saved" "${keys[@]:1}"
        mint_owned_policy "$target" "$expected" 644 || { warn "Existing sysctl policy differs: $target"; return 2; }
        syncookies=$saved
    fi
    [[ ${previous[0]} != 2 ]] || syncookies=2
    values=("$syncookies" 1 0 0)
    content='# CyberPatriot IPv4 policy'
    for i in "${!keys[@]}"; do
        content+=$'\n'"${keys[i]}=${values[i]}"
    done
    for i in "${!keys[@]}"; do
        key=${keys[i]}; value=${values[i]}
        if [[ ${previous[i]} != "$value" ]]; then
            run sysctl -q -w "$key=$value" || { warn "Could not set $key. Use P to review partial changes."; return 1; }
        fi
        [[ $(sysctl -n "$key") == "$value" ]] || { warn "Runtime verification failed for $key."; return 1; }
    done
    if ! mint_owned_policy "$target" "$content" 644; then
        install_hardening_dropin "$target" "$content" || return 1
        mint_owned_policy "$target" "$content" 644 || return 1
    fi
    say 'Verified SYN cookies, bogus ICMP error handling, and rejection of IPv4 source routing.'
}

batch_system_config_modes() {
    local path metadata owner links mode reviewed=0
    local -a paths=(/etc/fstab /etc/hosts /etc/hosts.allow /etc/hosts.deny
        /etc/ssh/sshd_config /etc/rsyslog.conf /etc/audit/auditd.conf)
    for path in "${paths[@]}"; do
        [[ -e $path || -L $path ]] || continue
        if ! mint_root_config_directory "${path%/*}" || [[ -L $path || ! -f $path ]]; then
            warn "Unusual config path: $path"; reviewed=1; continue
        fi
        metadata=$(stat -c '%u %h %a' -- "$path") || return 1
        read -r owner links mode <<< "$metadata"
        if [[ $owner != 0 || $links != 1 ]]; then
            warn "Manual ownership/link review: $path"; reviewed=1; continue
        fi
        if (( 8#$mode & 0022 )); then
            run chmod go-w -- "$path" || return 1
            mode=$(stat -c %a -- "$path") || return 1
            (( (8#$mode & 0022) == 0 )) || return 1
        fi
    done
    if (( reviewed )); then warn 'Review the exceptional paths in this step log.'; return 2; fi
    say 'Checked write access on installed network, mount, SSH and logging configuration files.'
}

batch_extra_os() {
    batch_step 'Limit core dumps in new login sessions' batch_core_limits
    batch_step 'Require a sudo PTY and log command decisions' batch_sudo_audit
    batch_step 'IPv4 source routing, SYN cookies and ICMP errors' batch_network_kernel
    batch_step 'Protect system configuration from unprivileged writes' batch_system_config_modes
}

# Each application is optional. Stage changes separately and reload only running services.
role_prepare() {
    local target=$1
    [[ -f $target && ! -L $target ]] && [[ $(realpath -e -- "$target") == "$target" ]] ||
        { warn "Review nonstandard configuration path $target."; return 2; }
    before=$(mktemp "$STATE/service-before-XXXXXXXX") && cp -p -- "$target" "$before" &&
        candidate=$(mktemp "$STATE/service-proposed-XXXXXXXX") || return 1
}

role_commit() {
    local target=$1 before=$2 candidate=$3 unit=$4 validator=$5 state reload=0
    cmp -s -- "$target" "$before" || { warn "Concurrent edit detected in $target."; return 1; }
    cmp -s -- "$before" "$candidate" && { say "$target is already configured."; return 0; }
    state=$(systemctl show -p ActiveState --value "$unit") || return 1
    case $state in
        active)
            [[ $(systemctl show -p CanReload --value "$unit") == yes ]] ||
                { warn "$unit has no supported reload. Review manually."; return 2; }
            ;;
        inactive|failed) ;;
        *) warn "$unit is in transition. Retry later."; return 2 ;;
    esac
    atomic_config_install "$candidate" "$target" || return 1
    if "$validator" "$target"; then
        if [[ $state != active ]]; then say "Validated $target for next start."; return 0; fi
        reload=1
        if run systemctl reload "$unit" && systemctl is-active --quiet "$unit"; then
            say "Validated $target and reloaded $unit."; return 0
        fi
    fi
    warn "Change failed. Restoring $target from $before."
    if ! cmp -s -- "$target" "$candidate"; then
        warn "Configuration changed concurrently; recover manually from $before."
    elif ! atomic_config_install "$before" "$target" || ! "$validator" "$target"; then
        warn "Restore failed; inspect $before at the console."
    elif [[ $reload == 1 ]]; then
        if systemctl is-active --quiet "$unit"; then
            run systemctl reload "$unit" || warn "$unit needs a manual reload after restoration."
        else
            run systemctl start "$unit" || warn "$unit needs a manual start after restoration."
        fi
    fi
    return 1
}

role_ssh_validate() { sshd -t -f "$1"; }

batch_ssh_auth_limits() {
    local target=/etc/ssh/sshd_config before candidate effective max ignore
    command -v sshd >/dev/null || { say 'OpenSSH server is absent.'; return 0; }
    role_prepare "$target" || return $?
    role_ssh_validate "$target" && effective=$(sshd -T -f "$target") || return 1
    max=$(awk '$1=="maxauthtries"{print $2}' <<<"$effective")
    ignore=$(awk '$1=="ignorerhosts"{print $2}' <<<"$effective")
    [[ $max =~ ^[0-9]+$ && -n $ignore ]] || { warn 'Cannot read effective SSH settings.'; return 2; }
    {
        if (( 10#$max > 4 )); then printf '%s\n' 'MaxAuthTries 4'; fi
        if [[ $ignore != yes ]]; then printf '%s\n' 'IgnoreRhosts yes'; fi
        cat -- "$before"
    } >"$candidate" || return 1
    role_ssh_validate "$candidate" && effective=$(sshd -T -f "$candidate") || return 1
    max=$(awk '$1=="maxauthtries"{print $2}' <<<"$effective")
    [[ $max =~ ^[0-9]+$ ]] && (( 10#$max <= 4 )) &&
        grep -qx 'ignorerhosts yes' <<<"$effective" || { warn 'Candidate SSH settings are ineffective.'; return 1; }
    role_commit "$target" "$before" "$candidate" ssh.service role_ssh_validate
}

role_apache_validate() { apache2ctl configtest; }

batch_apache_disclosure() {
    local target=/etc/apache2/conf-available/security.conf enabled=/etc/apache2/conf-enabled/security.conf before candidate
    command -v apache2ctl >/dev/null || { say 'Apache HTTP server is absent.'; return 0; }
    [[ $(realpath -e -- "$enabled" 2>/dev/null) == "$target" ]] ||
        { warn 'The packaged Apache security configuration is not enabled. Review its custom layout.'; return 2; }
    role_prepare "$target" || return $?
    role_apache_validate && apache2ctl -t -c 'ServerTokens Prod' -c 'ServerSignature Off' || return 1
    # Preserve site-specific and conditional context. Change only top-level directives.
    awk '
        /^[[:space:]]*<\// {depth--}
        depth==0 && tolower($1)=="servertokens" {print "ServerTokens Prod"; tokens=1; next}
        depth==0 && tolower($1)=="serversignature" {print "ServerSignature Off"; signature=1; next}
        /^[[:space:]]*<[^\/!]/ {depth++}
        {print}
        END {if(depth!=0) exit 2; if(!tokens) print "ServerTokens Prod"; if(!signature) print "ServerSignature Off"}
    ' "$before" >"$candidate" || { warn 'Review custom Apache section layout.'; return 2; }
    role_commit "$target" "$before" "$candidate" apache2.service role_apache_validate
}

batch_apache_indexes() {
    local target=/etc/apache2/apache2.conf before candidate includes status
    command -v apache2ctl >/dev/null || { say 'Apache HTTP server is absent.'; return 0; }
    [[ ${ROUND_KEEP_WEB_INDEX:-0} != 1 ]] || { say 'Round settings preserve directory browsing.'; return 0; }
    role_prepare "$target" || return $?
    includes=$(apache2ctl -t -D DUMP_INCLUDES) || return 1
    grep -Fqx "  (*) $target" <<<"$includes" ||
        { warn 'Apache uses a custom primary configuration. Review its directory settings.'; return 2; }
    python3 -I - "$before" "$candidate" <<'PY'
import re, sys
from pathlib import Path

source, dest = map(Path, sys.argv[1:])
data = source.read_bytes().splitlines(keepends=True)
scope = re.compile(rb"""\s*<(?i:Directory)\s+(?:/var/www/?|"/var/www/?"|'/var/www/?')\s*>\s*""")
matches = [i for i, line in enumerate(data) if scope.fullmatch(line)]
def review(reason):
    print("Review Apache directory browsing: " + reason, file=sys.stderr)
    sys.exit(2)
if len(matches) != 1:
    review("expected one /var/www directory block.")
start = matches[0]
# Recognize the packaged top-level block. Virtual hosts and conditional/nested sections
# may deliberately differ, so leave those contexts intact.
depth = 0
for line in data[:start]:
    s = line.strip()
    if s.startswith(b"</"):
        depth -= 1
    elif s.startswith(b"<"):
        depth += 1
if depth:
    review("the /var/www block is nested.")
options = []
for end in range(start + 1, len(data)):
    line = data[end].strip()
    if re.fullmatch(rb"</directory\s*>", line, flags=re.I):
        break
    if line.startswith(b"#"):
        continue
    if line.startswith(b"<") or line.endswith(b"\\") or re.match(rb"include(?:optional)?\s", line, re.I):
        review("this /var/www block contains a nested or included configuration.")
    if re.match(rb"options\s", line, re.I):
        options.append(end)
else:
    review("the /var/www block has no closing tag.")
# An Options directive containing only a "-" modifier merges with the enclosing
# settings. Append it after existing Options so every unrelated option survives.
flags = data[options[-1]].lower().split()[1:] if options else []
disabled = flags == [b"-indexes"] or (
    flags and all(not word.startswith((b"+", b"-")) for word in flags)
    and b"all" not in flags and b"indexes" not in flags
)
if not disabled:
    ending = b"\r\n" if data[end].endswith(b"\r\n") else b"\n"
    data.insert(end, b"    Options -Indexes" + ending)
dest.write_bytes(b"".join(data))
PY
    status=$?
    (( status == 0 )) || return "$status"
    apache2ctl -t -f "$candidate" || return 1
    role_commit "$target" "$before" "$candidate" apache2.service role_apache_validate
}

role_samba_validate() { testparm -s "$1" >/dev/null; }

batch_samba_protocol() {
    local target=/etc/samba/smb.conf before candidate minimum maximum role
    command -v smbd >/dev/null || { say 'Samba server is absent.'; return 0; }
    [[ ${ROUND_KEEP_SMB1:-0} != 1 ]] || { say 'Round settings preserve the existing SMB protocol range.'; return 0; }
    command -v testparm >/dev/null || { warn 'Samba validation tool is absent.'; return 2; }
    role_prepare "$target" || return $?
    role_samba_validate "$target" || return 1
    minimum=$(testparm -s --parameter-name='server min protocol' "$target" 2>/dev/null) || return 1
    case ${minimum^^} in CORE|COREPLUS|LANMAN1|LANMAN2|NT1) ;; SMB2*|SMB3*) say "Server minimum protocol is $minimum."; return 0;; *) warn "Review unknown protocol $minimum."; return 2;; esac
    maximum=$(testparm -s --parameter-name='server max protocol' "$target" 2>/dev/null) || return 1
    case ${maximum^^} in DEFAULT|SMB2*|SMB3*) ;; *) warn "SMB maximum $maximum requires manual review."; return 2;; esac
    role=$(testparm -s --parameter-name='server role' "$target" 2>/dev/null) || return 1
    [[ ${role,,} != *'domain controller'* ]] || { warn 'Review domain controller protocol settings manually.'; return 2; }
    awk '
        /^[[:space:]]*\[/ {
            if(global) print "\tserver min protocol = SMB2_02"
            global=(tolower($0) ~ /^[[:space:]]*\[global\][[:space:]]*([#;].*)?$/)
            if(global) sections++
        }
        global && tolower($0) ~ /^[[:space:]]*(server[[:space:]]+)?min[[:space:]]+protocol[[:space:]]*=/ {next}
        {print}
        END {if(global) print "\tserver min protocol = SMB2_02"; if(sections!=1) exit 2}
    ' "$before" >"$candidate" || { warn 'Review nonstandard Samba global configuration.'; return 2; }
    role_samba_validate "$candidate" && [[ $(testparm -s --parameter-name='server min protocol' "$candidate" 2>/dev/null) == SMB2_02 ]] ||
        { warn 'Samba candidate failed effective protocol validation.'; return 1; }
    role_commit "$target" "$before" "$candidate" smbd.service role_samba_validate
}

role_vsftpd_validate() {
    # vsftpd reads configuration before parsing trailing -o options. A final, deliberately
    # unknown setting proves the native parser reached the end, without starting a listener.
    python3 -I - "$1" "$(command -v vsftpd)" <<'PY'
import socket, subprocess, sys
marker = "cp_end_of_config_validation"
args = [sys.argv[2], sys.argv[1], "-olisten=NO", "-olisten_ipv6=NO", "-o" + marker + "=YES"]
reader, control = socket.socketpair()
with reader, control:
    with subprocess.Popen(args, stdin=control, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        control.close()
        try:
            stdout, stderr = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            sys.exit("vsftpd did not finish configuration validation.")
        reader.settimeout(2)
        message = reader.recv(8192) + stdout + stderr
        expected = ("unrecognised variable in config file: " + marker).encode()
        if proc.returncode != 2 or message.strip() != b"500 OOPS: " + expected:
            sys.exit("vsftpd did not validate this configuration: " + repr(message[:200]))
PY
}

batch_vsftpd_anonymous() {
    local target=/etc/vsftpd.conf before candidate
    command -v vsftpd >/dev/null || { say 'vsftpd is absent.'; return 0; }
    if [[ ${ROUND_STOP_FTP:-0} == 1 || ${ROUND_KEEP_ANON_FTP:-0} == 1 ]]; then
        say 'Round settings skip the anonymous FTP restriction.'; return 0
    fi
    role_prepare "$target" || return $?
    role_vsftpd_validate "$before" || return 1
    awk '/^anonymous_enable=/{print "anonymous_enable=NO";seen=1;next} {print} END {if(!seen) print "anonymous_enable=NO"}' "$before" >"$candidate" || return 1
    role_vsftpd_validate "$candidate" || return 1
    role_commit "$target" "$before" "$candidate" vsftpd.service role_vsftpd_validate
}

batch_firefox_protection() {
    local target=/etc/firefox/policies/policies.json packaged=/usr/lib/firefox/distribution/policies.json before candidate
    [[ -x /usr/lib/firefox/firefox || -x /usr/lib/firefox/firefox-bin ]] || { say 'Native Mint Firefox is absent.'; return 0; }
    if [[ -e $packaged || -L $packaged ]]; then
        [[ $(realpath -m -- "$packaged") == "$target" ]] || { warn 'Review existing distribution-managed Firefox policies.'; return 2; }
    fi
    [[ $(realpath -m -- "$target") == "$target" && ! -L $target && ( ! -e $target || -f $target ) ]] ||
        { warn 'Review custom Firefox policy path.'; return 2; }
    before=$(mktemp "$STATE/firefox-before-XXXXXXXX") && candidate=$(mktemp "$STATE/firefox-proposed-XXXXXXXX") || return 1
    if [[ -f $target ]]; then cp -p -- "$target" "$before" || return 1; else printf '%s\n' '{}' >"$before" || return 1; fi
    python3 -I - "$before" "$candidate" <<'PY' || { warn 'Firefox policies could not be merged safely.'; return 2; }
import json, sys
def unique(items):
    values = {}
    for name, value in items:
        if name in values:
            raise ValueError("Duplicate Firefox policy: " + name)
        values[name] = value
    return values

with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f, object_pairs_hook=unique)
policies = doc.setdefault("policies", {})
prefs = policies.setdefault("Preferences", {})
if not isinstance(prefs, dict):
    raise ValueError("Preferences must be an object")
changed = False
for category in ("malware", "phishing", "downloads"):
    key = "browser.safebrowsing." + category + ".enabled"
    current = prefs.get(key)
    if isinstance(current, dict) and current.get("Value") is True and current.get("Status") == "locked":
        continue
    prefs[key] = {"Value": True, "Status": "locked"}
    changed = True
with open(sys.argv[2], "w", encoding="utf-8") as f:
    if changed:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")
    else:
        with open(sys.argv[1], encoding="utf-8") as source:
            f.write(source.read())
PY
    if [[ -f $target ]]; then
        cmp -s -- "$target" "$before" || { warn 'Firefox policies changed concurrently.'; return 1; }
        cmp -s -- "$target" "$candidate" && { say 'Firefox Safe Browsing policies are already set.'; return 0; }
        atomic_config_install "$candidate" "$target" || return 1
    else
        install_hardening_dropin "$target" "$(cat -- "$candidate")" || return 1
    fi
    cmp -s -- "$target" "$candidate" || { warn 'Could not verify installed Firefox policies.'; return 1; }
    say 'Phishing, malware and download protection policies take effect on Firefox restart.'
}

batch_roles() {
    batch_step 'SSH authentication attempt limits and rhosts policy' batch_ssh_auth_limits
    batch_step 'Apache server version and signature exposure' batch_apache_disclosure
    batch_step 'Apache directory browsing under /var/www' batch_apache_indexes
    batch_step 'Samba minimum protocol' batch_samba_protocol
    batch_step 'Anonymous access on retained vsftpd servers' batch_vsftpd_anonymous
    batch_step 'Firefox phishing and malware protection' batch_firefox_protection
}

# Pass records are private to root. Each task owns a fixed set of files and
# live settings. Keep both sides so a failed validation can be rolled forward.
penalty_engine() {
    /usr/bin/python3 -I - "$@" <<'PY'
import base64
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path('/var/backups')
FIREWALL = ('batch_ufw', 'batch_firewall_logging')
CONFIG_SERVICES = {
    'batch_ssh_empty_passwords':'ssh.service', 'batch_ssh_auth_limits':'ssh.service',
    'batch_ssh_transport':'ssh.service','batch_apache_disclosure':'apache2.service',
    'batch_apache_indexes':'apache2.service', 'batch_samba_protocol':'smbd.service',
    'batch_vsftpd_anonymous':'vsftpd.service', 'batch_journal':'systemd-journald.service',
}
# UFW loads these live settings from its packaged sysctl.conf on activation.
UFW_KEYS = ('net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects '
            'net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects '
            'net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.icmp_ignore_bogus_error_responses '
            'net.ipv4.icmp_echo_ignore_all net.ipv4.conf.all.log_martians '
            'net.ipv4.conf.default.log_martians').split()
os.umask(0o077)
os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
os.environ.pop('XDG_CONFIG_DIRS', None)
os.environ.pop('XDG_DATA_DIRS', None)

def reject(message):
    raise ValueError(message)

def run(*cmd, check=True):
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, errors='replace', timeout=90, stdin=subprocess.DEVNULL)
    if check and result.returncode:
        reject(' '.join(map(str, cmd)) + ' failed: ' + result.stderr.strip()[:300])
    return result.stdout.strip()

def privdir(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        reject('Recovery directory is not root-private: ' + str(path))

def protected_parents(path):
    for parent in reversed(path.parents):
        try:
            st = parent.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            reject('Unsafe parent of a recovery path: ' + str(parent))

def passdir(value):
    p = Path(value)
    if (p.parent.parent != BASE or not re.fullmatch(r'cyberpatriot-[A-Za-z0-9]{8}', p.parent.name)
            or not re.fullmatch(r'pass-[A-Za-z0-9]{8}', p.name)):
        reject('Invalid pass directory.')
    protected_parents(p)
    privdir(p.parent)
    privdir(p)
    return p

def rules(action, extra):
    ssh = '/etc/ssh/sshd_config'
    fw = '/etc/default/ufw /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/after.rules /etc/ufw/after6.rules'
    table = {
        'batch_disallow_blank_passwords': ('Local PAM authentication', '/etc/pam.d/common-auth'),
        'batch_password_quality': ('Password quality', '/etc/pam.d/common-password /etc/security/pwquality.conf'),
        'batch_aging_defaults': ('Password aging defaults', '/etc/login.defs'),
        'batch_kernel_defaults': ('Kernel protections', '/etc/sysctl.d/90-cyberpatriot-batch.conf'),
        'batch_network_kernel': ('Network kernel protections', '/etc/sysctl.d/97-cyberpatriot-network.conf'),
        'batch_journal': ('Persistent journal', '/etc/systemd/journald.conf.d/90-cyberpatriot-storage.conf'),
        'batch_apparmor': ('AppArmor service', ''),
        'batch_legacy_unit': ('Legacy service ' + ' '.join(extra), ''),
        'batch_installed_logger': ('Logging service ' + ' '.join(extra), ''),
        'batch_account_permissions': ('Account database permissions', ''),
        'batch_etc_permissions': ('Configuration directory permissions ' + ' '.join(extra), ''),
        'batch_temp_permissions': ('Shared temporary directory permissions', ''),
        'batch_cron_permissions': ('Cron permissions', ''),
        'batch_system_config_modes': ('System file permissions', ''),
        'batch_ssh_empty_passwords': ('SSH blank-password policy', ssh),
        'batch_ssh_auth_limits': ('SSH authentication limits', ssh),
        'batch_ssh_transport': ('SSH root and forwarding policy', ssh),
        'batch_lightdm_guest': ('LightDM sign-in policy', '/etc/lightdm/lightdm.conf'),
        'batch_ufw': ('Firewall rules and activation', fw),
        'batch_firewall_logging': ('Firewall logging', fw),
        'batch_sudo_audit': ('Sudo audit policy', '/etc/sudoers.d/99-cyberpatriot-audit'),
        'batch_core_limits': ('Core dump limits', '/etc/security/limits.d/97-cyberpatriot-core.conf'),
        'batch_apache_indexes': ('Apache directory listings', '/etc/apache2/apache2.conf'),
        'batch_apache_disclosure': ('Apache disclosure settings', '/etc/apache2/conf-available/security.conf'),
        'batch_samba_protocol': ('Samba protocol policy', '/etc/samba/smb.conf'),
        'batch_vsftpd_anonymous': ('FTP anonymous access', '/etc/vsftpd.conf'),
        'batch_firefox_protection': ('Firefox policy', '/etc/firefox/policies/policies.json'),
        'batch_apt_periodic': ('Automatic package checks', '/etc/apt/apt.conf.d/99zz-cyberpatriot-periodic'),
        'batch_cinnamon_lock': ('Cinnamon screen lock', '/etc/dconf/profile/user /etc/dconf/db/local.d/90-cyberpatriot-lock /etc/dconf/db/local'),
    }
    if action not in table:
        return None
    if action == 'batch_installed_logger':
        if extra not in (['auditd.service'], ['rsyslog.service']):
            reject('Unsupported logging unit.')
    elif action == 'batch_etc_permissions':
        allowed = ('/etc','/etc/apt','/etc/apt/sources.list.d','/etc/apt/preferences.d')
        if len(extra) != 1 or extra[0] not in allowed:
            reject('Unsupported configuration directory.')
    elif action == 'batch_legacy_unit':
        allowed = ('telnet.socket telnet.service telnetd.socket telnetd.service inetutils-telnetd.socket '
                   'inetutils-telnetd.service rexec.socket rexec.service rlogin.socket rlogin.service '
                   'rsh.socket rsh.service tftp.socket tftp.service tftpd-hpa.service atftpd.service').split()
        if len(extra) != 1 or extra[0] not in allowed:
            reject('Unsupported legacy unit.')
    elif extra:
        reject('Unrecognized recovery task arguments.')
    label, files = table[action]
    paths = dict.fromkeys(files.split(), 'full')
    if action == 'batch_account_permissions':
        paths = dict.fromkeys(['/etc/' + name + suffix for name in ('passwd','group','shadow','gshadow')
                               for suffix in ('','-')] + ['/etc/sudoers'], 'mode')
    elif action == 'batch_etc_permissions':
        paths = {extra[0]: 'mode'}
    elif action == 'batch_temp_permissions':
        paths = dict.fromkeys(('/tmp','/var/tmp'), 'mode')
    elif action == 'batch_cron_permissions':
        paths = dict.fromkeys(('/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily '
                              '/etc/cron.weekly /etc/cron.monthly').split(), 'mode')
    elif action == 'batch_system_config_modes':
        paths = dict.fromkeys(('/etc/fstab /etc/hosts /etc/hosts.allow /etc/hosts.deny /etc/ssh/sshd_config '
                              '/etc/rsyslog.conf /etc/audit/auditd.conf').split(), 'mode')
    keys = []
    unit = None
    if action in FIREWALL and shutil.which('ufw'):
        keys = UFW_KEYS
    if action == 'batch_network_kernel':
        keys = ('net.ipv4.tcp_syncookies net.ipv4.icmp_ignore_bogus_error_responses '
                'net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route').split()
    if action == 'batch_kernel_defaults':
        keys = ('kernel.randomize_va_space kernel.kptr_restrict fs.suid_dumpable fs.protected_hardlinks '
                'fs.protected_symlinks net.ipv4.icmp_echo_ignore_broadcasts kernel.yama.ptrace_scope '
                'fs.protected_fifos fs.protected_regular').split()
    if action == 'batch_apparmor':
        unit = 'apparmor.service'
    elif action in ('batch_installed_logger','batch_legacy_unit'):
        unit = extra[0]
    return label, paths, keys, unit

def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(131072), b''):
            h.update(chunk)
    return h.hexdigest()

def filestate(path, kind):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return {'type':'absent'}
    if stat.S_ISREG(st.st_mode):
        ty = 'file'
    elif kind == 'mode' and stat.S_ISDIR(st.st_mode):
        ty = 'directory'
    else:
        return {'type':'unsupported'}
    state = dict(type=ty, uid=st.st_uid, gid=st.st_gid, mode=stat.S_IMODE(st.st_mode))
    if ty == 'file':
        state['sha256'] = digest(path)
    attrs = {name: base64.b64encode(os.getxattr(path, name)).decode()
             for name in os.listxattr(path)}
    state['xattrs'] = attrs
    return state

def copy(src, dst):
    run('cp', '--preserve=all', '--', str(src), str(dst))

def dconf_sources():
    root = Path('/etc/dconf/db/local.d')
    files = {}
    protected_parents(root / '.')
    if not root.exists():
        return files
    if root.is_symlink() or not root.is_dir():
        reject('Unexpected dconf source directory.')
    for directory, dirs, names in os.walk(root):
        for child in dirs:
            if (Path(directory)/child).is_symlink():
                reject('Symlinked dconf source directory.')
        for child in names:
            path = Path(directory)/child
            if path == root/'90-cyberpatriot-lock':
                continue
            protected_parents(path)
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                reject('Untrusted dconf input: ' + str(path))
            files[str(path.relative_to(root))] = digest(path)
    return files

def ufw_inputs():
    default = Path('/etc/default/ufw')
    policy = Path('/etc/ufw/sysctl.conf')
    if not default.is_file():
        return None
    for entry in default.read_text().splitlines():
        if not re.match(r'^\s*IPT_SYSCTL\s*=', entry):
            continue
        assignment = entry.split('=', 1)[1].split('#',1)[0].strip().strip('"').strip("'")
        if assignment not in ('', str(policy)):
            reject('Custom UFW sysctl source; review firewall manually.')
    if not policy.exists():
        return None
    protected_parents(policy)
    if policy.is_symlink() or not policy.is_file():
        reject('Unexpected UFW sysctl configuration.')
    for line in policy.read_text().splitlines():
        entry = line.split('#',1)[0].split(';',1)[0].strip()
        if entry:
            key, separator, value = entry.partition('=')
            if not separator or key.strip().replace('/','.') not in UFW_KEYS or not value.strip().isdigit():
                reject('Custom UFW sysctl setting; review firewall manually.')
    return digest(policy)

def live_sysctl(key):
    path = Path('/proc/sys', *key.split('.'))
    value = path.read_text().strip() if path.exists() else None
    if value is not None and not re.fullmatch(r'[0-9]+', value):
        reject('Unsupported sysctl value for ' + key)
    return value

def snapshot(action, spec, directory=None, phase=None):
    _, paths, keys, unit = spec
    out = {}
    for index, (name, kind) in enumerate(paths.items()):
        path = Path(name)
        protected_parents(path)
        current = filestate(path, kind)
        if current['type'] == 'unsupported' and kind == 'full':
            reject('Unexpected configuration file type: ' + name)
        if directory and kind == 'full' and current['type'] == 'file':
            if path.stat().st_nlink != 1:
                reject('Review multiply linked configuration: ' + name)
            dest = directory / (phase + '-' + str(index))
            copy(path, dest)
            if filestate(dest, kind) != current:
                reject('Could not verify snapshot of ' + name)
        out[name] = current
    for key in keys:
        out[key] = live_sysctl(key)
    if action in CONFIG_SERVICES:
        out['service-active'] = (run('systemctl','is-active',CONFIG_SERVICES[action],check=False)
                                 if shutil.which('systemctl') else None)
    if unit:
        if action == 'batch_legacy_unit':
            definition = run('systemctl', 'cat', '--no-pager', unit, check=False)
            out['unit-definition'] = hashlib.sha256(definition.encode()).hexdigest()
        out['unit-enabled'] = run('systemctl', 'is-enabled', unit, check=False)
        out['unit-active'] = run('systemctl', 'is-active', unit, check=False)
        if phase == 'before' and run('systemctl','show','-p','LoadState','--value',unit,check=False) == 'loaded':
            if out['unit-enabled'] in ('enabled','disabled') and out['unit-active'] not in ('active','inactive'):
                reject('Unstable or custom runtime state for ' + unit)
            if not out['unit-enabled'] or not out['unit-active']:
                reject('Could not capture service state for ' + unit)
    if action == 'batch_cinnamon_lock':
        out['dconf-sibling-inputs'] = dconf_sources()
    if action in FIREWALL:
        out['ufw-sysctl-input'] = ufw_inputs() if shutil.which('ufw') else None
        out['ufw'] = run('ufw', 'status', 'verbose') if shutil.which('ufw') else None
    return out

def jsonfile(path, obj):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as tmp:
        json.dump(obj, tmp)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)

def readjson(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        reject('Unsafe pass manifest: ' + str(path))
    return json.loads(path.read_text())

def readstep(record):
    privdir(record)
    info = readjson(record / 'before.json')
    spec = rules(info['task'], info['args'])
    if not spec:
        reject('Unrecognized task.')
    before = info['state']
    after = readjson(record / 'after.json')['state']
    if before.keys() != after.keys():
        reject('Incomplete recovery manifest.')
    changed = [k for k in before if before[k] != after[k]]
    return info['task'], spec, before, after, changed

def setfile(path, value, kind, backup):
    if value['type'] == 'absent':
        if kind != 'full':
            reject('Unexpected absent metadata target.')
        path.unlink(missing_ok=True)
        return
    if kind == 'mode':
        if value['type'] not in ('file','directory'):
            reject('Unsupported metadata target: ' + str(path))
        st = path.lstat()
        if st.st_uid != value['uid'] or st.st_gid != value['gid']:
            os.chown(path, value['uid'], value['gid'], follow_symlinks=False)
        os.chmod(path, value['mode'])
        # chmod may update an extended ACL, and chown can clear capabilities.
        for name in set(os.listxattr(path)) | set(value['xattrs']):
            if name in value['xattrs']:
                desired = base64.b64decode(value['xattrs'][name])
                if name not in os.listxattr(path) or os.getxattr(path, name) != desired:
                    os.setxattr(path, name, desired)
            else:
                os.removexattr(path, name)
        return
    if value['type'] != 'file' or filestate(backup, kind) != value:
        reject('Unverified backup for ' + str(path))
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.cp-restore-')
    os.close(fd)
    try:
        copy(backup, tmp)
        if filestate(Path(tmp), kind) != value:
            reject('Temporary restore file failed verification.')
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)

def apply(action, spec, rec, phase, state, opposite, changed):
    _, paths, keys, unit = spec
    for idx, (name, kind) in enumerate(paths.items()):
        if name in changed:
            current = filestate(Path(name), kind)
            if current == state[name]:
                continue
            if current != opposite[name]:
                reject('Configuration changed concurrently: ' + name)
            setfile(Path(name), state[name], kind, rec / (phase + '-' + str(idx)))
    if unit:
        if 'unit-enabled' in changed:
            verb = {'enabled':'enable', 'disabled':'disable'}[state['unit-enabled']]
            run('systemctl', verb, unit)
        if 'unit-active' in changed:
            verb = {'active':'start', 'inactive':'stop'}[state['unit-active']]
            run('systemctl', verb, unit)
    if action in FIREWALL:
        desired = state['ufw'].splitlines()[0]
        if desired == 'Status: inactive':
            run('ufw', '--force', 'disable')
        else:
            run('ufw', '--force', 'enable')
            run('ufw', 'reload')
    # Reloading UFW can overwrite values that previously differed from its
    # stored policy. Reinstate the captured live values after firewall startup.
    for key in keys:
        if (key in changed or action in FIREWALL) and live_sysctl(key) != state[key]:
            run('sysctl', '-q', '-w', key + '=' + state[key])
    # Keep sessions alive. Validate service configuration before asking each
    # running service to reload. LightDM takes effect at the next login.
    checks = {
        'batch_ssh_empty_passwords':['sshd','-t'], 'batch_ssh_auth_limits':['sshd','-t'],
        'batch_ssh_transport':['sshd','-t'], 'batch_apache_disclosure':['apache2ctl','configtest'],
        'batch_apache_indexes':['apache2ctl','configtest'], 'batch_samba_protocol':['testparm','-s']
    }
    if action in checks:
        run(*checks[action])
    if action in CONFIG_SERVICES and state['service-active'] == 'active':
        svc = CONFIG_SERVICES[action]
        currently_active = run('systemctl','is-active',svc,check=False) == 'active'
        verb = 'reload' if currently_active else 'start'
        if action == 'batch_journal' and currently_active:
            verb = 'restart'
        if action == 'batch_vsftpd_anonymous' and verb == 'reload':
            if run('systemctl','show','-p','CanReload','--value',svc) != 'yes':
                reject('Running vsftpd cannot reload from its unit.')
        run('systemctl',verb,svc)
        if run('systemctl','is-active',svc,check=False) != 'active':
            reject(svc + ' did not return to active.')
    if action == 'batch_sudo_audit' or '/etc/sudoers' in changed:
        run('visudo', '-c')
    if action == 'batch_lightdm_guest':
        run('lightdm','--show-config')

def restore(rec):
    action,spec,before,after,changed = readstep(rec)
    if not changed:
        reject('This task recorded no changes.')
    if (rec / 'restored').exists():
        reject('This task was already restored.')
    now = snapshot(action, spec)
    if before.keys() != now.keys():
        reject('Unexpected manifest keys.')
    if action == 'batch_cinnamon_lock':
        # local is compiled from every local.d input. An unrecompiled edit to
        # another source also blocks replacing the shared database.
        key = 'dconf-sibling-inputs'
        if before[key] != after[key] or after[key] != now[key]:
            reject('Other local.d source settings changed. Review the shared dconf database manually.')
    guarded = set(after) if action in FIREWALL else set(changed)
    if action in CONFIG_SERVICES:
        guarded.add('service-active')
    if action == 'batch_legacy_unit':
        guarded.add('unit-definition')
        if before['unit-definition'] != after['unit-definition']:
            reject('Unit definition changed during this pass. Review manually.')
    if action in FIREWALL and before['ufw-sysctl-input'] != after['ufw-sysctl-input']:
        reject('The UFW sysctl source changed during the pass; review manually.')
    conflicts = [key for key in guarded if after[key] != now[key]]
    if conflicts:
        reject('Changed again since this step: ' + ', '.join(conflicts) +
               '. Restore later overlapping steps first, or review manually.')
    if action in FIREWALL:
        if os.environ.get('SSH_CONNECTION') or os.environ.get('SSH_CLIENT'):
            reject('Use the VM console for firewall recovery.')
        for side in (before,after):
            if not side['ufw'] or side['ufw'].splitlines()[0] not in ('Status: inactive','Status: active'):
                reject('Unsupported UFW runtime state.')
    for key, valid in [('unit-enabled',('enabled','disabled')), ('unit-active',('active','inactive'))]:
        if key in changed and (before[key] not in valid or after[key] not in valid):
            reject('Custom service state requires manual recovery.')
    for key in spec[2]:
        if key in changed and None in (before[key], after[key]):
            reject('Kernel interface changed; review manually.')
    for idx,(name,kind) in enumerate(spec[1].items()):
        if name not in changed:
            continue
        for phase, side in [('before',before),('after',after)]:
            item = side[name]
            if item['type'] == 'unsupported' or (kind == 'mode' and item['type'] == 'absent'):
                reject('Unexpected type: ' + name)
            if kind == 'full' and item['type'] == 'file':
                if filestate(rec / (phase + '-' + str(idx)), kind) != item:
                    reject('Saved copy failed verification: ' + name)
        if kind == 'mode':
            if before[name].get('sha256') != after[name].get('sha256') or before[name]['type'] != after[name]['type']:
                reject('File contents or type changed during metadata task: ' + name)
    def apply_checked(phase, side):
        apply(action, spec, rec, phase, side, after if phase == 'before' else before, changed)
        actual = snapshot(action, spec)
        failures = [key for key in guarded if actual[key] != side[key]]
        if failures:
            reject('Verification failed for ' + ', '.join(failures))
    try:
        apply_checked('before', before)
    except Exception as e:
        try:
            apply_checked('after', after)
        except Exception as e2:
            reject(f'Restore failed ({e}). Returning to post-pass state also failed ({e2}). Check {rec}.')
        reject(f'Restore failed ({e}). Verified the post-pass settings again.')
    (rec/'restored').touch(exist_ok=False)
    print('Restored and verified: ' + spec[0] + '.')

def main(argv):
    if os.geteuid() != 0:
        reject('Penalty recovery requires root.')
    op = argv[0]
    if op == 'passes':
        candidates = []
        for p in BASE.glob('cyberpatriot-*/pass-*'):
            try:
                passdir(str(p))
                # Older releases did not record per-step state.
                if (p/'recovery').is_dir():
                    privdir(p/'recovery')
                    candidates.append(p)
            except (OSError, ValueError):
                continue
        for p in sorted(candidates,key=lambda p:p.stat().st_mtime_ns,reverse=True):
            print(p)
        return
    if op in ('before','after'):
        _, raw, task, number, *args = argv
        spec = rules(task,args)
        if not spec:
            return
    else:
        raw = argv[1]
    p = passdir(raw)
    root = p/'recovery'
    if op == 'before':
        root.mkdir(exist_ok=True)
    privdir(root)
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX)
    if op == 'list':
        found = False
        for rec in sorted(root.iterdir(),key=lambda r:int(r.name) if r.name.isdigit() else 0,reverse=True):
            if not re.fullmatch('[1-9][0-9]{0,3}',rec.name):
                continue
            try:
                task, spec, _, _, changes = readstep(rec)
                if changes and not (rec/'restored').exists():
                    print(f'  {rec.name:>2}  {spec[0]}')
                    found = True
            except (FileNotFoundError, ValueError, KeyError):
                print(f'  --  Step {rec.name} has incomplete recovery data; inspect its log.')
        if not found:
            print('  No configuration tasks available to restore.')
        return
    if op == 'restore':
        number = argv[2]
    if not re.fullmatch('[1-9][0-9]{0,3}',number):
        reject('Enter a listed task number.')
    rec = root / number
    if op == 'before':
        rec.mkdir()
        jsonfile(rec/'before.json',dict(task=task,args=args,state=snapshot(task,spec,rec,'before')))
    elif op == 'after':
        privdir(rec)
        info = readjson(rec/'before.json')
        if (rec/'after.json').exists() or task != info['task'] or args != info['args']:
            reject('Recovery record is sealed or belongs to a different task.')
        measured = snapshot(task,spec,rec,'after')
        jsonfile(rec/'after.json',dict(state=measured))
        if measured != info['state']:
            print('RECORDED_CHANGE')
    elif op == 'restore':
        restore(rec)
    else:
        reject('Unknown recovery operation.')

try:
    main(sys.argv[1:])
except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as exc:
    print('Recovery: ' + str(exc), file=sys.stderr)
    sys.exit(1)
PY
}

penalty_before() { penalty_engine before "$@"; }
penalty_after() { penalty_engine after "$@"; }
penalty_restore() { penalty_engine restore "$@"; }

penalty_menu() {
    local paths choice pass i step
    local -a available=()
    paths=$(penalty_engine passes) || return 1
    if [[ -z $paths ]]; then say 'No passes with recovery records yet. Run A first.'; return 0; fi
    mapfile -t available <<< "$paths"
    say 'Fix penalties | choose a pass'
    for i in "${!available[@]}"; do
        printf '  %d  %s  %s\n' "$((i+1))" "$(date -r "${available[i]}" '+%F %R')" "${available[i]##*/}"
    done
    prompt choice 'Pass [Enter = newest, B = back]: ' 1 || return 0
    [[ ${choice,,} != b ]] || return 0
    if [[ ! $choice =~ ^[1-9][0-9]{0,5}$ ]] || (( choice > ${#available[@]} )); then
        warn 'Choose a listed pass.'; return 1
    fi
    pass=${available[choice-1]}
    penalty_service_changes "$pass"
    while :; do
        say 'Restore one change | later steps appear first'
        penalty_engine list "$pass" || return 1
        say '  C   Packages, FTP services and quarantined files'
        say '  B   Back'
        say 'Package upgrades require manual version review. Check this pass report and scoring report after each repair.'
        prompt step 'Task number, C or B: ' b || return 0
        case ${step,,} in
            b) return 0;;
            c) penalty_cleanup_menu "$pass" || :;;
            *) if [[ ! $step =~ ^[1-9][0-9]{0,3}$ ]]; then warn 'Choose a listed task.'; continue; fi
               if confirm "Restore task $step to its pre-pass settings?"; then
                   if penalty_restore "$pass" "$step"; then log "RESTORED $pass step $step"; fi
               fi;;
        esac
    done
}

batch_apt_periodic() {
    local target=/etc/apt/apt.conf.d/99zz-cyberpatriot-periodic marker='// CyberPatriot Mint periodic updates'
    local candidate status
    if [[ -L $target || ( -e $target && ! -f $target ) ]] ||
       { [[ -e $target ]] && ! grep -Fxq "$marker" "$target"; }; then
        warn "Unrecognized configuration at $target."; return 2
    fi
    candidate=$(mktemp "$STATE/apt-periodic-XXXXXXXX") || return 1
    /usr/bin/python3 -I - "$marker" "$candidate" <<'PY' || return 2
import pathlib
import re
import shutil
import sys

import apt_pkg
apt_pkg.init_config()
cfg = apt_pkg.config
parts = pathlib.Path(cfg.find_dir("Dir::Etc::sourceparts"))
sources = [pathlib.Path(cfg.find_file("Dir::Etc::sourcelist")), *parts.glob("*.list"), *parts.glob("*.sources")]
unsafe = ("APT::Get::AllowUnauthenticated", "Acquire::AllowInsecureRepositories",
          "Acquire::AllowWeakRepositories", "Acquire::AllowDowngradeToInsecureRepositories")
if any(cfg.find_b(key, False) for key in unsafe):
    sys.exit("APT authentication is bypassed. Review Software Sources before scheduling APT.")
for path in sources:
    if not path.exists():
        continue
    for line in path.read_text().splitlines():
        text = line.partition("#")[0]
        if re.search(r"\b(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)\s*[:=]\s*(yes|true|on|1)\b", text, re.I):
            sys.exit(f"Explicit signature bypass in {path}. Review Software Sources before scheduling APT.")

lines = [sys.argv[1], 'APT::Periodic::Enable "1";']
prefix = "APT::Periodic::"
def daily(key):
    interval = "always" if cfg.find(prefix + key) == "always" else "1"
    lines.append(f'{prefix}{key} "{interval}";')
daily("Update-Package-Lists")
origins = set(cfg.value_list("Unattended-Upgrade::Allowed-Origins"))
official = {"${distro_id}:${distro_codename}", "${distro_id}:${distro_codename}-security",
            "${distro_id}ESMApps:${distro_codename}-apps-security", "${distro_id}ESM:${distro_codename}-infra-security",
            "Ubuntu:jammy", "Ubuntu:jammy-security"}
patterns = cfg.value_list("Unattended-Upgrade::Origins-Pattern")
safe_upgrades = origins <= official and not patterns and not cfg.find_b("Unattended-Upgrade::Automatic-Reboot", False)
if shutil.which("unattended-upgrade") and safe_upgrades:
    daily("Unattended-Upgrade")
    # A literal pocket works on Mint even when distro_id resolves to Linuxmint.
    lines.append('Unattended-Upgrade::Allowed-Origins:: "Ubuntu:jammy-security";')
elif (not cfg.find_b(prefix + "Enable", True) and cfg.find(prefix + "Unattended-Upgrade", "0") != "0"):
    sys.exit("Enabling periodic APT would activate a custom unattended-upgrade policy. Review its origins and reboot setting.")
else:
    print("Scheduling index refresh only. Unattended-upgrades is absent or has a custom origin/reboot policy.")
pathlib.Path(sys.argv[2]).write_text("\n".join(lines) + "\n")
PY
    if ! cmp -s "$candidate" "$target"; then
        install_hardening_dropin "$target" "$(cat "$candidate")" || return 1
    fi
    status=$(apt-config shell enabled APT::Periodic::Enable refresh APT::Periodic::Update-Package-Lists upgrade APT::Periodic::Unattended-Upgrade) || return 1
    if ! grep -Fxq "enabled='1'" <<< "$status" || ! grep -Eq "^refresh='(1|always)'$" <<< "$status" ||
       { grep -q '^APT::Periodic::Unattended-Upgrade' "$candidate" && ! grep -Eq "^upgrade='(1|always)'$" <<< "$status"; }; then
        warn 'A higher-priority APT configuration overrides periodic updates.'; return 2
    fi
    say 'Verified the periodic APT policy used by the system package scheduler.'
}

batch_cinnamon_lock() (
    local profile=/etc/dconf/profile/user input=/etc/dconf/db/local.d target=db/local.d/90-cyberpatriot-lock
    local db=/etc/dconf/db/local marker='# CyberPatriot Mint Cinnamon screen lock' work path schema key type observed timeout=300
    local session=org.cinnamon.desktop.session saver=org.cinnamon.desktop.screensaver
    target=/etc/dconf/$target
    if ! command -v dconf >/dev/null || ! command -v gsettings >/dev/null; then
        say 'Cinnamon dconf tools are absent.'; return 2
    fi
    for path in "$session:idle-delay:u" "$saver:lock-delay:u" "$saver:lock-enabled:b" "$saver:idle-activation-enabled:b"; do
        IFS=: read -r schema key type <<< "$path"
        [[ $(GSETTINGS_BACKEND=memory gsettings range "$schema" "$key" 2>/dev/null) == "type $type" ]] ||
            { say 'Cinnamon screen-lock schemas are unavailable on this desktop.'; return 2; }
    done
    for path in /etc/dconf /etc/dconf/profile /etc/dconf/db "$input" "$target" "$profile" "$db"; do
        if [[ -L $path || ( -e $path && ( ! -O $path || -n $(find "$path" -maxdepth 0 -perm /022 -print) ) ) ]]; then
            warn "Untrusted dconf configuration path: $path"; return 2
        fi
    done
    if [[ -e $input ]] && [[ ! -d $input || -n $(find "$input" \( ! -type d ! -type f -o ! -user root -o -perm /022 \) -print -quit) ]]; then
        warn 'Custom or writable local dconf input. Review the desktop policy.'; return 2
    fi
    if [[ -e $target ]] && { [[ ! -f $target ]] || ! grep -Fxq "$marker" "$target"; }; then
        warn "Unrecognized desktop policy at $target."; return 2
    fi
    if [[ -e $db ]] && { [[ ! -f $db || ! -d $input ]] || [[ -z $(find "$input" -maxdepth 1 -type f -print -quit) ]]; }; then
        warn 'Existing compiled dconf database lacks its source files.'; return 2
    fi
    work=$(mktemp -d "$STATE/cinnamon-XXXXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    mkdir -p "$work/local.d" "$work/config" || return 1
    if [[ -d $input ]]; then cp -a -- "$input/." "$work/local.d/" || return 1; fi
    if [[ -f $profile ]]; then
        cp -- "$profile" "$work/profile" || return 1
    elif [[ -e $profile || -f /usr/share/dconf/profile/user || -f /usr/local/share/dconf/profile/user ]]; then
        warn 'Custom dconf profile requires review.'; return 2
    else
        printf 'user-db:user\n' > "$work/profile" || return 1
    fi
    grep -Eq '^[[:space:]]*user-db:[A-Za-z0-9_-]+[[:space:]]*$' "$work/profile" ||
        { warn 'Custom dconf profile lacks a standard user database.'; return 2; }
    if ! grep -Eq '^[[:space:]]*system-db:local[[:space:]]*$' "$work/profile"; then
        printf '\nsystem-db:local\n' >> "$work/profile" || return 1
    fi
    # Probe a private copy of the database. A blank XDG_CONFIG_HOME excludes root's preferences.
    run dconf update "$work" || return 1
    sed -E "s|^[[:space:]]*system-db:local[[:space:]]*\$|file-db:$work/local|" "$work/profile" > "$work/probe" || return 1
    export XDG_CONFIG_HOME="$work/config" DCONF_PROFILE="$work/probe" GSETTINGS_BACKEND=dconf
    observed=$(gsettings get "$session" idle-delay) || return 1
    if [[ $observed =~ ^uint32\ ([0-9]+)$ ]]; then
        if (( BASH_REMATCH[1] > 0 && BASH_REMATCH[1] < timeout )); then timeout=${BASH_REMATCH[1]}; fi
    else warn 'Unexpected Cinnamon idle-delay setting.'; return 2; fi
    printf '%s\n[org/cinnamon/desktop/session]\nidle-delay=uint32 %d\n\n[org/cinnamon/desktop/screensaver]\nidle-activation-enabled=true\nlock-enabled=true\nlock-delay=uint32 0\n' \
        "$marker" "$timeout" > "$work/local.d/${target##*/}" || return 1
    # Force an isolated rebuild even on filesystems with coarse timestamps.
    rm -f -- "$work/local" || return 1
    run dconf update "$work" || return 1
    if [[ $(gsettings get "$session" idle-delay) != "uint32 $timeout" || $(gsettings get "$saver" lock-enabled) != true ||
          $(gsettings get "$saver" idle-activation-enabled) != true || $(gsettings get "$saver" lock-delay) != 'uint32 0' ]]; then
        warn 'Higher-priority dconf policy conflicts with the desktop lock defaults.'; return 2
    fi
    if ! cmp -s -- "$target" "$work/local.d/${target##*/}"; then
        install_hardening_dropin "$target" "$(cat "$work/local.d/${target##*/}")" || return 1
    fi
    if ! cmp -s -- "$db" "$work/local"; then
        backup "$db" || return 1
        local staged
        staged=$(mktemp "/etc/dconf/db/.cyberpatriot-XXXXXXXX") || return 1
        if ! install -m 0644 -- "$work/local" "$staged" || ! run mv -fT -- "$staged" "$db"; then
            rm -f -- "$staged"; return 1
        fi
    fi
    if ! cmp -s -- "$profile" "$work/profile"; then
        if [[ -f $profile ]]; then batch_install_candidate "$work/profile" "$profile" || return 1
        else install_hardening_dropin "$profile" "$(cat "$work/profile")" || return 1; fi
    fi
    export DCONF_PROFILE="$profile"
    [[ $(gsettings get "$session" idle-delay) == "uint32 $timeout" && $(gsettings get "$saver" lock-enabled) == true &&
       $(gsettings get "$saver" idle-activation-enabled) == true && $(gsettings get "$saver" lock-delay) == 'uint32 0' ]] || return 1
    say "Verified Cinnamon defaults for next login: activate and lock within $timeout seconds of inactivity."
)

# Only individual native service/socket units can be restored independently.
mint_legacy_units=(
    telnet.socket telnetd.socket inetutils-telnetd.socket rexec.socket
    rlogin.socket rsh.socket tftp.socket telnet.service telnetd.service
    inetutils-telnetd.service rexec.service rlogin.service rsh.service
    tftp.service tftpd-hpa.service atftpd.service
)

mint_legacy_enablement() {
    # systemctl disable also removes custom enablement links. Only accept layouts
    # that a normal systemctl enable can reconstruct without custom arguments.
    python3 -I - "$@" <<'PY'
import os
import re
import sys
from pathlib import Path

unit, name, state = sys.argv[1:]
fragment = Path(name)
expected, actual = set(), set()
try:
    if fragment.stat().st_size > 131072:
        raise ValueError('oversized unit file')
    section = ''
    for line in fragment.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.endswith('\\'):
            raise ValueError('custom multiline unit')
        if line.startswith('['):
            section = line
            continue
        if section == '[Install]':
            directive, sep, value = line.partition('=')
            if directive.strip() not in ('WantedBy', 'RequiredBy') or not sep or not value.strip():
                raise ValueError('custom install options')
            suffix = '.wants' if directive.strip() == 'WantedBy' else '.requires'
            for target in value.split():
                if not re.fullmatch(r'[a-zA-Z0-9_.-]+\.target', target):
                    raise ValueError('custom install target')
                expected.add(Path('/etc/systemd/system') / (target + suffix) / unit)
    if state == 'enabled' and not expected:
        raise ValueError('no declared startup targets')
    if state == 'disabled':
        expected.clear()
    remaining = 4096
    for base in map(Path, ('/etc/systemd/system', '/run/systemd/system')):
        if not base.exists():
            continue
        pending = [base]
        while pending:
            parent = pending.pop()
            with os.scandir(parent) as entries:
                for item in entries:
                    remaining -= 1
                    if remaining < 0:
                        raise ValueError('large unit-link inventory')
                    link = Path(item.path)
                    if item.is_symlink():
                        if link.resolve() == fragment:
                            actual.add(link)
                    elif item.is_dir(follow_symlinks=False):
                        pending.append(link)
    if actual != expected:
        raise ValueError('custom startup links')
except (OSError, RuntimeError, ValueError) as exc:
    print(f'Unit enablement requires review: {exc}', file=sys.stderr)
    sys.exit(2)
PY
}

batch_legacy_unit() {
    local unit=$1 props fragment raw state live dependencies after
    in_list "$unit" "${mint_legacy_units[@]}" || return 1
    if [[ ${ROUND_KEEP_LEGACY:-0} == 1 ]]; then say 'Kept by the README setting.'; return 0; fi
    props=$(systemctl show -p LoadState -p Id -p FragmentPath -p ActiveState -p UnitFileState \
        -p DropInPaths -p ConsistsOf -p BoundBy -p RequiredBy -p PropagatesStopTo "$unit") || return 2
    state=$(sed -n 's/^UnitFileState=//p' <<< "$props")
    live=$(sed -n 's/^ActiveState=//p' <<< "$props")
    if [[ $live == inactive && ( $state == disabled || $state == masked ) ]]; then return 0; fi
    grep -Fxq "Id=$unit" <<< "$props" && grep -Fxq 'LoadState=loaded' <<< "$props" &&
      [[ $state =~ ^(enabled|disabled)$ && $live =~ ^(active|inactive)$ ]] || {
        warn "Review nonstandard state on $unit."; return 2
    }
    raw=$(sed -n 's/^FragmentPath=//p' <<< "$props")
    case $raw in "/lib/systemd/system/$unit"|"/usr/lib/systemd/system/$unit"|"/etc/systemd/system/$unit") ;;
        *) warn "Review generated, transient or custom unit $unit."; return 2;;
    esac
    fragment=$(realpath -e -- "$raw") || return 2
    if [[ ${fragment##*/} != "$unit" || ! -f $fragment || -L $raw ]] ||
       ! mint_root_config_directory "${fragment%/*}" ||
       [[ $(stat -c '%u:%h' -- "$fragment") != 0:1 ]] ||
       (( 8#$(stat -c %a -- "$fragment") & 0022 )); then
        warn "Review the native unit file for $unit."; return 2
    fi
    dependencies=$(sed -nE 's/^(DropInPaths|ConsistsOf|BoundBy|RequiredBy|PropagatesStopTo)=(.+)/\2/p' <<< "$props")
    if [[ -n $dependencies ]]; then warn "$unit has overrides or dependent units. Review manually."; return 2; fi
    mint_legacy_enablement "$unit" "$fragment" "$state" || return 2
    if [[ $state == enabled ]]; then run systemctl disable --now "$unit" || return 1
    elif [[ $live == active ]]; then run systemctl stop "$unit" || return 1; fi
    after=$(systemctl show -p ActiveState -p UnitFileState "$unit") || return 1
    grep -Fxq 'ActiveState=inactive' <<< "$after" && grep -Fxq 'UnitFileState=disabled' <<< "$after" || {
        warn "The disabled, inactive state did not verify for $unit."; return 1
    }
    say "Disabled $unit. The P menu can restore its previous state."
}

batch_legacy_inventory() {
    local unit props state manager=1 report=0 inventory="$BATCH_DIR/legacy-units.txt"
    : > "$inventory" || return 1
    if ! systemctl show --property=Version --value >/dev/null 2>&1; then
        warn 'Systemd manager unavailable for native legacy unit checks.'; manager=0; report=2
    fi
    if (( manager )); then
        for unit in "${mint_legacy_units[@]}"; do
            props=$(systemctl show -p LoadState -p ActiveState -p UnitFileState "$unit") || {
                [[ $props == *'LoadState=not-found'* ]] && continue
                warn "Cannot inspect $unit."; report=2; continue
            }
            [[ $props != *'LoadState=not-found'* ]] || continue
            state=$(sed -n 's/^UnitFileState=//p' <<< "$props")
            if grep -Fxq 'ActiveState=inactive' <<< "$props" && [[ $state =~ ^(disabled|masked|static)$ ]]; then continue; fi
            if [[ ${ROUND_KEEP_LEGACY:-0} == 1 ]]; then
                say "README exception keeps $unit ($state)."
            else
                printf '%s\n' "$unit" >> "$inventory" || return 1
            fi
        done
    fi
    # inetd/xinetd multiplex several services. Inspect bounded, trusted regular
    # configuration files and leave unrelated listeners and directives intact.
    mint_legacy_inetd || report=2
    return "$report"
}

mint_legacy_inetd() {
    python3 -I - <<'PY'
import itertools
import os
import re
import stat
import sys
from pathlib import Path

names = set('telnet exec login shell rexec rlogin rsh tftp 23 512 513 514 69'.split())
daemons = set('telnetd in.telnetd rexecd in.rexecd rlogind in.rlogind rshd in.rshd tftpd in.tftpd atftpd'.split())
review = False

def issue(path, message):
    global review
    print(f'{ascii(str(path))}: {message}')
    review = True

def trusted(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return kind(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022

def content(path):
    if not trusted(path) or path.stat().st_size > 131072:
        raise ValueError('unexpected ownership, permissions, type or size')
    return path.read_text(errors='replace').splitlines()

def inspect(path, kind):
    if not path.exists() and not path.is_symlink():
        return
    try:
        lines = content(path)
    except (OSError, ValueError) as exc:
        issue(path, str(exc))
        return
    if kind == 'inetd':
        for n, line in enumerate(lines, 1):
            fields = line.partition('#')[0].split()
            if not fields:
                continue
            service = fields[0].rsplit(':', 1)[-1].lower()
            if service in names or any(Path(tok).name.lower() in daemons for tok in fields[5:]):
                issue(path, f'line {n}: uncommented legacy inetd listener')
            elif fields[0] in ('include', '.include', 'includedir'):
                issue(path, f'line {n}: inspect custom include')
        return
    service, start, block = '', 0, []
    for n, line in enumerate(lines, 1):
        line = line.partition('#')[0].strip()
        if re.match(r'^(include|includedir)\s+', line) and line.split(maxsplit=1)[1].strip() != '/etc/xinetd.d':
            issue(path, f'line {n}: inspect custom include')
        match = re.match(r'^service\s+([^\s{]+)', line)
        if match:
            service, start, block = match.group(1).lower(), n, []
        if service:
            block.append(line)
            if '}' in line:
                text = '\n'.join(block)
                server = re.findall(r'(?m)^\s*server\s*=\s*(\S+)', text)
                if service in names or any(Path(s).name.lower() in daemons for s in server):
                    if not re.search(r'(?mi)^\s*disable\s*=\s*yes\s*$', text):
                        issue(path, f'line {start}: legacy xinetd service without explicit disable=yes')
                service = ''
    if service:
        issue(path, f'line {start}: unclosed service definition')

try:
    if not trusted(Path('/etc'), directory=True):
        raise ValueError('untrusted /etc')
    inspect(Path('/etc/inetd.conf'), 'inetd')
    inspect(Path('/etc/xinetd.conf'), 'xinetd')
    for folder, kind in ((Path('/etc/inetd.d'), 'inetd'), (Path('/etc/xinetd.d'), 'xinetd')):
        if not folder.exists() and not folder.is_symlink():
            continue
        if not trusted(folder, directory=True):
            issue(folder, 'unexpected ownership, type or permissions')
            continue
        with os.scandir(folder) as directory:
            items = list(itertools.islice(directory, 129))
        if len(items) > 128:
            issue(folder, 'more than 128 entries; inspected first 128')
        for item in items[:128]:
            if re.fullmatch(r'[A-Za-z0-9_-]+(?:\.conf)?', item.name):
                inspect(folder / item.name, kind)
except (OSError, ValueError) as exc:
    issue('/etc', str(exc))
if not review:
    print('No matching entries found in the inspected inetd/xinetd configurations.')
sys.exit(2 if review else 0)
PY
}

batch_legacy_services() {
    local unit
    batch_step 'Legacy remote services and inetd listeners' batch_legacy_inventory
    [[ -f $BATCH_DIR/legacy-units.txt && ! -L $BATCH_DIR/legacy-units.txt ]] || return 0
    while IFS= read -r unit; do
        in_list "$unit" "${mint_legacy_units[@]}" || continue
        batch_step "Disable legacy $unit" batch_legacy_unit "$unit"
    done < "$BATCH_DIR/legacy-units.txt"
}

round_settings() {
    local ports port
    local -a port_list=()
    while :; do
        say ''
        say 'Round exceptions | press a number to change its setting'
        printf '  1  Remove installed Ettercap and Freeciv APT packages   [%s]\n' "$(batch_toggle_label "$ROUND_REMOVE_SOFTWARE")"
        printf '  2  Stop and disable dedicated FTP services              [%s]\n' "$(batch_toggle_label "$ROUND_STOP_FTP")"
        printf '  3  Quarantine all MP3s under /home after forensics      [%s]\n' "$(batch_toggle_label "$ROUND_QUARANTINE_MP3")"
        printf '  4  Required inbound ports                              [%s]\n' "${BATCH_UFW_PORTS:-detect common services}"
        printf '  5  Keep legacy SMB1 compatibility                      [%s]\n' "$(batch_toggle_label "$ROUND_KEEP_SMB1")"
        printf '  6  Keep anonymous login on a required FTP server        [%s]\n' "$(batch_toggle_label "$ROUND_KEEP_ANON_FTP")"
        printf '  7  Keep existing graphical automatic login              [%s]\n' "$(batch_toggle_label "$ROUND_KEEP_AUTOLOGIN")"
        printf '  8  Keep legacy remote login and TFTP services           [%s]\n' "$(batch_toggle_label "$ROUND_KEEP_LEGACY")"
        printf '  9  Keep Apache directory listings under /var/www        [%s]\n' "$(batch_toggle_label "$ROUND_KEEP_WEB_INDEX")"
        printf '  S  Keep SSH root and forwarding policy (e.g. tunnels)   [%s]\n' "$(batch_toggle_label "$ROUND_KEEP_SSH_TRANSPORT")"
        say '  B  Back to main menu'
        key 'Select: ' || return
        case $KEY in
            s) ROUND_KEEP_SSH_TRANSPORT=$((1 - ROUND_KEEP_SSH_TRANSPORT));;
            7) ROUND_KEEP_AUTOLOGIN=$((1 - ROUND_KEEP_AUTOLOGIN));;
            8) ROUND_KEEP_LEGACY=$((1 - ROUND_KEEP_LEGACY));;
            9) ROUND_KEEP_WEB_INDEX=$((1 - ROUND_KEEP_WEB_INDEX));;
            5) ROUND_KEEP_SMB1=$((1 - ROUND_KEEP_SMB1));;
            6) ROUND_KEEP_ANON_FTP=$((1 - ROUND_KEEP_ANON_FTP));;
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
    if (( $1 )); then printf 'on'; else printf 'off'; fi
}

batch_step() {
    local label=$1 detail status result=0 reason='' recorded='' changed=no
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
    if penalty_before "$BATCH_DIR" "$1" "$batch_number" "${@:2}" </dev/null >>"$detail" 2>&1; then
        ( "$@" ) </dev/null >>"$detail" 2>&1 || result=$?
        if ! recorded=$(penalty_after "$BATCH_DIR" "$1" "$batch_number" "${@:2}" </dev/null 2>>"$detail"); then
            printf '%s\n' 'Could not finish the recovery record. Inspect the step log and backup before undoing.' >> "$detail"
            result=1
        fi
    else
        printf '%s\n' 'Recovery snapshot unavailable. Skipped this action.' >> "$detail"
        result=1
    fi
    if [[ $recorded == RECORDED_CHANGE ]]; then
        changed=yes
    else
        # Cleanup and package transactions have their own recovery records.
        case $1 in
            batch_cleanup_packages) [[ ! -s $BATCH_DIR/package-archives/removed.tsv ]] || changed=yes;;
            batch_cleanup_ftp) compgen -G "$BATCH_DIR/ftp-*.post" >/dev/null && changed=yes;;
            batch_cleanup_media) compgen -G "$BATCH_DIR/quarantine-*/file" >/dev/null && changed=yes;;
            batch_update_packages) [[ $result != 0 || ! -s $BATCH_DIR/package-upgrades.tsv ]] || changed=yes;;
        esac
    fi
    [[ $changed != yes ]] || ((batch_changed+=1))
    case $result in
        0) status=DONE; ((batch_done+=1));;
        2) status=REVIEW; ((batch_review+=1));;
        *) status=FAILED; ((batch_failed+=1));;
    esac
    if [[ $changed == yes && $status == DONE ]]; then printf 'CHANGED\n'
    elif [[ $changed == yes ]]; then printf '%s (partial changes)\n' "$status"
    else printf '%s\n' "$status"; fi
    if [[ $status != DONE ]]; then
        reason=$(tail -n 1 "$detail" | LC_ALL=C tr '\t\r' '  ' | cat -v | cut -c 1-220)
        [[ -z $reason ]] || printf '      %s\n' "$reason"
        printf '      Details: %s\n' "$detail"
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$status" "$label" "${detail##*/}" "$reason" "$changed" >> "$BATCH_DIR/results.tsv" &&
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
    local BATCH_DIR batch_done=0 batch_review=0 batch_failed=0 batch_number=0 batch_changed=0
    BATCH_DIR=$(mktemp -d "$STATE/pass-XXXXXXXX") || { warn 'Could not create the run report.'; return 1; }
    printf 'Status\tTask\tLog\tReason\tChanged\n' > "$BATCH_DIR/results.tsv" || return 1
    log "Default pass: $BATCH_DIR; remove-software=$ROUND_REMOVE_SOFTWARE; stop-ftp=$ROUND_STOP_FTP; quarantine-mp3=$ROUND_QUARANTINE_MP3; UFW ports=${BATCH_UFW_PORTS:-auto}" || return 1
    say "Running Mint defaults. Logs: $BATCH_DIR"
    say 'Software updates run last and can restart services. Each step prints its result.'
    mint_service_baseline "$BATCH_DIR/services-before.txt" || warn 'Service baseline unavailable. Check required services after this run.'
    local policy_dir
    for policy_dir in /etc /etc/apt /etc/apt/sources.list.d /etc/apt/preferences.d; do
        batch_step "Protect $policy_dir permissions" batch_etc_permissions "$policy_dir"
    done
    batch_os
    batch_extra_os
    batch_step 'Protect files in shared temporary directories' batch_temp_permissions
    batch_step 'Daily package update checks' batch_apt_periodic
    batch_step 'Cinnamon screen lock defaults' batch_cinnamon_lock
    batch_cleanup
    batch_roles
    batch_step 'Restrict root SSH passwords and TCP/X11 forwarding' batch_ssh_transport
    batch_legacy_services
    batch_network
    batch_audit
    batch_step 'Audit web roots, startup paths and critical packages' batch_file_evidence
    batch_apps
    printf '\nDone: %d   Review: %d   Failed: %d   Tasks with recorded changes: %d\n' "$batch_done" "$batch_review" "$batch_failed" "$batch_changed"
    say "Results: $BATCH_DIR/results.tsv"
    say 'If a required feature stopped working, press P and choose its change from this pass.'
    if [[ -e /run/reboot-required ]]; then say 'A package requested a reboot. Schedule it after checking required services.'; fi
    (( batch_failed == 0 ))
}

show_main_menu() {
    cat <<'MENU'

CyberPatriot | Linux Mint 21

    A  Apply all non-user defaults   P  Fix penalties / restore changes
    R  Round exceptions & ports      3  Manage users

    1  Inventory     2  Extra hardening    4  Passwords    5  SSH
    6  Firewall      7  Services           8  Packages     9  Permissions
    D  Desktop       F  Find files         K  Kernel       J  Logging
    B  Backups       Q  Quit

MENU
    printf '  A defaults: FTP shutdown %s | Freeciv/Ettercap removal %s | MP3 quarantine %s\n' \
        "$(batch_toggle_label "$ROUND_STOP_FTP")" "$(batch_toggle_label "$ROUND_REMOVE_SOFTWARE")" "$(batch_toggle_label "$ROUND_QUARANTINE_MP3")"
    say '  Finish forensics first. Use R for required services, SSH tunnels, automatic login or custom ports.'
}

main() {
    local arg
    for arg in "$@"; do
        case $arg in
            --help|-h)
                say 'Usage: sudo bash cyberpatriot-mint21.sh'
                say 'A applies all non-user defaults immediately. R sets exceptions and required ports.'
                say 'P restores individual changes from a saved pass. 3 opens user management.'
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
            p) penalty_menu;;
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
                say 'Press P to restore a specific change made by A. Package upgrade plans are saved in the pass report.'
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
    if [[ ${1:-} == guest-only || ${1:-} == batch-login ]]; then
        guest=1
        [[ $1 == batch-login ]] && autologin=1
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
    if [[ ${1:-} != guest-only && ${1:-} != batch-login ]] && ! confirm 'Save these login-screen changes?'; then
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
