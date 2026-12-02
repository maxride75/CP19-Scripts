#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

readonly SCRIPT_NAME="${0##*/}"

TARGET_USER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
readonly TARGET_USER

if [[ "${TARGET_USER}" == "root" ]]; then
    HOME_DIR="/root"
else
    HOME_DIR="/home/${TARGET_USER}"
fi
readonly HOME_DIR

LOG_FILE="${HOME_DIR}/${SCRIPT_NAME%.sh}.log"
readonly LOG_FILE
RUN_ALL=0
doneprereqs=0

log() {
    printf '%s %s\n' "$(date '+%D %T')" "$*" | tee -a "${LOG_FILE}" >&2
}

warn() {
    log "WARN: $*"
}

err() {
    log "ERROR: $*" >&2
    exit 1
}

require_root() {
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        echo "Error: This script must be run as root or with sudo." >&2
        exit 1
    fi
    log "Success! Root achieved! Running the hardening script!"
}

prompt_yes_no() {
    local prompt="$1"
    local answer=""

    while true; do
        read -r -p "${prompt} (y/n): " answer || answer="n"
        case "${answer,,}" in
            y|yes)
                return 0
                ;;
            n|no)
                return 1
                ;;
            *)
                echo "Invalid response. Please enter y or n."
                ;;
        esac
    done
}

prompt_choice() {
    local prompt="$1"
    local valid_options="$2"
    local input=""

    while true; do
        read -r -p "${prompt} " input || input=""
        if [[ " ${valid_options} " == *" ${input} "* ]]; then
            printf '%s' "${input}"
            return 0
        fi
        echo "Invalid response. Valid options: ${valid_options}"
    done
}

ensure_file_exists() {
    local path="$1"
    if [[ ! -f "${path}" ]]; then
        err "Required file not found: ${path}"
    fi
}

# Safer set_config_value: matches literal prefix and updates or appends.
# Uses awk with prefix match to avoid regex pitfalls when keys contain dots or other metacharacters.
set_config_value() {
    local file_path="$1"
    local key="$2"
    local value="$3"

    [[ -f "${file_path}" ]] || touch "${file_path}"

    local tmp
    tmp=$(mktemp) || { warn "Could not create temp file"; return 1; }

    awk -v k="$key" -v v="$value" '
        BEGIN { len = length(k); found = 0 }
        {
            if (substr($0, 1, len) == k) {
                print k " " v
                found = 1
            } else {
                print $0
            }
        }
        END {
            if (!found) {
                print k " " v
            }
        }
    ' "${file_path}" > "${tmp}"

    mv "${tmp}" "${file_path}"
}

write_pam_file() {
    local path="$1"
    local content="$2"
    printf '%s\n' "${content}" > "${path}"
}

prerequisites() {
    if [[ ${doneprereqs} == 1 ]]; then
		log "You've already done the prerequsites!"
		read -r -p "Press [Enter] to continue! " </dev/tty
		return 0
	fi
	echo "----------------------PREREQUISITES-------------------------"
    echo "This script will fail if these are not done correctly!!"
    echo "This part is step-by-step, and please press [Enter] after each step is done."
    read -r -p "1. In your home directory, create a text file called admins.txt and place the list of admins from the README in there. DO NOT INCLUDE PASSWORDS! " </dev/tty
    read -r -p "2. Same place: Create a text file called users.txt and place the list of users from the README in there. AGAIN, DO NOT INCLUDE PASSWORDS! " </dev/tty
    read -r -p "If you finished all of those, great! Press [Enter] to continue! " </dev/tty
	local doneprereqs=1
}

forensics() {
    if prompt_yes_no "Have the forensics questions been answered or are they answerable?"; then
        echo "Nice job!"
		log "Make sure to delete MP3 files if you found them!"
    else
        cd "${HOME_DIR}" || warn "Unable to cd to ${HOME_DIR}"
        log "Forensics help is in ${HOME_DIR}/forensics.txt, but help can also be found by googling..."
        cat > "${HOME_DIR}/forensics.txt" <<'EOF'
------FORENSICS HELP-------
sha256sum _file_ for a SHA256 filehash
md5sum _file_ for a MD5 filehash
steghide extract -p _password_ -sf _file_
locate '*.filetype' for finding music files
Crontab jobs are in /etc/crontab, which will have the actual location of the job.
ss -tlnp or (once nmap is installed) nmap -sT localhost shows open ports, and then top -p _PID_ can be used to find and stop a task
For ciphers, use dcode.fr to solve them.
To find a specific file as part of the question, use locate _file_ to find it.
Use base64 -d to decode a base64-encrypted message.
Sometimes Wireshark may be installed as part of a question. If the question asks for an IP, process of elimination usually helps, e.g. enter one IP, save the file,
and if you don't get points, try the other IP from the pcap file.
Take a look at it if you need help!
EOF
    fi
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

update() {
    if prompt_yes_no "Would you like to update the machine?"; then
		cat >> /etc/apt/sources.list << 'EOF'
deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware
deb http://deb.debian.org/debian bookworm-updates main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security bookworm-security main contrib non-free non-free-firmware
EOF
		log "apt sources updated!"
		if prompt_yes_no "Would you like to run the updates in the background?"; then
			log "Proceeding with package updates..."
			for held in $(apt-mark showhold); do
				log "Package ${held} is held, meaning that it won't update."
				log "Unholding ${held}"
				apt-mark unhold ${held}||warn "Package ${held} failed to unhold!"
				log "Unheld ${held}"
			done
			log "Starting updates!"
			apt-get update >/dev/null || warn "Package update returned a non-zero exit code!"
			log "Upgradable packages are in ${HOME_DIR}/upgraded_pkgs."
			apt list --upgradable > "${HOME_DIR}"/upgraded_pkgs 2>/dev/null || true
			log "Starting package upgrade!"
			apt-get upgrade -y >/dev/null || warn "Package upgrade returned a non-zero exit code."
		else
			log "Starting package updates..."
       		x-terminal-emulator -e "apt-get update && apt-get upgrade" & || warn "Package update and upgrade failed!"
		fi
		
    else
        echo "Update manually as required by the README."
    fi
    if prompt_yes_no "Would you like to enable auto update?"; then
		log "Enabling auto update!"
		local auto_upgrades="/etc/apt/apt.conf.d/20auto-upgrades"
		touch "${auto_upgrades}"||true
		set_config_value "${auto_upgrades}" "APT::Periodic::Update-Package-Lists" '"1";'
		set_config_value "${auto_upgrades}" "APT::Periodic::Unattended-Upgrade" '"1";'
	fi
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

install_packages() {
    log "Installing required packages..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y ufw stacer git pwgen libpam-pwquality clamav clamav-daemon rkhunter gedit procps rsyslog auditd apparmor lynis fail2ban || warn "Packages were not installed successfully!"
    if prompt_yes_no "Would you like to install Lynis, a comprehensive security auditing tool for the machine?"; then
		log "Installing Lynis!"
		cd /usr/local
    	git clone https://github.com/CISOfy/lynis >/dev/null||true
    	if [[ -d lynis ]]; then
        	cd lynis
			chmod +x lynis
		else
			warn "Lynis not installed successfully!"
		fi
	fi
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

configure_firewall() {
    if dpkg -s ufw >/dev/null 2>&1; then
        log "Enabling UFW firewall..."
		ufw default deny incoming
		ufw default allow outgoing
        ufw --force enable >/dev/null || warn "UFW enable command returned non-zero; check status manually."
		ufw logging on
        log "Firewall has been enab6led!"
    else
        warn "Please install ufw before configuring the firewall!"
    fi
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

configure_pam() {
    log "Configuring PAM faillock policies..."
    mkdir -p /usr/share/pam-configs ||true

    write_pam_file "/usr/share/pam-configs/faillock" "Name: Enforce failed login attempt counter
Default: no
Priority: 0
Auth-Type: Primary
Auth:
[default=die] pam_faillock.so authfail
sufficient pam_faillock.so authsucc"

    write_pam_file "/usr/share/pam-configs/faillock_notify" "Name: Notify on failed login attempts
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
requisite pam_faillock.so preauth"

    write_pam_file "/usr/share/pam-configs/faillock_reset" "Name: Reset lockout on success
Default: no
Priority: 0
Auth-Type: Additional
Auth:
required pam_faillock.so authsucc"

    log "PAM modules have been created. Please enable them with pam-auth-update."
    read -r -p "Press [Enter] to continue once pam-auth-update is done..." </dev/tty
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

check_and_manage_admins() {
    log "Reviewing local admin accounts..."

    if [[ ! -f "${HOME_DIR}/admins.txt" ]]; then
        warn "${HOME_DIR}/admins.txt not found. Create it with the approved admin list before continuing."
        return 0
    fi

    groupmems -g sudo -l > "${HOME_DIR}/machineadmins.txt" 2>/dev/null || true
    sort -o "${HOME_DIR}/admins.txt" "${HOME_DIR}/admins.txt" || true
    sort -o "${HOME_DIR}/machineadmins.txt" "${HOME_DIR}/machineadmins.txt" || true

    diff --changed-group-format='%<' --unchanged-group-format='' \
        "${HOME_DIR}/machineadmins.txt" "${HOME_DIR}/admins.txt" > "${HOME_DIR}/maybebadadmins.txt" || true

    if [[ -s "${HOME_DIR}/maybebadadmins.txt" ]]; then
        echo "These are the potentially bad admins:"
        cat "${HOME_DIR}/maybebadadmins.txt"

        while true; do
            read -r -p "If you need to demote a user, type the username here. If not, type none: " adm </dev/tty
            [[ -n "${adm}" ]] || continue
            if [[ "${adm,,}" == "none" ]]; then
                break
            fi
            log "Demoting user: ${adm}"
            deluser "${adm}" sudo -q || warn "Failed to demote ${adm}"
            echo "If a user was demoted and shouldn't have been, check the log and promote them!"
        done
    else
        log "No suspect admins found, but this doesn't mean they aren't there! Manually check for them!"
    fi

    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

check_and_manage_users() {
    log "Reviewing local user accounts..."

    if [[ ! -f "${HOME_DIR}/users.txt" ]]; then
        warn "${HOME_DIR}/users.txt not found. Create it with the approved user list before continuing."
        return 0
    fi

    awk -F: '$3 >= 1000 && $3 <= 65534 {print $1}' /etc/passwd > "${HOME_DIR}/machineusers.txt"
    sort -o "${HOME_DIR}/users.txt" "${HOME_DIR}/users.txt" || true
    sort -o "${HOME_DIR}/machineusers.txt" "${HOME_DIR}/machineusers.txt" || true

    diff --changed-group-format='%<' --unchanged-group-format='' \
        "${HOME_DIR}/machineusers.txt" "${HOME_DIR}/users.txt" > "${HOME_DIR}/maybebadusers.txt" || true

    if [[ -s "${HOME_DIR}/maybebadusers.txt" ]]; then
        echo "Potentially bad users:"
        cat "${HOME_DIR}/maybebadusers.txt"

        if prompt_yes_no "Would you like to delete the suspect users?"; then
            while IFS= read -r user; do
                [[ -z "${user}" ]] && continue
				if [[ ${user} != "nobody" ]]; then
                	log "Removing user: ${user}"
                	userdel -rf "${user}" || true
					echo "If a user's directory was not found, that is okay."
				fi
            done < "${HOME_DIR}/maybebadusers.txt"
            echo "If a user was deleted and shouldn't have been, check the log and re-add them!"
        else
            echo "Make sure to delete them for points!"
        fi
    else
        log "No suspect users found, but this doesn't mean they aren't there! Manually check for them after the script is done!"
    fi

    awk -F: '$3 < 1000 {print "User: " $1, "UID: " $3, "Shell: " $7}' /etc/passwd > "${HOME_DIR}"/hiddenuser.txt
    if [[ -s "${HOME_DIR}"/hiddenuser.txt ]]; then
        echo "These users have a UID that is less than 1000, meaning they are hidden!"
        cat "${HOME_DIR}"/hiddenuser.txt
        if prompt_yes_no "Would you like to delete them? (y/n): "; then
            while IFS= read -r hiddenuser; do
                [[ -z "${hiddenuser}" ]] && continue
                userdel -rf ${hiddenuser} || true
            done < "${HOME_DIR}"/hiddenuser.txt
		fi
    else
		rm "${HOME_DIR}"/hiddenuser.txt
	fi
	
	awk -F: '$3 == 0 {print $1}' /etc/passwd | grep -v '^root$' > "${HOME_DIR}/uid0.txt"
    if [[ -s "${HOME_DIR}/uid0.txt" ]]; then
        log "USER WITH ROOT PERMS FOUND!!! DEMOTE IMMEDIATELY!!!"
        cat "${HOME_DIR}/uid0.txt"
        if prompt_yes_no "Would you like to delete them? (y/n): "; then
            while IFS= read -r BADUSER; do
                [[ -z "${BADUSER}" ]] && continue
                userdel -rf ${BADUSER}
            done < "${HOME_DIR}/uid0.txt"
        fi
    else
		rm "${HOME_DIR}"/uid0.txt
	fi

    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

manage_local_users_and_groups() {
    log "Additional user/group management..."
    if prompt_yes_no "Does a new group need to be created with members?";then
    	read -r -p "What is the name of the new group?" group </dev/tty
    	groupadd "${group}"|| warn "Group already exists!"
    	while true; do
		read -r -p "Type the name of the user that needs to be added. When done, type done." user3 </dev/tty
		if [[ "${user3}" = "none" ]];then
			break
		else
			usermod -aG "${group}" "${user}"
		fi
	done
    fi
	if prompt_yes_no "Does a new user need to be created?"; then
		read -r -p "What is the name of the new user?" user2 </dev/tty
		useradd "${user2}"
		if prompt_yes_no "Do they need to be an admin?"; then
			usermod -aG sudo "${user2}"
		fi
		if prompt_yes_no "Should their password expire?"; then
			passwd --expire "${user2}"
		fi
		if prompt_yes_no "Do they need to be added to a group?"; then
			read -r -p "What is the name of the group they need to be added to?" group2 </dev/tty
			usermod -aG "${group2}"
		fi
		log "Changing their password!"
		echo "${user2}:$(pwgen -sy 20 1)" > ${HOME_DIR}/newuserpwd.txt
		cat ${HOME_DIR}/newuserpwd.txt | chpasswd
		log "Password saved to ${HOME_DIR}/newuserpwd.txt!"
	fi
	

    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

adminpwd() {
    if ! dpkg -s pwgen >/dev/null 2>&1; then
        warn "pwgen not installed, please install!"
        return 0
    fi
    if [[ ! -f "${HOME_DIR}/admins.txt" ]]; then
        warn "${HOME_DIR}/admins.txt not found. Create it with the approved admin list before continuing."
        return 0
    fi
    log "Changing all admin passwords, except yours!"
    while IFS= read -r user; do
        [[ -z "${user}" ]] && continue
        if [[ "${user}" != "${TARGET_USER}" ]]; then
        	echo "${user}:$(pwgen -sy 20 1)" >> ${HOME_DIR}/adminpwd.txt
        fi
    done < "${HOME_DIR}/admins.txt"
	cat ${HOME_DIR}/adminpwd.txt | chpasswd
	log "Passwords saved to ${HOME_DIR}/adminpwd.txt!"
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

userpwd() {
    if ! dpkg -s pwgen >/dev/null 2>&1; then
        warn "pwgen not installed, please install!"
        return 0
    fi
    if [[ ! -f "${HOME_DIR}/users.txt" ]]; then
        warn "${HOME_DIR}/users.txt not found. Create it with the approved user list before continuing."
        return 0
    fi
    log "Changing user passwords! If a user doesn't have one, it has been added for them!"
    while IFS= read -r user; do
        [[ -z "${user}" ]] && continue
        if [[ "${user}" != "${TARGET_USER}" ]]; then
            echo "${user}:$(pwgen -sy 20 1)" > ${HOME_DIR}/userpwd.txt
        fi
    done < "${HOME_DIR}/users.txt"
	cat ${HOME_DIR}/userpwd.txt | chpasswd
    log "Password saved to ${HOME_DIR}/newuserpwd.txt!"
	if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

configure_login_defs() {
    log "Configuring login.defs password policy..."
    local config_doc="/etc/login.defs"

    set_config_value "${config_doc}" "PASS_MAX_DAYS" "60"
    set_config_value "${config_doc}" "PASS_MIN_DAYS" "20"
    set_config_value "${config_doc}" "PASS_WARN_AGE" "7"
    log "/etc/login.defs updated successfully."
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

misc_sec() {
    echo "Restricting users from dmesg!"
    echo "kernel.dmesg_restrict=1" | tee -a /etc/sysctl.d/6-dmesg-sudo.conf >/dev/null

    log "Changing all users and admins' max password ages to 60 days!"
    while IFS= read -r user; do
        [[ -z "${user}" ]] && continue
        if [[ "${user}" != "${TARGET_USER}" ]]; then
            chage -M 60 "${user}" || warn "Failed to set password max age for ${user}"
        fi
    done < <(awk -F: '$3 >= 1000 && $1 != "nobody" {print $1}' /etc/passwd)
    log "All unhidden users' maximum password age (not yours) was set to 60 days."
    
	log "Changing all admins and users' min password age to 20 days!" 
    while IFS= read -r user; do
        [[ -z "${user}" ]] && continue
        if [[ "${user}" != "${TARGET_USER}" ]]; then
            chage -m 20 "${user}" || warn "Failed to set password min age for ${user}"
        fi
     	done < <(awk -F: '$3 >= 1000 && $1 != "nobody" {print $1}' /etc/passwd)
        

    log "All unhidden users' minimum password age (not yours) was set to 20 days."
    
	log "Changing sysctl parameters!"

    set_config_value "/etc/sysctl.conf" "net.ipv4.tcp_syncookies=" "1"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.all.rp_filter=" "1"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.default.rp_filter=" "1"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.all.accept_source_route=" "0"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.default.accept_source_route=" "0"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.all.accept_redirects=" "0"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.default.accept_redirects=" "0"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.all.send_redirects=" "0"
    set_config_value "/etc/sysctl.conf" "net.ipv4.conf.all.log_martians=" "1"
    set_config_value "/etc/sysctl.conf" "net.ipv4.icmp_echo_ignore_broadcasts=" "1"
    set_config_value "/etc/sysctl.conf" "net.ipv4.icmp_ignore_bogus_error_responses=" "1"
    set_config_value "/etc/sysctl.conf" "net.ipv4.ip_forward=" "0"
    set_config_value "/etc/sysctl.conf" "net.ipv4.tcp_rfc1337=" "1"
    set_config_value "/etc/sysctl.conf" "kernel.randomize_va_space=" "2"
    set_config_value "/etc/sysctl.conf" "fs.suid_dumpable=" "0"
    set_config_value "/etc/sysctl.conf" "fs.protected_hardlinks=" "1"
    set_config_value "/etc/sysctl.conf" "fs.protected_symlinks=" "1"
	
	log "Edit sysctl.conf to remove spaces between parameters and statuses before continuing!"
	read -r -p "Press [Enter] to apply changes once done... " </dev/tty
	sysctl --system >/dev/null || warn "sysctl --system returned a non-zero exit status."
	
	set_config_value "/etc/lightdm/lightdm.conf" "allow-guest=" "0"
	log "Edit lightdm.conf to remove spaces between parameters and statuses before continuing!"
	read -r -p "Press [Enter] to continue once done... " </dev/tty
	
	if grep "NOPASSWD" /etc/sudoers; then
		log "User with no passsword sudo perms found! Edit with visudo now!"
		read -r -p "Press [Enter] to continue!" </dev/tty
	fi
	if grep -r "NOPASSWD" /etc/sudoers.d; then
		log "User with no passsword sudo perms found! Edit with visudo now!"
		read -r -p "Press [Enter] to continue!" </dev/tty
	fi
	
	log "Masking ctrl alt delete!"
 	systemctl mask ctrl-alt-del.target
	echo '* hard core 0' | sudo tee -a /etc/security/limits.conf
	
	log "Looking for tampered packages!"
	sudo dpkg --verify | grep -v ' c ' >> "${HOME_DIR}"/tamp_pkgs.txt &
	log "Make sure to check ${HOME_DIR}/tamp_pkgs.txt for anything with a 5, that means it is tampered with!"

	log "Enabling logging and apparmor!"
	systemctl enable --now rsyslog auditd apparmor
    
	if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

configure_ssh() {
    log "Looking for sshd!"
    if pgrep -f ssh >/dev/null; then
    	if ! prompt_yes_no "sshd found! Does the README say users need to log in via SSH?"; then
        	if prompt_yes_no "Would you like to stop, disable, and uninstall SSH?"; then
            		systemctl stop ssh|| warn "Failed to stop sshd!"
            		systemctl disable ssh || warn "Failed to stop sshd!"
            		apt-get purge -y openssh-server || warn "Failed to purge openssh-server"
            		return 0
        	else
            		log "Make sure to get rid of it at some point!"
            		return 0
        	fi
    	

    	else
    		log "sshd found!"
    		log "Securing sshd!"
    		local ssh_config="/etc/ssh/sshd_config"
    		if [[ ! -f "${ssh_config}" ]]; then
        		warn "No sshd_config file found. Skipping SSH hardening."
        		return 0
    		fi

    		set_config_value "${ssh_config}" "PermitRootLogin" "no"
    		set_config_value "${ssh_config}" "UsePAM" "yes"
    		set_config_value "${ssh_config}" "PermitEmptyPasswords" "no"
    		set_config_value "${ssh_config}" "DisableForwarding" "yes"
    		set_config_value "${ssh_config}" "X11Forwarding" "no"
    		set_config_value "${ssh_config}" "MaxAuthTries" "6"
    		set_config_value "${ssh_config}" "PermitTunnel" "no"
    		set_config_value "${ssh_config}" "GatewayPorts" "no"

    		log "SSH has been secured, reloading SSH now..."
    		systemctl reload ssh || warn "Failed to reload SSH service."
			log "Looking for unauthorized ssh keys!"
			sudo find / -name 'authorized_keys*' 2>/dev/null >"${HOME_DIR}"/sshkeys.txt
    	fi
    else
    	log "sshd has not been found running on the machine!"
    fi
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

root_lock() {
    log "Locking the root account!"
    passwd -l root || warn "Failed to lock root account."
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

sysrq() {
    echo "Disabling sysrq!"
    set_config_value "/etc/sysctl.conf" "kernel.sysrq=" "0"
	log "Edit sysctl.conf to remove spaces between parameters and statuses before continuing!"
	read -r -p "Press [Enter] to apply the change once done... " </dev/tty
    sysctl --system >/dev/null || warn "sysctl --system returned a non-zero exit status."
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

reperm_files() {
    log "Making sure critical files are permissioned correctly!"
    cd /etc || warn "Unable to cd /etc"
    for f in "sudoers" "shadow" "passwd" "ssh/sshd_config" "/boot/grub/grub.cfg"; do
        if [[ -e "${f}" ]]; then
            chown root:root "${f}" || warn "chown failed on ${f}"
        fi
    done
    [[ -e sudoers ]] && chmod 440 sudoers
    [[ -e shadow ]] && chmod 600 shadow
    [[ -e /boot/grub/grub.cfg ]] && chmod 600 /boot/grub/grub.cfg
    [[ -e ssh/sshd_config ]] && chmod 600 ssh/sshd_config
    [[ -e passwd ]] && chmod 644 passwd
    cd "${HOME_DIR}" || true
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

easter_egg() {
	x-terminal-emulator -e "fastftech --structure logo --logo android" &
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
		menu
    fi
}

nmap_machine() {
    if ! dpkg -s nmap >/dev/null 2>&1; then
        if prompt_yes_no "Would you like to install nmap?"; then
			apt-get install -y nmap >/dev/null
		fi
    else
		if prompt_yes_no "Nmap is installed! Would you like to uninstall it?"; then
			apt-get purge -y nmap >/dev/null
			apt-get autopurge
			return 0
		fi
	fi
    log "Scanning ports!"
    nmap -sT -p - -oN "${HOME_DIR}/nmap.txt" localhost
    echo "This machine's ports have been scanned, output is in ${HOME_DIR}/nmap.txt"
    echo "Take a look; more information can be found at speedguide.net or via ss -tlnp."
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

configure_web_services() {
    local choice
    choice=$(prompt_choice "Is the computer running a web or fileshare service that has been specified in the README? (nginX/Apache/Ftp/Mysql/Php/N): " "X A F M N P")

    case "${choice}" in
        X)
            log "Securing nginx!"
            cat > /tmp/nginxconfig.txt <<'EOF'
(single quote is double quote) In /etc/nginx/nginx.conf, in the http block.
Uncomment server_tokens off;
client_body_buffer_size  10K;
client_header_buffer_size 1k;
client_max_body_size     8m;
large_client_header_buffers 2 1k;

In the server block of the file add
add_header X-Frame-Options 'SAMEORIGIN' always;
add_header X-XSS-Protection '1; mode=block' always;
add_header X-Content-Type-Options 'nosniff' always;
if ($request_method !~ ^(GET|HEAD|POST)$ ) {
    return 405;
}
EOF
            log "The nginx configuration instructions have been saved to /tmp/nginxconfig.txt"
            read -r -p "Add the lines manually to /etc/nginx/nginx.conf, then press [Enter] to continue..." </dev/tty
            nginx -t || warn "nginx config test failed; check the configuration manually."
            systemctl reload nginx || warn "Failed to reload nginx."
            ;;
        A)
            log "Securing Apache!"
            local sec_conf="/etc/apache2/conf-available/security.conf"
            local apache_conf="/etc/apache2/apache2.conf"
            if [[ -f "${sec_conf}" ]]; then
                set_config_value "${sec_conf}" "ServerTokens" "Prod"
                set_config_value "${sec_conf}" "ServerSignature" "Off"
                set_config_value "${sec_conf}" "TraceEnable" "Off"
            else
                warn "Apache security.conf not found. Skipping Apache hardening."
            fi
            if [[ -f "${apache_conf}" ]]; then
                set_config_value "${apache_conf}" "Options" "-Indexes -FollowSymLinks"
            else
                warn "Apache base configuration file not found. Skipping Apache hardening."
            fi
            read -r -p "Apache has been secured; run apache2ctl configtest and then press [Enter] to continue..." </dev/tty
            systemctl restart apache2 || warn "Apache service restart failed."
            ;;
        F)
            echo "Securing FTP!"
            cat > /tmp/ftpconfig.txt <<'EOF'
anonymous_enable=no
chroot_local_user=yes
EOF
            log "The FTP configuration lines have been saved to /tmp/ftpconfig.txt"
            read -r -p "Add the FTP config to /etc/vsftpd.conf, then press [Enter] to continue..." </dev/tty
            systemctl restart vsftpd || warn "vsftpd restart failed."
            ;;
        M)
            log "Securing MySQL!"
            read -r -p "In another terminal, run mysql_secure_installation as root. After, press [Enter] to continue..." </dev/tty
            cat > /tmp/mysqlconfig.txt <<'EOF'
Under [mysqld] add:
bind-address = 127.0.0.1
local-infile = 0
symbolic-links = 0
skip-name-resolve
require_secure_transport = ON
EOF
            log "MySQL config guidance saved to /tmp/mysqlconfig.txt"
            read -r -p "Apply those changes to /etc/mysql/my.cnf, validate with mysqld --validate-config, then press [Enter] to continue..." </dev/tty
            chown root:root /etc/mysql/my.cnf 2>/dev/null || true
            chmod 0644 /etc/mysql/my.cnf 2>/dev/null || true
            systemctl restart mysql || true
            systemctl restart mariadb || true
            ;;
        n|N|no|No|None|none|NONE)
            log "If a service is listed in the README but is not addressed here, research it manually."
            log "If the computer is running a service not specified in the README, use systemctl stop pkg"
            ;;
        P)
            log "PHP security depends on what process it runs under. To secure it, googling is necessary."
            log "To identify what process it runs under, look for these!"
            log "Normally the PHP process will look like php-form or php-fpmX.X"
            log "But, if Apache is running, PHP will not be in the process list, because it runs under the apache2 process."
            log "Also, if the computer is running Nginx, PHP's name will be php-fpm."
            log "To find these, use ps aux|grep php/apache2/httpd to find it!"
            ;;
        *)
            echo "Invalid response."
            ;;
    esac
	            cat > "${HOME_DIR}"/badsrv.txt <<'EOF'
telnetd
inetutils-telnetd
vsftpd
proftpd-core
pure-ftpd
apache2
nginx
mysql-server
mariadb-server
postgresql
samba
snmpd
nfs-kernel-server
rpcbind
cups
avahi-daemon
x11vnc
vino
xrdp
bind9
postfix
dovecot-core
squid
tftpd-hpa
xinetd
openbsd-inetd
rsh-server
nis
exim4
cupsd
ncat
nc
netcat
tigervnc
EOF
    while IFS= read -r badsrv; do
		[[ -z "${badsrv}" ]] && continue
        if pgrep -f "${badsrv}" >/dev/null; then
           	if prompt_yes_no "${badsrv} is running on this machine! Would you like to stop, disable, and uninstall it?"; then
                	systemctl stop "${badsrv}"
               		systemctl disable "${badsrv}"
                	if prompt_yes_no "Confirm delete ${badsrv}?"; then
                		apt purge ${badsrv}
                	elif prompt_yes_no "Would you like to reinstate ${badsrv}?"; then
                		systemctl enable "${badsrv}"
                		systemctl start "${badsrv}"
                	fi
			fi
		else
			echo "Make sure to stop ${badsrv} for points!"
		fi
	done < "${HOME_DIR}/badsrv.txt"
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

prohibited_pkgs() {
    local pkg="hollywood"
    apt list --installed | grep -v '\<lib' > "${HOME_DIR}/installed_pkgs.txt"
    log "Removing bad packages!"
    cat > "${HOME_DIR}"/badpkg.txt <<'EOF'
john
hydra
aircrack
ophcrack
hashcat
nikto
sqlmap
ettercap
metasploit
medusa
kismet 
dsniff
aisleriot
mahjongg
minetest
supertux
freeciv
0ad
wesnoth
bsdgames
steam
wireshark
nc
ncat
netcat
nmap
os-prober
squid
doona
xprobe
aMule
zenmap
netcat-traditional
zangband
EOF

	while IFS= read -r badpkg; do
		if grep "${badpkg}" ${HOMEDIR}/installed_pkgs.txt; then
			if prompt_yes_no "${badpkg} has been found on the machine! Would you like to purge it?"; then
				apt-get purge -y "${badpkg}"
				apt-get autopurge
			fi
		fi
	done < "${HOME_DIR}/badpkg.txt"
    log "If you want to remove other software, Synaptic is a good place to start!"
    while true; do
        apt list --installed | grep -v '\<lib' > "${HOME_DIR}/installed_pkgs.txt"
        log "Installed packages are in ${HOME_DIR}/installed_pkgs.txt."
		log "libs are not included in the list, though."
        log "If you can't find a package but you know it is installed, google it."
        read -r -p "If you need to uninstall something, type it in here. If you don't need to uninstall something, type none. " pkg </dev/tty
        [[ -z "${pkg}" ]] && continue
        if [[ "${pkg,,}" == "none" ]]; then
            break
        fi
        log "Removing ${pkg}!"
        apt-get purge -y "${pkg}" || warn "Failed to purge ${pkg}"
    done
    if prompt_yes_no "Would you like to uninstall unneeded dependencies?"; then
        apt-get autoremove -y || true
    fi
    apt-get autoclean -y || true
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

unauth_files() {
    log "Finding unauthorized files!"
    {
       
            find / -xdev -type f -iname '*.mp3' 2>/dev/null
            find / -xdev -type f -iname '*.ogg' 2>/dev/null
            find / -xdev -type f -iname '*.wav' 2>/dev/null
			find / -xdev -type f  -iname '*.tar.*' 2>/dev/null
            find / -xdev -type f -iname '*.zip' 2>/dev/null
            find / -xdev -type f -iname '*backdoor*' 2>/dev/null
            find / -xdev -type f -iname '*.mov' 2>/dev/null
            find / -xdev -type f -iname '*.mp4' 2>/dev/null
            find / -xdev -type f -iname '*.php' 2>/dev/null
            find / -xdev -type f -iname '*.pl' 2>/dev/null
            find / -xdev -type f -iname '*.elf' 2>/dev/null
			find / -xdev -type f -iname '*.aac' 2>/dev/null
			find / -xdev -type f -iname '*.flac' 2>/dev/null
			find / -xdev -type f -iname '*.mkv' 2>/dev/null
			find / -xdev -type f -iname '*.webm' 2>/dev/null
			find / -xdev -type f -iname '*.avi' 2>/dev/null
			find / -xdev -type f -iname '*.wmv' 2>/dev/null
			find / -xdev -type f -iname '*.wma' 2>/dev/null
			find / -xdev -type f -iname 'bd' 2>/dev/null
			find / -xdev -type f -iname '*.py' 2>/dev/null
        cd /usr/games
        ls --ignore "*gamemode*"
    } > "${HOME_DIR}/unauthfiles.txt" || true
    log "Unauthorized files have been added to ${HOME_DIR}/unauthfiles.txt."
    read -r -p "Take a look, delete anything bad, and then press [Enter] to continue..." </dev/tty
    
	log "Finding commands with SUID set!"
	find / -perm -4000 -type f 2>/dev/null | xargs dpkg -S 2>/dev/null | cut -d: -f1 | sort -u > "${HOME_DIR}"/suid.txt
	
	log "Some commands, like su, sudo, or passwd should stay. Commands like find, nano or vim need to go."
	log "Use chmod u-s to remove it!"
    
	if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

pwd_pol() {
    log "Adding a password complexity policy!"
    
	local pam_pwquality=/etc/security/pwquality.conf
	set_config_value "${pam_pwquality}" "minlen =" "12"
	set_config_value "${pam_pwquality}" "ucredit =" "-1"
	set_config_value "${pam_pwquality}" "lcredit =" "-1"
	set_config_value "${pam_pwquality}" "dcredit =" "-1"
	set_config_value "${pam_pwquality}" "ocredit =" "-1"
	set_config_value "${pam_pwquality}" "difok =" "3"
	set_config_value "${pam_pwquality}" "maxrepeat =" "3"
	set_config_value "${pam_pwquality}" "usercheck =" "1"
	set_config_value "${pam_pwquality}" "dictcheck =" "1"
	set_config_value "${pam_pwquality}" "enforce_for_root" "deleteme"
	read -r -p "Remove deleteme from ${pam_pwquality}, then press [Enter] to continue... " </dev/tty
    
	log "Removing nullok from common-auth!"
    sed -i 's/ nullok//' /etc/pam.d/common-auth
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

virus() {
    log "Scanning for viruses!"
    if dpkg -s clamav >/dev/null 2>&1; then
        freshclam || warn "freshclam returned non-zero"
        clamscan -r -i -l "${HOME_DIR}/virusscan.txt"  || warn "clamscan returned non-zero"
        log "Virus scan is currently running and output is stored in ${HOME_DIR}/virusscan.txt."
    else
        warn "ClamAV is not installed; skipping antivirus scan."
    fi

    if dpkg -s rkhunter >/dev/null 2>&1; then
        log "Hunting for rootkits and other various malware!"
        rkhunter -c || warn "rkhunter check failed"
    else
        warn "rkhunter not installed; skipping rootkit scan."
    fi
	if [[ -d /usr/local/lynis ]]; then
		cd /usr/local/lynis
        	./lynis audit system | tee "${HOME_DIR}"/lynis.txt
        	log "Lynis results have also been saved to lynis.txt, you can check it later."
        	cd "${HOME_DIR}"
	fi
	if prompt_yes_no "Would you like to run unix-privesc-check, a privilege escalation checker?"; then
		if prompt_yes_no "Would you like to run it in detailed checking mode?"; then
			cd CP19-Scripts||true
			./unix-privesc-check detailed | grep WARNING >> privesc_detailed.txt
		else
			./unix-privesc-check standard | grep WARNING >> privesc_standard.txt
		fi
	fi
		
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

reboot_machine() {
    if prompt_yes_no "Would you like to reboot the machine to apply changes? Warning: This script will not keep running after reboot! (y/n): "; then
        read -r -p "Press [Enter] to reboot now! " </dev/tty
        echo "3"
        sleep 1
        echo "2"
        sleep 1
        echo "1"
        shutdown -r now
    else
        echo "Not rebooting the machine, make sure to do it at some point if you haven't already."
    fi
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

final_checks() {
    log "Some other unauthorized services may be running. Use stacer to review processes."
    log "Review the system for any services not covered by this script."
    log "Make sure to take a look at ${HOME_DIR}/virusscan.txt to see if there are any viruses."
    log "Check crontab for anything malicious running!"
    log "Check autorun applications for anything that runs on boot; some may also be in /etc/init.d"
    log "Check the README to see if there are any other requirements to do for points!"
    echo "Make sure to check the log in ${LOG_FILE} to see if there were any errors!"
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

cleanup() {
    log "Cleaning up!"
	log "Removing files needed or created by the script!"
	log "Keeping the log, though!"
    rm -f /tmp/ftpconfig.txt /tmp/mysqlconfig.txt /tmp/nginxconfig.txt
	cd ${HOME_DIR}
	rm -f users.txt admins.txt machineusers.txt maybebadusers.txt maybebadadmins.txt machineadmins.txt unauthfiles.txt installed_pkgs.txt forensics.txt source.txt nmap.txt hiddenuser.txt upgraded_pkgs.txt
    log "Removing unneeded software and dependencies installed by the script!"
    apt-get remove -y byobu nmap rkhunter pwgen >/dev/null || true
    apt-get autoremove -y >/dev/null || true
    apt-get autoclean -y || true
    if [[ ${RUN_ALL} != 1 ]]; then
        read -r -p "Returning to the menu! Press [Enter] to continue... " </dev/tty
        menu
    fi
}

kitchen_sink() {
    RUN_ALL=1
    forensics
    read -r -p "Next up is updating the computer! Press [Enter] to continue... " </dev/tty
    update
    read -r -p "Next up is installing required packages! Press [Enter] to continue... " </dev/tty
    install_packages
    read -r -p "Next up is locking the root account! Press [Enter] to continue... " </dev/tty
    root_lock
    read -r -p "Next up is configuring the firewall! Press [Enter] to continue... " </dev/tty
    configure_firewall
    read -r -p "Next up is managing admins! Press [Enter] to continue... " </dev/tty
    check_and_manage_admins
    read -r -p "Next up is managing users! Press [Enter] to continue... " </dev/tty
    check_and_manage_users
    read -r -p "Next up is creating users and groups! Press [Enter] to continue... " </dev/tty
    manage_local_users_and_groups
    read -r -p "Next up is changing insecure admin passwords! Press [Enter] to continue... " </dev/tty
    adminpwd
    read -r -p "Next up is changing insecure user passwords! Press [Enter] to continue... " </dev/tty
    userpwd
    read -r -p "Next up is adding an account lockout policy! Press [Enter] to continue... " </dev/tty
    configure_pam
    read -r -p "Next up is making a password policy! Press [Enter] to continue... " </dev/tty
    pwd_pol
    read -r -p "Next up is configuring password ages! Press [Enter] to continue... " </dev/tty
    configure_login_defs
    read -r -p "Next up is securing SSH! Press [Enter] to continue... " </dev/tty
    configure_ssh
    read -r -p "Next up is securing web and fileshare services! Press [Enter] to continue... " </dev/tty
    configure_web_services
    read -r -p "Next up is disabling SYSRQ! Press [Enter] to continue... " </dev/tty
    sysrq
    read -r -p "Next up is repermissioning files! Press [Enter] to continue... " </dev/tty
    reperm_files
    read -r -p "Next up is scanning the machine for open ports! Press [Enter] to continue... " </dev/tty
    nmap_machine
    read -r -p "Next up is finding unauthorized files! Press [Enter] to continue... " </dev/tty
    unauth_files
    read -r -p "Next up is uninstalling bad packages! Press [Enter] to continue... " </dev/tty
    prohibited_pkgs
    read -r -p "Next up is making misc security configurations! Press [Enter] to continue... " </dev/tty
    misc_sec
    read -r -p "Next up is scanning for viruses! Press [Enter] to continue... " </dev/tty
    virus
    read -r -p "Next up is final checks! Press [Enter] to continue... " </dev/tty
    final_checks
    read -r -p "Next up is cleaning up! Press [Enter] to continue... " </dev/tty
    cleanup
    read -r -p "And last up is rebooting the machine! Press [Enter] to continue... " </dev/tty
    reboot_machine
}

exit_script() {
    clear
    if dpkg -s fastfetch >/dev/null 2>&1; then
        fastfetch --structure logo --logo kali || true
    fi
    echo "Script written by Colin and the rest of BWHS-3 CP19 team"
    exit 0
}

inet_check() {
    if ping -c 2 8.8.8.8 >/dev/null 2>&1; then
        log "You are connected to the internet!"
    else
        err "You are not connected to the internet! This script won't work!"
    fi
}

show_menu() {
    echo "~~~~~~~~~~~~~~~~~~~~~MINT HARDENING SCRIPT~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    if dpkg -s fastfetch >/dev/null 2>&1; then
        fastfetch --structure logo --logo debian || true
    fi
    echo "~~~~~~~~~~~~~~~~Written by: Colin and the rest of BWHS-3 CP19 team~~~~~~~~"
    echo "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    echo " "
    echo "1) Forensics Questions                           2) Update the machine."
    echo "3) Install required pkgs.                        4) Lock root account"
    echo "5) Configure the firewall                        6) Demote unauthorized admins"
    echo "7) Delete unauthorized users                     8) Add a required user or group"
    echo "9) Change all the admin passwords               10) All users get passwords"
    echo "11) Set the lockout policy.                     12) Set the password policy."
    echo "13) Configure password age                      14) Configure SSH."
    echo "15) Configure any web services                  16) Disable sysrq"
    echo "17) Repermission any important files            18) Port scan the machine and send to a file"
    echo "19) Find and remove any unauthorized files      20) Uninstall any unauthorized packages"
    echo "21) Configure security settings                 22) Virus scan"
    echo "23) Cleanup                                     24) Final checks"
    echo "25) Reboot                                      26) Full Machine Harden"
    echo "27) Secret Easter Egg                           28) Exit"
}

read_options() {
    read -r -p "What would you like to do? " choice </dev/tty

    case "${choice}" in
        1) forensics ;;
        2) update ;;
        3) install_packages ;;
        4) root_lock ;;
        5) configure_firewall ;;
        6) check_and_manage_admins ;;
        7) check_and_manage_users ;;
        8) manage_local_users_and_groups ;;
        9) adminpwd ;;
        10) userpwd ;;
        11) configure_pam ;;
        12) pwd_pol ;;
        13) configure_login_defs ;;
        14) configure_ssh ;;
        15) configure_web_services ;;
        16) sysrq ;;
        17) reperm_files ;;
        18) nmap_machine ;;
        19) unauth_files ;;
        20) prohibited_pkgs ;;
        21) misc_sec ;;
        22) virus ;;
        23) cleanup ;;
        24) final_checks ;;
        25) reboot_machine ;;
        26) kitchen_sink ;;
        27) easter_egg ;;
        28) exit_script ;;
        *) echo "Invalid option." ;;
    esac
}

menu() {
    clear
    show_menu
    read_options
}

main() {
    require_root
    log "Checking for internet! DO NOT PRESS [Enter]!"
    inet_check

    log "Installing fastfetch! AGAIN, DO NOT PRESS [Enter]!"
    if ! dpkg -s fastfetch >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y fastfetch || warn "Fastfetch not installed via apt, using dpkg with a deb file now!"; dpkg -i fastfetch-linux-amd64.deb || warn "fastfetch failed to installed via dpkg and a deb file, fastfetch features will not work!"
    fi

    prerequisites

    mkdir -p "$(dirname "${LOG_FILE}")"
    touch "${LOG_FILE}" || true

    menu
}

main "$@"
