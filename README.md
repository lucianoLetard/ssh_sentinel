# SSH Sentinel

## Overview
SSH Sentinel is a defensive security tool for Linux environments designed to harden, monitor, and control SSH access in a continuous and automated manner.
It integrates directly with system services and Fail2ban, providing persistent protection, traceability, and structured reporting suitable for real-world operational use.

This project focuses on Blue Team practices and demonstrates automation, service persistence, and incident-oriented reporting.

---

## Key Features
- Automatic validation and startup of SSH and Fail2ban services
- Automated Fail2ban configuration for SSH brute-force mitigation
- Persistent background monitoring via systemd daemon
- Detection of historical and active banned IP addresses
- Structured security report generation
- Email-based report delivery
- Centralized logging for auditing and troubleshooting

---

## Architecture

### Main Controller
**File:** `ssh_sentinel.py`

Responsibilities:
- Environment validation
- SSH and Fail2ban orchestration
- Initial configuration deployment
- Intrusion data collection
- Report generation
- Email notification handling
- Daemon installation and lifecycle management

### Persistent Monitoring Daemon
**Service:** `ssh-security-monitor`

- Installed as a native systemd service
- Runs independently of user sessions
- Starts automatically on system boot
- Ensures continuous SSH monitoring

Daemon components:
- Script: `/usr/local/bin/ssh_security_daemon.py`
- Service file: `/etc/systemd/system/ssh-security-monitor.service`

---

## Requirements
- Linux distribution with systemd
- Python 3.8 or higher
- Root privileges
- OpenSSH server
- Fail2ban (installed automatically if missing)

---

## Installation

```bash
git clone https://github.com/lucianoLetard/ssh_sentinel.git
cd ssh-sentinel
chmod +x ssh_sentinel.py
sudo ./ssh_sentinel.py
```
To run the script, use:
- Python3 ssh_sentinel.py

During the first execution the script:
- Verifies SSH service status
- Installs and configures Fail2ban
- Creates required configuration files
- Registers and enables the monitoring daemon

---

## Daemon Management

```bash
sudo systemctl status ssh-security-monitor
sudo systemctl restart ssh-security-monitor
sudo systemctl stop ssh-security-monitor
sudo systemctl disable ssh-security-monitor
```

The daemon is enabled by default to guarantee persistence across reboots.

---

## Configuration Files
- `/etc/ssh_security_monitor.json` – General monitoring configuration
- `/etc/ssh_security_email.json` – Email configuration
- `/etc/fail2ban/jail.local` – SSH jail configuration deployed automatically

---

## Environment Variables (Email Reporting)

Email reporting is configured using environment variables to avoid hardcoded credentials.

```bash
export SECURITY_EMAIL="recipient@example.com"
export SMTP_USER="smtp_account@example.com"
export SMTP_PASSWORD="smtp_password"
```

These variables must be set before running the script or starting the daemon.
This allows secure SMTP integration and proper forwarding of reports via email.

---

## Reports and Logs

### Reports
Directory: `./reports/`

Includes:
- Historical banned IP addresses
- Active SSH bans
- Detected intrusion patterns
- Actions executed by the system

Reports are suitable for audits or incident response documentation.

### Logs
Directory: `./logs/`

Contains execution and daemon activity logs.

---

## Security Notes
- Requires root privileges
- SMTP credentials should use application-specific passwords
- Intended strictly for defensive monitoring
- Deploy only on systems you own or are authorized to manage

---

## Intended Audience
- Linux system administrators
- Defensive security practitioners
- Security operations trainees
- Professional cybersecurity portfolios

---

## License
MIT License
