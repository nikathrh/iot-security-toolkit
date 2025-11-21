# ==================================================
# app/port_descriptions.py
# ==================================================

PORT_INFO = {
    21: {
        "service": "FTP",
        "description": "File Transfer Protocol used for file sharing. May allow anonymous access if misconfigured.",
        "risk": "High - Can expose file systems to attackers.",
        "recommendation": "Disable FTP unless required. Use SFTP instead for secure file transfers."
    },

    22: {
        "service": "SSH",
        "description": "Secure Shell used for remote login and configuration.",
        "risk": "Medium - Use key-based authentication.",
        "recommendation": "Change default credentials, use SSH keys, and restrict access to trusted IPs."
    },

    23: {
        "service": "Telnet",
        "description": "Unencrypted protocol for remote login.",
        "risk": "High - Should be disabled.",
        "recommendation": "Disable Telnet immediately and use SSH instead."
    },

    25: {
        "service": "SMTP",
        "description": "Mail transfer service used to send emails between servers.",
        "risk": "Medium - Misconfigured mail relay can be abused.",
        "recommendation": "Ensure your SMTP server is NOT an open relay. Enable authentication."
    },

    53: {
        "service": "DNS",
        "description": "Domain Name System service for hostname resolution.",
        "risk": "Medium - Can be exploited for DNS amplification attacks.",
        "recommendation": "Restrict DNS queries to internal hosts only. Disable external exposure."
    },

    80: {
        "service": "HTTP",
        "description": "Unencrypted web service port.",
        "risk": "Medium - Data transmitted in cleartext.",
        "recommendation": "Redirect HTTP to HTTPS or disable HTTP if not required."
    },

    110: {
        "service": "POP3",
        "description": "Email retrieval protocol.",
        "risk": "Medium - Transmits passwords in plaintext.",
        "recommendation": "Use POP3S (port 995) instead for encrypted mail retrieval."
    },

    143: {
        "service": "IMAP",
        "description": "Email retrieval service supporting folders.",
        "risk": "Medium - May expose mailbox if unencrypted.",
        "recommendation": "Use IMAPS (port 993) to secure email access."
    },

    443: {
        "service": "HTTPS",
        "description": "Encrypted web service using TLS/SSL.",
        "risk": "Low - Safe if configured correctly.",
        "recommendation": "Ensure SSL certificates are valid, not expired, and configured with strong ciphers."
    },

    3306: {
        "service": "MySQL",
        "description": "MySQL Database service.",
        "risk": "High - Databases are common attack targets.",
        "recommendation": "Disable remote MySQL access or restrict it to specific IPs. Use strong passwords."
    },

    3389: {
        "service": "RDP",
        "description": "Remote Desktop Protocol for Windows remote access.",
        "risk": "High - Frequent brute-force target.",
        "recommendation": "Enable Network Level Authentication (NLA). Restrict RDP access to a secure VPN."
    },

    8080: {
        "service": "HTTP-alt",
        "description": "Alternative HTTP port, sometimes used for admin dashboards.",
        "risk": "Medium - May expose test or admin interfaces.",
        "recommendation": "Password-protect access and disable test interfaces in production."
    },

    5900: {
        "service": "VNC",
        "description": "Remote desktop sharing protocol.",
        "risk": "High - Often exposed with weak passwords.",
        "recommendation": "Enable encryption, use strong passwords, or switch to secure alternatives."
    }
}
