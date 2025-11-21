# ==================================================
# app/scanner.py  — IoT Security Evaluation Toolkit (2025)
# Enhanced with Scapy LAN Discovery + Nmap + Severity Scoring
# + Device Type Auto-Detection + Device-Specific Port Expansion
# ==================================================

import socket
import shlex
import subprocess
import xml.etree.ElementTree as ET
import json
import shutil
import platform
from typing import List, Dict, Callable, Optional

# Optional imports
HAVE_PY_NMAP = False
try:
    import nmap  # python-nmap
    HAVE_PY_NMAP = True
except Exception:
    HAVE_PY_NMAP = False

try:
    from scapy.all import ARP, Ether, srp  # LAN discovery
    HAVE_SCAPY = True
except Exception:
    HAVE_SCAPY = False

try:
    from mac_vendor_lookup import MacLookup
    HAVE_VENDOR_LOOKUP = True
except Exception:
    HAVE_VENDOR_LOOKUP = False

# Locate nmap CLI
NMAP_CLI = shutil.which("nmap")

# ==================================================
# Common IoT Ports
# ==================================================
COMMON_PORTS = [
    21, 22, 23, 25, 53, 67, 68, 69,
    80, 88, 110, 123, 137, 138, 139, 143,
    161, 162, 179, 389, 443, 445, 554, 631,
    8000, 8080, 8443, 8888, 9000, 9100, 1883, 5357
]

DEFAULT_NSE_SCRIPTS = "banner,snmp-info,upnp-info"

# ==================================================
# NEW: Port Descriptions & Recommendations
# ==================================================
PORT_DESCRIPTIONS = {
    80: "Unencrypted web service (HTTP)",
    443: "Secure web service (HTTPS)",
    53: "DNS resolver service",
    22: "SSH remote access",
    23: "Telnet remote access (UNSECURE)",
    554: "RTSP video streaming (IP camera)",
    9100: "JetDirect printing port",
    631: "IPP printing service",
    8080: "Alternative HTTP service",
    8443: "Alternative HTTPS admin interface",
    8000: "Web API or secondary interface",
    1883: "MQTT messaging service",
    5357: "Web Services Discovery",
}

PORT_RECOMMENDATIONS = {
    80: "HTTP is unencrypted. Disable port 80 or enforce redirect to HTTPS.",
    443: "HTTPS detected. Ensure SSL certificate is valid and regularly updated.",
    53: "DNS service should be restricted to internal devices only.",
    22: "SSH access detected. Use strong passwords/keys and restrict to trusted IPs.",
    23: "Telnet is insecure and should be disabled immediately.",
    554: "RTSP is used by IP cameras. Restrict access to internal network only.",
    631: "IPP printing. Ensure printer admin interface is secured.",
    9100: "JetDirect printing. Disable if not used.",
    8080: "HTTP-alt detected. Ensure no sensitive web admin pages are exposed.",
    8443: "HTTPS-alt detected. Verify secure configuration.",
    8000: "Secondary web interface. Restrict exposure.",
    1883: "MQTT service detected. Ensure authentication is enabled.",
    5357: "WSD can leak device info. Disable if not required.",
}


# ==================================================
# NEW: Device Type Detection
# ==================================================
def get_device_type(mac: str, vendor: str, open_ports: list) -> str:
    mac = (mac or "").lower()
    vendor = (vendor or "").lower()

    # IP Camera (TP-Link / Tapo)
    ipcam_prefixes = ["e0:d3:62", "b0:be:76", "9c:30:5b", "c4:e9:84"]
    if any(mac.startswith(prefix) for prefix in ipcam_prefixes):
        return "IP Camera"
    if "tp-link" in vendor or "tapo" in vendor:
        return "IP Camera"

    # Printer
    if "canon" in vendor or "hp" in vendor or "epson" in vendor:
        return "Printer"

    # Router / Modem
    router_ports = {53, 80, 443, 7547}
    if any(p["port"] in router_ports for p in open_ports):
        return "Router"

    # NAS / SMB device
    if any(p["port"] in (139, 445) for p in open_ports):
        return "NAS / File Server"

    # Smart Plug / Smart Bulb
    if any(p["port"] in (1883, 8883) for p in open_ports):
        return "IoT Device (MQTT)"

    return "Unknown"


# ==================================================
# LAN Discovery (Step 1)
# ==================================================
def discover_devices(subnet: str = "192.168.100.0/24", timeout: int = 3) -> List[Dict[str, str]]:
    devices = []
    if not HAVE_SCAPY:
        return [{"error": "Scapy not installed"}]

    try:
        print(f"[+] Scanning LAN {subnet} for active devices...")
        arp = ARP(pdst=subnet)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        result = srp(packet, timeout=timeout, verbose=False)[0]
        for _, received in result:
            mac = received.hwsrc
            vendor = None
            if HAVE_VENDOR_LOOKUP:
                try:
                    vendor = MacLookup().lookup(mac)
                except Exception:
                    vendor = "Unknown"
            devices.append({
                "ip": received.psrc,
                "mac": mac,
                "vendor": vendor
            })
        return devices
    except Exception as e:
        return [{"error": str(e)}]


# ==================================================
# Reachability Helper
# ==================================================
def is_host_alive(target: str, ping_timeout: int = 2, tcp_timeout: float = 0.6) -> bool:
    try:
        param = "-n" if platform.system().lower() == "windows" else "-c"
        proc = subprocess.run(
            ["ping", param, "1", "-w", str(ping_timeout * 1000), target]
            if platform.system().lower() == "windows"
            else ["ping", param, "1", "-W", str(ping_timeout), target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=ping_timeout + 1
        )
        if proc.returncode == 0:
            return True
    except Exception:
        pass

    # fallback TCP
    for p in [80, 443, 554, 9100, 22]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(tcp_timeout)
                s.connect((target, p))
                return True
        except Exception:
            continue
    return False


# ==================================================
# Vulnerability Scoring (Step 2)
# ==================================================
def calculate_severity(open_ports: List[Dict]) -> Dict[str, any]:
    score = 0
    risky_services = {
        "telnet": 5,
        "ftp": 5,
        "http": 3,
        "smb": 4,
        "rdp": 4,
        "mqtt": 4,
        "rtsp": 3,
        "ssh": 2,
        "dns": 1
    }
    for p in open_ports:
        service = (p.get("service") or "").lower()
        banner = (p.get("banner") or "").lower()
        for risky, val in risky_services.items():
            if risky in service or risky in banner:
                score += val
                break
        else:
            score += 1

    if score == 0:
        return {"score": 0, "level": "None", "description": "No open ports detected"}
    elif score <= 5:
        return {"score": score, "level": "Low", "description": "Minimal exposure"}
    elif score <= 12:
        return {"score": score, "level": "Medium", "description": "Moderate network exposure"}
    else:
        return {"score": score, "level": "High", "description": "High-risk services detected"}


# ==================================================
# Main Scan Function
# ==================================================
def run_scan(
    target: str,
    ports: Optional[List[int]] = None,
    timeout: float = 0.8,
    progress_callback: Optional[Callable[[int, int], None]] = None,
    extra_nmap_args: str = ""
) -> Dict:
    ports = ports or COMMON_PORTS

    result = {
        "ip": target,
        "mac": None,
        "vendor": None,
        "device_type": None,   # NEW LINE
        "open_ports": [],
        "snmp": None,
        "upnp": None,
        "severity": None,
        "raw_xml": None,
        "error": None
    }

    # Reachability check
    if not is_host_alive(target):
        result["error"] = "Host not responding or unreachable"
        return result

    # ==================================================
       # Step 1 - Quick ping + TCP connect gives no MAC/vendor
    # So device_type will be set AFTER Nmap extraction
    # ==================================================

    # Nmap CLI (preferred)
    if NMAP_CLI:
        try:
            # Temporary baseline scan to detect MAC/vendor first
            detect_cmd = f'{shlex.quote(NMAP_CLI)} -sS -p 80,554,23,443 -O -oX - {shlex.quote(target)}'
            detect_proc = subprocess.run(shlex.split(detect_cmd), capture_output=True, text=True, timeout=40)
            detect_xml = detect_proc.stdout

            initial_vendor = None
            initial_mac = None

            if detect_xml:
                root = ET.fromstring(detect_xml)
                for host in root.findall("host"):
                    for addr in host.findall("address"):
                        if addr.get("addrtype") == "mac":
                            initial_mac = addr.get("addr")
                            if HAVE_VENDOR_LOOKUP:
                                try:
                                    initial_vendor = MacLookup().lookup(initial_mac)
                                except Exception:
                                    initial_vendor = None

            # Determine device type before full scan
            preliminary_type = get_device_type(
                mac=initial_mac,
                vendor=initial_vendor,
                open_ports=[]
            )
            result["device_type"] = preliminary_type

            # Expand ports based on device type
            expanded_ports = set(ports)

            if preliminary_type == "IP Camera":
                expanded_ports.update([80, 443, 554, 8000, 8080, 8443])
            elif preliminary_type == "Printer":
                expanded_ports.update([515, 631, 9100])
            elif preliminary_type == "Router":
                expanded_ports.update([23, 53, 7547, 8080])
            elif preliminary_type == "IoT Device (MQTT)":
                expanded_ports.update([1883, 8883, 8008])

            ports_str = ",".join(str(p) for p in sorted(expanded_ports))

            # Full Nmap scan with expanded ports
            cmd = f'{shlex.quote(NMAP_CLI)} -sS -sV -p {ports_str} --script={DEFAULT_NSE_SCRIPTS} -oX - {shlex.quote(target)}'
            proc = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=120)
            xml_out = proc.stdout
            result["raw_xml"] = xml_out

            if not xml_out:
                result["error"] = "nmap returned no output"
            else:
                root = ET.fromstring(xml_out)
                for host in root.findall("host"):
                    for addr in host.findall("address"):
                        if addr.get("addrtype") == "mac":
                            result["mac"] = addr.get("addr")
                            if HAVE_VENDOR_LOOKUP:
                                try:
                                    result["vendor"] = MacLookup().lookup(result["mac"])
                                except Exception:
                                    result["vendor"] = "Unknown"

                    for ports_el in host.findall("ports"):
                        for p in ports_el.findall("port"):
                            portid = int(p.get("portid"))
                            state = p.find("state").get("state")
                            if state != "open":
                                continue
                            svc = p.find("service")
                            service = svc.get("name") if svc is not None else common_service_name(portid)
                            product = svc.get("product") if svc is not None else None
                            version = svc.get("version") if svc is not None else None
                            banner = None
                            for script in p.findall("script"):
                                out = script.get("output")
                                if out:
                                    banner = (banner + "\n" + out) if banner else out

                            result["open_ports"].append({
                                "port": portid,
                                "service": service,
                                "product": product,
                                "version": version,
                                "banner": banner,
                                "description": PORT_DESCRIPTIONS.get(portid, "No description available"),
                                "recommendation": PORT_RECOMMENDATIONS.get(portid, "No specific recommendation available"),
                            })

                # Re-evaluate device type with final open ports
                result["device_type"] = get_device_type(result["mac"], result["vendor"], result["open_ports"])
                result["severity"] = calculate_severity(result["open_ports"])
                return result

        except Exception as e:
            result["error"] = f"nmap CLI error: {e}"

    # python-nmap fallback
    if HAVE_PY_NMAP:
        try:
            nm = nmap.PortScanner()
            nm.scan(target, arguments="-sS -sV -Pn")
            if target in nm.all_hosts():
                host = nm[target]
                addrs = host.get("addresses", {})
                result["mac"] = addrs.get("mac")
                vendor = host.get("vendor", {})
                if vendor and isinstance(vendor, dict):
                    result["vendor"] = next(iter(vendor.values()))
                for proto in host.all_protocols():
                    for port, pdata in host[proto].items():
                        if pdata["state"] == "open":
                            port_num = int(port)
                            service_name = pdata.get("name") or common_service_name(port_num)
                            banner = pdata.get("extrainfo") or ""

                            result["open_ports"].append({
                                "port": port_num,
                                "service": service_name,
                                "product": pdata.get("product"),
                                "version": pdata.get("version"),
                                "banner": banner,
                                "description": PORT_DESCRIPTIONS.get(port_num, "No description available"),
                                "recommendation": PORT_RECOMMENDATIONS.get(port_num, "No specific recommendation available"),
                            })

                result["device_type"] = get_device_type(result["mac"], result["vendor"], result["open_ports"])
                result["severity"] = calculate_severity(result["open_ports"])
                return result
        except Exception as e:
            result["error"] = f"python-nmap error: {e}"

    # socket fallback
    return socket_scan(target, ports, timeout, result, progress_callback)


# ==================================================
# Socket Fallback Scanner
# ==================================================
def socket_scan(
    target: str,
    ports: List[int],
    timeout: float,
    base_result: dict = None,
    progress_callback: Optional[Callable[[int, int], None]] = None
) -> Dict:
    if base_result is None:
        base_result = {"ip": target, "open_ports": [], "error": None}

    total = len(ports)
    for i, p in enumerate(ports, start=1):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((target, p))
                try:
                    banner = s.recv(1024).decode(errors="ignore").strip()
                except Exception:
                    banner = ""
                base_result["open_ports"].append({
                    "port": p,
                    "service": banner or common_service_name(p),
                    "banner": banner,
                    "description": PORT_DESCRIPTIONS.get(p, "No description available"),
                    "recommendation": PORT_RECOMMENDATIONS.get(p, "No specific recommendation available"),
                })
        except Exception:
            pass

        if progress_callback:
            try:
                progress_callback(i, total)
            except Exception:
                pass

    base_result["device_type"] = get_device_type(
        base_result.get("mac"),
        base_result.get("vendor"),
        base_result["open_ports"]
    )
    base_result["severity"] = calculate_severity(base_result["open_ports"])

    if not base_result["open_ports"]:
        base_result["error"] = "No open ports detected"

    return base_result


# ==================================================
# Helper: Guess service name if no banner
# ==================================================
def common_service_name(port: int) -> str:
    mapping = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        67: "dhcp", 69: "tftp", 80: "http", 110: "pop3", 123: "ntp",
        139: "smb", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
        445: "smb", 554: "rtsp", 631: "ipp", 8080: "http-alt",
        8443: "https-alt", 9100: "jetdirect", 1883: "mqtt", 5357: "wsd"
    }
    return mapping.get(port, "unknown")


# ==================================================
# Debug CLI (manual test)
# ==================================================
if __name__ == "__main__":
    subnet = input("Enter subnet (default 192.168.100.0/24): ").strip() or "192.168.100.0/24"
    print("=== LAN Discovery ===")
    for dev in discover_devices(subnet):
        print(dev)

    ip = input("Enter IP to scan: ").strip()
    print(f"=== Scanning {ip} ===")
    output = run_scan(ip)
    print(json.dumps(output, indent=2))
