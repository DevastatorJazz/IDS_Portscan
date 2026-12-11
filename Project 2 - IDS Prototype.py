from scapy.all import *
import threading
import time
import sys
import signal
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

# File locations
alert = "alert.txt"           # Alert log

# Threading Control
lock = threading.Lock()
stop_event = threading.Event()
executor = ThreadPoolExecutor(max_workers=4)

# IPs flagged as scanners. Packets from these are discarded (ignored) by the IDS
# until the cooldown ends.
SCAN_COOLDOWN = 60
remaining_cooldowns = {}     # {src_ip: time the cooldown ends}
scan_targets = {}            # {src_ip: {dst_ip: set of ports probed}} (only while in cooldown)

# A destination only counts as a scan target if the scanner probed at least this many
# distinct ports on it. Normal traffic (web browsing etc.) only touches 1-2 ports per host.
SCAN_TARGET_MIN_PORTS = 5

# Port scan detection settings
SCAN_PORT_THRESHOLD = 15     # Distinct ports probed...
SCAN_TIME_WINDOW = 5         # ...within this many seconds = port scan
port_tracker = {}            # {src_ip: {dst_port: time last probed}}
target_tracker = {}          # {src_ip: {dst_ip: {dst_port: time last probed}}}


# ---------------------------------------------------------------------------
# Startup: shutdown handling, interface check
# ---------------------------------------------------------------------------
def safe_quit(signum, frame):
    print("\nShutting Down...")
    stop_event.set()

# Only register the signals that exist on this OS
# (SIGINT/SIGTERM exist on both, SIGBREAK is Windows only, SIGQUIT is Linux only)
for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGQUIT"):
    sig = getattr(signal, sig_name, None)
    if sig is not None:
        signal.signal(sig, safe_quit)


# Accepts friendly names (e.g. "Wi-Fi", "Ethernet", "eth0") or raw Npcap names
def resolve_interface(name):
    try:
        return conf.ifaces.dev_from_name(name)
    except Exception:
        pass
    if name in get_if_list():
        return name
    return None


if len(sys.argv) != 2:
    print("Usage: python ids_portscan.py <interface>")
    sys.exit(1)

interface = resolve_interface(sys.argv[1])
if interface is None:
    print("Invalid interface. Available options are:")
    for i in conf.ifaces.values():
        print(f"  {i.name}  {getattr(i, 'description', '')}")
    sys.exit(1)

host_mac = get_if_hwaddr(interface)    # Used to ignore this machine's own traffic


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def alert_timestamp():
    return datetime.now().strftime("%Y:%m:%d %H:%M:%S")


# Prints any exception raised inside a worker thread (otherwise they fail silently)
def report_errors(future):
    exc = future.exception()
    if exc:
        print(f"[worker error] {exc!r}")


# Returns True while an IP is still in its cooldown. Removes the entry once it has expired.
def ip_cooldown(ip):
    with lock:
        expiry = remaining_cooldowns.get(ip)
        if expiry is None:
            return False
        if time.time() < expiry:
            return True
        del remaining_cooldowns[ip]
        return False


# Keeps only the destinations the scanner probed on enough distinct ports.
# Takes {dst_ip: set of ports}, returns {dst_ip: number of ports}.
def confirmed_targets(dst_ports):
    return {d: len(p) for d, p in dst_ports.items() if len(p) >= SCAN_TARGET_MIN_PORTS}


# Formats targets as "10.0.0.9 (1000 ports), 10.0.0.10 (1000 ports)", sorted numerically
def format_targets(targets):
    if not targets:
        return "none confirmed yet"
    ordered = sorted(targets, key=ipaddress.ip_address)
    return ", ".join(f"{d} ({targets[d]} ports)" for d in ordered)


# While a scanner is in cooldown its packets are ignored, but the destinations and
# ports it probes are still recorded
def record_cooldown_target(ip, packet):
    if packet.haslayer(IP) and packet.haslayer(TCP) and packet[TCP].flags == "S":
        with lock:
            if ip in scan_targets:
                scan_targets[ip].setdefault(packet[IP].dst, set()).add(packet[TCP].dport)


# Writes the final list of everything a scanner targeted. Runs when its cooldown ends
# (via a timer) or when the program shuts down.
def finish_scan(ip, reason="cooldown ended"):
    with lock:
        dst_ports = scan_targets.pop(ip, None)
    if dst_ports is None:       # Already reported
        return

    timestamp = alert_timestamp()
    targets = confirmed_targets(dst_ports)

    print(f"\nPort scan from {ip} ended ({reason}). Total targets: {len(targets)}\n")
    with open(alert, "a") as f:
        f.write(f"Port scan from {ip} ended ({reason}) at {timestamp} | "
                f"All targets ({len(targets)}): {format_targets(targets)} \n\n")


# ---------------------------------------------------------------------------
# Threat responses (notify admin, log, discard)
# ---------------------------------------------------------------------------
class threats:
    def __init__(self, packet):
        self.packet = packet

    # Called once your detection logic decides a port scan is happening
    def port_scan(self, ip, mac, timestamp, dst_ports):
        with lock:
            now = time.time()
            if remaining_cooldowns.get(ip, 0) > now:      # Already reported, still cooling down
                return
            remaining_cooldowns[ip] = now + SCAN_COOLDOWN  # Discard: future packets from this IP are ignored
            scan_targets[ip] = {d: set(p) for d, p in dst_ports.items()}   # Keep collecting during the cooldown

        targets = confirmed_targets(dst_ports)

        # Notify admin
        print(f"\nALERT: Port scan detected from {ip} ({mac}) at {timestamp}")
        print(f"Targets so far ({len(targets)}): {format_targets(targets)}\n")

        # Log the attack
        with open(alert, "a") as f:
            f.write(f"{mac} Port scan from {ip} at {timestamp} | "
                    f"Targets so far ({len(targets)}): {format_targets(targets)}\n")

        # When the cooldown ends, write one final record of every target seen
        timer = threading.Timer(SCAN_COOLDOWN, finish_scan, args=(ip,))
        timer.daemon = True
        timer.start()


# ---------------------------------------------------------------------------
# Packet pipeline
# ---------------------------------------------------------------------------
# Dedupe: ignores identical (ip, mac, dst_port) packets inside a short window
flow_tracker = {}
DEDUPE_WINDOW = 0.5

def dupe_flow(src_ip, src_mac, dst_port):
    current_time = time.time()
    flow_key = f"{src_ip}-{src_mac}-{dst_port}"

    with lock:
        if flow_key in flow_tracker:
            if current_time - flow_tracker[flow_key] < DEDUPE_WINDOW:
                return False

        flow_tracker[flow_key] = current_time

        if len(flow_tracker) > 10000:
            cutoff = current_time - 60
            old_keys = [k for k, v in flow_tracker.items() if v < cutoff]
            for k in old_keys:
                del flow_tracker[k]
    return True


# Receives every sniffed packet, filters duplicates, hands the rest to a worker
def thread_pool(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        if src_ip == '0.0.0.0':
            return
    else:
        src_ip = "Unknown"

    if ip_cooldown(src_ip):      # Discard packets from flagged scanners
        record_cooldown_target(src_ip, packet)
        return

    src_mac = packet[Ether].src if packet.haslayer(Ether) else "Unknown"

    if packet.haslayer(TCP):
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        dst_port = packet[UDP].dport
    else:
        dst_port = "N/A"

    if not dupe_flow(src_ip, src_mac, dst_port):
        return

    executor.submit(packet_handler, packet).add_done_callback(report_errors)


# Extracts header info from a packet
def packet_handler(packet):
    threat = threats(packet)

    # Ignored packet types (as in the prototype)
    if packet.haslayer(ARP) or packet.haslayer(DNS) or packet.haslayer(IPv6):
        return

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        if src_ip == '0.0.0.0':
            return
    else:
        src_ip = "Unknown"

    src_mac = packet[Ether].src if packet.haslayer(Ether) else "Unknown"

    if src_mac == host_mac:        # Ignore this machine's own traffic
        return

    file_manager(src_ip, src_mac, packet, threat)


# Decision point: this is where the port scan check runs
def file_manager(ip, mac, packet, threat):
    timestamp = alert_timestamp()

    # print(f"{timestamp}  {ip}  {mac}  {packet.summary()}")

    # Only look at TCP connection attempts: a SYN with no ACK.
    # Replies (SYN-ACK) and normal traffic are ignored, so servers and the router aren't counted.
    if not packet.haslayer(TCP) or packet[TCP].flags != "S":
        return

    if not packet.haslayer(IP):
        return

    dst_port = packet[TCP].dport
    dst_ip = packet[IP].dst
    now = time.time()

    with lock:
        ports = port_tracker.setdefault(ip, {})
        targets = target_tracker.setdefault(ip, {})
        ports[dst_port] = now
        targets.setdefault(dst_ip, {})[dst_port] = now

        # Forget ports (and destinations) probed longer ago than the time window
        for p in [p for p, t in ports.items() if now - t > SCAN_TIME_WINDOW]:
            del ports[p]
        for d in list(targets):
            for p in [p for p, t in targets[d].items() if now - t > SCAN_TIME_WINDOW]:
                del targets[d][p]
            if not targets[d]:
                del targets[d]

        # Too many distinct ports in the window = port scan
        scan_detected = len(ports) >= SCAN_PORT_THRESHOLD
        if scan_detected:
            detected = {d: set(p) for d, p in targets.items()}    # {dst_ip: ports probed}
            del port_tracker[ip]
            del target_tracker[ip]

    if scan_detected:
        threat.port_scan(ip, mac, timestamp, detected)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    print(f"Starting IDS on {interface}  (Ctrl+C to stop)")

    sniffer = AsyncSniffer(iface=interface, prn=thread_pool, store=False)
    sniffer.start()

    # Main thread just waits, so Ctrl+C is handled promptly on Windows and Linux
    while not stop_event.is_set():
        time.sleep(0.5)

    try:
        sniffer.stop()
    except Exception:
        pass
    executor.shutdown(wait=True)

    # Write the final target list for any scan still in its cooldown
    for scanner_ip in list(scan_targets):
        finish_scan(scanner_ip, "program stopped")
