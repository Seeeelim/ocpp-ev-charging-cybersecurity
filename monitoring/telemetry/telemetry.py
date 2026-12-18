#!/usr/bin/env python3
"""Bounded, independent host/network/service measurements for OCPP-XIR lab.
Standard-library only; does not read SAP/SteVe/Suricata/Wazuh log streams.
"""
import argparse
import csv
from datetime import datetime, timezone
from pathlib import Path
import socket
import subprocess
import time


def cpu_ticks():
    with open('/proc/stat', encoding='utf-8') as f:
        fields = f.readline().split()[1:]
    ticks = [int(v) for v in fields]
    return sum(ticks), ticks[3] + ticks[4]


def memory_percent():
    m = {}
    with open('/proc/meminfo', encoding='utf-8') as f:
        for line in f:
            name, rest = line.split(':', 1)
            if name in ('MemTotal', 'MemAvailable'):
                m[name] = int(rest.strip().split()[0])
    return round(100 * (1 - m['MemAvailable'] / m['MemTotal']), 2)


def net_counter(iface, name):
    return int((Path('/sys/class/net') / iface / 'statistics' / name).read_text().strip())


def tcp_reachable(target, port):
    try:
        with socket.create_connection((target, port), timeout=1):
            return 1
    except OSError:
        return 0


def wazuh_active():
    p = subprocess.run(['systemctl', 'is-active', '--quiet', 'wazuh-agent'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return int(p.returncode == 0)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--iface', default='enp0s8')
    p.add_argument('--target', default='192.168.100.20')
    p.add_argument('--port', type=int, default=8180)
    p.add_argument('--seconds', type=int, default=180)
    p.add_argument('--interval', type=float, default=5.0)
    p.add_argument('--output', required=True)
    args = p.parse_args()
    if args.interval <= 0 or args.seconds <= 0:
        p.error('--seconds and --interval must be positive')
    if not (Path('/sys/class/net') / args.iface).is_dir():
        p.error(f'Network interface not found: {args.iface}')

    output = Path(args.output).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    columns = ['timestamp_utc', 'monotonic_ns', 'host', 'iface',
               'cpu_pct', 'memory_used_pct', 'rx_bytes', 'tx_bytes',
               'rx_packets', 'tx_packets', 'rx_dropped', 'tx_dropped',
               'target', 'port', 'tcp_connect_ok', 'wazuh_agent_active']
    host = socket.gethostname()
    previous = cpu_ticks()
    started = time.monotonic()
    count = 0
    with output.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        while time.monotonic() - started < args.seconds:
            stamp = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
            current = cpu_ticks()
            dt = current[0] - previous[0]
            didle = current[1] - previous[1]
            cpu_pct = round(100 * (dt - didle) / dt, 2) if dt > 0 else ''
            previous = current
            row = {
                'timestamp_utc': stamp, 'monotonic_ns': time.monotonic_ns(),
                'host': host, 'iface': args.iface,
                'cpu_pct': cpu_pct, 'memory_used_pct': memory_percent(),
                'rx_bytes': net_counter(args.iface, 'rx_bytes'),
                'tx_bytes': net_counter(args.iface, 'tx_bytes'),
                'rx_packets': net_counter(args.iface, 'rx_packets'),
                'tx_packets': net_counter(args.iface, 'tx_packets'),
                'rx_dropped': net_counter(args.iface, 'rx_dropped'),
                'tx_dropped': net_counter(args.iface, 'tx_dropped'),
                'target': args.target, 'port': args.port,
                'tcp_connect_ok': tcp_reachable(args.target, args.port),
                'wazuh_agent_active': wazuh_active(),
            }
            writer.writerow(row)
            f.flush()
            count += 1
            time.sleep(min(args.interval, max(0, args.seconds - (time.monotonic() - started))))
    print(f'Wrote {count} measurements to {output}')


if __name__ == '__main__':
    main()
