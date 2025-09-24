#!/usr/bin/env python3
from scapy.all import sniff, Dot11ProbeReq
from collections import defaultdict
from prettytable import PrettyTable
import argparse
import os

# Argumente: Interface und Aktualisierungsrate
parser = argparse.ArgumentParser(description="Live-Top: Geräte, SSIDs und Anzahl Probe Requests")
parser.add_argument("iface", help="Interface im Monitor-Mode (z.B. wlan0mon)")
parser.add_argument("-i", "--interval", type=int, default=5,
                    help="Sekunden zwischen Updates (Standard: 5)")
args = parser.parse_args()

devices_ssids = defaultdict(set)
devices_count = defaultdict(int)

def handle_probe(pkt):
    if pkt.haslayer(Dot11ProbeReq):
        mac = pkt.addr2
        ssid = pkt.info.decode(errors='ignore').strip()
        devices_count[mac] += 1
        if ssid:
            devices_ssids[mac].add(ssid)

def draw_table():
    os.system("clear")  # Bildschirm leeren
    print("[+] Live Probe-Request Monitor")
    print(f"[+] Erfasste Geräte: {len(devices_ssids)}\n")

    table = PrettyTable()
    table.field_names = ["MAC-Adresse", "Anzahl Requests", "Angefragte SSIDs"]

    for mac in devices_ssids:
        ssids = ", ".join(devices_ssids[mac]) if devices_ssids[mac] else "-"
        table.add_row([mac, devices_count[mac], ssids])

    print(table)

print(f"[+] Starte Sniffer auf {args.iface} (Abbruch mit STRG+C)")
try:
    while True:
        sniff(iface=args.iface, prn=handle_probe, timeout=args.interval, store=False)
        draw_table()
except KeyboardInterrupt:
    print("\n[+] Beendet durch Benutzer")
