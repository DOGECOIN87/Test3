# Wireless toolkit — Banilla RMS/CMS design

Companion to `../Wireless Attack Design - Banilla RMS_CMS (Wi-Fi Only).md`.
Linux/Kali, Python 3.10+, bash. Install (Debian/Kali):

```bash
sudo apt install hcxdumptool hcxtools hashcat aircrack-ng hostapd-mana \
  dnsmasq nftables paping nmap reaver responder python3-impacket \
  wireshark-cli iw
```

Run order: `01 -> 02 -> 02b -> 03 (if needed) -> 04 -> 05/05b -> 06 -> 07 -> 08`.

Every script is lab-first: it fails closed when a dependency or precondition is missing, prints exact commands, and keeps artifacts under `./out/`.

| Script | Phase | Note |
|---|---|---|
| 01_recon_wifi.sh | 1 | monitor iface + pcapng survey |
| 02_pmkid_capture.sh | 2A | hcxdumptool + hcxpcapngtool |
| 02b_crack_22000.sh | 2A | hashcat -m 22000 wordlist/rules/masks |
| 03_evil_twin/start.sh | 2C | hostapd-mana + dnsmasq + portal; optional PSK validation |
| 04_er605_probe.py | 3/4 | read-only Omada fingerprint |
| 05_cve_2025_7850.py | 4A | auth login + WireGuard-key injection + listener |
| 05b_pptp_cve_2024_5227.sh | 4A/4B | PPTP username injection attempts |
| 06_lnl.py | 6 | LiteNetLib forge/listen/replay (self-test) |
| 07_smb_relay.sh | 5 | signing audit + Responder/relay |
| 08_touch_inject.ps1 | 8.8 | UPDD tap template |

**Warnings:** scripts write router state (05, 05b), change adapter mode (01/02), and raise local services (03/07). Confirm interface names; keep a revert note. Field endpoint shapes for Omada (05) must be re-confirmed per firmware — the script tries candidates and prints every response for manual fallback.
