#!/usr/bin/env python3
"""
main_dpi.py
-----------
Equivalent of src/main_dpi.cpp (C++)

Full multi-threaded DPI engine entry point.
Uses DPIEngine (Reader → LB threads → FP threads → Output).

Usage:
    python main_dpi.py <input.pcap> <output.pcap> [options]

Options:
    --block-ip <ip>        Block packets from source IP
    --block-app <app>      Block application (e.g., YouTube, Facebook)
    --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
    --rules <file>         Load blocking rules from file
    --lbs <n>              Number of load balancer threads (default: 2)
    --fps <n>              FP threads per LB (default: 2)
    --verbose              Enable verbose output
    --help / -h            Show this help
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from dpi_engine import DPIEngine


# ============================================================================
# printUsage  – matches void printUsage(const char*) in main_dpi.cpp
# ============================================================================
def print_usage(program: str) -> None:
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0                            ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage: {program} <input.pcap> <output.pcap> [options]

Arguments:
  input.pcap     Input PCAP file (captured user traffic)
  output.pcap    Output PCAP file (filtered traffic to internet)

Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output

Examples:
  {program} capture.pcap filtered.pcap
  {program} capture.pcap filtered.pcap --block-app YouTube
  {program} capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
  {program} capture.pcap filtered.pcap --rules blocking_rules.txt

Supported Apps for Blocking:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub

Architecture:
  ┌─────────────┐
  │ PCAP Reader │  Reads packets from input file
  └──────┬──────┘
         │ hash(5-tuple) % num_lbs
         ▼
  ┌──────┴──────┐
  │ Load Balancer │  2 LB threads distribute to FPs
  │   LB0 │ LB1   │
  └──┬────┴────┬──┘
     │         │  hash(5-tuple) % fps_per_lb
     ▼         ▼
  ┌──┴──┐   ┌──┴──┐
  │FP0-1│   │FP2-3│  4 FP threads: DPI, classification, blocking
  └──┬──┘   └──┬──┘
     │         │
     ▼         ▼
  ┌──┴─────────┴──┐
  │ Output Writer │  Writes forwarded packets to output
  └───────────────┘
""")


# ============================================================================
# main  – matches int main(int argc, char* argv[]) in main_dpi.cpp
# ============================================================================
def main() -> int:
    if len(sys.argv) < 3:
        print_usage(sys.argv[0])
        return 1

    input_file  = sys.argv[1]
    output_file = sys.argv[2]

    # Parse options
    config = DPIEngine.Config()
    config.num_load_balancers = 2
    config.fps_per_lb         = 2

    block_ips:     list = []
    block_apps:    list = []
    block_domains: list = []
    rules_file:    str  = ""

    i = 3
    while i < len(sys.argv):
        arg = sys.argv[i]
        if arg == "--block-ip" and i + 1 < len(sys.argv):
            i += 1
            block_ips.append(sys.argv[i])
        elif arg == "--block-app" and i + 1 < len(sys.argv):
            i += 1
            block_apps.append(sys.argv[i])
        elif arg == "--block-domain" and i + 1 < len(sys.argv):
            i += 1
            block_domains.append(sys.argv[i])
        elif arg == "--rules" and i + 1 < len(sys.argv):
            i += 1
            rules_file = sys.argv[i]
        elif arg == "--lbs" and i + 1 < len(sys.argv):
            i += 1
            config.num_load_balancers = int(sys.argv[i])
        elif arg == "--fps" and i + 1 < len(sys.argv):
            i += 1
            config.fps_per_lb = int(sys.argv[i])
        elif arg == "--verbose":
            config.verbose = True
        elif arg in ("--help", "-h"):
            print_usage(sys.argv[0])
            return 0
        i += 1

    # Create DPI engine
    engine = DPIEngine(config)

    # Initialize
    if not engine.initialize():
        print("Failed to initialize DPI engine\n", file=sys.stderr)
        return 1

    # Load rules from file if specified
    if rules_file:
        engine.load_rules(rules_file)

    # Apply command-line blocking rules
    for ip in block_ips:
        engine.block_ip(ip)
    for app in block_apps:
        engine.block_app(app)
    for domain in block_domains:
        engine.block_domain(domain)

    # Process the file
    if not engine.process_file(input_file, output_file):
        print("Failed to process file\n", file=sys.stderr)
        return 1

    print("\nProcessing complete!")
    print(f"Output written to: {output_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
