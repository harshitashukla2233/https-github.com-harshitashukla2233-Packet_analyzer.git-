# DPI Engine - Deep Packet Inspection System


This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---------|------|----------|
| Simple (Single-threaded) | `python_src/main_working.py` | Learning, small captures |
| Multi-threaded | `python_src/dpi_mt.py` | Production, large captures |

---

## 4. File Structure

```
packet_analyzer/
├── python_src/                     # All Python source files
│   ├── dpi_types.py               # Data structures (FiveTuple, AppType, etc.)
│   ├── pcap_reader.py             # PCAP file reading
│   ├── packet_parser.py           # Network protocol parsing
│   ├── sni_extractor.py           # TLS/HTTP/DNS inspection
│   ├── rule_manager.py            # Blocking rules
│   ├── connection_tracker.py      # Flow tracking
│   ├── load_balancer.py           # LB thread
│   ├── fast_path.py               # FP thread
│   ├── thread_safe_queue.py       # Thread-safe queue
│   ├── dpi_engine.py              # Main orchestrator
│   ├── main.py                    # Simple packet viewer
│   ├── main_simple.py             # One-liner SNI test
│   ├── main_working.py            # ★ SIMPLE VERSION ★
│   ├── main_dpi.py                # Full multi-threaded CLI
│   └── dpi_mt.py                  # ★ MULTI-THREADED VERSION ★
│
├── generate_test_pcap.py          # Creates test data
├── test_dpi.pcap                  # Sample capture with various traffic
└── README.md                      # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `python_src/main_working.py`:

### Step 1: Read PCAP File

```python
reader = PcapReader()
reader.open("capture.pcap")
```

**What happens:**
1. Open the file in binary mode
2. Read the 24-byte global header (magic number, version, etc.)
3. Verify it's a valid PCAP file

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```python
for raw in reader:
    # raw.data  contains the packet bytes
    # raw.header contains timestamp and length
    pass
```

**What happens:**
1. Read 16-byte packet header
2. Read N bytes of packet data (N = header.incl_len)
3. Stop iteration when no more packets

### Step 3: Parse Protocol Headers

```python
parsed = PacketParser.parse(raw)
```

**What happens (in `packet_parser.py`):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_mac   = "00:11:22:33:44:55"
parsed.dest_mac  = "aa:bb:cc:dd:ee:ff"
parsed.src_ip    = "192.168.1.100"
parsed.dest_ip   = "172.217.14.206"
parsed.src_port  = 54321
parsed.dest_port = 443
parsed.protocol  = 6 (TCP)
parsed.has_tcp   = True
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```python
tuple_ = FiveTuple(
    src_ip   = parse_ip(parsed.src_ip),
    dst_ip   = parse_ip(parsed.dest_ip),
    src_port = parsed.src_port,
    dst_port = parsed.dest_port,
    protocol = parsed.protocol,
)

flow = flows.setdefault(tuple_, Flow(tuple=tuple_))  # Get or create
```

**What happens:**
- The flow table is a hash map: `FiveTuple → Flow`
- If this 5-tuple exists, we get the existing flow
- If not, a new flow is created
- All packets with the same 5-tuple share the same flow

### Step 5: Extract SNI (Deep Packet Inspection)

```python
# For HTTPS traffic (port 443)
if pkt.tuple.dst_port == 443 and pkt.payload_length > 5:
    sni = SNIExtractor.extract(payload, payload_length)
    if sni:
        flow.sni      = sni                  # "www.youtube.com"
        flow.app_type = sni_to_app_type(sni) # AppType.YOUTUBE
```

**What happens (in `sni_extractor.py`):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```python
   # In dpi_types.py
   if "youtube" in sni.lower():
       return AppType.YOUTUBE
   ```

### Step 6: Check Blocking Rules

```python
if rules.is_blocked(tuple_.src_ip, flow.app_type, flow.sni):
    flow.blocked = True
```

**What happens:**
```python
# Check IP blocklist
if src_ip in self._blocked_ips:
    return True

# Check app blocklist
if app in self._blocked_apps:
    return True

# Check domain blocklist (substring match)
for dom in self._blocked_domains:
    if dom in sni:
        return True

return False
```

### Step 7: Forward or Drop

```python
if flow.blocked:
    dropped += 1
    # Don't write to output
else:
    forwarded += 1
    # Write packet to output file
    out_f.write(pkt_hdr.to_bytes())
    out_f.write(raw.data)
```

### Step 8: Generate Report

After processing all packets:
```python
# Count apps
for flow in flows.values():
    app_stats[flow.app_type] = app_stats.get(flow.app_type, 0) + 1

# Print report
# "YouTube: 150 packets (15%)"
# "Facebook: 80 packets (8%)"
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`python_src/dpi_mt.py`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % 2     │               │hash % 2     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing
3. **Consistent Hashing:** Same 5-tuple always goes to same FP

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

### Detailed Flow

#### Step 1: Reader Thread

```python
# Main thread reads PCAP
for raw in reader:
    pkt = create_packet(raw)

    # Hash to select Load Balancer
    lb_idx = hash(pkt.tuple) % num_lbs

    # Push to LB's queue
    lbs[lb_idx].queue.push(pkt)
```

#### Step 2: Load Balancer Thread

```python
def _run(self):
    while self._running.is_set():
        # Pop from my input queue
        pkt = self._input_queue.pop_with_timeout(100)
        if pkt is None:
            continue

        # Hash to select Fast Path
        fp_idx = hash(pkt.tuple) % self._num_fps

        # Push to FP's queue
        self._fps[fp_idx].queue.push(pkt)
```

#### Step 3: Fast Path Thread

```python
def _run(self):
    while self._running.is_set():
        # Pop from my input queue
        pkt = self._input_queue.pop_with_timeout(100)
        if pkt is None:
            continue

        # Look up flow (each FP has its own flow table)
        flow = self._flows.setdefault(pkt.tuple, FlowEntry(tuple=pkt.tuple))

        # Classify (SNI extraction)
        self._classify_flow(pkt, flow)

        # Check rules
        if self._rules.is_blocked(pkt.tuple.src_ip, flow.app_type, flow.sni):
            self._stats.dropped += 1
        else:
            # Forward: push to output queue
            self._output_queue.push(pkt)
```

#### Step 4: Output Writer Thread

```python
def _output_writer():
    while output_running.is_set() or output_queue.size() > 0:
        pkt = output_queue.pop(timeout_ms=50)
        if pkt is None:
            continue
        # Write to output file
        out_f.write(phdr.to_bytes())
        out_f.write(pkt.data)
```

### Thread-Safe Queue

The magic that makes multi-threading work:

```python
class ThreadSafeQueue:
    def __init__(self, max_size: int = 10_000):
        self._queue    = queue.Queue(maxsize=max_size)
        self._shutdown = threading.Event()

    def push(self, item) -> None:
        # Blocks if queue is full; retries until space or shutdown
        while not self._shutdown.is_set():
            try:
                self._queue.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def pop_with_timeout(self, timeout_ms: float = 100):
        try:
            return self._queue.get(timeout=timeout_ms / 1000.0)
        except queue.Empty:
            return None
```

**How it works:**
- `push()`: Producer adds item, signals waiting consumers
- `pop()`: Consumer waits until item available, then takes it
- `mutex`: Only one thread can access at a time
- `condition_variable`: Efficient waiting (no busy-loop)

---

## 7. Deep Dive: Each Component

### `pcap_reader.py`

**Purpose:** Read network captures saved by Wireshark (pure Python, no external libraries)

**Key structures:**
```python
@dataclass
class PcapGlobalHeader:
    magic_number:  int = 0   # 0xa1b2c3d4 identifies PCAP
    version_major: int = 0   # Usually 2
    version_minor: int = 0   # Usually 4
    snaplen:       int = 0   # Max packet size captured
    network:       int = 0   # 1 = Ethernet

@dataclass
class PcapPacketHeader:
    ts_sec:   int = 0   # Timestamp (seconds)
    ts_usec:  int = 0   # Timestamp (microseconds)
    incl_len: int = 0   # Bytes saved in file
    orig_len: int = 0   # Original packet size
```

**Key methods:**
- `open(filename)`: Open PCAP, validate header
- `read_next_packet()`: Read next packet, returns `RawPacket | None`
- `close()`: Clean up
- Supports `for raw in reader:` iteration

### `packet_parser.py`

**Purpose:** Extract protocol fields from raw bytes

**Key function:**
```python
@staticmethod
def parse(raw: RawPacket) -> Optional[ParsedPacket]:
    PacketParser._parse_ethernet(...)  # Extract MACs, EtherType
    PacketParser._parse_ipv4(...)      # Extract IPs, protocol, TTL
    PacketParser._parse_tcp(...)       # Extract ports, flags, seq numbers
    # OR
    PacketParser._parse_udp(...)       # Extract ports
```

**Important concepts:**

*Network Byte Order:* Network protocols use big-endian (most significant byte first). Python's `struct` module handles this with format characters:
```python
import struct

# ">H" = big-endian unsigned short (16-bit)
port = struct.unpack_from(">H", data, offset)[0]

# ">I" = big-endian unsigned int (32-bit)
seq  = struct.unpack_from(">I", data, offset)[0]
```

### `sni_extractor.py`

**Purpose:** Extract domain names from TLS and HTTP

**For TLS (HTTPS):**
```python
@classmethod
def extract(cls, payload: bytes, length: int) -> Optional[str]:
    # 1. Verify TLS record header (payload[0] == 0x16)
    # 2. Verify Client Hello handshake (payload[5] == 0x01)
    # 3. Skip to extensions
    # 4. Find SNI extension (type 0x0000)
    # 5. Return hostname string or None
```

**For HTTP:**
```python
@classmethod
def extract(cls, payload: bytes, length: int) -> Optional[str]:
    # 1. Verify HTTP request (GET, POST, PUT, etc.)
    # 2. Search for "Host:" header (case-insensitive)
    # 3. Return value until newline, or None
```

### `dpi_types.py`

**Purpose:** Define data structures used throughout

**FiveTuple:**
```python
@dataclass
class FiveTuple:
    src_ip:   int = 0   # uint32
    dst_ip:   int = 0   # uint32
    src_port: int = 0   # uint16
    dst_port: int = 0   # uint16
    protocol: int = 0   # uint8 (TCP=6, UDP=17)

    def __hash__(self) -> int: ...  # consistent hash for dict keys
    def __eq__(self, other) -> bool: ...
```

**AppType:**
```python
class AppType(IntEnum):
    UNKNOWN  = 0
    HTTP     = 1
    HTTPS    = 2
    DNS      = 3
    GOOGLE   = 6
    YOUTUBE  = 8
    FACEBOOK = 7
    # ... more apps
```

**sni_to_app_type function:**
```python
def sni_to_app_type(sni: str) -> AppType:
    lower = sni.lower()
    if "youtube" in lower:
        return AppType.YOUTUBE
    if "facebook" in lower:
        return AppType.FACEBOOK
    # ... more patterns
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### Our Extraction Code (Simplified)

```python
@classmethod
def extract(cls, payload: bytes, length: int) -> Optional[str]:
    # Check TLS record header
    if payload[0] != 0x16: return None  # Not handshake
    if payload[5] != 0x01: return None  # Not Client Hello

    offset = 9   # Skip to Client Hello body (record + handshake headers)
    offset += 2  # Client version
    offset += 32 # Random

    # Skip Session ID
    session_len = payload[offset]
    offset += 1 + session_len

    # Skip Cipher Suites
    cipher_len = struct.unpack_from(">H", payload, offset)[0]
    offset += 2 + cipher_len

    # Skip Compression Methods
    comp_len = payload[offset]
    offset += 1 + comp_len

    # Read Extensions Length
    ext_len = struct.unpack_from(">H", payload, offset)[0]
    offset += 2

    # Search for SNI extension (type 0x0000)
    ext_end = offset + ext_len
    while offset + 4 <= ext_end:
        ext_type     = struct.unpack_from(">H", payload, offset)[0]
        ext_data_len = struct.unpack_from(">H", payload, offset + 2)[0]
        offset += 4

        if ext_type == 0x0000:  # SNI!
            sni_len = struct.unpack_from(">H", payload, offset + 3)[0]
            return payload[offset + 5: offset + 5 + sni_len].decode("ascii")

        offset += ext_data_len

    return None  # SNI not found
```

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### The Blocking Flow

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level.

```
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD  
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client

---

## 10. Running

### Prerequisites

- **Python 3.8+** (macOS/Linux/Windows)
- No external libraries needed — uses only the Python standard library!

### Run Commands

**Simple packet viewer:**
```bash
python3 python_src/main.py test_dpi.pcap 10
```

**SNI extraction test (one-liner output):**
```bash
python3 python_src/main_simple.py test_dpi.pcap
```

**Simple single-threaded DPI (with blocking):**
```bash
python3 python_src/main_working.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Full multi-threaded DPI engine:**
```bash
python3 python_src/main_dpi.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-domain tiktok
```

**Self-contained multi-threaded version:**
```bash
python3 python_src/dpi_mt.py input.pcap output.pcap \
    --block-app YouTube \
    --block-ip 192.168.1.50
```

**Configure threads (multi-threaded):**
```bash
python3 python_src/dpi_mt.py input.pcap output.pcap --lbs 4 --fps 4
# Creates 4 LB threads × 4 FP threads = 16 processing threads
```

### Creating Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with sample traffic
```

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                              ║
║ Dropped:                       8                              ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                              ║
║   LB1 dispatched:             24                              ║
║   FP0 processed:              53                              ║
║   FP1 processed:               0                              ║
║   FP2 processed:               0                              ║
║   FP3 processed:              24                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               4   5.2% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
║ ...                                                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of threads created |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across threads |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 12. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ```python
   # In dpi_types.py → sni_to_app_type()
   if "twitch" in lower:
       return AppType.TWITCH
   ```

2. **Add Bandwidth Throttling**
   ```python
   # Instead of DROP, delay packets
   import time
   if should_throttle(flow):
       time.sleep(0.01)  # 10 ms
   ```

3. **Add Live Statistics Dashboard**
   ```python
   # Separate thread printing stats every second
   def stats_thread():
       while running:
           engine.print_status()
           time.sleep(1)
   ```

4. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - SNI is in the Initial packet (encrypted differently)

5. **Add Persistent Rules**
   - Save rules to file
   - Load on startup

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure
2. **Deep Packet Inspection** - Looking inside encrypted connections
3. **Flow Tracking** - Managing stateful connections
4. **Multi-threaded Architecture** - Scaling with thread pools
5. **Producer-Consumer Pattern** - Thread-safe queues

The key insight is that even HTTPS traffic leaks the destination domain in the TLS handshake, allowing network operators to identify and control application usage.

---


