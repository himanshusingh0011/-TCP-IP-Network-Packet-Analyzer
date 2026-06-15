# TCP/IP Network Packet Analyzer

A high-performance C++17 command-line Network Packet Analyzer built with `libpcap`/`Npcap` and `cpp-httplib`. It parses the Ethernet, IPv4, TCP, UDP, and ICMP headers at the byte level, manages TCP connection states, computes real-time packet loss, jitter, RTT, and throughput metrics, detects port scans using a sliding window, and exports Prometheus-compatible metrics over HTTP.

---

## Features
- **Raw Packet Parsing**: Byte-level extraction of Ethernet, IP, TCP, UDP, and ICMP headers (safely avoiding struct-casting undefined behavior). Handlers for variable IP options and TCP options (Timestamps, Window Scale, MSS).
- **IP Reassembly**: Fully functional IP fragmentation reassembly.
- **TCP State Machine**: State tracking per canonical flow key.
- **Real-Time Metrics**: Flow-specific throughput (sliding 1-sec window), RTT (SYN handshake/timestamps), Jitter (RFC 3550), and packet loss.
- **ICMP Latency Histogram**: Outgoing ping latency stats (min/avg/max/p95).
- **Port Scan Detection**: Configurable sliding-window detector with cooldown-based alert suppression.
- **Prometheus Metric Exporter**: Exposes a `/metrics` HTTP endpoint at port `9090` (default) running in a background thread.
- **Grafana Dashboard**: Importable `grafana_dashboard.json` config with rich visualizations.

---

## Project Structure
```
analyzer/
├── src/
│   ├── main.cpp              # CLI entry point, argument parsing
│   ├── capture.cpp/h         # libpcap capture loop
│   ├── parser.cpp/h          # Ethernet/IP/TCP/UDP/ICMP header parsing
│   ├── flow_tracker.cpp/h    # 5-tuple hash map, state machine, per-flow metrics
│   ├── icmp_analyzer.cpp/h   # ICMP echo tracking and RTT histogram
│   ├── scan_detector.cpp/h   # Sliding window port scan detection
│   ├── metrics.cpp/h         # Prometheus metrics registry and HTTP server
│   └── utils.cpp/h           # IP formatting, timing helpers, hash functions
├── scripts/
│   ├── simulate_traffic.sh   # tc netem setup + traffic generation (Linux)
│   ├── simulate_portscan.sh  # hping3/nmap based port scan simulation (Linux)
│   └── reset_netem.sh        # cleanup tc rules
├── grafana_dashboard.json    # Ready-to-import Grafana dashboard
├── CMakeLists.txt            # Full CMake build config
└── README.md                 # This file
```

---

## Build Instructions

### Prerequisites
- **Linux**: `g++` (C++17 supported), `cmake` (3.16+), and `libpcap-dev`
  ```bash
  sudo apt-get update
  sudo apt-get install -y build-essential cmake libpcap-dev
  ```
- **Windows**: `MinGW-w64` and `CMake`. 
  - Install [Npcap Driver](https://npcap.com/) on the host to capture live packets.
  - Run the dependency downloader script to fetch headers/libs:
    ```powershell
    python download_deps.py
    ```

### Compilation
1. Create a build directory and run CMake:
   ```bash
   mkdir build
   cd build
   cmake ..
   ```
   *Note for Windows/MinGW:* Run:
   ```powershell
   cmake -G "MinGW Makefiles" ..
   ```
2. Build the executable:
   ```bash
   make
   ```
   *Note for Windows/MinGW:* Run:
   ```powershell
   mingw32-make
   ```

This generates the `analyzer` (or `analyzer.exe`) executable.

---

## CLI Options

```
./analyzer [OPTIONS]
  -i <interface>      Network interface to capture on (e.g. eth0, lo)
  -r <file.pcap>      Read from pcap file instead of live capture
  -p <port>           Prometheus metrics port (default: 9090)
  -w <seconds>        Port scan detection window (default: 10)
  -n <count>          Port scan threshold — distinct ports (default: 20)
  -v                  Verbose: print each parsed packet to stdout
  --summary           Print flow summary table on exit (Ctrl+C)
  --list-interfaces   List all available network interfaces and exit
```

---

## Running and Validation

### 1. Live Capture (Linux Loopback)
Start capturing loopback packets with summary table printing on exit:
```bash
sudo ./analyzer -i lo --summary
```

### 2. Offline Replay
Replay a custom PCAP file and print flow metrics:
```bash
./analyzer -r sample.pcap --summary
```

### 3. Check Prometheus Metrics
While the analyzer is running, verify the exported metrics:
```bash
curl http://localhost:9090/metrics
```

### 4. Running Traffic Simulators (Linux)
In another terminal, inject latency, packet loss, and jitter, and simulate TCP flows:
```bash
sudo chmod +x scripts/*.sh
sudo ./scripts/simulate_traffic.sh
```

In another terminal, trigger the port scan alarm:
```bash
./scripts/simulate_portscan.sh
```

Once done, clean up loopback netem rules:
```bash
sudo ./scripts/reset_netem.sh
```

---

## Grafana & Prometheus Integration

1. Add `/metrics` target configuration to your local `prometheus.yml`:
   ```yaml
   scrape_configs:
     - job_name: 'packet_analyzer'
       static_configs:
         - targets: ['localhost:9090']
   ```
2. Restart Prometheus.
3. Open Grafana, go to **Dashboards -> Import**.
4. Upload `grafana_dashboard.json` or paste its content. Select your Prometheus datasource and enjoy real-time visual monitoring!
