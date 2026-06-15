#!/bin/bash

TARGET="127.0.0.1"

echo "Simulating port scan against $TARGET..."

if command -v nmap &> /dev/null; then
  echo "Using nmap SYN scan (-sS)..."
  sudo nmap -sS -p 1-100 -T4 $TARGET
elif command -v hping3 &> /dev/null; then
  echo "Using hping3 scan mode..."
  sudo hping3 --scan 1-100 -S $TARGET
else
  echo "[WARNING] Neither nmap nor hping3 found in PATH."
  echo "Falling back to inline Python socket scan simulation..."
  python3 -c '
import socket
import time
target = "127.0.0.1"
print("Scanning ports 1-50 using sockets (non-blocking)...")
for port in range(1, 51):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.02)
    try:
        # This will send SYN packets. Even if the connection fails,
        # it generates SYN-only packets on the network interface.
        s.connect((target, port))
        s.close()
    except Exception:
        pass
'
fi

echo "Scan simulation completed."
