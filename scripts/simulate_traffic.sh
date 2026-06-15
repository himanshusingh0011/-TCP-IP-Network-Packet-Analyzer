#!/bin/bash

# Ensure script is run as root
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo)"
  exit 1
fi

echo "Setting up network emulation (netem) on loopback interface 'lo'..."
echo "  - Loss: 5%"
echo "  - Delay: 20ms"
echo "  - Reordering: 10%"

# Clean up any existing qdisc
tc qdisc del dev lo root 2>/dev/null

# Apply netem rules
tc qdisc add dev lo root netem loss 5% delay 20ms reorder 10%

echo "Netem applied successfully. Generating mock TCP traffic on port 9999..."

# Python inline script to run a simple server and client that sends bytes
# to trigger packet loss and reordering logic.
python3 -c '
import socket
import time
import threading

def run_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 9999))
    server.listen(1)
    try:
        conn, addr = server.accept()
        while True:
            data = conn.recv(1024)
            if not data:
                break
    except Exception:
        pass
    finally:
        server.close()

# Start server in background
t = threading.Thread(target=run_server, daemon=True)
t.start()
time.sleep(0.5)

# Run client to send data
try:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", 9999))
    print("Sending packets...")
    for i in range(100):
        client.sendall(f"Packet data chunk {i}\n".encode())
        time.sleep(0.05)
    client.close()
except Exception as e:
    print(f"Error in traffic generator: {e}")
'

echo "Traffic generation finished."
