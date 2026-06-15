#!/bin/bash

# Ensure script is run as root
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo)"
  exit 1
fi

echo "Resetting network emulation (netem) on loopback 'lo'..."
tc qdisc del dev lo root 2>/dev/null
echo "Loopback interface reset to default."
