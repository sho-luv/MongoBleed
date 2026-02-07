#!/bin/bash
# warmup-heap.sh - Populate MongoDB heap with sensitive data for CTF demonstration
#
# Usage: ./warmup-heap.sh [port] [iterations]
#   port: MongoDB port (default: 27017)
#   iterations: Number of query loops (default: 20)
#
# This script queries the CTF database repeatedly to load sensitive data
# (credentials, flags, API keys) into MongoDB's heap memory, making it
# more likely to be leaked by the MongoBleed exploit.

PORT=${1:-27017}
ITERATIONS=${2:-20}

# Determine container name based on port
case $PORT in
    27017) CONTAINER="mongobleed-vulnerable-44" ;;
    27018) CONTAINER="mongobleed-vulnerable-60" ;;
    27019) CONTAINER="mongobleed-vulnerable-80" ;;
    27020) CONTAINER="mongobleed-patched" ;;
    27021) CONTAINER="mongobleed-no-zlib" ;;
    *) echo "Unknown port: $PORT"; exit 1 ;;
esac

echo "[*] Warming up heap on $CONTAINER (port $PORT)"
echo "[*] Running $ITERATIONS iterations..."

docker exec $CONTAINER mongo --eval "
  print('[*] Querying sensitive collections to populate heap...');

  for(var i=0; i<$ITERATIONS; i++) {
    // Query all sensitive collections
    db.getSiblingDB('ctf').admin_users.find().toArray();
    db.getSiblingDB('ctf').api_keys.find().toArray();
    db.getSiblingDB('ctf').flags.find().toArray();
    db.getSiblingDB('ctf').config.find().toArray();
    db.getSiblingDB('ctf').sessions.find().toArray();
    db.getSiblingDB('ctf').customers.find().toArray();
    db.getSiblingDB('ctf').connections.find().toArray();

    if ((i+1) % 5 == 0) {
      print('[+] Completed ' + (i+1) + '/' + $ITERATIONS + ' iterations');
    }
  }

  print('[+] Heap warmup complete!');
" 2>/dev/null

if [ $? -eq 0 ]; then
    echo "[+] Heap warmup complete on port $PORT"
    echo ""
    echo "Now run the exploit:"
    echo "  python mongobleed.py -t localhost:$PORT -e --credentials"
    echo ""
    echo "Or search for flags:"
    echo "  python mongobleed.py -t localhost:$PORT -e --strings | grep -i flag"
else
    echo "[-] Error: Could not connect to container $CONTAINER"
    exit 1
fi
