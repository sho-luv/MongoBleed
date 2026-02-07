# Chapter 1: Fundamentals

*Estimated reading time: 15 minutes*

Before diving into CVE-2025-14847, you need to understand the foundational concepts that make this vulnerability possible.

---

## MongoDB Wire Protocol

MongoDB uses a custom binary protocol for client-server communication over TCP (default port 27017).

### Message Structure

Every MongoDB message has this structure:

```
┌─────────────────────────────────────────────────────────┐
│ Message Header (16 bytes)                                │
├─────────────────────────────────────────────────────────┤
│ messageLength  : int32   (total bytes including header) │
│ requestID      : int32   (client-generated identifier)  │
│ responseTo     : int32   (for responses, matches reqID) │
│ opCode         : int32   (operation type)               │
├─────────────────────────────────────────────────────────┤
│ Message Body (varies by opCode)                          │
└─────────────────────────────────────────────────────────┘
```

### Common OpCodes

| OpCode | Value | Description |
|--------|-------|-------------|
| OP_MSG | 2013 | Modern message format (MongoDB 3.6+) |
| OP_COMPRESSED | 2012 | Compressed message wrapper |
| OP_QUERY | 2004 | Legacy query (deprecated) |
| OP_REPLY | 1 | Legacy reply (deprecated) |

### OP_MSG Format

Modern MongoDB communication uses OP_MSG:

```
┌─────────────────────────────────────────────────────────┐
│ flagBits    : uint32   (message flags)                  │
│ sections[]  : Section  (one or more sections)           │
│ [checksum]  : uint32   (optional CRC32C)                │
└─────────────────────────────────────────────────────────┘

Section (Kind 0 - Body):
┌─────────────────────────────────────────────────────────┐
│ kind        : byte     (0 = body)                       │
│ document    : BSON     (the actual command/response)    │
└─────────────────────────────────────────────────────────┘
```

---

## Message Compression

MongoDB supports compressing wire protocol messages to reduce bandwidth.

### OP_COMPRESSED Format

When compression is enabled, messages are wrapped in OP_COMPRESSED:

```
┌─────────────────────────────────────────────────────────┐
│ originalOpcode     : int32   (original opcode, e.g. 2013)│
│ uncompressedSize   : int32   (size after decompression) │ ← KEY FIELD
│ compressorId       : uint8   (compression algorithm)    │
│ compressedMessage  : bytes   (compressed payload)       │
└─────────────────────────────────────────────────────────┘
```

### Compressor IDs

| ID | Algorithm | Description |
|----|-----------|-------------|
| 0 | noop | No compression |
| 1 | snappy | Google's Snappy (fast) |
| 2 | zlib | Zlib compression (CVE-2025-14847) |
| 3 | zstd | Zstandard (newer) |

### Compression Negotiation

Compression is negotiated during connection handshake:

```
Client → Server:
{
  "hello": 1,
  "compression": ["zlib", "snappy", "zstd"]
}

Server → Client:
{
  "ok": 1,
  "compression": ["zlib"],  // Server's supported compressors
  "maxWireVersion": 21,
  ...
}
```

---

## Heap Memory Basics

Understanding heap memory is crucial for this vulnerability.

### What is Heap Memory?

The heap is a region of memory used for dynamic allocation:

```
┌─────────────────────────────────────────────────────────┐
│                    Process Memory                        │
├─────────────────────────────────────────────────────────┤
│  Stack     │ Local variables, function calls            │
├────────────┼────────────────────────────────────────────┤
│  Heap      │ Dynamic allocations (malloc, new)          │
├────────────┼────────────────────────────────────────────┤
│  Data      │ Global/static variables                    │
├────────────┼────────────────────────────────────────────┤
│  Code      │ Program instructions                       │
└─────────────────────────────────────────────────────────┘
```

### Uninitialized Memory

When memory is allocated but not explicitly cleared:

```c
// Memory allocation without initialization
char* buffer = malloc(1024);
// buffer contains whatever was in that memory before!
// Could be: passwords, keys, user data from previous operations
```

### Why This Matters

MongoDB processes many requests concurrently. The heap contains:
- Database credentials
- Query results
- Session tokens
- API keys from environment
- Internal configuration

If an attacker can read uninitialized heap memory, they access this data.

---

## BSON Format

MongoDB uses BSON (Binary JSON) for data serialization.

### Basic BSON Structure

```
Document:
┌─────────────────────────────────────────────────────────┐
│ length    : int32   (total document size)               │
│ elements  : Element[]  (list of elements)               │
│ terminator: byte    (0x00)                              │
└─────────────────────────────────────────────────────────┘

Element:
┌─────────────────────────────────────────────────────────┐
│ type      : byte    (element type)                      │
│ name      : cstring (null-terminated field name)        │
│ value     : varies  (type-specific value)               │
└─────────────────────────────────────────────────────────┘
```

### BSON Type Codes

| Type | Code | Description |
|------|------|-------------|
| Double | 0x01 | 64-bit float |
| String | 0x02 | UTF-8 string with length prefix |
| Document | 0x03 | Embedded document |
| Array | 0x04 | Array (document with "0", "1" keys) |
| Binary | 0x05 | Binary data |
| ObjectId | 0x07 | 12-byte identifier |
| Boolean | 0x08 | True/False |
| Int32 | 0x10 | 32-bit integer |
| Int64 | 0x12 | 64-bit integer |

### String Format in BSON

Strings are length-prefixed (not just null-terminated):

```
String:
┌─────────────────────────────────────────────────────────┐
│ length    : int32   (includes null terminator)          │
│ content   : bytes   (UTF-8 string data)                 │
│ terminator: byte    (0x00)                              │
└─────────────────────────────────────────────────────────┘
```

**This is important**: If the length field lies about the string size, the parser reads past the actual data!

---

## The Connection Between Concepts

Now let's connect these concepts to understand the vulnerability:

```
┌─────────────────────────────────────────────────────────┐
│ 1. Client sends OP_COMPRESSED message                    │
│    - Claims uncompressedSize = 5000 bytes               │
│    - Actual compressed data decompresses to 100 bytes   │
└────────────────────────┬────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────────┐
│ 2. Server allocates buffer based on uncompressedSize    │
│    - Allocates 5000 bytes from heap                     │
│    - Only fills first 100 bytes with actual data        │
│    - Remaining 4900 bytes = UNINITIALIZED HEAP GARBAGE  │
└────────────────────────┬────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────────┐
│ 3. BUG: Server thinks buffer has 5000 valid bytes       │
│    - message_compressor_zlib.cpp returns wrong size     │
│    - Returns allocated size, not actual decompressed    │
└────────────────────────┬────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────────┐
│ 4. BSON parser reads past actual data into heap garbage │
│    - Malformed BSON claims string is 4000 bytes         │
│    - Parser reads bytes 100-4100                        │
│    - This includes uninitialized heap memory!           │
└────────────────────────┬────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────────┐
│ 5. Error response includes leaked memory                 │
│    "invalid BSON field name: 'password=secret123...'"   │
└─────────────────────────────────────────────────────────┘
```

---

## Knowledge Check

<details>
<summary>1. What port does MongoDB use by default?</summary>

**Answer:** 27017

</details>

<details>
<summary>2. What is the opcode for OP_COMPRESSED?</summary>

**Answer:** 2012

</details>

<details>
<summary>3. What compressor ID is used for zlib?</summary>

**Answer:** 2

</details>

<details>
<summary>4. Why is uninitialized heap memory dangerous?</summary>

**Answer:** Uninitialized heap memory may contain sensitive data from previous operations, such as passwords, API keys, session tokens, and database credentials. If an attacker can read this memory, they can extract these secrets.

</details>

---

## Lab Exercise

Let's verify our understanding with the lab environment.

### Start the Lab

```bash
cd lab && docker compose up -d
```

### Check MongoDB Version

```bash
# Using mongosh (if installed)
mongosh --port 27017 --eval "db.version()"

# Using our CLI tool
python mongobleed.py -t localhost:27017 --version
```

### Check Compression Settings

```bash
# Check what compressors the server supports
python mongobleed.py -t localhost:27017 --detect -v
```

### Observe Network Traffic (Optional)

```bash
# Capture MongoDB traffic
tcpdump -i lo0 -w mongo.pcap port 27017

# In another terminal, make a connection
mongosh --port 27017 --eval "db.runCommand({ping: 1})"

# Analyze with Wireshark or tshark
tshark -r mongo.pcap -Y "tcp.port == 27017" -V
```

---

## Summary

In this chapter, you learned:

- MongoDB wire protocol uses binary messages over TCP
- OP_COMPRESSED wraps messages with compression
- The `uncompressedSize` field tells the server how big to make the buffer
- Heap memory may contain sensitive data from previous operations
- BSON uses length-prefixed strings that can lie about their size

**Next:** [Chapter 2 - The Vulnerability](02-vulnerability.md)
