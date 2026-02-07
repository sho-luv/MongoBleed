# Chapter 4: Detection

*Estimated reading time: 15 minutes*

*Prerequisites: [Chapter 1 - Fundamentals](01-fundamentals.md), [Chapter 2 - Vulnerability](02-vulnerability.md)*

This chapter covers detection and hunting techniques for MongoBleed exploitation.

---

## Detection Overview

MongoBleed exploitation has distinct characteristics that make it detectable:

| Indicator | Normal Traffic | MongoBleed Exploitation |
|-----------|----------------|-------------------------|
| Client metadata | Always present | Missing |
| Connection velocity | Low-moderate | Extremely high |
| Session duration | Seconds-hours | Milliseconds |
| Metadata rate | ~100% | ~0% |

---

## Log-Based Detection

### MongoDB Log Events

MongoDB logs contain valuable detection signals:

| Event ID | Event Name | Significance |
|----------|------------|--------------|
| 22943 | Connection accepted | New client connection |
| 22944 | Connection ended | Client disconnection |
| 51800 | Client metadata | Driver/client identification |

### Key Detection Pattern

**Legitimate drivers ALWAYS send client metadata.** Exploit traffic does NOT.

> ⚠️ **Evasion Note:** Attackers could modify the PoC to send fake client metadata, bypassing this detection. Layer your defenses with connection velocity monitoring and network analysis.

```
# Normal connection sequence:
22943 → 51800 → ... operations ... → 22944

# MongoBleed exploit sequence:
22943 → 22944 (NO 51800!)
```

### Log Analysis Query

```bash
# Find connections without metadata
grep "22943\|22944\|51800" /var/log/mongodb/mongod.log | \
  awk '/22943/ {conn=$0} /22944/ && !seen51800 {print conn; print} /51800/ {seen51800=1}'
```

### Splunk Query

```spl
index=mongodb sourcetype=mongod
| rex field=_raw "connection accepted from (?<client_ip>\d+\.\d+\.\d+\.\d+)"
| stats count(eval(event_id=22943)) as connections,
        count(eval(event_id=51800)) as metadata_events
        by client_ip
| eval metadata_rate = round(metadata_events/connections*100, 2)
| where metadata_rate < 10 AND connections > 100
| sort - connections
```

### Elastic Query

```json
{
  "query": {
    "bool": {
      "must": [
        { "match": { "event.action": "connection_accepted" }},
        { "range": { "@timestamp": { "gte": "now-1h" }}}
      ]
    }
  },
  "aggs": {
    "by_client": {
      "terms": { "field": "client.ip" },
      "aggs": {
        "connections": { "value_count": { "field": "event.action" }},
        "has_metadata": {
          "filter": { "match": { "event.id": "51800" }}
        }
      }
    }
  }
}
```

---

## Behavioral Indicators

### Connection Velocity

MongoBleed attackers typically make thousands of connections per minute:

| Risk Level | Connections/min | Metadata Rate |
|------------|-----------------|---------------|
| **HIGH** | ≥ 500 | < 10% |
| **MEDIUM** | ≥ 100 | < 10% |
| **LOW** | ≥ 100 | Normal |

### Detection Thresholds

```python
# Pseudocode for detection logic
def assess_risk(client_ip, time_window="5m"):
    connections = count_connections(client_ip, time_window)
    metadata_events = count_metadata(client_ip, time_window)

    if connections < 100:
        return "LOW"

    metadata_rate = metadata_events / connections
    velocity = connections / 5  # per minute

    if metadata_rate < 0.1 and velocity >= 500:
        return "HIGH - Likely MongoBleed"
    elif metadata_rate < 0.1:
        return "MEDIUM - Suspicious"
    else:
        return "LOW"
```

### Session Duration Analysis

```
Normal session:
┌──────────────────────────────────────────────────────────┐
│ Connect ──── Operations ──── ... ──── Disconnect         │
│ 0ms          100ms           ...       30000ms           │
└──────────────────────────────────────────────────────────┘
Duration: seconds to hours

MongoBleed session:
┌──────────────────────────────────────────────────────────┐
│ Connect ── Exploit ── Disconnect                          │
│ 0ms        10ms       20ms                                │
└──────────────────────────────────────────────────────────┘
Duration: milliseconds
```

---

## Network-Based Detection

### Packet Analysis

MongoBleed traffic has identifiable patterns:

1. **OP_COMPRESSED with zlib** (compressorId = 2)
2. **Large uncompressedSize** with small payload
3. **Rapid connection cycling**

### Wireshark Filter

```
# MongoDB traffic with compression
tcp.port == 27017 and mongo.op_code == 2012

# Look for zlib specifically
tcp.port == 27017 and mongo.op_code == 2012 and data[0] == 0x02
```

### Suricata Rules

```yaml
# MongoBleed Detection - Suspicious Compression
alert tcp any any -> any 27017 (
    msg:"MONGOBLEED - Suspicious OP_COMPRESSED";
    flow:established,to_server;
    content:"|dc 07 00 00|";  # OP_COMPRESSED opcode
    byte_test:4,>,65536,0,relative,little;  # Large uncompressedSize
    threshold:type threshold, track by_src, count 100, seconds 60;
    classtype:attempted-admin;
    sid:2025014847;
    rev:1;
)

# MongoBleed Detection - Connection Velocity
alert tcp any any -> any 27017 (
    msg:"MONGOBLEED - High Connection Velocity";
    flags:S;
    threshold:type both, track by_src, count 500, seconds 60;
    classtype:attempted-admin;
    sid:2025014848;
    rev:1;
)
```

### Zeek Script

```zeek
@load base/protocols/conn

module MongoBleed;

export {
    redef enum Notice::Type += {
        High_Connection_Velocity,
        Missing_Client_Metadata
    };

    const velocity_threshold = 500 &redef;
    const time_window = 60sec &redef;
}

global connection_tracker: table[addr] of count &default=0 &read_expire=60sec;

event connection_established(c: connection) {
    if (c$id$resp_p == 27017/tcp) {
        ++connection_tracker[c$id$orig_h];

        if (connection_tracker[c$id$orig_h] > velocity_threshold) {
            NOTICE([
                $note=High_Connection_Velocity,
                $conn=c,
                $msg=fmt("High MongoDB connection velocity from %s: %d connections in window",
                         c$id$orig_h, connection_tracker[c$id$orig_h])
            ]);
        }
    }
}
```

---

## SIEM Integration

### Detection Rule Logic

```yaml
# Generic SIEM rule pseudocode
name: MongoBleed Exploitation Attempt
description: Detects potential MongoBleed exploitation based on connection patterns

trigger:
  event_type: mongodb_connection
  aggregation:
    group_by: source_ip
    time_window: 5 minutes

conditions:
  - total_connections >= 100
  - metadata_events / total_connections < 0.1

severity_modifiers:
  - connections >= 500/min: CRITICAL
  - connections >= 100/min: HIGH
  - connections >= 50/min: MEDIUM

response:
  - alert: security_team
  - block: source_ip (if >= HIGH)
  - enrich: geoip, threat_intel
```

### Sentinel KQL Query

```kql
// MongoBleed Detection for Azure Sentinel
let timeWindow = 5m;
let connectionThreshold = 100;
let metadataThreshold = 0.1;

MongoDBLogs
| where TimeGenerated > ago(timeWindow)
| where EventId in (22943, 22944, 51800)
| summarize
    Connections = countif(EventId == 22943),
    MetadataEvents = countif(EventId == 51800),
    Disconnections = countif(EventId == 22944)
    by ClientIP, bin(TimeGenerated, timeWindow)
| extend MetadataRate = todouble(MetadataEvents) / todouble(Connections)
| where Connections >= connectionThreshold and MetadataRate < metadataThreshold
| extend ConnectionVelocity = Connections / 5  // per minute
| extend RiskLevel = case(
    ConnectionVelocity >= 500, "CRITICAL",
    ConnectionVelocity >= 100, "HIGH",
    "MEDIUM"
)
| project TimeGenerated, ClientIP, Connections, MetadataRate, ConnectionVelocity, RiskLevel
| order by Connections desc
```

### Chronicle YARA-L Rule

```
rule mongobleed_exploitation {
  meta:
    author = "Security Team"
    description = "Detects MongoBleed exploitation attempts"
    severity = "HIGH"

  events:
    $conn.metadata.event_type = "NETWORK_CONNECTION"
    $conn.target.port = 27017

  match:
    $conn over 5m

  condition:
    #conn > 100 and
    // Low ratio of metadata events indicates exploitation
    $conn
}
```

---

## Velociraptor Artifact

Eric Capuano published a Velociraptor artifact for MongoBleed hunting:

```yaml
name: Custom.MongoDB.MongoBleed.Hunt
description: |
  Hunt for MongoBleed (CVE-2025-14847) exploitation indicators.

parameters:
  - name: MongoLogPath
    default: /var/log/mongodb/mongod.log
  - name: TimeWindow
    default: "24h"
  - name: ConnectionThreshold
    default: 100
  - name: MetadataRateThreshold
    default: 10

sources:
  - query: |
      LET events = SELECT * FROM parse_lines(
        filename=MongoLogPath,
        accessor="file"
      )
      WHERE _value =~ "22943|22944|51800"

      LET connections = SELECT
        parse_string_with_regex(
          string=_value,
          regex='connection accepted from (?P<ip>[\\d\\.]+)'
        ).ip as ClientIP,
        _value =~ "22943" as IsConnection,
        _value =~ "51800" as IsMetadata
      FROM events

      SELECT
        ClientIP,
        sum(item=IsConnection) as TotalConnections,
        sum(item=IsMetadata) as MetadataEvents,
        round(
          float(v=sum(item=IsMetadata)) /
          float(v=sum(item=IsConnection)) * 100
        ) as MetadataRate
      FROM connections
      GROUP BY ClientIP
      HAVING TotalConnections > ConnectionThreshold
        AND MetadataRate < MetadataRateThreshold
```

### Running the Hunt

```bash
# Deploy artifact
velociraptor artifact collect Custom.MongoDB.MongoBleed.Hunt \
  --args MongoLogPath=/var/log/mongodb/mongod.log \
  --args TimeWindow=24h
```

---

## Real-Time Monitoring Dashboard

The lab includes a monitoring dashboard at `http://localhost:8080` that visualizes:

- Connection velocity by source IP
- Metadata rate trends
- Active exploitation attempts
- Historical attack data

### Dashboard Metrics

```
┌─────────────────────────────────────────────────────────────┐
│ MongoBleed Detection Dashboard                               │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  Connections/min    Metadata Rate    Risk Level              │
│  ████████ 847       ▓░░░░░░░░ 2%    🔴 CRITICAL             │
│                                                              │
│  Source: 192.168.1.100                                       │
│  First seen: 2025-12-29 10:15:33                             │
│  Last seen: 2025-12-29 10:20:45                              │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│ Timeline                                                     │
│ ╭────────────────────────────────────────────────────────╮  │
│ │    ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄  │  │
│ │    █████████████████████████████████████████████████  │  │
│ │    ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░  │  │
│ ╰────────────────────────────────────────────────────────╯  │
│   10:00    10:05    10:10    10:15    10:20    10:25        │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## Incident Response Checklist

When MongoBleed exploitation is detected:

### Immediate Actions (0-15 minutes)

- [ ] Block attacking IP at firewall/WAF
- [ ] Enable enhanced logging on affected MongoDB instances
- [ ] Capture network traffic for forensics
- [ ] Alert security team and stakeholders

### Short-Term Actions (15-60 minutes)

- [ ] Identify all potentially affected MongoDB instances
- [ ] Check for data exfiltration indicators
- [ ] Review extracted credentials/secrets
- [ ] Begin credential rotation planning

### Medium-Term Actions (1-24 hours)

- [ ] Apply patches or disable zlib compression
- [ ] Rotate ALL credentials that may have been in memory
- [ ] Review logs for exploitation timeline
- [ ] Document incident for post-mortem

### Long-Term Actions (24+ hours)

- [ ] Complete credential rotation
- [ ] Update detection rules based on learnings
- [ ] Implement additional monitoring
- [ ] Conduct security review of MongoDB deployment

---

## Knowledge Check

<details>
<summary>1. What MongoDB log event indicates a client sent metadata?</summary>

**Answer:** Event ID 51800 (Client metadata). Its absence with high connection volume is a key indicator of MongoBleed exploitation.

</details>

<details>
<summary>2. What is a typical connection velocity during MongoBleed exploitation?</summary>

**Answer:** 500-100,000+ connections per minute. Normal application traffic is typically much lower (single digits to low hundreds).

</details>

<details>
<summary>3. Why is the absence of client metadata significant?</summary>

**Answer:** Legitimate MongoDB drivers ALWAYS send client metadata (driver name, version, platform). Exploit tools skip this step, making 0% metadata rate a strong indicator of exploitation.

</details>

<details>
<summary>4. What OP_CODE is used for compressed MongoDB messages?</summary>

**Answer:** 2012 (OP_COMPRESSED). Network detection can look for this opcode combined with zlib compressor ID (2) and large uncompressedSize values.

</details>

---

## Summary

In this chapter, you learned:

- Log-based detection using MongoDB event IDs
- Behavioral indicators (connection velocity, metadata rate)
- Network-based detection with Wireshark, Suricata, and Zeek
- SIEM queries for various platforms
- Velociraptor hunting artifacts
- Incident response procedures

**Next:** [Chapter 5 - Defense](05-defense.md)
