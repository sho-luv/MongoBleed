# MongoBleed Learning Path

A structured guide to understanding and testing CVE-2025-14847 (MongoBleed), a critical unauthenticated memory leak vulnerability in MongoDB.

## Quick Reference

| Item | Value |
|------|-------|
| **CVE** | CVE-2025-14847 |
| **CWE** | CWE-130 (Improper Handling of Length Parameter) |
| **CVSS** | 8.7 (High) |
| **Type** | Unauthenticated Memory Leak |
| **Requirement** | zlib compression enabled |
| **Authentication** | None required |

## Learning Path

| Chapter | Topic | Time | Prerequisites |
|---------|-------|------|---------------|
| [01 - Fundamentals](01-fundamentals.md) | MongoDB, compression, memory basics | 15 min | None |
| [02 - Vulnerability](02-vulnerability.md) | CVE-2025-14847 deep dive | 20 min | Chapter 1 |
| [03 - Exploitation](03-exploitation.md) | Hands-on exploitation | 25 min | Chapters 1-2, Lab |
| [04 - Detection](04-detection.md) | Hunting and monitoring | 15 min | Chapters 1-2 |
| [05 - Defense](05-defense.md) | Mitigation strategies | 15 min | All previous |

**Total Time:** ~90 minutes

## Who Should Read This

- **Security Researchers** - Understanding modern database vulnerabilities
- **Penetration Testers** - Testing MongoDB deployments
- **Database Administrators** - Assessing and mitigating risk
- **Incident Responders** - Detecting and responding to exploitation
- **Students** - Learning about memory corruption vulnerabilities

## Prerequisites

- Basic understanding of databases and networking
- Familiarity with command-line tools
- Docker installed (for lab exercises)
- Python 3.8+ (for CLI tool)

## Lab Environment

This documentation includes hands-on exercises using the included Docker lab:

```bash
cd lab && docker compose up -d
```

**Lab Services:**
- `localhost:27017` - MongoDB 4.4.29 (Vulnerable)
- `localhost:27018` - MongoDB 6.0.26 (Vulnerable)
- `localhost:27019` - MongoDB 8.0.16 (Vulnerable)
- `localhost:27020` - MongoDB 8.0.17 (Patched)
- `localhost:27021` - MongoDB 8.0.16 (No zlib - Mitigated)
- `localhost:8080` - Monitoring Dashboard

## Chapter Summaries

### Chapter 1: Fundamentals

Covers the foundational concepts needed to understand MongoBleed:
- MongoDB wire protocol basics
- Message compression (zlib, snappy, zstd)
- Heap memory and buffer allocation
- Why uninitialized memory is dangerous

### Chapter 2: Vulnerability

Deep dive into CVE-2025-14847:
- Timeline of disclosure and exploitation
- The vulnerable code path
- How the memory leak occurs
- Comparison with Heartbleed
- What data can be leaked

### Chapter 3: Exploitation

Hands-on exploitation techniques:
- Lab setup and verification
- Using the mongobleed.py CLI tool
- Manual exploitation walkthrough
- Parsing extracted memory for secrets
- CTF flag capture exercises

### Chapter 4: Detection

Hunting and monitoring for MongoBleed:
- Log-based detection patterns
- Network indicators
- Behavioral analysis
- SIEM and Velociraptor integration
- Detection rules and queries

### Chapter 5: Defense

Mitigation and remediation:
- Patching guide with version matrix
- Temporary mitigation (disabling zlib)
- Network segmentation
- Credential rotation requirements
- Incident response checklist

## Tools Included

| Tool | Purpose |
|------|---------|
| `mongobleed.py` | CLI scanner and exploitation tool |
| `lab/` | Docker-based testing environment |
| `nuclei/` | Nuclei scanning templates |
| `docs/` | This documentation |

## Key Takeaways

After completing this learning path, you will:

1. **Understand** how MongoBleed exploits zlib decompression handling
2. **Identify** vulnerable MongoDB instances in your environment
3. **Test** the vulnerability safely in a controlled lab
4. **Detect** exploitation attempts in logs and network traffic
5. **Remediate** vulnerabilities and respond to incidents

## Additional Resources

- [MongoDB Security Advisory](https://www.mongodb.com/docs/manual/release-notes/)
- [NVD - CVE-2025-14847](https://nvd.nist.gov/vuln/detail/CVE-2025-14847)
- [Wiz Blog - MongoBleed Analysis](https://www.wiz.io/blog/mongobleed-cve-2025-14847-exploited-in-the-wild-mongodb)
- [Hunting MongoBleed - Eric Capuano](https://blog.ecapuano.com/p/hunting-mongobleed-cve-2025-14847)
