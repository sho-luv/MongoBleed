# Chapter 5: Defense

*Estimated reading time: 15 minutes*

*Prerequisites: All previous chapters*

This chapter covers mitigation, remediation, and defense strategies for CVE-2025-14847.

---

## Defense Strategy Overview

```
┌─────────────────────────────────────────────────────────────┐
│                    DEFENSE IN DEPTH                          │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │ Layer 1: PATCH                                       │    │
│  │ Update to non-vulnerable MongoDB version             │    │
│  └─────────────────────────────────────────────────────┘    │
│                           ↓                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │ Layer 2: MITIGATE                                    │    │
│  │ Disable zlib compression if patching delayed         │    │
│  └─────────────────────────────────────────────────────┘    │
│                           ↓                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │ Layer 3: SEGMENT                                     │    │
│  │ Restrict network access to MongoDB                   │    │
│  └─────────────────────────────────────────────────────┘    │
│                           ↓                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │ Layer 4: DETECT                                      │    │
│  │ Monitor for exploitation attempts                    │    │
│  └─────────────────────────────────────────────────────┘    │
│                           ↓                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │ Layer 5: ROTATE                                      │    │
│  │ Assume compromise, rotate all credentials            │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## Layer 1: Patching

### Patched Version Matrix

| Branch | Vulnerable | Patched | Release Date |
|--------|------------|---------|--------------|
| 8.2.x | 8.2.0 - 8.2.2 | **8.2.3** | Dec 19, 2025 |
| 8.0.x | 8.0.0 - 8.0.16 | **8.0.17** | Dec 19, 2025 |
| 7.0.x | 7.0.0 - 7.0.27 | **7.0.28** | Dec 19, 2025 |
| 6.0.x | 6.0.0 - 6.0.26 | **6.0.27** | Dec 19, 2025 |
| 5.0.x | 5.0.0 - 5.0.31 | **5.0.32** | Dec 19, 2025 |
| 4.4.x | 4.4.0 - 4.4.29 | **4.4.30** | Dec 19, 2025 |
| 4.2.x | All | None | End of Life |
| 4.0.x | All | None | End of Life |
| 3.6.x | All | None | End of Life |

### Check Current Version

```bash
# Using mongosh
mongosh --eval "db.version()"

# Using mongo shell (legacy)
mongo --eval "db.version()"

# Using our CLI tool
python mongobleed.py -t localhost:27017 --version
```

### Upgrade Procedures

#### Standalone Instance

```bash
# 1. Backup
mongodump --out /backup/pre-patch-$(date +%Y%m%d)

# 2. Stop MongoDB
systemctl stop mongod

# 3. Update package
# Ubuntu/Debian
apt-get update && apt-get install -y mongodb-org=8.0.17

# RHEL/CentOS
yum update mongodb-org-8.0.17

# 4. Start MongoDB
systemctl start mongod

# 5. Verify version
mongosh --eval "db.version()"
```

#### Replica Set

```bash
# 1. Upgrade secondaries first (one at a time)
# On each secondary:
systemctl stop mongod
apt-get update && apt-get install -y mongodb-org=8.0.17
systemctl start mongod
# Wait for secondary to catch up

# 2. Step down primary
mongosh --eval "rs.stepDown()"

# 3. Upgrade former primary (now secondary)
systemctl stop mongod
apt-get update && apt-get install -y mongodb-org=8.0.17
systemctl start mongod
```

#### MongoDB Atlas

MongoDB Atlas instances are automatically updated. Verify status:

1. Log into Atlas console
2. Navigate to cluster
3. Check version in cluster overview
4. If vulnerable, contact MongoDB support

#### Docker/Kubernetes

```yaml
# Update image tag
image: mongo:8.0.17  # Was: mongo:8.0.16

# Apply changes
kubectl apply -f mongodb-deployment.yaml
kubectl rollout status deployment/mongodb
```

---

## Layer 2: Mitigation (Disable zlib)

If immediate patching is not possible, disable zlib compression:

### Method 1: Configuration File

```yaml
# /etc/mongod.conf
net:
  compression:
    compressors: snappy,zstd  # Remove 'zlib'
```

```bash
# Restart MongoDB
systemctl restart mongod
```

### Method 2: Command Line

```bash
mongod --networkMessageCompressors "snappy,zstd"
```

### Method 3: Runtime (Temporary)

```javascript
// Note: This is a startup parameter
// Full restart required for permanent change
db.adminCommand({
  setParameter: 1,
  networkMessageCompressors: "snappy,zstd"
})
```

### Verify Compression Settings

```bash
# Using CLI tool
python mongobleed.py -t localhost:27017 --detect -v

# Expected output for mitigated instance:
# [+] Compression: ['snappy', 'zstd']
# [+] MITIGATED: zlib compression disabled
```

### Impact of Disabling zlib

| Aspect | Impact |
|--------|--------|
| **Clients using zlib** | Must reconfigure to use snappy/zstd |
| **Performance** | snappy/zstd are faster than zlib anyway |
| **Bandwidth** | Minimal difference in compression ratio |
| **Compatibility** | Most modern drivers support snappy/zstd |

---

## Layer 3: Network Segmentation

### Principle: Minimize Attack Surface

```
BEFORE (Vulnerable):
┌─────────────────────────────────────────────────────────────┐
│                                                              │
│   Internet ────────────────────────> MongoDB:27017           │
│   (Anyone can connect and exploit)                           │
│                                                              │
└─────────────────────────────────────────────────────────────┘

AFTER (Secured):
┌─────────────────────────────────────────────────────────────┐
│                                                              │
│   Internet ──X──> Firewall ──> App Server ──> MongoDB:27017 │
│   (Blocked)       (Allow only                 (Internal only)│
│                    app servers)                              │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Firewall Rules

#### iptables

```bash
# Allow only application servers
iptables -A INPUT -p tcp --dport 27017 -s 10.0.1.0/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 27017 -j DROP

# Save rules
iptables-save > /etc/iptables/rules.v4
```

#### UFW (Ubuntu)

```bash
# Default deny
ufw default deny incoming

# Allow from app subnet only
ufw allow from 10.0.1.0/24 to any port 27017

# Enable
ufw enable
```

#### AWS Security Group

```json
{
  "SecurityGroupIngress": [
    {
      "IpProtocol": "tcp",
      "FromPort": 27017,
      "ToPort": 27017,
      "SourceSecurityGroupId": "sg-app-servers"
    }
  ]
}
```

### MongoDB Network Binding

```yaml
# /etc/mongod.conf
net:
  bindIp: 127.0.0.1,10.0.1.50  # Bind to localhost and internal IP only
  port: 27017
```

### Authentication (Additional Layer)

Even with segmentation, enable authentication:

```yaml
# /etc/mongod.conf
security:
  authorization: enabled
```

```javascript
// Create admin user
use admin
db.createUser({
  user: "admin",
  pwd: passwordPrompt(),
  roles: ["root"]
})
```

---

## Layer 4: Detection Implementation

### Enable Audit Logging

```yaml
# /etc/mongod.conf
auditLog:
  destination: file
  format: JSON
  path: /var/log/mongodb/audit.json
  filter: '{ atype: { $in: ["authCheck", "createCollection", "dropCollection"] }}'
```

### Implement Monitoring

Deploy detection rules from [Chapter 4 - Detection](04-detection.md):

- [ ] SIEM rules for connection velocity
- [ ] Log analysis for missing metadata
- [ ] Network monitoring for suspicious patterns
- [ ] Alerting for anomalous behavior

### Log Aggregation

```bash
# Ship logs to SIEM
# Example: Filebeat configuration
filebeat.inputs:
  - type: log
    paths:
      - /var/log/mongodb/mongod.log
    json.keys_under_root: true
    json.add_error_key: true

output.elasticsearch:
  hosts: ["elasticsearch:9200"]
  index: "mongodb-%{+yyyy.MM.dd}"
```

---

## Layer 5: Credential Rotation

### Why Rotate Everything?

MongoBleed can leak ANY data in MongoDB's heap memory:

- Database credentials
- Connection strings
- API keys
- Session tokens
- Environment variables
- Application secrets

**Assume all secrets in memory have been compromised.**

### Rotation Checklist

#### Database Credentials

```javascript
// Rotate MongoDB user passwords
use admin
db.changeUserPassword("appuser", "new_secure_password_2025!")

// Rotate all users
db.getUsers().forEach(function(user) {
  print("User to rotate: " + user.user);
})
```

#### Application Credentials

| Credential Type | Rotation Method |
|-----------------|-----------------|
| MongoDB connection strings | Update app config, restart apps |
| API keys | Regenerate in provider console |
| JWT signing keys | Generate new keys, update apps |
| Session secrets | Rotate and invalidate sessions |
| Cloud credentials | Rotate in IAM console |

#### Connection Strings

```bash
# Find all connection strings in config files
grep -r "mongodb://" /etc/ /opt/ /home/

# Find in environment variables
printenv | grep -i mongo
```

#### Post-Rotation Verification

```bash
# Test new credentials
mongosh "mongodb://appuser:new_password@localhost:27017/mydb" --eval "db.stats()"

# Verify old credentials are invalid
mongosh "mongodb://appuser:old_password@localhost:27017/mydb" --eval "db.stats()"
# Expected: Authentication failed
```

---

## Incident Response Playbook

### Phase 1: Containment (0-1 hour)

```
┌─────────────────────────────────────────────────────────────┐
│ IMMEDIATE ACTIONS                                            │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│ □ Block attacking IPs at firewall                           │
│ □ Disable zlib compression (emergency mitigation)           │
│ □ Enable enhanced logging                                   │
│ □ Capture network traffic for forensics                     │
│ □ Alert incident response team                              │
│ □ Document timeline                                          │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Phase 2: Assessment (1-4 hours)

```
┌─────────────────────────────────────────────────────────────┐
│ DETERMINE SCOPE                                              │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│ □ Identify all affected MongoDB instances                   │
│ □ Review logs for exploitation timeline                     │
│ □ Determine what data may have been leaked                  │
│ □ Identify all credentials that need rotation               │
│ □ Assess regulatory notification requirements               │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Phase 3: Eradication (4-24 hours)

```
┌─────────────────────────────────────────────────────────────┐
│ REMOVE VULNERABILITY                                         │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│ □ Apply patches to all MongoDB instances                    │
│ □ Verify patches are applied correctly                      │
│ □ Re-enable zlib if needed (after patching)                 │
│ □ Rotate all potentially compromised credentials            │
│ □ Update firewall rules for permanent protection            │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Phase 4: Recovery (24-72 hours)

```
┌─────────────────────────────────────────────────────────────┐
│ RETURN TO NORMAL                                             │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│ □ Verify all systems functioning normally                   │
│ □ Complete credential rotation                              │
│ □ Update detection rules based on learnings                 │
│ □ Document incident for post-mortem                         │
│ □ Notify affected parties if required                       │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Phase 5: Lessons Learned (1-2 weeks)

```
┌─────────────────────────────────────────────────────────────┐
│ POST-INCIDENT REVIEW                                         │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│ □ Conduct post-mortem meeting                               │
│ □ Document root cause and contributing factors              │
│ □ Identify process improvements                             │
│ □ Update runbooks and playbooks                             │
│ □ Implement additional monitoring                           │
│ □ Schedule follow-up review                                 │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## Security Hardening Checklist

### MongoDB Configuration

- [ ] Update to patched version
- [ ] Enable authentication
- [ ] Use TLS/SSL for connections
- [ ] Bind to internal IP only
- [ ] Disable unnecessary features
- [ ] Enable audit logging
- [ ] Configure log rotation

### Network Security

- [ ] Implement firewall rules
- [ ] Use VPN/private networks
- [ ] Enable network monitoring
- [ ] Implement IDS/IPS rules
- [ ] Segment database tier

### Operational Security

- [ ] Implement least privilege
- [ ] Regular credential rotation
- [ ] Backup verification
- [ ] Disaster recovery testing
- [ ] Security monitoring alerts

---

## Knowledge Check

<details>
<summary>1. What is the recommended first action when MongoBleed is detected?</summary>

**Answer:** Block the attacking IP at the firewall and disable zlib compression as an emergency mitigation while preparing to patch.

</details>

<details>
<summary>2. Why must credentials be rotated even after patching?</summary>

**Answer:** MongoBleed can leak any data in heap memory, including credentials, API keys, and secrets. Even after patching, previously leaked credentials remain compromised and must be rotated.

</details>

<details>
<summary>3. How can you mitigate without patching?</summary>

**Answer:** Disable zlib compression by setting `net.compression.compressors: snappy,zstd` (removing zlib) in mongod.conf and restarting MongoDB.

</details>

<details>
<summary>4. What versions of MongoDB have no patch available?</summary>

**Answer:** Versions 4.2.x, 4.0.x, and 3.6.x (all End of Life). These must be upgraded to a supported version.

</details>

---

## Summary

In this chapter, you learned:

- Defense in depth strategy for MongoBleed
- Patching procedures for different deployment types
- Temporary mitigation by disabling zlib
- Network segmentation best practices
- Credential rotation requirements
- Incident response procedures
- Security hardening checklist

---

## Course Complete!

Congratulations on completing the MongoBleed learning path!

### What You've Learned

1. **Fundamentals** - MongoDB wire protocol, compression, memory concepts
2. **Vulnerability** - How CVE-2025-14847 works technically
3. **Exploitation** - Hands-on testing with the CLI tool
4. **Detection** - Hunting and monitoring techniques
5. **Defense** - Mitigation and incident response

### Next Steps

- [ ] Scan your environment for vulnerable instances
- [ ] Apply patches or mitigations
- [ ] Implement detection rules
- [ ] Rotate potentially compromised credentials
- [ ] Share this knowledge with your team

### Resources

- [MongoDB Security Checklist](https://www.mongodb.com/docs/manual/administration/security-checklist/)
- [MongoDB Security Advisory](https://www.mongodb.com/docs/manual/release-notes/)
- [NVD - CVE-2025-14847](https://nvd.nist.gov/vuln/detail/CVE-2025-14847)

---

## Feedback

Found an issue or have suggestions? Open an issue in the repository.

---

#security #mongodb #cve-2025-14847 #mongobleed #incident-response
