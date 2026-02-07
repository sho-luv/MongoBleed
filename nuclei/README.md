# MongoBleed Nuclei Templates

Nuclei scanning templates for CVE-2025-14847 (MongoBleed) detection.

## Templates

### CVE-2025-14847-safe.yaml

**Safe detection template** - Only checks MongoDB version and compression settings.

```bash
nuclei -t CVE-2025-14847-safe.yaml -u mongodb://localhost:27017
```

### CVE-2025-14847.yaml

**Active detection template** - Checks for vulnerable versions with zlib compression enabled.

```bash
nuclei -t CVE-2025-14847.yaml -u mongodb://localhost:27017
```

## Usage

### Single Target

```bash
# Safe detection
nuclei -t nuclei/CVE-2025-14847-safe.yaml -target mongodb://192.168.1.100:27017

# Active detection
nuclei -t nuclei/CVE-2025-14847.yaml -target mongodb://192.168.1.100:27017
```

### Multiple Targets

```bash
# Create targets file
echo "mongodb://192.168.1.100:27017" > targets.txt
echo "mongodb://192.168.1.101:27017" >> targets.txt

# Scan all targets
nuclei -t nuclei/ -l targets.txt
```

### With Lab Environment

```bash
# Start lab
cd ../lab && docker compose up -d

# Scan lab targets
nuclei -t nuclei/CVE-2025-14847-safe.yaml -target mongodb://localhost:27017
nuclei -t nuclei/CVE-2025-14847-safe.yaml -target mongodb://localhost:27018
nuclei -t nuclei/CVE-2025-14847-safe.yaml -target mongodb://localhost:27019
nuclei -t nuclei/CVE-2025-14847-safe.yaml -target mongodb://localhost:27020  # Patched
nuclei -t nuclei/CVE-2025-14847-safe.yaml -target mongodb://localhost:27021  # No zlib
```

## Detection Logic

### Safe Template

1. Sends MongoDB `hello` command with compression negotiation
2. Checks response for version number
3. Matches against known vulnerable version ranges
4. Extracts version and compression settings

### Active Template

1. Sends MongoDB `hello` command requesting zlib compression
2. Verifies server supports zlib compression
3. Confirms version is in vulnerable range
4. Reports if both conditions are met (vulnerable + exploitable)

## Vulnerable Version Ranges

| Branch | Vulnerable | Patched |
|--------|------------|---------|
| 8.2.x | 8.2.0 - 8.2.2 | 8.2.3+ |
| 8.0.x | 8.0.0 - 8.0.16 | 8.0.17+ |
| 7.0.x | 7.0.0 - 7.0.27 | 7.0.28+ |
| 6.0.x | 6.0.0 - 6.0.26 | 6.0.27+ |
| 5.0.x | 5.0.0 - 5.0.31 | 5.0.32+ |
| 4.4.x | 4.4.0 - 4.4.29 | 4.4.30+ |
| 4.2.x | All | EOL - No patch |
| 4.0.x | All | EOL - No patch |
| 3.6.x | All | EOL - No patch |

## Notes

- MongoDB must support zlib compression for exploitation
- Disabling zlib compression mitigates the vulnerability
- These templates detect vulnerability potential, not actual exploitation
- Use `mongobleed.py` CLI tool for full exploitation testing
