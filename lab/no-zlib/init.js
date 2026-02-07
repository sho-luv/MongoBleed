// MongoBleed Lab - No-Zlib Instance Initialization
// This instance runs a VULNERABLE version but with zlib compression DISABLED
// Demonstrates that disabling zlib mitigates the vulnerability

print("=== MongoBleed Lab - No-Zlib Instance ===");
print("MongoDB 8.0.16 - VULNERABLE VERSION");
print("But zlib compression is DISABLED (snappy/zstd only)");
print("");

db = db.getSiblingDB('demo');

// Add status info
db.status.insertOne({
    status: "mitigated",
    version: "8.0.16",
    vulnerable_version: true,
    zlib_enabled: false,
    compressors: ["snappy", "zstd"],
    cve: "CVE-2025-14847",
    message: "This instance runs a vulnerable version but zlib is disabled.",
    note: "MongoBleed requires zlib compression to exploit. This instance is NOT exploitable."
});

// Add some demo data
db.demo_data.insertMany([
    {
        name: "demo_secret",
        value: "this_data_wont_leak_no_zlib",
        reason: "zlib compression is required for CVE-2025-14847 exploitation"
    },
    {
        name: "mitigation_proof",
        value: "disabling_zlib_prevents_mongobleed",
        note: "Use snappy or zstd instead of zlib for compression"
    }
]);

print("No-zlib instance initialized.");
print("This demonstrates the zlib mitigation strategy.");
print("Exploitation attempts should FAIL on this instance.");
print("");
