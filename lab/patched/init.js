// MongoBleed Lab - Patched Instance Initialization
// This instance runs MongoDB 8.0.17 which is NOT vulnerable to CVE-2025-14847

print("=== MongoBleed Lab - Patched Instance ===");
print("MongoDB 8.0.17 - CVE-2025-14847 PATCHED");
print("");

db = db.getSiblingDB('secure');

// Add some demo data to show the database is working
db.status.insertOne({
    status: "secure",
    version: "8.0.17",
    patched: true,
    cve: "CVE-2025-14847",
    message: "This instance is running a patched version of MongoDB.",
    note: "Memory extraction attempts will fail on this instance."
});

db.test_data.insertMany([
    { name: "test_user_1", secret: "this_wont_leak_patched_version" },
    { name: "test_user_2", secret: "secure_data_is_secure" }
]);

print("Patched instance initialized.");
print("Exploitation attempts should FAIL on this instance.");
print("");
