// MongoBleed Lab - Vulnerable Instance Initialization
// This script seeds the database with realistic sensitive data
// that will end up in MongoDB's heap memory for exploitation testing

print("=== MongoBleed Lab Initialization ===");
print("Seeding database with sensitive test data...");

// Switch to the CTF database
db = db.getSiblingDB('ctf');

// ============================================================================
// ADMIN USERS - Credentials that may leak via memory
// ============================================================================

db.admin_users.insertMany([
    {
        username: "admin",
        password: "SuperSecretAdminP@ssw0rd!2025",
        email: "admin@mongobleed-corp.internal",
        role: "superadmin",
        api_key: "mk_live_aB3xY9zK2mN5pQ8rS1tU4vW7",
        created_at: new Date(),
        last_login: new Date(),
        notes: "Primary admin account - DO NOT SHARE"
    },
    {
        username: "dba_john",
        password: "Dba_J0hn_Secure#2025",
        email: "john.smith@mongobleed-corp.internal",
        role: "dba",
        api_key: "mk_live_cD5eF8gH1iJ4kL7mN0oP3qR6",
        created_at: new Date(),
        ssh_key: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC... john@workstation"
    },
    {
        username: "backup_service",
        password: "Backup$ervice_Cr3d3ntials!",
        email: "backup@mongobleed-corp.internal",
        role: "service",
        api_key: "mk_live_sT6uV9wX2yZ5aB8cD1eF4gH7",
        aws_access_key: "AKIAIOSFODNN7EXAMPLE",
        aws_secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    }
]);

print("Created admin_users collection with 3 users");

// ============================================================================
// API KEYS - Service credentials
// ============================================================================

db.api_keys.insertMany([
    {
        service: "stripe",
        environment: "production",
        secret_key: "sk_live_51H3xY9zK2mN5pQ8rS1tU4vW7aB3cD5eF8gH1iJ4kL7m",
        publishable_key: "pk_live_51H3xY9zK2mN5pQ8rS1tU4vW7",
        webhook_secret: "whsec_aB3xY9zK2mN5pQ8rS1tU4vW7cD5eF8gH1iJ4kL7mN0oP",
        created_at: new Date()
    },
    {
        service: "openai",
        environment: "production",
        api_key: "sk-proj-aB3xY9zK2mN5pQ8rS1tU4vW7cD5eF8gH1iJ4kL7mN0oPqRsTuVwXyZ",
        organization_id: "org-aB3xY9zK2mN5pQ8r",
        created_at: new Date()
    },
    {
        service: "sendgrid",
        environment: "production",
        api_key: "SG.aB3xY9zK2mN5pQ8rS1tU4vW7.cD5eF8gH1iJ4kL7mN0oPqRsTuVwXyZaB3xY9",
        created_at: new Date()
    },
    {
        service: "twilio",
        environment: "production",
        account_sid: "AC1234567890abcdef1234567890abcdef",
        auth_token: "abcdef1234567890abcdef1234567890",
        created_at: new Date()
    },
    {
        service: "aws",
        environment: "production",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        region: "us-east-1",
        created_at: new Date()
    }
]);

print("Created api_keys collection with 5 service credentials");

// ============================================================================
// DATABASE CONNECTIONS - Connection strings with credentials
// ============================================================================

db.connections.insertMany([
    {
        name: "production_postgres",
        type: "postgresql",
        connection_string: "postgresql://prod_admin:Pr0d_P0stgr3s_S3cr3t!@db-primary.internal:5432/production",
        read_replica: "postgresql://prod_reader:R34d_0nly_Acc3ss@db-replica.internal:5432/production"
    },
    {
        name: "production_redis",
        type: "redis",
        connection_string: "redis://:R3d1s_Cach3_P@ssw0rd@redis-cluster.internal:6379/0"
    },
    {
        name: "production_mongodb",
        type: "mongodb",
        connection_string: "mongodb://mongo_admin:M0ng0_Adm1n_S3cr3t!@mongo-primary.internal:27017,mongo-secondary.internal:27017/production?replicaSet=rs0"
    },
    {
        name: "elasticsearch",
        type: "elasticsearch",
        connection_string: "https://elastic:3l4st1c_S34rch_Cr3d@es-cluster.internal:9200"
    }
]);

print("Created connections collection with 4 database connection strings");

// ============================================================================
// SESSION TOKENS - Active user sessions
// ============================================================================

db.sessions.insertMany([
    {
        user_id: "user_12345",
        session_token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoiMTIzNDUiLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3MzU0ODQ4MDB9.secret_signature_here",
        refresh_token: "rt_aB3xY9zK2mN5pQ8rS1tU4vW7cD5eF8gH1iJ4kL7mN0oPqRsTuVw",
        ip_address: "10.0.0.50",
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        created_at: new Date(),
        expires_at: new Date(Date.now() + 86400000)
    },
    {
        user_id: "user_67890",
        session_token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoiNjc4OTAiLCJyb2xlIjoidXNlciIsImlhdCI6MTczNTQ4NDgwMH0.another_secret_sig",
        refresh_token: "rt_xY9zK2mN5pQ8rS1tU4vW7cD5eF8gH1iJ4kL7mN0oPqRsTuVwXy",
        ip_address: "10.0.0.100",
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        created_at: new Date(),
        expires_at: new Date(Date.now() + 86400000)
    }
]);

print("Created sessions collection with 2 active sessions");

// ============================================================================
// CUSTOMER DATA - PII that demonstrates real-world impact
// ============================================================================

db.customers.insertMany([
    {
        customer_id: "cust_001",
        email: "john.doe@example.com",
        full_name: "John Michael Doe",
        phone: "+1-555-123-4567",
        ssn_last_four: "1234",
        address: {
            street: "123 Main Street",
            city: "San Francisco",
            state: "CA",
            zip: "94102"
        },
        payment_method: {
            type: "credit_card",
            last_four: "4242",
            brand: "visa",
            exp_month: 12,
            exp_year: 2027
        },
        created_at: new Date()
    },
    {
        customer_id: "cust_002",
        email: "jane.smith@example.com",
        full_name: "Jane Elizabeth Smith",
        phone: "+1-555-987-6543",
        ssn_last_four: "5678",
        address: {
            street: "456 Oak Avenue",
            city: "New York",
            state: "NY",
            zip: "10001"
        },
        payment_method: {
            type: "credit_card",
            last_four: "1234",
            brand: "mastercard",
            exp_month: 6,
            exp_year: 2026
        },
        created_at: new Date()
    }
]);

print("Created customers collection with 2 customer records");

// ============================================================================
// INTERNAL CONFIG - Application secrets
// ============================================================================

db.config.insertMany([
    {
        key: "jwt_secret",
        value: "jwt_super_secret_key_do_not_share_2025!@#$%",
        environment: "production"
    },
    {
        key: "encryption_key",
        value: "aes256_encryption_key_32bytes!!",
        environment: "production"
    },
    {
        key: "signing_key",
        value: "hmac_sha256_signing_key_very_secret",
        environment: "production"
    },
    {
        key: "oauth_client_secret",
        value: "oauth_client_secret_aB3xY9zK2mN5pQ8rS1tU4vW7",
        environment: "production"
    },
    {
        key: "database_master_password",
        value: "D4t4b4s3_M4st3r_P@ssw0rd_2025!",
        environment: "production"
    }
]);

print("Created config collection with 5 application secrets");

// ============================================================================
// CTF FLAGS - Hidden in various locations
// ============================================================================

db.flags.insertMany([
    {
        flag_id: 1,
        name: "Environment Variable Flag",
        hint: "Check environment variables",
        difficulty: "easy"
    },
    {
        flag_id: 2,
        name: "Memory Leak Flag",
        hint: "Extract memory and search for FLAG{",
        difficulty: "medium",
        secret_flag: "FLAG{y0u_f0und_th3_h1dd3n_fl4g_2025}"
    },
    {
        flag_id: 3,
        name: "Credential Extraction Flag",
        hint: "Parse memory for passwords",
        difficulty: "medium"
    }
]);

print("Created flags collection with CTF challenges");

// ============================================================================
// RUN SOME QUERIES TO POPULATE MEMORY
// These operations ensure sensitive data is loaded into heap memory
// ============================================================================

print("Running queries to populate heap memory...");

// Query all collections to load data into memory
db.admin_users.find().toArray();
db.api_keys.find().toArray();
db.connections.find().toArray();
db.sessions.find().toArray();
db.customers.find().toArray();
db.config.find().toArray();
db.flags.find().toArray();

// Create indexes (more memory operations)
db.admin_users.createIndex({ username: 1 });
db.api_keys.createIndex({ service: 1 });
db.customers.createIndex({ email: 1 });
db.sessions.createIndex({ session_token: 1 });

print("");
print("=== MongoBleed Lab Initialization Complete ===");
print("Database seeded with sensitive test data.");
print("Ready for exploitation testing.");
print("");
print("CTF Flags:");
print("  Flag 1: Check environment variable FLAG_1, FLAG_2, or FLAG_3");
print("  Flag 2: Extract memory and grep for 'FLAG{'");
print("  Flag 3: Parse memory for credential patterns");
print("");
