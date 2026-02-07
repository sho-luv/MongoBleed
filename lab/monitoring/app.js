// MongoBleed Lab Dashboard - Application JavaScript

document.addEventListener('DOMContentLoaded', function() {
    const logContainer = document.getElementById('attack-log');
    const logCount = document.getElementById('log-count');
    const clearLogBtn = document.getElementById('clear-log');
    const dataDisplay = document.getElementById('data-display');
    const clearDataBtn = document.getElementById('clear-data');

    let entryCount = 1;

    // Add log entry
    function addLogEntry(message, type = 'info') {
        const entry = document.createElement('div');
        entry.className = `log-entry ${type}`;
        const timestamp = new Date().toLocaleTimeString();
        entry.textContent = `[${timestamp}] ${message}`;
        logContainer.appendChild(entry);
        logContainer.scrollTop = logContainer.scrollHeight;
        entryCount++;
        updateLogCount();
    }

    // Update log count
    function updateLogCount() {
        logCount.textContent = `${entryCount} entries`;
    }

    // Clear log
    clearLogBtn.addEventListener('click', function() {
        logContainer.innerHTML = '<div class="log-entry info">Log cleared.</div>';
        entryCount = 1;
        updateLogCount();
    });

    // Clear data display
    clearDataBtn.addEventListener('click', function() {
        dataDisplay.innerHTML = '<p class="placeholder">Extracted memory data will appear here...</p>';
    });

    // Copy command on click
    document.querySelectorAll('.command code').forEach(function(code) {
        code.addEventListener('click', function() {
            navigator.clipboard.writeText(this.textContent).then(function() {
                addLogEntry('Command copied to clipboard', 'success');
            });
        });
    });

    // Simulate target status check
    function checkTargetStatus() {
        const targets = [
            { name: 'vulnerable-44', port: 27017 },
            { name: 'vulnerable-60', port: 27018 },
            { name: 'vulnerable-80', port: 27019 },
            { name: 'patched', port: 27020 },
            { name: 'no-zlib', port: 27021 }
        ];

        addLogEntry('Checking target status...', 'info');

        // Note: In a real implementation, this would make actual HTTP requests
        // to check MongoDB status. For the static dashboard, we just log.
        targets.forEach(function(target) {
            setTimeout(function() {
                addLogEntry(`Target ${target.name} (port ${target.port}) - Ready`, 'success');
            }, Math.random() * 1000);
        });
    }

    // Highlight credentials in data
    function highlightCredentials(text) {
        const patterns = [
            { regex: /password["\']?\s*[:=]\s*["\']?([^"\'>\s]+)/gi, class: 'credential' },
            { regex: /api[_-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9_-]{20,})/gi, class: 'credential' },
            { regex: /Bearer\s+[A-Za-z0-9_.-]+/g, class: 'token' },
            { regex: /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, class: 'token' },
            { regex: /FLAG\{[^}]+\}/g, class: 'credential' }
        ];

        let result = text;
        patterns.forEach(function(pattern) {
            result = result.replace(pattern.regex, function(match) {
                return `<span class="${pattern.class}">${match}</span>`;
            });
        });

        return result;
    }

    // Display extracted data
    function displayExtractedData(data) {
        dataDisplay.innerHTML = highlightCredentials(data);
        addLogEntry('Memory data extracted and displayed', 'success');
    }

    // Example: Simulate an extraction (for demo purposes)
    window.simulateExtraction = function() {
        const sampleData = `
Extracted memory from localhost:27017 (64KB):
============================================

Offset 0x0000: admin_user data
username: "admin"
password: "SuperSecretAdminP@ssw0rd!2025"
api_key: "mk_live_aB3xY9zK2mN5pQ8rS1tU4vW7"

Offset 0x1000: API keys
stripe_key: "sk_live_51H3xY9zK2mN5pQ8rS1tU4vW7aB3cD5eF8gH1iJ4kL7m"
openai_key: "sk-proj-aB3xY9zK2mN5pQ8rS1tU4vW7cD5eF8gH1iJ4kL7mN0oPqRsTuVwXyZ"

Offset 0x2000: Session tokens
session: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoiMTIzNDUiLCJyb2xlIjoiYWRtaW4ifQ..."

Offset 0x3000: CTF Flag
FLAG{y0u_f0und_th3_h1dd3n_fl4g_2025}

Offset 0x4000: Database connection
mongodb://mongo_admin:M0ng0_Adm1n_S3cr3t!@mongo-primary.internal:27017/production
        `;

        displayExtractedData(sampleData);
        addLogEntry('Simulated memory extraction complete', 'warning');
    };

    // Initial status check
    setTimeout(checkTargetStatus, 500);

    // Add keyboard shortcut hint
    addLogEntry('Tip: Click commands to copy to clipboard', 'info');
});
