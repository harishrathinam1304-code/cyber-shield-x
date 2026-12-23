
// ========================================
// CYBERSHIELD X - DASHBOARD JAVASCRIPT
// ========================================


// ========================================
// COMMON HELPERS
// ========================================

async function postJSON(url, payload) {
    const csrfToken = document.querySelector(
        'meta[name="csrf-token"]'
    )?.content;

    const response = await fetch(url, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken || ""
        },
        body: JSON.stringify(payload)
    });

    const data = await response.json();

    if (response.status === 401) {
        window.location.href = "/login";
        throw new Error("Session expired. Please log in again.");
    }

    if (!response.ok) {
        throw new Error(data.error || "Request failed");
    }

    return data;
}


function setMessage(elementId, message) {
    const element = document.getElementById(elementId);

    if (element) {
        element.textContent = message;
    }
}


function addTextElement(parent, tag, text, className = "") {
    const element = document.createElement(tag);

    element.textContent = text ?? "-";

    if (className) {
        element.className = className;
    }

    parent.appendChild(element);

    return element;
}


function displayGenericResults(containerId, data) {
    const container = document.getElementById(containerId);

    container.replaceChildren();

    // Summary information
    const summary = document.createElement("div");
    summary.className = "result-summary";

    const summaryKeys = [
        "status",
        "total_files",
        "total_findings",
        "total_events",
        "failed_login_attempts",
        "status_code",
        "http_status",
        "scan_time"
    ];

    summaryKeys.forEach(function(key) {
        if (data[key] !== undefined) {
            const box = document.createElement("div");
            box.className = "result-box";

            addTextElement(
                box,
                "span",
                key.replaceAll("_", " ").toUpperCase()
            );

            addTextElement(
                box,
                "strong",
                String(data[key])
            );

            summary.appendChild(box);
        }
    });

    container.appendChild(summary);

    // Additional information
    const detailKeys = [
        "directory",
        "log_file",
        "website",
        "final_url",
        "content_hash"
    ];

    detailKeys.forEach(function(key) {
        if (data[key] !== undefined) {
            const paragraph = document.createElement("p");

            addTextElement(
                paragraph,
                "strong",
                key.replaceAll("_", " ") + ": "
            );

            addTextElement(
                paragraph,
                "span",
                String(data[key])
            );

            container.appendChild(paragraph);
        }
    });

    // Findings
    const findings = Array.isArray(data.findings)
        ? data.findings
        : [];

    addTextElement(
        container,
        "h4",
        "Detected Findings (" + findings.length + ")"
    );

    if (findings.length === 0) {
        addTextElement(
            container,
            "p",
            "No findings detected."
        );
    }

    findings.forEach(function(item) {
        const card = document.createElement("div");
        card.className = "finding-card";

        const heading =
            item.issue ||
            item.event ||
            item.status ||
            item.file ||
            "Security Finding";

        addTextElement(card, "h4", heading);

        if (item.severity) {
            addTextElement(
                card,
                "span",
                item.severity,
                "severity " + String(item.severity).toLowerCase()
            );
        }

        if (item.details) {
            addTextElement(card, "p", item.details);
        }

        if (item.description) {
            addTextElement(card, "p", item.description);
        }

        if (item.log_entry) {
            addTextElement(card, "p", item.log_entry);
        }

        if (item.line !== undefined && item.line !== null) {
            addTextElement(
                card,
                "p",
                "Log line: " + item.line
            );
        }

        if (item.file) {
            addTextElement(card, "p", "File: " + item.file);
        }

        if (item.status) {
            addTextElement(card, "p", "File status: " + item.status);
        }

        card.querySelectorAll("p").forEach(function(paragraph) {
            paragraph.style.overflowWrap = "anywhere";
        });

        container.appendChild(card);
    });
}


// ========================================
// LOAD SYSTEM STATUS
// ========================================

async function loadStatus() {
    try {
        const response = await fetch("/api/status");

        if (response.status === 401) {
            window.location.href = "/login";
            return;
        }

        if (!response.ok) {
            throw new Error("Backend unavailable");
        }

        const data = await response.json();

        document.getElementById("onlineStatus").textContent =
            "● SYSTEM ONLINE";

        document.getElementById("onlineStatus").className = "online";

        document.getElementById("platformInfo").textContent =
            data.project + " backend connected. " +
            data.modules.length + " modules registered.";

    } catch (error) {
        document.getElementById("onlineStatus").textContent =
            "● SYSTEM OFFLINE";

        document.getElementById("onlineStatus").className = "offline";

        document.getElementById("platformInfo").textContent =
            "Backend connection failed.";
    }
}


// ========================================
// LOAD DASHBOARD STATISTICS
// ========================================

async function loadDashboard() {
    try {
        const response = await fetch("/api/dashboard");

        if (response.status === 401) {
            window.location.href = "/login";
            return;
        }

        if (!response.ok) {
            throw new Error("Unable to load dashboard");
        }

        const data = await response.json();

        const severity = data.severity_counts || {};

        document.getElementById("totalScans").textContent =
            data.total_scans ?? 0;

        document.getElementById("totalFindings").textContent =
            data.total_findings ?? 0;

        document.getElementById("highCount").textContent =
            severity.HIGH ?? 0;

        document.getElementById("mediumCount").textContent =
            severity.MEDIUM ?? 0;

        document.getElementById("lastUpdated").textContent =
            "Last updated: " + new Date().toLocaleTimeString();

        updateAnalytics(severity);
        updateHistory(data.recent_scans || []);

    } catch (error) {
        console.error("Dashboard error:", error);

        document.getElementById("lastUpdated").textContent =
            "Dashboard statistics unavailable.";
    }
}


// ========================================
// UPDATE ANALYTICS
// ========================================

function updateAnalytics(severity) {
    const high = severity.HIGH || 0;
    const medium = severity.MEDIUM || 0;
    const low = severity.LOW || 0;

    const total = high + medium + low;

    document.getElementById("analyticsHigh").textContent = high;
    document.getElementById("analyticsMedium").textContent = medium;
    document.getElementById("analyticsLow").textContent = low;

    function percentage(value) {
        return total === 0 ? 0 : (value / total) * 100;
    }

    document.getElementById("highBar").style.width =
        percentage(high) + "%";

    document.getElementById("mediumBar").style.width =
        percentage(medium) + "%";

    document.getElementById("lowBar").style.width =
        percentage(low) + "%";
}


// ========================================
// UPDATE SCAN HISTORY
// ========================================

function updateHistory(scans) {
    const table = document.getElementById("historyTable");

    table.replaceChildren();

    if (!scans || scans.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.textContent = "No scan history available.";

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    scans.forEach(function(scan) {
        const row = document.createElement("tr");

        const values = [
            scan.id,
            scan.target,
            scan.scan_type,
            scan.total_findings,
            scan.created_at
        ];

        values.forEach(function(value) {
            const cell = document.createElement("td");
            cell.textContent = value ?? "-";
            row.appendChild(cell);
        });

        table.appendChild(row);
    });
}


// ========================================
// VULNERABILITY SCANNER
// ========================================

const scanForm = document.getElementById("scanForm");

scanForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const target =
        document.getElementById("target").value.trim();

    const button = document.getElementById("scanButton");

    setMessage("scanMessage", "Scanning website. Please wait...");

    button.disabled = true;
    button.textContent = "Scanning...";

    document.getElementById("scanResults").hidden = true;

    try {
        const data = await postJSON("/api/scan", {
            target: target
        });

        displayResults(data);

        setMessage(
            "scanMessage",
            "Website security assessment completed successfully."
        );

        await loadDashboard();

    } catch (error) {
        setMessage("scanMessage", "Error: " + error.message);

    } finally {
        button.disabled = false;
        button.textContent = "Start Scan";
    }
});


// ========================================
// DISPLAY VULNERABILITY RESULTS
// ========================================

function displayResults(data) {
    const findings = data.findings || [];

    const high = findings.filter(
        item => item.severity === "HIGH"
    ).length;

    const medium = findings.filter(
        item => item.severity === "MEDIUM"
    ).length;

    const low = findings.filter(
        item => item.severity === "LOW"
    ).length;

    document.getElementById("httpStatus").textContent =
        data.status_code ?? "-";

    document.getElementById("resultTotal").textContent =
        findings.length;

    document.getElementById("resultHigh").textContent = high;
    document.getElementById("resultMedium").textContent = medium;
    document.getElementById("resultLow").textContent = low;

    document.getElementById("finalUrl").textContent =
        data.final_url ?? "-";

    const findingsList =
        document.getElementById("findingsList");

    findingsList.replaceChildren();

    if (findings.length === 0) {
        addTextElement(
            findingsList,
            "p",
            "No findings were detected by these checks."
        );
    }

    findings.forEach(function(item) {
        const card = document.createElement("div");
        card.className = "finding-card";

        addTextElement(card, "h4", item.issue);

        addTextElement(
            card,
            "span",
            item.severity,
            "severity " + String(item.severity).toLowerCase()
        );

        addTextElement(card, "p", item.details);

        findingsList.appendChild(card);
    });

    document.getElementById("scanResults").hidden = false;
}


// ========================================
// FILE INTEGRITY MONITOR
// ========================================

const fileForm = document.getElementById("fileForm");

fileForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const directory =
        document.getElementById("directory").value.trim();

    const button = document.getElementById("fileButton");

    button.disabled = true;
    button.textContent = "Scanning...";

    setMessage("fileMessage", "Scanning directory. Please wait...");

    document.getElementById("fileResults").hidden = true;

    try {
        const data = await postJSON("/api/file-scan", {
            directory: directory
        });

        displayGenericResults("fileResultsContent", data);

        document.getElementById("fileResults").hidden = false;

        setMessage(
            "fileMessage",
            "File integrity scan completed successfully."
        );

        await loadDashboard();

    } catch (error) {
        setMessage("fileMessage", "Error: " + error.message);

    } finally {
        button.disabled = false;
        button.textContent = "Scan Directory";
    }
});


// ========================================
// LOG MONITOR
// ========================================

const logForm = document.getElementById("logForm");

logForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const logPath =
        document.getElementById("logPath").value.trim();

    const button = document.getElementById("logButton");

    button.disabled = true;
    button.textContent = "Scanning...";

    setMessage("logMessage", "Analyzing log file. Please wait...");

    document.getElementById("logResults").hidden = true;

    try {
        const data = await postJSON("/api/log-scan", {
            log_path: logPath
        });

        displayGenericResults("logResultsContent", data);

        document.getElementById("logResults").hidden = false;

        setMessage(
            "logMessage",
            "Log monitoring scan completed successfully."
        );

        await loadDashboard();

    } catch (error) {
        setMessage("logMessage", "Error: " + error.message);

    } finally {
        button.disabled = false;
        button.textContent = "Scan Log File";
    }
});


// ========================================
// WEBSITE INTEGRITY MONITOR
// ========================================

const websiteForm = document.getElementById("websiteForm");

websiteForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const target =
        document.getElementById("websiteTarget").value.trim();

    const button = document.getElementById("websiteButton");

    button.disabled = true;
    button.textContent = "Monitoring...";

    setMessage(
        "websiteMessage",
        "Checking website integrity. Please wait..."
    );

    document.getElementById("websiteResults").hidden = true;

    try {
        const data = await postJSON("/api/website-monitor", {
            target: target
        });

        displayGenericResults("websiteResultsContent", data);

        document.getElementById("websiteResults").hidden = false;

        setMessage(
            "websiteMessage",
            "Website integrity scan completed successfully."
        );

        await loadDashboard();

    } catch (error) {
        setMessage("websiteMessage", "Error: " + error.message);

    } finally {
        button.disabled = false;
        button.textContent = "Monitor Website";
    }
});


// ========================================
// INITIALIZE DASHBOARD
// ========================================

loadStatus();
loadDashboard();


// Refresh dashboard every 30 seconds.

setInterval(function() {
    loadStatus();
    loadDashboard();
}, 30000);
