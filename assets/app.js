(function () {
  "use strict";

  const CFG = window.PHP82_CONFIG || {
    productName: "PHP82Exit",
    priceUsd: 19,
    priceLabel: "$19 one-time",
    checkoutUrl: "",
    proCodePrefix: "PHP82-PRO-",
    proPreunlocked: false,
  };

  const STORAGE_KEY = "php82exit_state_v1";

  const SAMPLE_FILES = [
    {
      name: "Dockerfile",
      text: "FROM php:8.2-fpm-alpine\nRUN apk add --no-cache git unzip\nCOPY . /var/www/html\n",
    },
    {
      name: "docker-compose.yml",
      text: "services:\n  app:\n    image: php:8.2-fpm\n  worker:\n    image: php:8.2-cli\n    command: php artisan queue:work\n",
    },
    {
      name: "composer.json",
      text: JSON.stringify({
        name: "acme/billing-api",
        require: { php: "^8.2", "laravel/framework": "^11.0" },
        config: { platform: { php: "8.2.20" } },
      }, null, 2),
    },
    {
      name: ".github/workflows/ci.yml",
      text: "jobs:\n  test:\n    strategy:\n      matrix:\n        php-version: ['8.2']\n    steps:\n      - uses: shivammathur/setup-php@v2\n        with:\n          php-version: '8.2'\n",
    },
    {
      name: "deploy/crontab",
      text: "* * * * * www-data /usr/bin/php8.2 /var/www/html/artisan schedule:run >> /dev/null 2>&1\n",
    },
    {
      name: "deploy/supervisor-worker.conf",
      text: "[program:laravel-worker]\ncommand=/usr/bin/php8.2 /var/www/html/artisan queue:work --sleep=3\n",
    },
    {
      name: "nginx/default.conf",
      text: "location ~ \\.php$ {\n  fastcgi_pass unix:/run/php/php8.2-fpm.sock;\n}\n",
    },
  ];

  let state = {
    targetPhp: "8.4",
    findings: [],
    filesScanned: 0,
    proUnlocked: Boolean(CFG.proPreunlocked),
    proCode: "",
  };

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          state.proUnlocked = Boolean(parsed.proUnlocked || CFG.proPreunlocked);
          state.proCode = parsed.proCode || "";
        }
      }
    } catch (_) {
      // ignore
    }
  }

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ proUnlocked: state.proUnlocked, proCode: state.proCode }));
    } catch (_) {
      // ignore
    }
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function classifyFile(filename) {
    const f = filename.toLowerCase();
    if (/\.github\/workflows|\.gitlab-ci|bitbucket-pipelines|jenkinsfile|circleci/.test(f)) return "CI Matrix";
    if (/cron|supervisor|systemd|\.service$|\.timer$|procfile/.test(f)) return "Cron / CLI Worker";
    if (/dockerfile|docker-compose|compose\.ya?ml/.test(f)) return "Container";
    if (/nginx|apache|httpd|\.htaccess|fpm/.test(f)) return "Web Server / FPM";
    if (/composer\.json$/.test(f)) return "Composer Constraints";
    if (/composer\.lock$/.test(f)) return "Composer Lock (Info)";
    return "Config / Script";
  }

  function scanSingleFile(filename, text, targetPhp) {
    const found = [];
    const cat = classifyFile(filename);

    // Special accurate handling for composer.json vs composer.lock
    if (/composer\.json$/i.test(filename)) {
      try {
        const obj = JSON.parse(text);
        const reqPhp = obj && obj.require && obj.require.php ? String(obj.require.php) : "";
        const platPhp = obj && obj.config && obj.config.platform && obj.config.platform.php ? String(obj.config.platform.php) : "";
        if (reqPhp && /8\.2/.test(reqPhp)) {
          found.push({
            category: "Composer Constraints",
            severity: /~8\.2|8\.2\.\*|==?\s*8\.2/.test(reqPhp) ? "high" : "med",
            location: `${filename} (require.php)`,
            snippet: `"php": "${reqPhp}"`,
            action: `Verify dependency compatibility locally with 'composer why-not php ${targetPhp}.0' and widen/bump require.php if pinned to 8.2.`,
          });
        }
        if (platPhp && /^8\.2/.test(platPhp)) {
          found.push({
            category: "Composer Constraints",
            severity: "high",
            location: `${filename} (config.platform.php)`,
            snippet: `"platform.php": "${platPhp}"`,
            action: `Update config.platform.php from "${platPhp}" to "${targetPhp}.0" before running 'composer update' locally.`,
          });
        }
      } catch (_) {
        // fallback to line scan below if invalid JSON
      }
      return found;
    }

    if (/composer\.lock$/i.test(filename)) {
      // composer.lock stores resolved packages, NOT project constraints — never claim it "lacks ^8.3 support"
      if (/"platform-overrides"[\s\S]{0,120}"php"\s*:\s*"8\.2/i.test(text)) {
        found.push({
          category: "Composer Lock (Info)",
          severity: "med",
          location: `${filename} (platform-overrides)`,
          snippet: 'platform-overrides.php pinned to 8.2.x',
          action: `composer.lock records resolved packages (constraints live in composer.json). After updating composer.json, run 'composer why-not php ${targetPhp}.0' and regenerate composer.lock locally.`,
        });
      }
      return found;
    }

    const lines = text.split(/\r?\n/);
    const patterns = [
      { re: /php:8\.2[^\s"']*/i, sev: "high", label: "Docker PHP 8.2 image tag", fix: `Bump Docker base image tag to php:${targetPhp}-fpm / php:${targetPhp}-cli and rebuild.` },
      { re: /\/usr\/(?:local\/)?bin\/php8\.2|\bphp8\.2\b/i, sev: "high", label: "Hardcoded php8.2 binary path", fix: `Switch cron/worker/script binary from php8.2 to php${targetPhp} (or versioned symlink).` },
      { re: /php8\.2-fpm(?:\.sock)?|php82-fpm/i, sev: "high", label: "PHP-FPM 8.2 socket/service", fix: `Update Nginx/Apache/FPM upstream socket to php${targetPhp}-fpm.sock.` },
      { re: /php[-_]?version\s*[:=]\s*\[?[^\n]*['"]?8\.2['"]?/i, sev: "high", label: "CI / workflow PHP 8.2 matrix pin", fix: `Update CI matrix php-version to '${targetPhp}' (or test ['8.3', '${targetPhp}']).` },
      { re: /\bphp82\b|php_version\s*[:=]\s*["']?8\.2/i, sev: "med", label: "PHP 8.2 runtime pin", fix: `Update runtime/package pin from 8.2 to ${targetPhp}.` },
    ];

    lines.forEach((line, idx) => {
      if (!/8\.2|php82/i.test(line)) return;
      for (const p of patterns) {
        if (p.re.test(line)) {
          found.push({
            category: cat,
            severity: p.sev,
            location: `${filename}:${idx + 1}`,
            snippet: line.trim().slice(0, 140),
            action: `${p.label} — ${p.fix}`,
          });
          break;
        }
      }
    });

    return found;
  }

  // Pure-JS offline ZIP reader (Stored + Deflate via DecompressionStream)
  async function extractZipFiles(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    const bytes = new Uint8Array(arrayBuffer);
    const files = [];
    let eocd = -1;
    for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
      if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return files;
    const totalEntries = view.getUint16(eocd + 10, true);
    let offset = view.getUint32(eocd + 16, true);
    const dec = new TextDecoder("utf-8");

    for (let n = 0; n < totalEntries; n++) {
      if (offset + 46 > bytes.length || view.getUint32(offset, true) !== 0x02014b50) break;
      const method = view.getUint16(offset + 10, true);
      const compSize = view.getUint32(offset + 20, true);
      const nameLen = view.getUint16(offset + 28, true);
      const extraLen = view.getUint16(offset + 30, true);
      const commentLen = view.getUint16(offset + 32, true);
      const localOffset = view.getUint32(offset + 42, true);
      const name = dec.decode(bytes.subarray(offset + 46, offset + 46 + nameLen));
      offset += 46 + nameLen + extraLen + commentLen;

      if (name.endsWith("/") || /(^|\/)(vendor|node_modules|\.git|storage\/framework|dist|build)\//.test(name)) continue;
      if (!/(dockerfile|compose|composer\.json|composer\.lock|cron|supervisor|nginx|apache|htaccess|procfile|makefile|jenkinsfile|nixpacks|fly\.toml|render\.yaml|\.ya?ml|\.conf|\.sh|\.service|\.timer|\.env)$/i.test(name)) continue;

      const lNameLen = view.getUint16(localOffset + 26, true);
      const lExtraLen = view.getUint16(localOffset + 28, true);
      const dataStart = localOffset + 30 + lNameLen + lExtraLen;
      const compSlice = bytes.subarray(dataStart, dataStart + compSize);

      try {
        if (method === 0) {
          files.push({ name, text: dec.decode(compSlice) });
        } else if (method === 8 && typeof DecompressionStream !== "undefined") {
          const ds = new DecompressionStream("deflate-raw");
          const writer = ds.writable.getWriter();
          writer.write(compSlice);
          writer.close();
          const outBuf = await new Response(ds.readable).arrayBuffer();
          files.push({ name, text: dec.decode(new Uint8Array(outBuf)) });
        }
      } catch (_) {
        // skip unreadable entry
      }
    }
    return files;
  }

  function updateCountdown() {
    const eol = new Date("2026-12-31T23:59:59Z");
    const now = new Date();
    const days = Math.max(0, Math.floor((eol - now) / 86400000));
    const el = document.getElementById("eolCountdown");
    if (el) el.textContent = days === 0 ? "EOL Reached" : `${days} days left`;
  }

  function render() {
    updateCountdown();
    const total = state.findings.length;
    const highCount = state.findings.filter((f) => f.severity === "high").length;
    const hiddenCount = state.findings.filter((f) => f.category === "Cron / CLI Worker" || f.category === "CI Matrix" || f.category === "Web Server / FPM").length;

    document.getElementById("kpiTotal").textContent = String(total);
    document.getElementById("kpiFiles").textContent = `${state.filesScanned} config/repo file(s) audited`;
    document.getElementById("kpiHigh").textContent = String(highCount);
    document.getElementById("kpiHidden").textContent = String(hiddenCount);

    document.getElementById("composerCmdBlock").textContent =
      `# Run locally in your project root (PHP82Exit does NOT execute Composer in-browser)\n` +
      `composer why-not php ${state.targetPhp}.0\n` +
      `composer check-platform-reqs\n` +
      `# Optional check for PHP 8.3 (security support until Dec 31, 2027):\n` +
      `composer why-not php 8.3.0`;

    const tbody = document.getElementById("findingsBody");
    tbody.innerHTML = "";
    const limit = state.proUnlocked ? total : Math.min(10, total);

    if (!total) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:var(--muted);">No files scanned yet. Drop a project .zip or config files (Dockerfile, composer.json, CI YAML, crontab, supervisor.conf, nginx.conf) — or click "Load Sample Repo".</td></tr>`;
    } else {
      state.findings.slice(0, limit).forEach((f) => {
        const tr = document.createElement("tr");
        const sevClass = f.severity === "high" ? "high" : "med";
        tr.innerHTML = `
          <td><span class="tag ${sevClass}">${f.severity.toUpperCase()}</span> <span class="tag info">${escapeHtml(f.category)}</span></td>
          <td><code class="mono">${escapeHtml(f.location)}</code></td>
          <td><code class="mono">${escapeHtml(f.snippet)}</code></td>
          <td style="font-size:0.84rem;color:var(--muted);">${escapeHtml(f.action)}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    const noteEl = document.getElementById("limitNote");
    if (total > limit) {
      noteEl.style.display = "block";
      noteEl.textContent = `Showing ${limit} of ${total} findings in Free mode. Unlock Pro (${CFG.priceLabel}) to view all ${total} findings and export full CSV / Runbook / .ics files.`;
    } else {
      noteEl.style.display = "none";
    }

    renderProSection();
  }

  function renderProSection() {
    const badge = document.getElementById("proStatusBadge");
    const proExports = document.getElementById("proExportsArea");
    const unlockArea = document.getElementById("proUnlockArea");
    const buyBtn = document.getElementById("buyProBtn");

    if (buyBtn) {
      if (CFG.checkoutUrl) {
        buyBtn.href = CFG.checkoutUrl;
        buyBtn.textContent = `Get Offline Pro ZIP (${CFG.priceLabel})`;
      } else {
        buyBtn.href = "#pro-section";
        buyBtn.textContent = `Pro Offline Bundle (${CFG.priceLabel} — Checkout Link Pending)`;
      }
    }

    if (state.proUnlocked) {
      badge.textContent = "PRO UNLOCKED";
      badge.className = "pill good";
      proExports.style.display = "block";
      unlockArea.style.display = "none";
    } else {
      badge.textContent = `FREE MODE — PRO ${CFG.priceLabel}`;
      badge.className = "pill warn";
      proExports.style.display = "none";
      unlockArea.style.display = "block";
    }
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime || "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function buildMarkdownReport(allRows) {
    const list = allRows ? state.findings : state.findings.slice(0, 10);
    const lines = [
      `# PHP82Exit — Offline PHP 8.2 Hardcoded Pin Audit (Target: PHP ${state.targetPhp})`,
      "",
      `- Generated: ${new Date().toISOString().slice(0, 10)} (100% offline)`,
      "- Official php.net EOL Dates: PHP 8.2 security support ends Dec 31, 2026 (containers keep running, upstream patching stops); PHP 8.3 ends Dec 31, 2027; PHP 8.4 ends Dec 31, 2028.",
      `- Files Audited: ${state.filesScanned} | Findings Included: ${list.length} of ${state.findings.length}`,
      "",
      "| Severity | Category | Location | Matched Snippet | Recommended Action |",
      "|---|---|---|---|---|",
    ];
    list.forEach((f) => {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.location}\` | \`${f.snippet.replace(/\|/g, "\\|")}\` | ${f.action} |`);
    });
    lines.push(
      "",
      "## Local Composer Check (Run on Your Machine)",
      "```bash",
      `composer why-not php ${state.targetPhp}.0`,
      "composer check-platform-reqs",
      "```"
    );
    return lines.join("\n");
  }

  function buildCsvExport() {
    const rows = [["Severity", "Category", "Location", "Snippet", "Recommended_Action"]];
    state.findings.forEach((f) => {
      rows.push([
        f.severity.toUpperCase(),
        `"${f.category.replace(/"/g, '""')}"`,
        `"${f.location.replace(/"/g, '""')}"`,
        `"${f.snippet.replace(/"/g, '""')}"`,
        `"${f.action.replace(/"/g, '""')}"`,
      ]);
    });
    return rows.map((r) => r.join(",")).join("\n");
  }

  function buildEolIcs() {
    const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15) + "Z";
    return [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//PHP82Exit//Offline PHP EOL Audit//EN",
      "BEGIN:VEVENT",
      "UID:php82-eol-20261231@offline.local",
      `DTSTAMP:${stamp}`,
      "DTSTART;VALUE=DATE:20261231",
      "SUMMARY:PHP 8.2 Upstream Security Support Ends (php.net)",
      "DESCRIPTION:Upstream security patching for PHP 8.2 ends Dec 31, 2026. Containers keep running, but upgrade Docker, cron, CLI workers, FPM sockets, and CI matrices to PHP 8.3 or 8.4.",
      "END:VEVENT",
      "BEGIN:VEVENT",
      "UID:php83-eol-20271231@offline.local",
      `DTSTAMP:${stamp}`,
      "DTSTART;VALUE=DATE:20271231",
      "SUMMARY:PHP 8.3 Upstream Security Support Ends (php.net)",
      "DESCRIPTION:Plan migration to PHP 8.4 (security support until Dec 31, 2028) ahead of PHP 8.3 EOL.",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");
  }

  async function handleFiles(fileList) {
    const collected = [];
    let count = 0;
    for (const file of Array.from(fileList || [])) {
      const name = file.name || "uploaded-file";
      if (/\.zip$/i.test(name)) {
        const buf = await file.arrayBuffer();
        const inner = await extractZipFiles(buf);
        for (const item of inner) {
          count += 1;
          collected.push(...scanSingleFile(item.name, item.text, state.targetPhp));
        }
      } else {
        count += 1;
        const text = await file.text();
        collected.push(...scanSingleFile(name, text, state.targetPhp));
      }
    }
    state.filesScanned = count;
    state.findings = collected;
    render();
  }

  function wireEvents() {
    document.getElementById("targetPhp").addEventListener("change", (e) => {
      state.targetPhp = e.target.value;
      if (state.findings.length) {
        // re-render composer commands cleanly
        render();
      } else {
        render();
      }
    });

    document.getElementById("fileInput").addEventListener("change", (e) => {
      if (e.target.files && e.target.files.length) handleFiles(e.target.files);
    });

    document.getElementById("loadSampleBtn").addEventListener("click", () => {
      const collected = [];
      SAMPLE_FILES.forEach((f) => collected.push(...scanSingleFile(f.name, f.text, state.targetPhp)));
      state.filesScanned = SAMPLE_FILES.length;
      state.findings = collected;
      document.getElementById("pasteInput").value = SAMPLE_FILES.map((f) => `### ${f.name}\n${f.text}`).join("\n");
      render();
    });

    document.getElementById("scanPasteBtn").addEventListener("click", () => {
      const text = (document.getElementById("pasteInput").value || "").trim();
      if (!text) return;
      const fname = text.startsWith("{") ? "composer.json" : "pasted-config.txt";
      state.filesScanned = 1;
      state.findings = scanSingleFile(fname, text, state.targetPhp);
      render();
    });

    document.getElementById("exportMdBtn").addEventListener("click", () => {
      downloadFile("php82exit-audit-report.md", buildMarkdownReport(false), "text/markdown;charset=utf-8");
    });
    document.getElementById("printBtn").addEventListener("click", () => window.print());

    document.getElementById("unlockProBtn").addEventListener("click", () => {
      const val = (document.getElementById("proCodeInput").value || "").trim().toUpperCase();
      const msg = document.getElementById("proUnlockMsg");
      if (/^PHP82-PRO-[A-Z0-9]{4,}$/.test(val)) {
        state.proUnlocked = true;
        state.proCode = val;
        msg.textContent = "Pro unlocked locally in your browser.";
        saveState();
        render();
      } else {
        msg.textContent = "Enter a valid code matching PHP82-PRO-XXXX (or use the pre-unlocked Pro offline ZIP).";
      }
    });

    document.getElementById("exportProCsvBtn").addEventListener("click", () => {
      downloadFile("php82exit-remediation-matrix.csv", buildCsvExport(), "text/csv;charset=utf-8");
    });
    document.getElementById("exportProMdBtn").addEventListener("click", () => {
      downloadFile("php82exit-full-runbook.md", buildMarkdownReport(true), "text/markdown;charset=utf-8");
    });
    document.getElementById("exportProIcsBtn").addEventListener("click", () => {
      downloadFile("php-eol-reminders.ics", buildEolIcs(), "text/calendar;charset=utf-8");
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    loadState();
    wireEvents();
    render();
  });
})();
