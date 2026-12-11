/* Phishing Light — small vanilla JS layer: scanner, history, theme, nav. */
(function () {
  "use strict";

  var THEME_KEY = "phishlight-theme";
  var HISTORY_KEY = "phishlight-history-v1";
  var MAX_HISTORY = 50;
  var MAX_URL = 2048;

  var VERDICTS = {
    safe: {
      label: "Safe",
      className: "safe",
      description: "No strong phishing signals were found in this URL.",
      advice: [
        "Confirm the domain is the one you expected to visit.",
        "Be careful with unexpected login or payment requests."
      ],
      adviceLead: "This URL looks low-risk based on the checks performed."
    },
    caution: {
      label: "Caution",
      className: "caution",
      description: "A few weak signals were found. Double-check before you click.",
      advice: [
        "Type the official domain manually instead of following the link.",
        "Check who sent the link and whether you expected it."
      ],
      adviceLead: "There are weak warning signs worth checking."
    },
    suspicious: {
      label: "Suspicious",
      className: "suspicious",
      description: "Several warning signs were found. Handle this link with care.",
      advice: [
        "Do not sign in until you verify the destination independently.",
        "Open the service from its official app or by typing its domain.",
        "Treat urgent account or payment requests as suspicious."
      ],
      adviceLead: "Several signals suggest this link may be unsafe."
    },
    likely_phishing: {
      label: "Likely Phishing",
      className: "likely-phishing",
      description: "This URL shows strong phishing patterns. Do not enter personal details.",
      advice: [
        "Do not enter passwords, OTPs, or payment details.",
        "If it claims to be a known service, go to the official site directly.",
        "Report the message or link to the provider."
      ],
      adviceLead: "This link shows strong phishing patterns."
    }
  };

  var ICONS = {
    safe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle><path d="m8 12.2 2.6 2.6L16.2 9"></path></svg>',
    caution: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3.5 21 20H3l9-16.5z"></path><path d="M12 9.5v4"></path><path d="M12 16.5h.01"></path></svg>',
    suspicious: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle><path d="M12 7.5v5.5"></path><path d="M12 16.5h.01"></path></svg>',
    likely_phishing: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 3h8l4 4v8l-4 4H8l-4-4V7l4-4z"></path><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"></path></svg>'
  };

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, function (character) {
      return {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
      }[character];
    });
  }

  function verdictMeta(key) {
    return VERDICTS[key] || VERDICTS.caution;
  }

  function storageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (error) {
      return null;
    }
  }

  function storageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
      return true;
    } catch (error) {
      return false;
    }
  }

  /* ---------------- Theme ---------------- */

  var root = document.documentElement;
  var themeToggle = document.getElementById("theme-toggle");

  function syncThemeToggle() {
    if (!themeToggle) return;
    var isDark = root.getAttribute("data-theme") === "dark";
    themeToggle.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
    themeToggle.setAttribute("title", isDark ? "Switch to light theme" : "Switch to dark theme");
  }

  if (themeToggle) {
    syncThemeToggle();
    themeToggle.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      storageSet(THEME_KEY, next);
      syncThemeToggle();
    });
  }

  /* ---------------- Mobile navigation ---------------- */

  var navToggle = document.getElementById("nav-toggle");
  var navMenu = document.getElementById("nav-menu");

  function closeMenu() {
    if (!navToggle || !navMenu) return;
    navMenu.classList.remove("is-open");
    navToggle.setAttribute("aria-expanded", "false");
    navToggle.setAttribute("aria-label", "Open navigation menu");
  }

  if (navToggle && navMenu) {
    navToggle.addEventListener("click", function () {
      var isOpen = navMenu.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
      navToggle.setAttribute("aria-label", isOpen ? "Close navigation menu" : "Open navigation menu");
    });

    navMenu.addEventListener("click", function (event) {
      if (event.target.closest("a")) closeMenu();
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") closeMenu();
    });

    document.addEventListener("click", function (event) {
      if (!navMenu.classList.contains("is-open")) return;
      if (navMenu.contains(event.target) || navToggle.contains(event.target)) return;
      closeMenu();
    });
  }

  /* ---------------- Scanner ---------------- */

  var form = document.getElementById("scan-form");
  var input = document.getElementById("url-input");
  var clearButton = document.getElementById("field-clear");
  var scanButton = document.getElementById("scan-btn");
  var scanLabel = document.getElementById("scan-btn-label");
  var spinner = document.getElementById("scan-spinner");
  var errorBox = document.getElementById("form-error");
  var errorText = document.getElementById("form-error-text");
  var resultMount = document.getElementById("result-mount");
  var coldStartTimer = null;
  var isLoading = false;

  function setLoading(loading) {
    isLoading = loading;
    if (!scanButton) return;
    scanButton.disabled = loading;
    scanButton.setAttribute("aria-busy", loading ? "true" : "false");
    if (spinner) spinner.hidden = !loading;
    if (scanLabel) scanLabel.textContent = loading ? "Scanning…" : "Scan URL";
  }

  function showError(message) {
    if (!errorBox) return;
    if (errorText) errorText.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    if (!errorBox) return;
    errorBox.hidden = true;
    if (errorText) errorText.textContent = "";
  }

  function syncClearButton() {
    if (!clearButton || !input) return;
    clearButton.classList.toggle("is-visible", input.value.trim().length > 0);
  }

  if (input) {
    syncClearButton();
    input.addEventListener("input", syncClearButton);
  }

  if (clearButton && input) {
    clearButton.addEventListener("click", function () {
      input.value = "";
      syncClearButton();
      clearError();
      input.focus();
    });
  }

  function renderResult(data) {
    if (!resultMount) return;
    var key = data.verdict in VERDICTS ? data.verdict : "caution";
    var meta = verdictMeta(key);
    var score = Math.max(0, Math.min(100, Number(data.score_percent) || 0));
    var flags = Array.isArray(data.flags) ? data.flags : [];

    var flagsHtml = flags.length
      ? '<ul class="flag-list">' + flags.map(function (flag) {
          return '<li class="flag-item">' +
            '<div class="flag-head">' +
            '<strong>' + escapeHtml(flag.label || flag.name || "Signal") + '</strong>' +
            '<span class="flag-points">+' + escapeHtml(flag.points || 0) + '</span>' +
            '</div>' +
            '<p>' + escapeHtml(flag.detail || "") + '</p>' +
            '</li>';
        }).join("") + '</ul>'
      : '<p class="muted">No suspicious signals were triggered.</p>';

    var adviceHtml = meta.advice.map(function (item) {
      return "<li>" + escapeHtml(item) + "</li>";
    }).join("");

    resultMount.innerHTML =
      '<section class="result" id="result" aria-live="polite">' +
        '<article class="verdict-card verdict-' + meta.className + '" tabindex="-1"' +
          ' data-url="' + escapeHtml(data.url || "") + '"' +
          ' data-verdict-label="' + escapeHtml(meta.label) + '"' +
          ' data-score="' + score + '">' +
          '<header class="verdict-head">' +
            '<div class="verdict-identity">' +
              '<span class="verdict-badge">' +
                '<span class="verdict-icon">' + ICONS[key] + '</span>' +
                '<span>' + escapeHtml(meta.label) + '</span>' +
              '</span>' +
              '<h2 class="verdict-title">' + escapeHtml(meta.description) + '</h2>' +
              '<p class="verdict-sub">Rule-based assessment &middot; ' + score + ' out of 100 risk points</p>' +
            '</div>' +
            '<div class="score-wrap" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + score + '" aria-label="Risk score ' + score + ' out of 100">' +
              '<div class="score-number">' + score + '<span>%</span></div>' +
              '<div class="meter"><span class="meter-fill" style="width: ' + score + '%"></span></div>' +
              '<div class="meter-legend"><span>Low risk</span><span>High risk</span></div>' +
            '</div>' +
          '</header>' +
          '<div class="scanned-url">' +
            '<span class="scanned-url-label">Scanned URL</span>' +
            '<code>' + escapeHtml(data.url || "") + '</code>' +
          '</div>' +
          '<div class="verdict-grid">' +
            '<section class="panel">' +
              '<h3>Signals detected</h3>' + flagsHtml +
            '</section>' +
            '<section class="panel">' +
              '<h3>What to do next</h3>' +
              '<p class="advice-lead">' + escapeHtml(meta.adviceLead) + '</p>' +
              '<ul class="advice-list">' + adviceHtml + '</ul>' +
            '</section>' +
          '</div>' +
          '<footer class="verdict-actions">' +
            '<button type="button" class="btn btn-ghost js-copy-result">Copy summary</button>' +
            '<button type="button" class="btn btn-ghost js-share-result">Share result</button>' +
            '<a class="btn btn-ghost" href="/?url=' + encodeURIComponent(data.url || "") + '">Scan again</a>' +
          '</footer>' +
        '</article>' +
      '</section>';

    var card = resultMount.querySelector(".verdict-card");
    if (card) {
      try {
        card.focus({ preventScroll: true });
      } catch (error) {
        card.focus();
      }
      card.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  async function scan(rawValue) {
    if (isLoading) return;
    var value = (rawValue || "").trim();

    clearError();

    if (!value) {
      showError("Please enter a URL to scan.");
      if (input) input.focus();
      return;
    }

    if (value.length > MAX_URL) {
      showError("That URL is too long. The limit is 2,048 characters.");
      if (input) input.focus();
      return;
    }

    setLoading(true);
    coldStartTimer = window.setTimeout(function () {
      if (isLoading && scanLabel) {
        scanLabel.textContent = "Waking up the server…";
      }
    }, 2500);

    try {
      var response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ url: value })
      });

      var data = null;
      try {
        data = await response.json();
      } catch (parseError) {
        data = null;
      }

      if (!response.ok || !data || data.ok === false) {
        var message = (data && data.error) || "We could not scan that URL. Check it and try again.";
        showError(message);
        return;
      }

      renderResult(data);
      saveHistory(data);
    } catch (networkError) {
      showError("Network error — check your connection and try again.");
    } finally {
      window.clearTimeout(coldStartTimer);
      coldStartTimer = null;
      setLoading(false);
    }
  }

  if (form && input) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      scan(input.value);
    });
  }

  document.querySelectorAll(".example-chip[data-url]").forEach(function (chip) {
    chip.addEventListener("click", function () {
      if (!input) return;
      input.value = chip.getAttribute("data-url") || "";
      syncClearButton();
      scan(input.value);
    });
  });

  /* ---------------- History ---------------- */

  function loadHistory() {
    var raw = storageGet(HISTORY_KEY);
    if (!raw) return [];
    try {
      var parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (error) {
      return [];
    }
  }

  function persistHistory(list) {
    storageSet(HISTORY_KEY, JSON.stringify(list.slice(0, MAX_HISTORY)));
  }

  function saveHistory(data) {
    var list = loadHistory();
    var url = data.url || "";
    list = list.filter(function (entry) { return entry.url !== url; });
    list.unshift({
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
      url: url,
      verdict: data.verdict,
      label: data.verdict_label || verdictMeta(data.verdict).label,
      score: Math.max(0, Math.min(100, Number(data.score_percent) || 0)),
      at: new Date().toISOString()
    });
    persistHistory(list);
    renderStats();
    renderHistory();
  }

  function formatDate(iso) {
    var date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "";
    var day = date.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    var time = date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    return day + ", " + time;
  }

  function renderHistory() {
    var listElement = document.getElementById("history-list");
    if (!listElement) return;

    var list = loadHistory();
    var empty = document.getElementById("history-empty");
    var clearButton = document.getElementById("clear-history");

    listElement.innerHTML = list.map(function (entry) {
      var meta = verdictMeta(entry.verdict);
      var href = "/?url=" + encodeURIComponent(entry.url) + "&autorun=1";
      return '<article class="history-item">' +
        '<div class="history-main">' +
          '<span class="mini-badge mini-' + meta.className + '">' + escapeHtml(entry.label) + '</span>' +
          '<code class="history-url" title="' + escapeHtml(entry.url) + '">' + escapeHtml(entry.url) + '</code>' +
          '<span class="history-meta">' + escapeHtml(entry.score) + '% &middot; ' + escapeHtml(formatDate(entry.at)) + '</span>' +
        '</div>' +
        '<div class="history-actions">' +
          '<a class="btn btn-small btn-ghost" href="' + href + '">Re-run</a>' +
          '<button type="button" class="btn btn-small btn-danger-ghost js-history-delete" data-id="' + escapeHtml(entry.id) + '">Delete</button>' +
        '</div>' +
      '</article>';
    }).join("");

    if (empty) empty.hidden = list.length > 0;
    if (clearButton) clearButton.disabled = list.length === 0;
  }

  function renderStats() {
    var container = document.getElementById("history-stats");
    if (!container) return;

    var counts = { safe: 0, caution: 0, suspicious: 0, likely_phishing: 0 };
    loadHistory().forEach(function (entry) {
      if (Object.prototype.hasOwnProperty.call(counts, entry.verdict)) {
        counts[entry.verdict] += 1;
      }
    });

    var html = "";
    ["safe", "caution", "suspicious", "likely_phishing"].forEach(function (key) {
      var meta = verdictMeta(key);
      html += '<article class="stat-card stat-' + meta.className + '">' +
        '<span class="stat-count">' + counts[key] + '</span>' +
        '<span class="stat-label">' + escapeHtml(meta.label) + '</span>' +
      '</article>';
    });
    container.innerHTML = html;
  }

  document.addEventListener("click", function (event) {
    var deleteButton = event.target.closest(".js-history-delete");
    if (!deleteButton) return;
    var id = deleteButton.getAttribute("data-id");
    persistHistory(loadHistory().filter(function (entry) { return entry.id !== id; }));
    renderHistory();
    renderStats();
  });

  var clearHistoryButton = document.getElementById("clear-history");
  if (clearHistoryButton) {
    clearHistoryButton.addEventListener("click", function () {
      if (!loadHistory().length) return;
      if (!window.confirm("Delete all scan history from this browser?")) return;
      persistHistory([]);
      renderHistory();
      renderStats();
    });
  }

  /* ---------------- Copy / share ---------------- */

  function buildSummary(card) {
    if (!card) return "";
    var url = card.getAttribute("data-url") || "";
    var label = card.getAttribute("data-verdict-label") || "";
    var score = card.getAttribute("data-score") || "0";
    var signals = Array.prototype.map.call(
      card.querySelectorAll(".flag-head strong"),
      function (element) { return element.textContent.trim(); }
    );

    var text = "Phishing Light: " + label + " (" + score + "/100)\n" + url;
    if (signals.length) text += "\nSignals: " + signals.join(", ");
    text += "\nChecked locally — the link was not opened.";
    return text;
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (error) { /* fall through */ }
    }
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    var copied = false;
    try {
      copied = document.execCommand("copy");
    } catch (error) {
      copied = false;
    }
    document.body.removeChild(area);
    return copied;
  }

  function flashButton(button, message) {
    if (!button) return;
    var original = button.getAttribute("data-original-label") || button.textContent;
    button.setAttribute("data-original-label", original);
    button.textContent = message;
    window.setTimeout(function () {
      button.textContent = original;
      button.removeAttribute("data-original-label");
    }, 1700);
  }

  document.addEventListener("click", async function (event) {
    var copyButton = event.target.closest(".js-copy-result");
    if (copyButton) {
      var copyCard = copyButton.closest(".verdict-card");
      var copied = await copyText(buildSummary(copyCard));
      flashButton(copyButton, copied ? "Copied!" : "Copy failed");
      return;
    }

    var shareButton = event.target.closest(".js-share-result");
    if (!shareButton) return;

    var shareCard = shareButton.closest(".verdict-card");
    var summary = buildSummary(shareCard);

    if (navigator.share) {
      try {
        await navigator.share({ title: "Phishing Light result", text: summary });
        return;
      } catch (error) {
        if (error && error.name === "AbortError") return;
      }
    }

    var shared = await copyText(summary);
    flashButton(shareButton, shared ? "Copied!" : "Copy failed");
  });

  /* ---------------- Bulk CSV ---------------- */

  var bulkSection = document.getElementById("bulk");
  var bulkForm = document.getElementById("bulk-form");
  var bulkInput = document.getElementById("bulk-file");
  var bulkSubmit = document.getElementById("bulk-submit");
  var bulkSubmitLabel = document.getElementById("bulk-submit-label");
  var bulkSpinner = document.getElementById("bulk-spinner");
  var bulkFileInfo = document.getElementById("bulk-file-info");
  var bulkProgress = document.getElementById("bulk-progress");
  var bulkProgressBar = document.getElementById("bulk-progressbar");
  var bulkProgressFill = document.getElementById("bulk-progress-fill");
  var bulkStatus = document.getElementById("bulk-status");
  var bulkError = document.getElementById("bulk-error");
  var bulkErrorText = document.getElementById("bulk-error-text");
  var bulkServerError = document.getElementById("bulk-server-error");
  var bulkSummary = document.getElementById("bulk-summary");
  var bulkSummaryTotal = document.getElementById("bulk-summary-total");
  var bulkSummaryGrid = document.getElementById("bulk-summary-grid");
  var bulkDownload = document.getElementById("bulk-download");

  function readBulkLimit(attribute, fallback) {
    var value = Number(bulkSection && bulkSection.getAttribute(attribute));
    return Number.isFinite(value) && value > 0 ? value : fallback;
  }

  var bulkMaxBytes = readBulkLimit("data-max-upload-bytes", 10 * 1024 * 1024);
  var bulkMaxMb = readBulkLimit("data-max-upload-mb", 10);
  var bulkMaxRows = readBulkLimit("data-max-rows", 20000);
  var bulkIsUploading = false;
  var bulkDownloadUrl = null;

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
    if (bytes < 1024) return bytes + " B";
    var kilobytes = bytes / 1024;
    if (kilobytes < 1024) return kilobytes.toFixed(1) + " KB";
    return (kilobytes / 1024).toFixed(1) + " MB";
  }

  function setBulkStatus(message) {
    if (bulkStatus) bulkStatus.textContent = message;
  }

  function setBulkProgress(percent) {
    var value = Math.max(0, Math.min(100, Math.round(percent)));
    if (bulkProgressBar) bulkProgressBar.setAttribute("aria-valuenow", String(value));
    if (bulkProgressFill) bulkProgressFill.style.width = value + "%";
  }

  function showBulkError(message) {
    if (bulkErrorText) bulkErrorText.textContent = message;
    if (bulkError) bulkError.hidden = false;
    if (bulkProgress) bulkProgress.hidden = true;
    setBulkStatus("");
  }

  function clearBulkError() {
    if (bulkError) bulkError.hidden = true;
    if (bulkErrorText) bulkErrorText.textContent = "";
    if (bulkServerError) bulkServerError.hidden = true;
  }

  function resetBulkOutput() {
    clearBulkError();
    if (bulkSummary) bulkSummary.hidden = true;
    if (bulkProgress) {
      bulkProgress.hidden = true;
      bulkProgress.classList.remove("is-processing");
    }
    setBulkProgress(0);
    if (bulkDownloadUrl) {
      URL.revokeObjectURL(bulkDownloadUrl);
      bulkDownloadUrl = null;
    }
  }

  function setBulkLoading(loading) {
    bulkIsUploading = loading;
    if (bulkSubmit) {
      bulkSubmit.disabled = loading;
      bulkSubmit.setAttribute("aria-busy", loading ? "true" : "false");
    }
    if (bulkInput) bulkInput.disabled = loading;
    if (bulkSpinner) bulkSpinner.hidden = !loading;
    if (bulkSubmitLabel) {
      bulkSubmitLabel.textContent = loading
        ? "Processing…"
        : "Upload & download results";
    }
  }

  function estimateCsvRows(text) {
    var lines = text.split(/\r\n|\n|\r/);
    var rows = 0;
    for (var index = 0; index < lines.length; index += 1) {
      if (lines[index].trim() !== "") rows += 1;
    }
    return Math.max(0, rows - 1); // header row
  }

  async function inspectBulkFile() {
    if (!bulkInput) return;
    resetBulkOutput();
    if (bulkFileInfo) bulkFileInfo.hidden = true;

    var file = bulkInput.files && bulkInput.files[0];
    if (!file) return;

    if (!/\.csv$/i.test(file.name)) {
      showBulkError("Upload a CSV file (.csv) with a 'url' column.");
      return;
    }

    if (file.size > bulkMaxBytes) {
      showBulkError(
        "File is larger than " +
          bulkMaxMb +
          " MB (" +
          formatBytes(file.size) +
          "). Split it into smaller batches."
      );
      return;
    }

    var detail = file.name + " · " + formatBytes(file.size);
    var estimate = null;
    try {
      var text = await file.text();
      estimate = estimateCsvRows(text);
    } catch (error) {
      estimate = null;
    }

    if (estimate !== null) {
      detail += " · ~" + estimate.toLocaleString() + " rows";
    }

    if (bulkFileInfo) {
      bulkFileInfo.textContent = detail;
      bulkFileInfo.hidden = false;
    }

    if (estimate !== null && estimate > bulkMaxRows) {
      showBulkError(
        "This file has about " +
          estimate.toLocaleString() +
          " rows, over the " +
          bulkMaxRows.toLocaleString() +
          "-row limit. Split it into smaller batches."
      );
    }
  }

  function splitCsvLine(line) {
    var fields = [];
    var current = "";
    var quoted = false;

    for (var index = 0; index < line.length; index += 1) {
      var character = line[index];
      if (quoted) {
        if (character === '"') {
          if (line[index + 1] === '"') {
            current += '"';
            index += 1;
          } else {
            quoted = false;
          }
        } else {
          current += character;
        }
      } else if (character === '"') {
        quoted = true;
      } else if (character === ",") {
        fields.push(current);
        current = "";
      } else {
        current += character;
      }
    }

    fields.push(current);
    return fields;
  }

  function summarizeBulkCsv(text) {
    var lines = text
      .replace(/^\uFEFF/, "")
      .split(/\r\n|\n|\r/)
      .filter(function (line) {
        return line.trim() !== "";
      });

    var counts = {
      Safe: 0,
      Caution: 0,
      Suspicious: 0,
      "Likely Phishing": 0,
      Error: 0
    };
    var total = 0;

    for (var index = 1; index < lines.length; index += 1) {
      var fields = splitCsvLine(lines[index]);
      var label = (fields[1] || "").trim();
      total += 1;
      counts[label] = (counts[label] || 0) + 1;
    }

    return { total: total, counts: counts };
  }

  function renderBulkSummary(stats) {
    if (!bulkSummaryGrid) return;

    var order = [
      ["Safe", "safe"],
      ["Caution", "caution"],
      ["Suspicious", "suspicious"],
      ["Likely Phishing", "likely-phishing"],
      ["Error", "error"]
    ];

    bulkSummaryGrid.innerHTML = order
      .filter(function (entry) {
        return entry[0] !== "Error" || stats.counts.Error > 0;
      })
      .map(function (entry) {
        return (
          '<span class="summary-chip summary-' + entry[1] + '">' +
          '<span class="dot" aria-hidden="true"></span>' +
          "<span>" + escapeHtml(entry[0]) + "</span>" +
          "<strong>" + stats.counts[entry[0]].toLocaleString() + "</strong>" +
          "</span>"
        );
      })
      .join("");

    if (bulkSummaryTotal) {
      bulkSummaryTotal.textContent =
        stats.total.toLocaleString() + " rows processed";
    }
  }

  function handleBulkSuccess(text, xhr) {
    var stats = summarizeBulkCsv(text);
    renderBulkSummary(stats);

    var blob = new Blob([text], { type: "text/csv;charset=utf-8" });
    if (bulkDownloadUrl) URL.revokeObjectURL(bulkDownloadUrl);
    bulkDownloadUrl = URL.createObjectURL(blob);

    if (bulkDownload) {
      var filename = "phish-lite-results.csv";
      var disposition = xhr.getResponseHeader("Content-Disposition") || "";
      var match = /filename="?([^";]+)"?/i.exec(disposition);
      if (match) filename = match[1];

      bulkDownload.href = bulkDownloadUrl;
      bulkDownload.setAttribute("download", filename);
      bulkDownload.textContent =
        "Download results (" + formatBytes(blob.size) + ")";
    }

    if (bulkSummary) bulkSummary.hidden = false;
    if (bulkProgress) bulkProgress.hidden = true;
    bulkIsUploading = false;
    setBulkLoading(false);
    clearBulkError();
    setBulkStatus("");
  }

  function uploadBulkFile(file) {
    var payload = new FormData(bulkForm);
    setBulkLoading(true);
    setBulkProgress(0);
    if (bulkProgress) {
      bulkProgress.hidden = false;
      bulkProgress.classList.add("is-processing");
    }
    setBulkStatus(
      "Uploading " + file.name + " (" + formatBytes(file.size) + ")…"
    );

    var xhr = new XMLHttpRequest();
    xhr.open("POST", bulkForm.action, true);
    xhr.setRequestHeader("X-Requested-With", "fetch");
    xhr.setRequestHeader("Accept", "application/json, text/csv");
    xhr.timeout = 150000;

    xhr.upload.addEventListener("progress", function (event) {
      if (!event.lengthComputable) return;
      var percent = (event.loaded / event.total) * 100;
      setBulkProgress(percent);
      setBulkStatus("Uploading… " + Math.round(percent) + "%");
    });

    xhr.upload.addEventListener("load", function () {
      setBulkProgress(100);
      setBulkStatus("Processing rows — large files can take a few seconds…");
    });

    xhr.addEventListener("load", function () {
      if (bulkProgress) bulkProgress.classList.remove("is-processing");

      var contentType = (
        xhr.getResponseHeader("Content-Type") || ""
      ).toLowerCase();

      if (xhr.status === 200 && contentType.indexOf("text/csv") === 0) {
        handleBulkSuccess(xhr.responseText, xhr);
        return;
      }

      var message = "We could not process that file. Check it and try again.";
      try {
        var data = JSON.parse(xhr.responseText);
        if (data && data.error) message = data.error;
      } catch (error) {
        if (xhr.status === 413) {
          message =
            "File is larger than " +
            bulkMaxMb +
            " MB. Split it into smaller batches.";
        }
      }

      setBulkLoading(false);
      showBulkError(message);
    });

    xhr.addEventListener("error", function () {
      setBulkLoading(false);
      showBulkError("Network error — check your connection and try again.");
    });

    xhr.addEventListener("timeout", function () {
      setBulkLoading(false);
      showBulkError(
        "That upload took too long. Try a smaller file or fewer rows."
      );
    });

    xhr.send(payload);
  }

  if (bulkForm && bulkInput) {
    bulkInput.addEventListener("change", inspectBulkFile);

    bulkForm.addEventListener("submit", function (event) {
      event.preventDefault();
      if (bulkIsUploading) return;

      var file = bulkInput.files && bulkInput.files[0];
      if (!file) {
        showBulkError("Choose a CSV file to upload.");
        return;
      }
      if (!/\.csv$/i.test(file.name)) {
        showBulkError("Upload a CSV file (.csv) with a 'url' column.");
        return;
      }
      if (file.size > bulkMaxBytes) {
        showBulkError(
          "File is larger than " +
            bulkMaxMb +
            " MB (" +
            formatBytes(file.size) +
            "). Split it into smaller batches."
        );
        return;
      }

      clearBulkError();
      if (bulkSummary) bulkSummary.hidden = true;
      uploadBulkFile(file);
    });
  }

  /* ---------------- Boot ---------------- */

  var initialResult = document.getElementById("initial-result");
  if (initialResult) {
    try {
      saveHistory(JSON.parse(initialResult.textContent));
    } catch (error) { /* ignore malformed bootstrap data */ }
  }

  renderStats();
  renderHistory();

  var params = new URLSearchParams(window.location.search);
  var queryUrl = params.get("url");
  if (queryUrl && input && !input.value) {
    input.value = queryUrl;
    syncClearButton();
  }
  if (queryUrl && params.get("autorun") === "1") {
    scan(queryUrl);
  }
})();
