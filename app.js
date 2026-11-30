/**
 * Frontend Controller for Phishing URL Detection & Classification
 * Project: Detection and Classification of Phishing URLs Using Machine Learning Techniques
 * Standalone System Implementation
 */

(function () {
  'use strict';

  // State Management
  const STORAGE_KEY_HISTORY = 'phishguard_detection_history_v1';
  const STORAGE_KEY_THEME = 'phishguard_theme_v1';

  let currentFilter = 'all';
  let backendMode = 'offline'; // 'flask' | 'offline'
  const BACKEND_OFFLINE_MSG = 'The Flask backend is not running. Start it with "python app.py" and open http://127.0.0.1:5000.';
  let detectionHistory = [];

  // DOM Elements
  const urlInputField = document.getElementById('urlInputField');
  const btnDetectUrl = document.getElementById('btnDetectUrl');
  const btnClearUrl = document.getElementById('btnClearUrl');
  const btnPasteUrl = document.getElementById('btnPasteUrl');
  const sampleChipsWrap = document.getElementById('sampleChipsWrap');

  // Result Elements
  const detectionResultSection = document.getElementById('detectionResultSection');
  const resultCard = document.getElementById('resultCard');
  const verdictEmoji = document.getElementById('verdictEmoji');
  const verdictTitle = document.getElementById('verdictTitle');
  const riskLevelBadge = document.getElementById('riskLevelBadge');
  const modelTypeBadge = document.getElementById('modelTypeBadge');
  const gaugeProgressBar = document.getElementById('gaugeProgressBar');
  const gaugePctText = document.getElementById('gaugePctText');
  const confidenceSubText = document.getElementById('confidenceSubText');
  const displaySubmittedUrl = document.getElementById('displaySubmittedUrl');
  const urlProtocolTag = document.getElementById('urlProtocolTag');
  const guidanceMessage = document.getElementById('guidanceMessage');

  const riskCountSpan = document.getElementById('riskCountSpan');
  const riskFactorsList = document.getElementById('riskFactorsList');
  const safeCountSpan = document.getElementById('safeCountSpan');
  const safeFactorsList = document.getElementById('safeFactorsList');

  // Metrics
  const metricLength = document.getElementById('metricLength');
  const metricDots = document.getElementById('metricDots');
  const metricSubdomains = document.getElementById('metricSubdomains');
  const metricSpecial = document.getElementById('metricSpecial');
  const metricDigitRatio = document.getElementById('metricDigitRatio');
  const metricEntropy = document.getElementById('metricEntropy');

  // UCI Accordion
  const btnToggleUciInspector = document.getElementById('btnToggleUciInspector');
  const uciTableContainer = document.getElementById('uciTableContainer');
  const uciTableBody = document.getElementById('uciTableBody');
  const uciToggleIcon = document.getElementById('uciToggleIcon');

  // Dashboard Elements
  const dashTotalAnalyzed = document.getElementById('dashTotalAnalyzed');
  const dashLegitCount = document.getElementById('dashLegitCount');
  const dashPhishCount = document.getElementById('dashPhishCount');
  const dashDetectionRate = document.getElementById('dashDetectionRate');
  const rateLabelSpan = document.getElementById('rateLabelSpan');
  const rateBarLegit = document.getElementById('rateBarLegit');
  const rateBarPhish = document.getElementById('rateBarPhish');

  // History Elements
  const historyCardsMobile = document.getElementById('historyCardsMobile');
  const historyTableBody = document.getElementById('historyTableBody');
  const emptyHistoryState = document.getElementById('emptyHistoryState');
  const historyFilterGroup = document.getElementById('historyFilterGroup');
  const btnExportCsv = document.getElementById('btnExportCsv');
  const btnClearHistory = document.getElementById('btnClearHistory');

  // Batch Modal Elements
  const btnBatchModal = document.getElementById('btnBatchModal');
  const batchModal = document.getElementById('batchModal');
  const btnCloseBatchModal = document.getElementById('btnCloseBatchModal');
  const btnCancelBatch = document.getElementById('btnCancelBatch');
  const btnRunBatchScan = document.getElementById('btnRunBatchScan');
  const batchInputText = document.getElementById('batchInputText');
  const batchResultsContainer = document.getElementById('batchResultsContainer');
  const batchResultsList = document.getElementById('batchResultsList');

  // Quality Report Modal Elements
  const btnViewQualityReportModal = document.getElementById('btnViewQualityReportModal');
  const qualityModal = document.getElementById('qualityModal');
  const btnCloseQualityModal = document.getElementById('btnCloseQualityModal');
  const btnCloseQualityModalBtn = document.getElementById('btnCloseQualityModalBtn');

  // Theme & Status
  const btnThemeToggle = document.getElementById('btnThemeToggle');
  const themeIcon = document.getElementById('themeIcon');
  const engineStatusText = document.getElementById('engineStatusText');

  // UCI Feature Explanations dictionary
  const UCI_FEATURE_DESCRIPTIONS = {
    URLLength: 'Number of characters in the scored text (domain part only)',
    DomainLength: 'Number of characters in the domain name',
    IsDomainIP: 'Whether the host is a raw IP address (1 = yes, 0 = no)',
    TLDLength: 'Length of the top-level domain, such as com or org',
    NoOfSubDomain: 'Number of subdomain levels',
    HasObfuscation: 'Whether the URL has obfuscated characters such as %20 (1 = yes)',
    NoOfObfuscatedChar: 'Count of obfuscated (percent-encoded) characters',
    ObfuscationRatio: 'Share of characters that are obfuscated',
    NoOfLettersInURL: 'Count of letters',
    LetterRatioInURL: 'Share of characters that are letters',
    NoOfDegitsInURL: 'Count of digits',
    DegitRatioInURL: 'Share of characters that are digits',
    NoOfEqualsInURL: 'Count of "=" characters',
    NoOfQMarkInURL: 'Count of "?" characters',
    NoOfAmpersandInURL: 'Count of "&" characters',
    NoOfOtherSpecialCharsInURL: 'Count of other special characters (dots, hyphens, slashes, and so on)',
    SpacialCharRatioInURL: 'Share of characters that are special characters',
    having_IP_Address: 'Checks if domain uses a raw IP address instead of domain name',
    URL_Length: 'Character count category (<54: safe, 54-75: warning, >75: phishing)',
    Shortining_Service: 'Detects redirection via URL shorteners (bit.ly, tinyurl, etc.)',
    having_At_Symbol: 'Detects presence of @ symbol often used to obscure true hostname',
    double_slash_redirecting: 'Detects double slash // in path used for stealth forwarding',
    Prefix_Suffix: 'Detects hyphen (-) in domain used for brand spoofing',
    having_Sub_Domain: 'Counts nested subdomain levels (>2 dots indicate phishing)',
    SSLfinal_State: 'Validates HTTPS encryption protocol usage',
    Domain_registeration_length: 'Domain registration duration heuristic',
    Favicon: 'Favicon external domain loading check',
    port: 'Detects non-standard open web ports (e.g. :8080, :8888)',
    HTTPS_token: 'Detects "https" token placed deceptively inside domain string',
    Request_URL: 'External resources request ratio check',
    URL_of_Anchor: 'Anchor link destination consistency check',
    Links_in_tags: 'Ratio of external links in HTML meta/script tags',
    SFH: 'Server Form Handler legitimacy check',
    Submitting_to_email: 'Detects mailto: action in form submission',
    Abnormal_URL: 'Checks whether host matches standard URL structure',
    Redirect: 'Evaluates URL redirection count',
    on_mouseover: 'Checks for status bar spoofing via mouseover scripts',
    RightClick: 'Checks for disabled right-click context menu',
    popUpWidnow: 'Presence of popup input dialogs',
    Iframe: 'Presence of hidden or invisible IFrames',
    age_of_domain: 'Domain age heuristic evaluation',
    DNSRecord: 'DNS record availability heuristic',
    web_traffic: 'Domain popularity & Alexa traffic heuristic',
    Page_Rank: 'Google PageRank authority score',
    Google_Index: 'Search engine indexing verification',
    Links_pointing_to_page: 'Inbound link authority heuristic',
    Statistical_report: 'Cross-reference against known threat intelligence & abuse lists'
  };

  /**
   * Initialize System
   */
  async function init() {
    loadTheme();
    loadHistory();
    setupEventListeners();
    await detectBackend();
    updateDashboard();
    renderHistory();
  }

  /**
   * Theme Management
   */
  function loadTheme() {
    const saved = localStorage.getItem(STORAGE_KEY_THEME) || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
    themeIcon.textContent = saved === 'dark' ? '☀️' : '🌙';
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem(STORAGE_KEY_THEME, next);
    themeIcon.textContent = next === 'dark' ? '☀️' : '🌙';
  }

  /**
   * Backend Discovery (Flask -> PHP -> Client Engine)
   */
  async function detectBackend() {
    // The page is served by Flask, so the API lives on the same origin (relative URLs).
    try {
      const flaskRes = await fetch('/api/metrics', { method: 'GET', signal: AbortSignal.timeout(3000) });
      if (flaskRes.ok) {
        backendMode = 'flask';
        engineStatusText.textContent = 'Backend: Python Scikit-Learn API';
        return;
      }
    } catch (e) {
      // Flask not responding
    }
    backendMode = 'offline';
    engineStatusText.textContent = 'Backend offline: run python app.py';
  }

  async function postJson(path, payload) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON reply */ }
    if (!res.ok) {
      throw new Error((data && data.error) || `Server error (${res.status}).`);
    }
    return data;
  }

  /**
   * Event Listeners
   */
  function setupEventListeners() {
    // Tab View Switching
    const tabBtns = document.querySelectorAll('.view-tab-btn');
    const tabPanels = document.querySelectorAll('.tab-view-panel');
    tabBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.dataset.tab;
        tabBtns.forEach(b => b.classList.remove('active'));
        tabPanels.forEach(p => p.classList.remove('active'));

        btn.classList.add('active');
        const targetPanel = document.getElementById(targetId);
        if (targetPanel) {
          targetPanel.classList.add('active');
        }
      });
    });

    // Theme toggle
    btnThemeToggle.addEventListener('click', toggleTheme);

    // Form submission
    document.getElementById('urlDetectionForm').addEventListener('submit', (e) => {
      e.preventDefault();
      handleDetection();
    });
    btnDetectUrl.addEventListener('click', handleDetection);

    // Clear input
    btnClearUrl.addEventListener('click', () => {
      urlInputField.value = '';
      urlInputField.focus();
    });

    // Paste button
    btnPasteUrl.addEventListener('click', async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.readText) {
          const text = await navigator.clipboard.readText();
          if (text) {
            urlInputField.value = text.trim();
            handleDetection();
          }
        } else {
          urlInputField.focus();
        }
      } catch (err) {
        urlInputField.focus();
      }
    });

    // Sample chips
    sampleChipsWrap.addEventListener('click', (e) => {
      const chip = e.target.closest('.chip-btn');
      if (chip && chip.dataset.url) {
        urlInputField.value = chip.dataset.url;
        handleDetection();
      }
    });

    // UCI Inspector Accordion toggle
    btnToggleUciInspector.addEventListener('click', () => {
      const isExpanded = btnToggleUciInspector.getAttribute('aria-expanded') === 'true';
      btnToggleUciInspector.setAttribute('aria-expanded', !isExpanded);
      uciTableContainer.style.display = isExpanded ? 'none' : 'block';
      uciToggleIcon.textContent = isExpanded ? '▼' : '▲';
    });

    // History filter buttons
    historyFilterGroup.addEventListener('click', (e) => {
      const btn = e.target.closest('.filter-btn');
      if (btn && btn.dataset.filter) {
        historyFilterGroup.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        currentFilter = btn.dataset.filter;
        renderHistory();
      }
    });

    // Export CSV
    btnExportCsv.addEventListener('click', exportHistoryCsv);

    // Clear history
    btnClearHistory.addEventListener('click', () => {
      if (confirm('Are you sure you want to clear all detection history?')) {
        detectionHistory = [];
        saveHistory();
        updateDashboard();
        renderHistory();
      }
    });

    // Batch Modal triggers
    btnBatchModal.addEventListener('click', () => {
      batchModal.classList.add('open');
      batchInputText.focus();
    });
    btnCloseBatchModal.addEventListener('click', () => batchModal.classList.remove('open'));
    btnCancelBatch.addEventListener('click', () => batchModal.classList.remove('open'));
    btnRunBatchScan.addEventListener('click', handleBatchScan);

    // Quality Audit Modal triggers
    if (btnViewQualityReportModal && qualityModal) {
      btnViewQualityReportModal.addEventListener('click', () => qualityModal.classList.add('open'));
    }
    if (btnCloseQualityModal && qualityModal) {
      btnCloseQualityModal.addEventListener('click', () => qualityModal.classList.remove('open'));
    }
    if (btnCloseQualityModalBtn && qualityModal) {
      btnCloseQualityModalBtn.addEventListener('click', () => qualityModal.classList.remove('open'));
    }

    // Enter key inside input
    urlInputField.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        handleDetection();
      }
    });
  }

  /**
   * URL Detection Handler
   */
  async function handleDetection() {
    const rawUrl = urlInputField.value.trim();
    if (!rawUrl) {
      urlInputField.focus();
      return;
    }

    // Button loading state
    const originalText = btnDetectUrl.innerHTML;
    btnDetectUrl.disabled = true;
    btnDetectUrl.innerHTML = `
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="spin-icon">
        <line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/>
        <line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/>
        <line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/>
        <line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/>
      </svg>
      Analyzing...
    `;

    try {
      if (backendMode !== 'flask') {
        await detectBackend();   // Flask may have been started after the page loaded
      }
      if (backendMode !== 'flask') {
        alert(BACKEND_OFFLINE_MSG);
        return;
      }

      let result;
      try {
        result = await postJson('/api/predict', { url: rawUrl });
      } catch (err) {
        if (err instanceof TypeError) {   // network failure: Flask stopped
          backendMode = 'offline';
          engineStatusText.textContent = 'Backend offline: run python app.py';
          alert(BACKEND_OFFLINE_MSG);
        } else {
          alert(err.message);             // e.g. invalid URL reported by the server
        }
        return;
      }

      // Display Result
      renderResult(result);

      // Save to detection history
      addToHistory(result);

    } catch (err) {
      console.error('Detection error:', err);
      alert('An error occurred while analyzing the URL. Please check the format.');
    } finally {
      btnDetectUrl.disabled = false;
      btnDetectUrl.innerHTML = originalText;
    }
  }

  /**
   * Render Detection Result to DOM
   */
  function renderResult(data) {
    const isPhishing = data.is_phishing;
    const isLegit = !isPhishing;

    // Show result section
    detectionResultSection.style.display = 'block';

    // Update Result Card Theme State
    resultCard.classList.remove('state-legitimate', 'state-phishing');
    resultCard.classList.add(isPhishing ? 'state-phishing' : 'state-legitimate');

    // Emoji & Titles
    verdictEmoji.textContent = isPhishing ? '🔴' : '🟢';
    verdictTitle.textContent = isPhishing ? 'Phishing URL Detected' : 'Legitimate URL';

    // Risk level badge
    riskLevelBadge.textContent = data.risk_level;
    riskLevelBadge.className = 'badge-pill ' + (
      data.severity === 'critical' ? 'badge-risk-critical' :
        data.severity === 'high' ? 'badge-risk-high' :
          data.severity === 'medium' ? 'badge-risk-medium' : 'badge-risk-low'
    );

    modelTypeBadge.textContent = data.model_used ? `${data.model_used} (84.6% Accuracy)` : 'Decision Tree (84.6% Accuracy)';

    // Animate Circular Gauge
    const confidence = data.confidence_percentage || 95;
    gaugePctText.textContent = `${confidence}%`;
    confidenceSubText.textContent = confidence >= 90 ? 'High Certainty' : (confidence >= 75 ? 'Moderate Certainty' : 'Low Certainty');

    // Circle radius is 25, circumference is 2 * PI * 25 ≈ 157
    const circumference = 157;
    const offset = circumference - (confidence / 100) * circumference;
    gaugeProgressBar.style.strokeDashoffset = offset;

    // Display URL
    displaySubmittedUrl.textContent = data.url;
    const scheme = (data.url.match(/^([a-z]+):/i) || [])[1] || 'HTTP';
    urlProtocolTag.textContent = scheme.toUpperCase();

    // Guidance Message
    guidanceMessage.textContent = data.recommended_action;

    // Risk Factors List
    riskFactorsList.innerHTML = '';
    riskCountSpan.textContent = data.risk_factors.length;
    if (data.risk_factors.length === 0) {
      riskFactorsList.innerHTML = `
        <li class="factor-item">
          <span class="factor-icon" style="color:var(--legit-green);">✔</span>
          <div><strong>No Major Risk Indicators Detected</strong>URL characteristics appear safe.</div>
        </li>
      `;
    } else {
      data.risk_factors.forEach(rf => {
        const li = document.createElement('li');
        li.className = 'factor-item';
        li.innerHTML = `
          <span class="factor-icon" style="color:${rf.type === 'danger' ? 'var(--phish-red)' : 'var(--warn-amber)'};">
            ${rf.type === 'danger' ? '✖' : '⚠'}
          </span>
          <div>
            <strong>${escapeHtml(rf.feature)}</strong>
            ${escapeHtml(rf.desc)}
          </div>
        `;
        riskFactorsList.appendChild(li);
      });
    }

    // Safe Factors List
    safeFactorsList.innerHTML = '';
    safeCountSpan.textContent = data.safe_factors.length;
    if (data.safe_factors.length === 0) {
      safeFactorsList.innerHTML = `
        <li class="factor-item">
          <span class="factor-icon" style="color:var(--text-muted);">-</span>
          <div><strong>No Standard Safe Markers Identified</strong></div>
        </li>
      `;
    } else {
      data.safe_factors.forEach(sf => {
        const li = document.createElement('li');
        li.className = 'factor-item';
        li.innerHTML = `
          <span class="factor-icon" style="color:var(--legit-green);">✔</span>
          <div>
            <strong>${escapeHtml(sf.feature)}</strong>
            ${escapeHtml(sf.desc)}
          </div>
        `;
        safeFactorsList.appendChild(li);
      });
    }

    // Lexical Metrics
    const metrics = data.lexical_metrics || {};
    metricLength.textContent = metrics.url_length || metrics.urlLength || data.url.length;
    metricDots.textContent = metrics.dots_count !== undefined ? metrics.dots_count : (metrics.dotsCount || 0);
    metricSubdomains.textContent = metrics.subdomains_count !== undefined ? metrics.subdomains_count : (metrics.subdomainsCount || 0);
    metricSpecial.textContent = metrics.special_chars_count !== undefined ? metrics.special_chars_count : (metrics.specialCharsCount || 0);
    metricDigitRatio.textContent = (metrics.digit_ratio !== undefined ? metrics.digit_ratio : (metrics.digitRatio || 0)) + '%';
    metricEntropy.textContent = metrics.entropy !== undefined ? metrics.entropy : 0.0;

    // UCI 30-Features Table
    renderUciTable(data.uci_features || {});

    // Scroll to results smoothly
    detectionResultSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  /**
   * Render UCI 30 Features Table
   */
  function renderUciTable(uci) {
    uciTableBody.innerHTML = '';
    for (const [key, val] of Object.entries(uci)) {
      const tr = document.createElement('tr');
      const desc = UCI_FEATURE_DESCRIPTIONS[key] || 'Lexical characteristic';

      let valClass = 'val-neutral';
      let valLabel = val;

      tr.innerHTML = `
        <td><code>${escapeHtml(key)}</code></td>
        <td><span class="val-badge ${valClass}">${valLabel}</span></td>
        <td style="color:var(--text-secondary);">${desc}</td>
      `;
      uciTableBody.appendChild(tr);
    }
  }

  /**
   * History Management
   */
  function loadHistory() {
    const saved = localStorage.getItem(STORAGE_KEY_HISTORY);
    if (saved) {
      try {
        detectionHistory = JSON.parse(saved);
      } catch (e) {
        detectionHistory = [];
      }
    }

    // Remove sample entries that older versions pre-filled (they were not real model output)
    if (!Array.isArray(detectionHistory)) detectionHistory = [];
    const before = detectionHistory.length;
    detectionHistory = detectionHistory.filter(item => !String(item.id || '').startsWith('demo-'));
    if (detectionHistory.length !== before) saveHistory();
  }

  function saveHistory() {
    localStorage.setItem(STORAGE_KEY_HISTORY, JSON.stringify(detectionHistory));
  }

  function addToHistory(item) {
    const historyItem = {
      id: 'scan-' + Date.now(),
      timestamp: new Date().toISOString(),
      url: item.url,
      classification: item.classification,
      is_phishing: item.is_phishing,
      confidence_percentage: item.confidence_percentage,
      risk_level: item.risk_level,
      severity: item.severity
    };

    // Prepend to list
    detectionHistory.unshift(historyItem);
    if (detectionHistory.length > 50) {
      detectionHistory.pop(); // keep last 50
    }

    saveHistory();
    updateDashboard();
    renderHistory();
  }

  /**
   * Update Dashboard Counters & Progress Bar
   */
  function updateDashboard() {
    const total = detectionHistory.length;
    const phish = detectionHistory.filter(i => i.is_phishing).length;
    const legit = total - phish;
    const phishRate = total > 0 ? Math.round((phish / total) * 100) : 0;
    const legitRate = total > 0 ? (100 - phishRate) : 0;

    dashTotalAnalyzed.textContent = total;
    dashLegitCount.textContent = legit;
    dashPhishCount.textContent = phish;
    dashDetectionRate.textContent = `${phishRate}%`;

    rateLabelSpan.textContent = `${legitRate}% Legitimate | ${phishRate}% Phishing`;
    rateBarLegit.style.width = `${legitRate}%`;
    rateBarPhish.style.width = `${phishRate}%`;
  }

  /**
   * Render History (Mobile Cards & Desktop Table)
   */
  function renderHistory() {
    const filtered = detectionHistory.filter(item => {
      if (currentFilter === 'phish') return item.is_phishing;
      if (currentFilter === 'legit') return !item.is_phishing;
      return true;
    });

    if (filtered.length === 0) {
      historyCardsMobile.innerHTML = '';
      historyTableBody.innerHTML = '';
      emptyHistoryState.style.display = 'block';
      return;
    }

    emptyHistoryState.style.display = 'none';

    // 1. Mobile Cards
    historyCardsMobile.innerHTML = '';
    filtered.forEach(item => {
      const card = document.createElement('div');
      card.className = 'history-card-item';
      const timeStr = formatTime(item.timestamp);
      card.innerHTML = `
        <div class="history-card-top">
          <span style="font-weight:700; color:${item.is_phishing ? 'var(--phish-red)' : 'var(--legit-green)'}">
            ${item.is_phishing ? '🔴 Phishing Detected' : '🟢 Legitimate'}
          </span>
          <span class="badge-pill ${item.is_phishing ? 'badge-risk-critical' : 'badge-risk-low'}">
            ${escapeHtml(item.risk_level)}
          </span>
        </div>
        <div class="history-card-url">${escapeHtml(item.url)}</div>
        <div class="history-card-meta">
          <span>Confidence: <strong>${item.confidence_percentage}%</strong></span>
          <span>${timeStr}</span>
        </div>
      `;
      // Clicking re-analyzes
      card.addEventListener('click', () => {
        urlInputField.value = item.url;
        handleDetection();
      });
      historyCardsMobile.appendChild(card);
    });

    // 2. Desktop Table
    historyTableBody.innerHTML = '';
    filtered.forEach(item => {
      const tr = document.createElement('tr');
      const timeStr = formatTime(item.timestamp);
      tr.innerHTML = `
        <td style="color:var(--text-muted); font-size:0.8rem; white-space:nowrap;">${timeStr}</td>
        <td><code style="word-break:break-all;">${escapeHtml(item.url)}</code></td>
        <td>
          <span style="font-weight:700; color:${item.is_phishing ? 'var(--phish-red)' : 'var(--legit-green)'}">
            ${item.is_phishing ? '🔴 Phishing' : '🟢 Legitimate'}
          </span>
        </td>
        <td><strong>${item.confidence_percentage}%</strong></td>
        <td>
          <span class="badge-pill ${item.is_phishing ? 'badge-risk-critical' : 'badge-risk-low'}">
            ${escapeHtml(item.risk_level)}
          </span>
        </td>
        <td>
          <button type="button" class="btn-secondary" style="padding:4px 10px; font-size:0.75rem;" title="Re-scan URL">
            Scan Again
          </button>
        </td>
      `;
      tr.querySelector('button').addEventListener('click', () => {
        urlInputField.value = item.url;
        handleDetection();
      });
      historyTableBody.appendChild(tr);
    });
  }

  /**
   * Batch Scan Handler
   */
  async function handleBatchScan() {
    const text = batchInputText.value.trim();
    if (!text) {
      alert('Please enter at least one URL to scan.');
      return;
    }

    const urls = text.split('\n').map(u => u.trim()).filter(u => u.length > 0);
    if (urls.length === 0) return;
    if (urls.length > 50) {
      alert('Only the first 50 URLs will be scanned.');
    }

    batchResultsContainer.style.display = 'block';
    batchResultsList.innerHTML = '<div style="color:var(--text-muted); font-size:0.85rem;">Processing URLs...</div>';

    if (backendMode !== 'flask') {
      await detectBackend();
    }
    if (backendMode !== 'flask') {
      batchResultsList.innerHTML = '';
      alert(BACKEND_OFFLINE_MSG);
      return;
    }

    let data;
    try {
      data = await postJson('/api/batch', { urls: urls.slice(0, 50) });
    } catch (err) {
      batchResultsList.innerHTML = '';
      alert(err instanceof TypeError ? BACKEND_OFFLINE_MSG : err.message);
      return;
    }

    {
      batchResultsList.innerHTML = '';
      data.results.forEach(pred => {
        const u = pred.url;
        if (pred.error) {
          const errRow = document.createElement('div');
          errRow.style.cssText = 'padding:8px 12px; font-size:0.82rem; color:var(--warn-amber);';
          errRow.textContent = `${u}: ${pred.error}`;
          batchResultsList.appendChild(errRow);
          return;
        }
        addToHistory(pred);

        const row = document.createElement('div');
        row.style.cssText = `
          display: flex;
          align-items: center;
          justify-content: space-between;
          background: var(--bg-card);
          padding: 8px 12px;
          border-radius: var(--radius-sm);
          border: 1px solid var(--border-color);
          font-size: 0.82rem;
        `;
        row.innerHTML = `
          <div style="font-family:var(--font-mono); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:65%;">
            ${escapeHtml(u)}
          </div>
          <span class="badge-pill ${pred.is_phishing ? 'badge-risk-critical' : 'badge-risk-low'}">
            ${pred.is_phishing ? '🔴 Phishing' : '🟢 Legitimate'} (${pred.confidence_percentage}%)
          </span>
        `;
        batchResultsList.appendChild(row);
      });
    }
  }

  /**
   * Export History as CSV
   */
  function exportHistoryCsv() {
    if (detectionHistory.length === 0) {
      alert('No history records available to export.');
      return;
    }

    let csv = 'Timestamp,URL,Classification,IsPhishing,ConfidencePct,RiskLevel\n';
    detectionHistory.forEach(item => {
      const cleanUrl = '"' + item.url.replace(/"/g, '""') + '"';
      csv += `${item.timestamp},${cleanUrl},${item.classification},${item.is_phishing},${item.confidence_percentage},${item.risk_level}\n`;
    });

    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `phishing_detection_history_${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
  }

  /**
   * Utility Helpers
   */
  function formatTime(isoStr) {
    try {
      const d = new Date(isoStr);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ' ' + d.toLocaleDateString();
    } catch (e) {
      return isoStr;
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Start on DOM ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
