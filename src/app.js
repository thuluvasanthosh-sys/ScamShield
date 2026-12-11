(function () {
  'use strict';

  const { UrlAnalyzer, MessageAnalyzer, Examples } = window.ScamShield;

  const state = {
    mode: 'message', // 'message' | 'url' | 'job'
    history: []
  };

  const elements = {
    tabs: Array.from(document.querySelectorAll('.mode-tab')),
    form: document.getElementById('scan-form'),
    urlGroup: document.getElementById('url-input-group'),
    urlInput: document.getElementById('url-input'),
    messageGroup: document.getElementById('message-input-group'),
    messageLabel: document.getElementById('message-label'),
    messageInput: document.getElementById('message-input'),
    messageHint: document.getElementById('message-hint'),
    charCount: document.getElementById('char-count'),
    formError: document.getElementById('form-error'),
    clearBtn: document.getElementById('clear-btn'),
    sampleBtn: document.getElementById('sample-btn'),
    historyList: document.getElementById('history-list'),
    clearHistoryBtn: document.getElementById('clear-history-btn'),
    resultsEmpty: document.getElementById('results-empty'),
    resultsContent: document.getElementById('results-content'),
    gaugeProgress: document.getElementById('gauge-progress'),
    riskScoreValue: document.getElementById('risk-score-value'),
    riskLevelBadge: document.getElementById('risk-level-badge'),
    scamCategoryChip: document.getElementById('scam-category-chip'),
    resultHeadline: document.getElementById('result-headline'),
    resultSubcopy: document.getElementById('result-subcopy'),
    highlightedSection: document.getElementById('highlighted-preview-section'),
    highlightedPreview: document.getElementById('highlighted-preview'),
    findingsCount: document.getElementById('findings-count'),
    findingsList: document.getElementById('findings-list'),
    urlBreakdownSection: document.getElementById('url-breakdown-section'),
    urlBreakdownList: document.getElementById('url-breakdown-list'),
    recommendationsList: document.getElementById('recommendations-list'),
    examplesGrid: document.getElementById('examples-grid'),
    safetyTipsList: document.getElementById('safety-tips-list'),
    emergencyStepsList: document.getElementById('emergency-steps-list')
  };

  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 50;

  function setMode(nextMode) {
    state.mode = nextMode;
    elements.tabs.forEach((tab) => {
      const active = tab.dataset.mode === nextMode;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });

    hideError();

    if (nextMode === 'url') {
      elements.urlGroup.classList.remove('hidden');
      elements.messageGroup.classList.add('hidden');
    } else if (nextMode === 'job') {
      elements.urlGroup.classList.add('hidden');
      elements.messageGroup.classList.remove('hidden');
      elements.messageLabel.textContent = 'Job Offer, Recruiter Email, or Listing Text';
      elements.messageInput.placeholder =
        'Paste the job offer, recruiter email, or WhatsApp/Telegram pitch to check for fake-job warning signs (upfront fees, unrealistic pay, off-platform interviews)...';
      elements.messageHint.textContent =
        'Fake Job Checker applies extra rules for upfront fees, Telegram/WhatsApp interviews, and check/task scams.';
    } else {
      elements.urlGroup.classList.add('hidden');
      elements.messageGroup.classList.remove('hidden');
      elements.messageLabel.textContent = 'Suspicious Message, Email, or DM';
      elements.messageInput.placeholder =
        'Paste the SMS, email, WhatsApp/Telegram message, or job offer here. Any URLs inside the text are automatically extracted and scanned too...';
      elements.messageHint.textContent =
        'Embedded links inside your message are automatically inspected alongside scam wording.';
    }
  }

  function showError(msg) {
    elements.formError.textContent = msg;
    elements.formError.classList.remove('hidden');
  }

  function hideError() {
    elements.formError.textContent = '';
    elements.formError.classList.add('hidden');
  }

  function updateCharCount() {
    elements.charCount.textContent = elements.messageInput.value.length + ' chars';
  }

  function riskClass(level) {
    if (level === 'High') return 'badge-high';
    if (level === 'Medium') return 'badge-medium';
    return 'badge-low';
  }

  function riskColor(level) {
    if (level === 'High') return '#f43f5e';
    if (level === 'Medium') return '#f59e0b';
    return '#10b981';
  }

  function renderGauge(score, level) {
    const offset = GAUGE_CIRCUMFERENCE * (1 - Math.max(0, Math.min(100, score)) / 100);
    elements.gaugeProgress.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    elements.gaugeProgress.style.strokeDashoffset = String(offset);
    elements.gaugeProgress.style.stroke = riskColor(level);
    elements.riskScoreValue.textContent = String(score);
  }

  function renderHighlightedText(text, highlights) {
    const container = elements.highlightedPreview;
    container.textContent = '';

    if (!highlights || highlights.length === 0) {
      elements.highlightedSection.classList.add('hidden');
      return;
    }

    elements.highlightedSection.classList.remove('hidden');
    let cursor = 0;

    highlights.forEach((span) => {
      if (span.start > cursor) {
        container.appendChild(document.createTextNode(text.slice(cursor, span.start)));
      }
      const mark = document.createElement('mark');
      mark.className = span.kind === 'job' ? 'hl-job' : 'hl-keyword';
      mark.title = span.category + ': ' + span.reason;
      mark.textContent = text.slice(span.start, span.end);
      container.appendChild(mark);
      cursor = span.end;
    });

    if (cursor < text.length) {
      container.appendChild(document.createTextNode(text.slice(cursor)));
    }
  }

  function createFindingItem(severity, title, tag, detail) {
    const li = document.createElement('li');
    li.className = 'finding-item sev-' + severity;

    const top = document.createElement('div');
    top.className = 'finding-top';

    const titleEl = document.createElement('span');
    titleEl.className = 'finding-title';
    titleEl.textContent = title;

    const tagEl = document.createElement('span');
    tagEl.className = 'finding-tag';
    tagEl.textContent = tag;

    top.appendChild(titleEl);
    top.appendChild(tagEl);

    const detailEl = document.createElement('p');
    detailEl.className = 'finding-detail';
    detailEl.textContent = detail;

    li.appendChild(top);
    li.appendChild(detailEl);
    return li;
  }

  function renderUrlResults(result) {
    elements.resultsEmpty.classList.add('hidden');
    elements.resultsContent.classList.remove('hidden');
    elements.highlightedSection.classList.add('hidden');

    renderGauge(result.score, result.riskLevel);

    elements.riskLevelBadge.className = 'badge ' + riskClass(result.riskLevel);
    elements.riskLevelBadge.textContent = result.riskLevel + ' Risk';
    elements.scamCategoryChip.textContent = 'URL Inspection';

    if (result.riskLevel === 'High') {
      elements.resultHeadline.textContent = 'High-Risk Website URL Detected';
      elements.resultSubcopy.textContent =
        'This link exhibits strong phishing or domain-spoofing indicators. Avoid opening it.';
    } else if (result.riskLevel === 'Medium') {
      elements.resultHeadline.textContent = 'Suspicious URL Characteristics';
      elements.resultSubcopy.textContent =
        'One or more cautionary signals were found. Verify the domain independently before visiting.';
    } else {
      elements.resultHeadline.textContent = 'Low Technical Risk Detected';
      elements.resultSubcopy.textContent = result.officialBrand
        ? 'Domain matches an official ' + result.officialBrand + ' domain.'
        : 'No major technical phishing signals found in the URL structure.';
    }

    elements.findingsList.textContent = '';
    if (result.findings.length === 0) {
      elements.findingsCount.textContent = '0';
      elements.findingsList.appendChild(
        createFindingItem(
          'low',
          'No suspicious URL patterns detected',
          'Domain: ' + result.registrableDomain,
          'Protocol: ' + result.protocol.toUpperCase() + ' • Hostname: ' + result.hostname
        )
      );
    } else {
      elements.findingsCount.textContent = String(result.findings.length);
      result.findings.forEach((f) => {
        elements.findingsList.appendChild(
          createFindingItem(f.severity, f.title, '+' + f.points + ' risk pts', f.detail)
        );
      });
    }

    renderUrlBreakdown([result]);
    renderRecommendations(result.recommendations);
  }

  function renderMessageResults(result) {
    elements.resultsEmpty.classList.add('hidden');
    elements.resultsContent.classList.remove('hidden');

    renderGauge(result.score, result.riskLevel);

    elements.riskLevelBadge.className = 'badge ' + riskClass(result.riskLevel);
    elements.riskLevelBadge.textContent = result.riskLevel + ' Risk';
    elements.scamCategoryChip.textContent = result.category;

    if (result.riskLevel === 'High') {
      elements.resultHeadline.textContent = 'Likely Scam or Phishing Attempt';
      elements.resultSubcopy.textContent =
        'Multiple high-severity red flags were found across wording, URLs, or job offer patterns.';
    } else if (result.riskLevel === 'Medium') {
      elements.resultHeadline.textContent = 'Caution Advised — Suspicious Signals Found';
      elements.resultSubcopy.textContent =
        'Several warning signs appear in this text. Verify independently before taking action.';
    } else {
      elements.resultHeadline.textContent = 'Low Risk — No Major Scam Signals Found';
      elements.resultSubcopy.textContent =
        'No strong scam patterns matched, though you should still stay alert for unfamiliar requests.';
    }

    renderHighlightedText(result.input, result.highlights);

    const combinedFindings = [];
    result.findings.jobRedFlags.forEach((jf) => {
      combinedFindings.push({
        severity: jf.points >= 24 ? 'high' : 'medium',
        title: 'Job Red Flag: ' + jf.category,
        tag: 'Matched: "' + jf.examples.join('", "') + '"',
        detail: jf.reason
      });
    });

    result.findings.keywords.forEach((kf) => {
      combinedFindings.push({
        severity: kf.points >= 24 ? 'high' : 'medium',
        title: kf.category,
        tag: 'Matched: "' + kf.examples.join('", "') + '"',
        detail: kf.reason
      });
    });

    result.findings.urls.forEach((u) => {
      u.findings.forEach((uf) => {
        combinedFindings.push({
          severity: uf.severity,
          title: 'Embedded Link: ' + uf.title,
          tag: u.registrableDomain,
          detail: uf.detail
        });
      });
    });

    elements.findingsList.textContent = '';
    elements.findingsCount.textContent = String(combinedFindings.length);

    if (combinedFindings.length === 0) {
      elements.findingsList.appendChild(
        createFindingItem(
          'low',
          'No scam keywords, fake-job traps, or malicious URL patterns detected',
          'Clean Scan',
          'Checked for urgency pressure, OTP/credential requests, payment traps, job scams, and risky links.'
        )
      );
    } else {
      combinedFindings.forEach((item) => {
        elements.findingsList.appendChild(
          createFindingItem(item.severity, item.title, item.tag, item.detail)
        );
      });
    }

    renderUrlBreakdown(result.findings.urls);
    renderRecommendations(result.recommendations);
  }

  function renderUrlBreakdown(urlResults) {
    elements.urlBreakdownList.textContent = '';
    if (!urlResults || urlResults.length === 0) {
      elements.urlBreakdownSection.classList.add('hidden');
      return;
    }

    elements.urlBreakdownSection.classList.remove('hidden');
    urlResults.forEach((u) => {
      const card = document.createElement('div');
      card.className = 'url-card';

      const top = document.createElement('div');
      top.className = 'url-card-top';

      const raw = document.createElement('span');
      raw.className = 'url-raw';
      raw.textContent = u.input;

      const badge = document.createElement('span');
      badge.className = 'badge ' + riskClass(u.riskLevel);
      badge.textContent = u.riskLevel + ' (' + u.score + '/100)';

      top.appendChild(raw);
      top.appendChild(badge);

      const meta = document.createElement('div');
      meta.className = 'finding-detail';
      meta.textContent =
        'Host: ' + u.hostname + ' • Domain: ' + u.registrableDomain + ' • Protocol: ' + u.protocol.toUpperCase();

      card.appendChild(top);
      card.appendChild(meta);
      elements.urlBreakdownList.appendChild(card);
    });
  }

  function renderRecommendations(tips) {
    elements.recommendationsList.textContent = '';
    tips.forEach((tip) => {
      const li = document.createElement('li');
      li.textContent = tip;
      elements.recommendationsList.appendChild(li);
    });
  }

  function addToHistory(mode, rawInput, result) {
    const entry = {
      id: Date.now() + '-' + Math.random().toString(16).slice(2, 6),
      mode,
      rawInput,
      score: result.score,
      riskLevel: result.riskLevel
    };
    state.history.unshift(entry);
    if (state.history.length > 6) {
      state.history.length = 6;
    }
    renderHistory();
  }

  function renderHistory() {
    elements.historyList.textContent = '';
    if (state.history.length === 0) {
      const empty = document.createElement('li');
      empty.className = 'history-empty';
      empty.textContent = 'No scans yet. Run a check or try an example below.';
      elements.historyList.appendChild(empty);
      return;
    }

    state.history.forEach((item) => {
      const li = document.createElement('li');
      li.className = 'history-item';

      const snippet = document.createElement('span');
      snippet.className = 'history-snippet';
      snippet.textContent = '[' + item.mode.toUpperCase() + '] ' + item.rawInput;

      const badge = document.createElement('span');
      badge.className = 'badge ' + riskClass(item.riskLevel);
      badge.textContent = item.riskLevel + ' ' + item.score;

      li.appendChild(snippet);
      li.appendChild(badge);

      li.addEventListener('click', () => {
        setMode(item.mode);
        if (item.mode === 'url') {
          elements.urlInput.value = item.rawInput;
        } else {
          elements.messageInput.value = item.rawInput;
          updateCharCount();
        }
        runScan(false);
      });

      elements.historyList.appendChild(li);
    });
  }

  function runScan(recordHistory) {
    hideError();

    if (state.mode === 'url') {
      const urlVal = elements.urlInput.value;
      const result = UrlAnalyzer.analyzeUrl(urlVal);
      if (!result.valid) {
        showError(result.error);
        return;
      }
      renderUrlResults(result);
      if (recordHistory) addToHistory('url', urlVal.trim(), result);
    } else {
      const msgVal = elements.messageInput.value;
      const result = MessageAnalyzer.analyzeMessage(msgVal, {
        jobMode: state.mode === 'job'
      });
      if (!result.valid) {
        showError(result.error);
        return;
      }
      renderMessageResults(result);
      if (recordHistory) addToHistory(state.mode, msgVal.trim(), result);
    }
  }

  function renderExamples() {
    elements.examplesGrid.textContent = '';
    Examples.COMMON_SCAMS.forEach((scam) => {
      const card = document.createElement('article');
      card.className = 'example-card';

      const head = document.createElement('div');
      head.className = 'example-head';

      const title = document.createElement('h3');
      title.textContent = scam.title;

      const badge = document.createElement('span');
      badge.className = scam.id === 'safe-reference' ? 'badge badge-low' : 'badge badge-high';
      badge.textContent = scam.badge;

      head.appendChild(title);
      head.appendChild(badge);

      const summary = document.createElement('p');
      summary.className = 'example-summary';
      summary.textContent = scam.summary;

      const quote = document.createElement('blockquote');
      quote.className = 'example-quote';
      quote.textContent = scam.sampleText;

      const flags = document.createElement('ul');
      flags.className = 'example-flags';
      scam.redFlags.forEach((rf) => {
        const li = document.createElement('li');
        li.textContent = rf;
        flags.appendChild(li);
      });

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary';
      btn.textContent = 'Test in Scanner';
      btn.addEventListener('click', () => {
        const targetMode = scam.mode === 'job' ? 'job' : 'message';
        setMode(targetMode);
        elements.messageInput.value = scam.sampleText;
        updateCharCount();
        runScan(true);
        document.getElementById('scanner-section').scrollIntoView({ behavior: 'smooth' });
      });

      card.appendChild(head);
      card.appendChild(summary);
      card.appendChild(quote);
      card.appendChild(flags);
      card.appendChild(btn);
      elements.examplesGrid.appendChild(card);
    });
  }

  function renderSafetyGuides() {
    elements.safetyTipsList.textContent = '';
    Examples.SAFETY_TIPS.forEach((tip) => {
      const box = document.createElement('div');
      box.className = 'tip-box';

      const h3 = document.createElement('h3');
      h3.textContent = tip.title;

      const p = document.createElement('p');
      p.textContent = tip.description;

      box.appendChild(h3);
      box.appendChild(p);
      elements.safetyTipsList.appendChild(box);
    });

    elements.emergencyStepsList.textContent = '';
    Examples.EMERGENCY_STEPS.forEach((step) => {
      const li = document.createElement('li');
      li.textContent = step;
      elements.emergencyStepsList.appendChild(li);
    });
  }

  // Event listeners
  elements.tabs.forEach((tab) => {
    tab.addEventListener('click', () => setMode(tab.dataset.mode));
  });

  elements.messageInput.addEventListener('input', updateCharCount);

  elements.form.addEventListener('submit', (e) => {
    e.preventDefault();
    runScan(true);
  });

  elements.clearBtn.addEventListener('click', () => {
    hideError();
    if (state.mode === 'url') {
      elements.urlInput.value = '';
      elements.urlInput.focus();
    } else {
      elements.messageInput.value = '';
      updateCharCount();
      elements.messageInput.focus();
    }
    elements.resultsContent.classList.add('hidden');
    elements.resultsEmpty.classList.remove('hidden');
  });

  elements.sampleBtn.addEventListener('click', () => {
    if (state.mode === 'url') {
      elements.urlInput.value = 'http://paypa1-secure-verify.xyz/login/confirm';
    } else if (state.mode === 'job') {
      const jobSample = Examples.COMMON_SCAMS.find((s) => s.id === 'fake-job-offer');
      elements.messageInput.value = jobSample.sampleText;
      updateCharCount();
    } else {
      const phishSample = Examples.COMMON_SCAMS.find((s) => s.id === 'bank-phishing');
      elements.messageInput.value = phishSample.sampleText;
      updateCharCount();
    }
    runScan(true);
  });

  elements.clearHistoryBtn.addEventListener('click', () => {
    state.history = [];
    renderHistory();
  });

  // Init
  setMode('message');
  updateCharCount();
  renderExamples();
  renderSafetyGuides();
  renderHistory();
}());
