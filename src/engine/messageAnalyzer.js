(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    const rules = require('./rules');
    const urlAnalyzer = require('./urlAnalyzer');
    module.exports = factory(rules, urlAnalyzer);
  } else {
    root.ScamShield = root.ScamShield || {};
    root.ScamShield.MessageAnalyzer = factory(
      root.ScamShield.Rules,
      root.ScamShield.UrlAnalyzer
    );
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (Rules, UrlAnalyzer) {
  'use strict';

  function scanRuleSet(text, rules, kind) {
    const matches = [];
    for (const rule of rules) {
      const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match;
      let hitCount = 0;
      while ((match = regex.exec(text)) !== null) {
        if (!match[0]) break;
        hitCount += 1;
        matches.push({
          ruleId: rule.id,
          kind,
          category: rule.category,
          weight: hitCount === 1 ? rule.weight : Math.round(rule.weight * 0.35),
          reason: rule.reason,
          matchedText: match[0],
          start: match.index,
          end: match.index + match[0].length
        });
        if (!regex.global) break;
      }
    }
    return matches;
  }

  function buildNonOverlappingSpans(matches) {
    const sorted = [...matches].sort((a, b) => {
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    const accepted = [];
    let lastEnd = -1;
    for (const item of sorted) {
      if (item.start >= lastEnd) {
        accepted.push({
          start: item.start,
          end: item.end,
          text: item.matchedText,
          kind: item.kind,
          category: item.category,
          reason: item.reason
        });
        lastEnd = item.end;
      }
    }
    return accepted;
  }

  function summarizeMatches(matches) {
    const byRule = new Map();
    for (const m of matches) {
      if (!byRule.has(m.ruleId)) {
        byRule.set(m.ruleId, {
          ruleId: m.ruleId,
          kind: m.kind,
          category: m.category,
          reason: m.reason,
          points: 0,
          examples: []
        });
      }
      const entry = byRule.get(m.ruleId);
      entry.points += m.weight;
      if (entry.examples.length < 3 && !entry.examples.includes(m.matchedText)) {
        entry.examples.push(m.matchedText);
      }
    }
    return Array.from(byRule.values());
  }

  function inferScamCategory(keywordFindings, jobFindings, urlResults) {
    if (jobFindings.length >= 2 || (jobFindings.length >= 1 && keywordFindings.length === 0)) {
      return 'Fake Job Offer Risk';
    }
    const categories = new Set(keywordFindings.map((f) => f.category));
    if (categories.has('Credential & OTP Theft') || categories.has('Phishing Lure')) {
      return 'Phishing & Account Takeover';
    }
    if (categories.has('Delivery Smishing')) {
      return 'Package Delivery Scam';
    }
    if (categories.has('Investment Scam')) {
      return 'Investment / Crypto Scam';
    }
    if (categories.has('Prize & Windfall Scam')) {
      return 'Prize / Lottery Scam';
    }
    if (categories.has('Impersonation & Coercion')) {
      return 'Government / Legal Impersonation';
    }
    if (urlResults.some((u) => u.score >= 25)) {
      return 'Suspicious Link Detected';
    }
    if (jobFindings.length > 0) {
      return 'Job Offer Warning Signs';
    }
    if (keywordFindings.length > 0) {
      return 'Suspicious Message Patterns';
    }
    return 'General Safety Check';
  }

  function buildRecommendations(riskLevel, category, keywordFindings, jobFindings, urlResults) {
    const tips = [];
    const seen = new Set();

    function addTip(tip) {
      if (!seen.has(tip)) {
        seen.add(tip);
        tips.push(tip);
      }
    }

    if (riskLevel === 'High') {
      addTip('Do not reply, click embedded links, send money, or share codes/documents.');
      addTip('Verify independently using an official phone number, app, or typed domain you trust.');
    } else if (riskLevel === 'Medium') {
      addTip('Treat this message with caution and verify the sender through a separate trusted channel.');
    } else {
      addTip('Low risk detected, though automated checks cannot catch every social-engineering trick. Always confirm unexpected requests.');
    }

    if (jobFindings.length > 0) {
      addTip('Never pay upfront fees for training, equipment, or background checks, and insist on a video/in-person interview via an official company email.');
      addTip('Look up the company on LinkedIn or its official careers portal to confirm the role and recruiter exist.');
    }

    if (keywordFindings.some((f) => f.category === 'Credential & OTP Theft')) {
      addTip('Legitimate banks and services will never ask for your password, PIN, OTP, or crypto seed phrase.');
    }

    if (keywordFindings.some((f) => f.category === 'Untraceable Payment')) {
      addTip('Requests for gift cards, wire transfers, or cryptocurrency are almost always irreversible scams.');
    }

    if (urlResults.some((u) => u.score >= 25)) {
      addTip('Avoid clicking the embedded URL; inspect the registrable domain carefully or navigate directly to the official site.');
    }

    if (category === 'Package Delivery Scam') {
      addTip('Check tracking status directly on the courier’s official website instead of using SMS links.');
    }

    return tips;
  }

  function analyzeMessage(text, options) {
    const opts = options || {};
    const rawText = String(text || '');
    const trimmed = rawText.trim();

    if (!trimmed) {
      return {
        valid: false,
        error: 'Please paste a message, email, or job description to analyze.',
        score: 0,
        riskLevel: 'Low',
        category: 'General Safety Check',
        findings: { keywords: [], jobRedFlags: [], urls: [] },
        highlights: [],
        recommendations: []
      };
    }

    const isJobContext = Boolean(opts.jobMode) || Rules.JOB_CONTEXT_HINT.test(trimmed);

    const keywordMatches = scanRuleSet(trimmed, Rules.SCAM_KEYWORD_RULES, 'keyword');
    const jobMatches = isJobContext ? scanRuleSet(trimmed, Rules.JOB_SCAM_RULES, 'job') : [];

    const keywordFindings = summarizeMatches(keywordMatches);
    const jobFindings = summarizeMatches(jobMatches);

    const extractedUrlStrings = UrlAnalyzer.extractUrlsFromText(trimmed);
    const urlResults = extractedUrlStrings
      .map((u) => UrlAnalyzer.analyzeUrl(u))
      .filter((r) => r.valid);

    let score = 0;
    for (const kf of keywordFindings) score += kf.points;
    for (const jf of jobFindings) score += jf.points;

    const maxUrlScore = urlResults.reduce((max, u) => Math.max(max, u.score), 0);
    if (maxUrlScore > 0) {
      score += Math.round(maxUrlScore * 0.75);
    }

    // Combo boosters for classic multi-signal scam patterns
    const hasUrgency = keywordFindings.some((f) => f.category === 'Urgency & Fear');
    const hasCredsOrPhish = keywordFindings.some(
      (f) => f.category === 'Credential & OTP Theft' || f.category === 'Phishing Lure'
    );
    if (hasUrgency && (hasCredsOrPhish || maxUrlScore >= 20)) {
      score += 12;
    }
    if (jobFindings.length >= 2) {
      score += 10;
    }

    const clampedScore = Math.max(0, Math.min(100, score));
    const riskLevel = UrlAnalyzer.getRiskLevel(clampedScore);
    const category = inferScamCategory(keywordFindings, jobFindings, urlResults);
    const highlights = buildNonOverlappingSpans([...keywordMatches, ...jobMatches]);
    const recommendations = buildRecommendations(
      riskLevel,
      category,
      keywordFindings,
      jobFindings,
      urlResults
    );

    return {
      valid: true,
      input: rawText,
      isJobContext,
      score: clampedScore,
      riskLevel,
      category,
      findings: {
        keywords: keywordFindings,
        jobRedFlags: jobFindings,
        urls: urlResults
      },
      highlights,
      recommendations
    };
  }

  return {
    analyzeMessage
  };
}));
