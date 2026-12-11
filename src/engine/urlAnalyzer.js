(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    const rules = require('./rules');
    module.exports = factory(rules);
  } else {
    root.ScamShield = root.ScamShield || {};
    root.ScamShield.UrlAnalyzer = factory(root.ScamShield.Rules);
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (Rules) {
  'use strict';

  function getRiskLevel(score) {
    if (score <= Rules.RISK_THRESHOLDS.LOW_MAX) return 'Low';
    if (score <= Rules.RISK_THRESHOLDS.MEDIUM_MAX) return 'Medium';
    return 'High';
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    const prev = new Array(b.length + 1);
    const curr = new Array(b.length + 1);
    for (let j = 0; j <= b.length; j += 1) prev[j] = j;

    for (let i = 1; i <= a.length; i += 1) {
      curr[0] = i;
      for (let j = 1; j <= b.length; j += 1) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        curr[j] = Math.min(
          prev[j] + 1,
          curr[j - 1] + 1,
          prev[j - 1] + cost
        );
      }
      for (let j = 0; j <= b.length; j += 1) prev[j] = curr[j];
    }
    return prev[b.length];
  }

  function normalizeLeet(str) {
    return str
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w');
  }

  function isIpHostname(hostname) {
    const clean = hostname.replace(/^\[|\]$/g, '');
    const ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    const ipv6 = /^[0-9a-f:]+$/i;
    return ipv4.test(clean) || (clean.includes(':') && ipv6.test(clean));
  }

  function getRegistrableDomain(hostname) {
    const parts = hostname.toLowerCase().split('.').filter(Boolean);
    if (parts.length <= 2) return hostname.toLowerCase();
    const secondLevel = parts[parts.length - 2];
    const commonSecondLevel = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']);
    if (parts.length >= 3 && parts[parts.length - 1].length === 2 && commonSecondLevel.has(secondLevel)) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  function parseCandidateUrl(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) {
      return { valid: false, error: 'Please enter a URL to inspect.' };
    }

    const hadExplicitScheme = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed);
    const candidate = hadExplicitScheme ? trimmed : 'http://' + trimmed;

    try {
      const parsed = new URL(candidate);
      if (!parsed.hostname || (!parsed.hostname.includes('.') && !isIpHostname(parsed.hostname) && parsed.hostname !== 'localhost')) {
        return { valid: false, error: 'The input does not look like a valid website domain or URL.' };
      }
      return {
        valid: true,
        url: parsed,
        hadExplicitScheme,
        raw: trimmed
      };
    } catch (_) {
      return { valid: false, error: 'Unable to parse URL. Check formatting (e.g., https://example.com).' };
    }
  }

  function checkBrandImpersonation(hostname, fullPath) {
    const findings = [];
    const lowerHost = hostname.toLowerCase();
    const hostTokens = lowerHost.split(/[.-]/).filter((t) => t.length >= 4);
    const regDomain = getRegistrableDomain(lowerHost);
    const regName = regDomain.split('.')[0];
    const regTokens = regName.split('-').filter((t) => t.length >= 4);
    const lowerPath = fullPath.toLowerCase();

    for (const brand of Rules.PROTECTED_BRANDS) {
      const isOfficial = brand.domains.some(
        (d) => lowerHost === d || lowerHost.endsWith('.' + d)
      );
      if (isOfficial) {
        return { officialBrand: brand.name, findings: [] };
      }

      const brandSlug = brand.domains[0].split('.')[0];
      if (brandSlug.length < 4) continue;

      const exactOrLeetToken = hostTokens.some((tok) => {
        const norm = normalizeLeet(tok);
        return tok === brandSlug || norm === brandSlug || tok.startsWith(brandSlug) || norm.startsWith(brandSlug);
      });

      if (exactOrLeetToken) {
        findings.push({
          severity: 'high',
          points: 35,
          title: 'Brand impersonation in domain (' + brand.name + ')',
          detail: 'Host "' + lowerHost + '" mimics "' + brandSlug + '" but is not an official ' + brand.name + ' domain (' + brand.domains[0] + ').'
        });
        break;
      }

      const maxDist = brandSlug.length >= 6 ? 2 : 1;
      const tokenTyposquat = regTokens.some((tok) => {
        const normTok = normalizeLeet(tok);
        const dist = Math.min(levenshtein(tok, brandSlug), levenshtein(normTok, brandSlug));
        return dist > 0 && dist <= maxDist && Math.abs(tok.length - brandSlug.length) <= 2;
      });

      if (tokenTyposquat) {
        findings.push({
          severity: 'high',
          points: 35,
          title: 'Possible typosquatting targeting ' + brand.name,
          detail: 'Domain "' + regDomain + '" closely resembles "' + brand.domains[0] + '" (lookalike spelling or character substitution).'
        });
        break;
      }

      if (lowerPath.includes(brandSlug) && (lowerPath.includes('login') || lowerPath.includes('verify') || lowerPath.includes('secure'))) {
        findings.push({
          severity: 'medium',
          points: 20,
          title: 'Brand name in suspicious path (' + brand.name + ')',
          detail: 'The URL path mentions "' + brandSlug + '" alongside account-action keywords on an unrelated domain.'
        });
        break;
      }
    }

    return { officialBrand: null, findings };
  }

  function analyzeUrl(rawInput) {
    const parsedResult = parseCandidateUrl(rawInput);
    if (!parsedResult.valid) {
      return {
        valid: false,
        input: String(rawInput || ''),
        error: parsedResult.error,
        score: 0,
        riskLevel: 'Low',
        findings: [],
        recommendations: []
      };
    }

    const { url, hadExplicitScheme, raw } = parsedResult;
    const hostname = url.hostname.toLowerCase();
    const parts = hostname.split('.').filter(Boolean);
    const tld = parts.length > 1 ? parts[parts.length - 1] : '';
    const regDomain = getRegistrableDomain(hostname);
    const pathAndQuery = (url.pathname || '') + (url.search || '') + (url.hash || '');

    const findings = [];
    let score = 0;

    function addFinding(severity, points, title, detail) {
      findings.push({ severity, points, title, detail });
      score += points;
    }

    if (url.username || url.password || raw.includes('@')) {
      addFinding(
        'high',
        35,
        'Deceptive "@" credential trick in URL',
        'URLs with "@" can disguise the real destination domain after the "@" symbol.'
      );
    }

    if (isIpHostname(hostname)) {
      addFinding(
        'high',
        35,
        'Uses a raw IP address instead of a domain name',
        'Legitimate websites rarely ask users to visit a bare IP address (' + hostname + ').'
      );
    }

    if (hostname.includes('xn--') || /[^\x00-\x7F]/.test(raw)) {
      addFinding(
        'high',
        30,
        'Internationalized / Punycode lookalike characters',
        'Non-ASCII or "xn--" encoded characters can mimic trusted letters (homograph attack).'
      );
    }

    const brandCheck = checkBrandImpersonation(hostname, pathAndQuery);
    for (const bf of brandCheck.findings) {
      addFinding(bf.severity, bf.points, bf.title, bf.detail);
    }

    if (Rules.URL_SHORTENERS.has(hostname) || Rules.URL_SHORTENERS.has(regDomain)) {
      addFinding(
        'medium',
        25,
        'Shortened URL hides final destination',
        'Short links (' + regDomain + ') obscure where you will actually land. Expand or verify before clicking.'
      );
    }

    if (Rules.SUSPICIOUS_TLDS.has(tld)) {
      addFinding(
        'medium',
        20,
        'High-risk top-level domain (.' + tld + ')',
        'The .' + tld + ' extension is frequently abused for disposable phishing and scam sites.'
      );
    }

    if (parts.length >= 4 && !isIpHostname(hostname)) {
      addFinding(
        'medium',
        16,
        'Excessive subdomains (' + parts.length + ' levels)',
        'Deeply nested subdomains are often used to make a malicious domain look like a trusted site.'
      );
    }

    const hyphenCount = (regDomain.split('.')[0].match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      addFinding(
        'medium',
        14,
        'Multiple hyphens in domain name',
        'Scam domains often combine words with hyphens (e.g., "secure-account-update").'
      );
    }

    const matchedTokens = Rules.SUSPICIOUS_URL_TOKENS.filter((tok) =>
      pathAndQuery.toLowerCase().includes(tok) || hostname.includes(tok)
    );
    if (matchedTokens.length > 0 && !brandCheck.officialBrand) {
      const tokenPoints = Math.min(24, 8 + matchedTokens.length * 5);
      addFinding(
        matchedTokens.length >= 2 ? 'medium' : 'low',
        tokenPoints,
        'Sensitive action keywords in URL',
        'Detected words often used in phishing URLs: ' + matchedTokens.slice(0, 5).join(', ') + '.'
      );
    }

    if (hadExplicitScheme && url.protocol === 'http:') {
      const hasAuthPath = matchedTokens.length > 0;
      addFinding(
        hasAuthPath ? 'high' : 'medium',
        hasAuthPath ? 22 : 12,
        'Unencrypted HTTP connection',
        'This link uses http:// instead of https://. Never enter passwords or payment info on an unencrypted site.'
      );
    }

    if (url.port && url.port !== '80' && url.port !== '443') {
      addFinding(
        'medium',
        15,
        'Non-standard network port (:' + url.port + ')',
        'Standard consumer websites use ports 80/443; unusual ports can indicate unofficial or compromised hosts.'
      );
    }

    if (raw.length > 100) {
      addFinding(
        'low',
        8,
        'Unusually long URL (' + raw.length + ' characters)',
        'Long query strings or redirect parameters are sometimes used to obfuscate phishing links.'
      );
    }

    const clampedScore = Math.max(0, Math.min(100, score));
    const riskLevel = getRiskLevel(clampedScore);

    const recommendations = buildUrlRecommendations(riskLevel, findings, brandCheck.officialBrand, regDomain);

    return {
      valid: true,
      input: raw,
      normalizedUrl: url.href,
      protocol: url.protocol.replace(':', ''),
      hostname,
      registrableDomain: regDomain,
      officialBrand: brandCheck.officialBrand,
      score: clampedScore,
      riskLevel,
      findings,
      recommendations
    };
  }

  function buildUrlRecommendations(riskLevel, findings, officialBrand, regDomain) {
    const tips = [];
    if (riskLevel === 'High') {
      tips.push('Do not click this link or enter any login, OTP, or payment details.');
      tips.push('If this claims to be from a bank or company, open their official app or type their known website manually.');
    } else if (riskLevel === 'Medium') {
      tips.push('Verify the sender independently before opening this URL.');
      tips.push('Inspect the domain name right before the first "/" (' + regDomain + ') to confirm it belongs to the real organization.');
    } else {
      if (officialBrand) {
        tips.push('Domain matches an official ' + officialBrand + ' address, though you should still double-check the sender context.');
      } else {
        tips.push('No strong technical phishing markers found, but always check HTTPS and avoid entering sensitive info from unexpected messages.');
      }
    }

    if (findings.some((f) => f.title.includes('Shortened'))) {
      tips.push('Use a URL expander or preview tool before visiting shortened links.');
    }

    return tips;
  }

  function extractUrlsFromText(text) {
    if (!text) return [];
    const regex = /(?:https?:\/\/|www\.)[^\s<>"{}|\\^`\[\]]+/gi;
    const rawMatches = text.match(regex) || [];
    const cleaned = rawMatches.map((m) => m.replace(/[),.;!?:'"]+$/, ''));
    return Array.from(new Set(cleaned));
  }

  return {
    analyzeUrl,
    extractUrlsFromText,
    getRiskLevel,
    isIpHostname,
    getRegistrableDomain,
    levenshtein
  };
}));
