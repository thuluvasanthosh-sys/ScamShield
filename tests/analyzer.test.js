'use strict';

const assert = require('assert');
const UrlAnalyzer = require('../src/engine/urlAnalyzer');
const MessageAnalyzer = require('../src/engine/messageAnalyzer');
const Examples = require('../src/engine/examples');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log('PASS:', name);
  } catch (err) {
    failed += 1;
    console.error('FAIL:', name, '->', err.message);
  }
}

// URL analyzer tests
test('Legitimate HTTPS URL scores Low risk', () => {
  const res = UrlAnalyzer.analyzeUrl('https://www.google.com/search?q=security');
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'Low');
  assert.ok(res.score <= 24, 'Expected score <= 24, got ' + res.score);
  assert.strictEqual(res.officialBrand, 'Google');
});

test('Unrelated domain containing substring like pineapple-recipes.com is not flagged as Apple', () => {
  const res = UrlAnalyzer.analyzeUrl('https://pineapple-recipes.com/smoothies');
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'Low');
  assert.strictEqual(res.findings.length, 0);
});

test('Typosquatted brand + suspicious TLD + HTTP scores High risk', () => {
  const res = UrlAnalyzer.analyzeUrl('http://paypa1-secure-verify.xyz/login/confirm');
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'High');
  assert.ok(res.score >= 60, 'Expected score >= 60, got ' + res.score);
  assert.ok(res.findings.some((f) => f.title.includes('PayPal')));
});

test('Raw IP address URL with login path scores High/Medium risk', () => {
  const res = UrlAnalyzer.analyzeUrl('http://192.168.1.50/verify/wallet');
  assert.strictEqual(res.valid, true);
  assert.ok(res.score >= 60, 'Expected score >= 60, got ' + res.score);
  assert.strictEqual(res.riskLevel, 'High');
});

test('URL with "@" credential trick is flagged', () => {
  const res = UrlAnalyzer.analyzeUrl('https://paypal.com@evil-login.top/signin');
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'High');
  assert.ok(res.findings.some((f) => f.title.includes('@')));
});

test('Shortened URL scores at least Medium risk', () => {
  const res = UrlAnalyzer.analyzeUrl('https://bit.ly/3parcel-check');
  assert.strictEqual(res.valid, true);
  assert.ok(res.score >= 25, 'Expected score >= 25, got ' + res.score);
  assert.ok(res.riskLevel === 'Medium' || res.riskLevel === 'High');
});

test('Empty or malformed URL returns invalid', () => {
  const empty = UrlAnalyzer.analyzeUrl('   ');
  assert.strictEqual(empty.valid, false);
  const bad = UrlAnalyzer.analyzeUrl('not a valid domain');
  assert.strictEqual(bad.valid, false);
});

test('URL extraction trims trailing punctuation', () => {
  const urls = UrlAnalyzer.extractUrlsFromText('Check https://bit.ly/3xyz, or www.example.com.');
  assert.deepStrictEqual(urls, ['https://bit.ly/3xyz', 'www.example.com']);
});

// Message & job analyzer tests
test('Normal friendly message scores Low risk', () => {
  const res = MessageAnalyzer.analyzeMessage(
    'Hey, are we still meeting for coffee at 5 PM near the library?'
  );
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'Low');
  assert.strictEqual(res.highlights.length, 0);
});

test('Legitimate job inquiry scores Low risk', () => {
  const res = MessageAnalyzer.analyzeMessage(
    'Thank you for applying for the Software Engineer role at Northwind. Please schedule a Zoom interview using our official careers portal.',
    { jobMode: true }
  );
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'Low');
});

test('Fake job offer with upfront fee + Telegram + unrealistic pay scores High risk', () => {
  const jobExample = Examples.COMMON_SCAMS.find((s) => s.id === 'fake-job-offer');
  const res = MessageAnalyzer.analyzeMessage(jobExample.sampleText, { jobMode: true });
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'High');
  assert.ok(res.findings.jobRedFlags.length >= 3);
  assert.ok(res.recommendations.length >= 2);
});

test('Bank phishing example scores High risk and extracts embedded URL', () => {
  const bankExample = Examples.COMMON_SCAMS.find((s) => s.id === 'bank-phishing');
  const res = MessageAnalyzer.analyzeMessage(bankExample.sampleText);
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.riskLevel, 'High');
  assert.strictEqual(res.findings.urls.length, 1);
  assert.strictEqual(res.findings.urls[0].riskLevel, 'High');
});

test('All scam examples match expected risk profile', () => {
  for (const example of Examples.COMMON_SCAMS) {
    const res = MessageAnalyzer.analyzeMessage(example.sampleText, {
      jobMode: example.mode === 'job'
    });
    assert.strictEqual(res.valid, true);
    if (example.id === 'safe-reference') {
      assert.strictEqual(res.riskLevel, 'Low', 'Expected safe-reference to be Low');
    } else {
      assert.ok(
        res.riskLevel === 'Medium' || res.riskLevel === 'High',
        'Expected ' + example.id + ' to be Medium or High, got ' + res.riskLevel
      );
    }
  }
});

test('Highlight spans are strictly non-overlapping and ordered', () => {
  const text = 'Act now! Your account has been suspended. Share your OTP and click the link below to verify your account immediately.';
  const res = MessageAnalyzer.analyzeMessage(text);
  for (let i = 1; i < res.highlights.length; i += 1) {
    assert.ok(
      res.highlights[i].start >= res.highlights[i - 1].end,
      'Highlight spans overlap'
    );
  }
});

console.log('\nSummary:', passed, 'passed,', failed, 'failed');
if (failed > 0) {
  process.exit(1);
}
