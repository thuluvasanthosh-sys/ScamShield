(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScamShield = root.ScamShield || {};
    root.ScamShield.Rules = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const RISK_THRESHOLDS = {
    LOW_MAX: 24,
    MEDIUM_MAX: 59
  };

  const SUSPICIOUS_TLDS = new Set([
    'xyz', 'top', 'click', 'loan', 'work', 'gq', 'tk', 'ml', 'cf', 'ga',
    'cam', 'rest', 'bid', 'win', 'vip', 'party', 'review', 'country',
    'stream', 'download', 'racing', 'science', 'support', 'icu', 'buzz',
    'monster', 'cyou', 'cfd', 'sbs', 'shop', 'live', 'online', 'site'
  ]);

  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'cutt.ly', 'is.gd', 'ow.ly',
    'shorturl.at', 'rebrand.ly', 'goo.gl', 'tiny.cc', 'buff.ly', 'soo.gd',
    's.id', 'clck.ru', 'v.gd', 'lnkd.in'
  ]);

  const FREE_EMAIL_DOMAINS = new Set([
    'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com',
    'proton.me', 'protonmail.com', 'icloud.com', 'yandex.com', 'mail.com',
    'gmx.com', 'zoho.com'
  ]);

  const PROTECTED_BRANDS = [
    { name: 'PayPal', domains: ['paypal.com'] },
    { name: 'Amazon', domains: ['amazon.com', 'amazon.in', 'amazon.co.uk'] },
    { name: 'Google', domains: ['google.com', 'accounts.google.com', 'gmail.com'] },
    { name: 'Microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
    { name: 'Apple', domains: ['apple.com', 'icloud.com'] },
    { name: 'Netflix', domains: ['netflix.com'] },
    { name: 'Meta / Instagram', domains: ['instagram.com', 'facebook.com', 'meta.com'] },
    { name: 'WhatsApp', domains: ['whatsapp.com'] },
    { name: 'Chase', domains: ['chase.com'] },
    { name: 'Bank of America', domains: ['bankofamerica.com'] },
    { name: 'Wells Fargo', domains: ['wellsfargo.com'] },
    { name: 'Citibank', domains: ['citi.com', 'citibank.com'] },
    { name: 'FedEx', domains: ['fedex.com'] },
    { name: 'UPS', domains: ['ups.com'] },
    { name: 'USPS', domains: ['usps.com'] },
    { name: 'DHL', domains: ['dhl.com'] },
    { name: 'Coinbase', domains: ['coinbase.com'] },
    { name: 'Binance', domains: ['binance.com'] },
    { name: 'LinkedIn', domains: ['linkedin.com'] },
    { name: 'Indeed', domains: ['indeed.com'] },
    { name: 'IRS', domains: ['irs.gov'] },
    { name: 'Steam', domains: ['steampowered.com', 'steamcommunity.com'] },
    { name: 'Stripe', domains: ['stripe.com'] }
  ];

  const SUSPICIOUS_URL_TOKENS = [
    'login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'security',
    'update', 'suspend', 'suspended', 'locked', 'unlock', 'confirm', 'wallet',
    'connect', 'claim', 'bonus', 'reward', 'prize', 'refund', 'invoice',
    'kyc', 'webscr', 'auth', 'password', 'recover', 'billing', 'customs', 'parcel'
  ];

  const SCAM_KEYWORD_RULES = [
    {
      id: 'urgency_account_suspended',
      pattern: /\b(account\s+(has\s+been\s+)?(suspended|locked|restricted|compromised|disabled|frozen)|unusual\s+activity|unauthorized\s+(login|access|transaction)|verify\s+your\s+account\s+immediately)\b/gi,
      category: 'Urgency & Fear',
      weight: 22,
      reason: 'Uses fear of account suspension or unauthorized activity to rush your reaction.'
    },
    {
      id: 'urgency_time_pressure',
      pattern: /\b(act\s+now|within\s+\d+\s+(hours?|minutes?|hrs?)|expires?\s+(today|soon|in\s+\d+)|final\s+(warning|notice|reminder)|immediate\s+action\s+required|urgent\s+response\s+needed|last\s+chance)\b/gi,
      category: 'Urgency & Fear',
      weight: 16,
      reason: 'Creates artificial time pressure so you act before verifying.'
    },
    {
      id: 'credential_otp_request',
      pattern: /\b(share\s+(your\s+)?(otp|pin|password|passcode|cvv|ssn)|send\s+(me\s+)?(the\s+)?(code|otp|verification\s+code)|enter\s+your\s+(pin|password|ssn|card\s+details)|one[-\s]?time\s+password|2fa\s+code|seed\s+phrase|recovery\s+phrase|private\s+key)\b/gi,
      category: 'Credential & OTP Theft',
      weight: 30,
      reason: 'Asks for sensitive credentials, OTP codes, or wallet recovery phrases.'
    },
    {
      id: 'click_verify_link',
      pattern: /\b(click\s+(the\s+)?(link|here)\s+(below\s+)?to\s+(verify|confirm|claim|update|unlock|avoid)|verify\s+your\s+(identity|billing|payment|kyc)|confirm\s+your\s+details)\b/gi,
      category: 'Phishing Lure',
      weight: 20,
      reason: 'Directs you to a link to verify personal, banking, or account details.'
    },
    {
      id: 'untraceable_payment',
      pattern: /\b(gift\s+card|itunes\s+card|google\s+play\s+card|steam\s+card|wire\s+transfer|western\s+union|moneygram|bitcoin|crypto\s+wallet|usdt|trc20|erc20|zelle|cash\s*app\s+me)\b/gi,
      category: 'Untraceable Payment',
      weight: 24,
      reason: 'Requests or pushes payment methods that are hard or impossible to reverse.'
    },
    {
      id: 'prize_lottery_windfall',
      pattern: /\b(congratulations[,!]?\s+you('ve|\s+have)?\s+won|won\s+(a\s+)?(lottery|prize|jackpot|iphone|sweepstakes)|claim\s+your\s+(prize|reward|winnings|inheritance)|unclaimed\s+(funds|package|inheritance)|million\s+dollars)\b/gi,
      category: 'Prize & Windfall Scam',
      weight: 24,
      reason: 'Promises unexpected winnings, prizes, or free money.'
    },
    {
      id: 'delivery_customs_fee',
      pattern: /\b(package\s+(is\s+)?(held|pending|delayed|undeliverable)|customs\s+(fee|duty|clearance)|redelivery\s+fee|failed\s+delivery\s+attempt|incomplete\s+address)\b/gi,
      category: 'Delivery Smishing',
      weight: 18,
      reason: 'Mimics parcel delivery alerts to trick victims into paying small fees or entering card info.'
    },
    {
      id: 'investment_guaranteed_returns',
      pattern: /\b(guaranteed\s+(returns?|profit|income)|double\s+your\s+(money|crypto|investment)|risk[-\s]?free\s+investment|passive\s+income\s+daily|\d{2,3}%\s+(daily|weekly)\s+return|forex\s+signals?\s+vip)\b/gi,
      category: 'Investment Scam',
      weight: 24,
      reason: 'Promises unrealistic, guaranteed, or risk-free financial returns.'
    },
    {
      id: 'legal_tax_threat',
      pattern: /\b(arrest\s+warrant|legal\s+action\s+will\s+be\s+taken|irs\s+(notice|audit|refund)|tax\s+fraud|court\s+summons|police\s+case\s+filed)\b/gi,
      category: 'Impersonation & Coercion',
      weight: 22,
      reason: 'Uses fake government, tax, or legal threats to intimidate victims.'
    }
  ];

  const JOB_SCAM_RULES = [
    {
      id: 'job_upfront_fee',
      pattern: /\b(registration\s+fee|training\s+fee|application\s+fee|starter\s+kit\s+fee|equipment\s+fee|refundable\s+deposit|security\s+deposit|pay\s+to\s+(start|apply|activate)|buy\s+(your\s+)?(laptop|software|equipment)\s+from\s+our\s+vendor)\b/gi,
      category: 'Upfront Payment Trap',
      weight: 32,
      reason: 'Legitimate employers never ask candidates to pay fees or deposits to get hired.'
    },
    {
      id: 'job_messaging_app_interview',
      pattern: /\b(interview\s+(via|on|through)\s+(telegram|whatsapp|signal|hangouts|skype\s+text)|message\s+(our\s+)?(hr|recruiter|manager)\s+on\s+(telegram|whatsapp)|text[-\s]?only\s+interview|telegram\s+@\w+)\b/gi,
      category: 'Off-Platform Hiring',
      weight: 24,
      reason: 'Conducting hiring or interviews solely over Telegram/WhatsApp is a major fake-job signal.'
    },
    {
      id: 'job_unrealistic_pay',
      pattern: /\b(\$\d{3,4}\s*(per|\/|a)\s*(day|hour)|earn\s+\$?\d{3,5}\s*(daily|weekly|per\s+week)\s*(working\s+from\s+home)?|make\s+\$?\d{3,4}\s+a\s+day|100%\s+guaranteed\s+income)\b/gi,
      category: 'Unrealistic Compensation',
      weight: 22,
      reason: 'Advertises unusually high pay for minimal hours or entry-level work.'
    },
    {
      id: 'job_no_experience_easy',
      pattern: /\b(no\s+(experience|skills?|interview)\s+(needed|required)|hired\s+immediately|instant\s+job\s+offer|work\s+\d{1,2}\s*(mins?|minutes?|hours?)\s*(a|per)\s*day\s+from\s+home|data\s+entry\s+from\s+home\s+\$\d+)\b/gi,
      category: 'Low-Barrier Bait',
      weight: 18,
      reason: 'Promises instant hiring or high pay with zero experience or formal screening.'
    },
    {
      id: 'job_task_scam',
      pattern: /\b(like\s+and\s+subscribe\s+(videos|tasks)|review\s+(products|apps|hotels)\s+for\s+commission|recharge\s+(your\s+)?(account|balance)\s+to\s+unlock\s+(tasks|orders)|task\s+commission|crypto\s+salary\s+tasks)\b/gi,
      category: 'Task / Optimization Scam',
      weight: 28,
      reason: 'Matches "task scam" patterns that lure workers into depositing money to unlock fake commissions.'
    },
    {
      id: 'job_check_or_reship_mule',
      pattern: /\b(deposit\s+(this|the)\s+check\s+and\s+(send|wire|transfer)|receive\s+and\s+forward\s+(packages|parcels)|reshipping\s+agent|process\s+payments?\s+through\s+your\s+(personal\s+)?bank)\b/gi,
      category: 'Fake Check / Money Mule',
      weight: 34,
      reason: 'Involves cashing checks or reshipping goods/money, a classic fake-check or money-mule scheme.'
    },
    {
      id: 'job_sensitive_id_early',
      pattern: /\b(send\s+(a\s+photo\s+of\s+)?(your\s+)?(ssn|social\s+security|passport|driver'?s\s+license|bank\s+account\s+number)\s+(to\s+complete\s+application|before\s+interview|immediately)|onboarding\s+requires\s+bank\s+login)\b/gi,
      category: 'Identity Harvesting',
      weight: 28,
      reason: 'Requests SSN, ID photos, or bank details before a verified interview or offer.'
    },
    {
      id: 'job_free_email_recruiter',
      pattern: /\b(hr|recruit(er|ing)?|hiring\s+manager|careers?)[\w.\-+]*@(gmail|yahoo|outlook|hotmail|aol|protonmail|mail)\.com\b/gi,
      category: 'Unofficial Recruiter Email',
      weight: 18,
      reason: 'Recruiter uses a free consumer email address instead of an official company domain.'
    }
  ];

  const JOB_CONTEXT_HINT = /\b(job\s+offer|hiring|recruiter|remote\s+(work|position|job)|salary|hourly|part[-\s]?time|full[-\s]?time|interview|onboarding|resume|cv|employment|freelance\s+role|data\s+entry|work\s+from\s+home)\b/i;

  return {
    RISK_THRESHOLDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    FREE_EMAIL_DOMAINS,
    PROTECTED_BRANDS,
    SUSPICIOUS_URL_TOKENS,
    SCAM_KEYWORD_RULES,
    JOB_SCAM_RULES,
    JOB_CONTEXT_HINT
  };
}));
