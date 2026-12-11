(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScamShield = root.ScamShield || {};
    root.ScamShield.Examples = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const COMMON_SCAMS = [
    {
      id: 'bank-phishing',
      title: 'Bank Account Suspension Phishing',
      badge: 'Phishing',
      mode: 'message',
      summary: 'Creates false urgency about an unauthorized login and pushes a lookalike domain.',
      sampleUrl: 'http://paypa1-secure-verify.xyz/login/confirm',
      sampleText:
        'URGENT SECURITY ALERT: Your PayPal account has been suspended due to unusual activity. Act now within 24 hours and click the link below to verify your account immediately or access will be permanently locked: http://paypa1-secure-verify.xyz/login/confirm',
      redFlags: [
        'Artificial 24-hour deadline & account suspension threat',
        'Typosquatted lookalike domain ("paypa1") on high-risk .xyz TLD',
        'Insecure http:// link asking to confirm login credentials'
      ]
    },
    {
      id: 'fake-job-offer',
      title: 'Fake Remote Job & Upfront Fee Scam',
      badge: 'Fake Job',
      mode: 'job',
      summary: 'Offers unrealistic remote pay with no experience, moves to Telegram, and asks for a fee.',
      sampleUrl: '',
      sampleText:
        'Congratulations! You are hired immediately for a Remote Data Entry Specialist role paying $450 per day with no experience needed. Our hiring manager hr.careers.global@gmail.com will conduct a text-only interview via Telegram @hr_fasttrack. Note: A refundable $85 starter kit fee is required to activate your onboarding portal.',
      redFlags: [
        'Unrealistic daily pay ($450/day) with no experience or real interview',
        'Recruiter uses a free @gmail.com address and Telegram chat',
        'Requests an upfront "refundable" starter kit / onboarding fee'
      ]
    },
    {
      id: 'delivery-smishing',
      title: 'Package Delivery / Customs Fee SMS',
      badge: 'Smishing',
      mode: 'message',
      summary: 'Pretends a parcel is held at customs and uses a shortened or fake tracking link.',
      sampleUrl: 'https://bit.ly/3parcel-customs-check',
      sampleText:
        'USPS Notice: Your package is held due to an incomplete address and unpaid customs fee ($2.99). Final reminder: confirm your details within 12 hours to avoid return: https://bit.ly/3parcel-customs-check',
      redFlags: [
        'Shortened URL hides the real website destination',
        'Small "customs fee" lure designed to steal credit card details',
        'Claims a 12-hour final reminder deadline'
      ]
    },
    {
      id: 'otp-takeover',
      title: 'OTP / Account Takeover Scam',
      badge: 'Account Theft',
      mode: 'message',
      summary: 'Tricks victims into forwarding a one-time verification code to hijack accounts.',
      sampleUrl: '',
      sampleText:
        'Hi, this is bank fraud support. An unauthorized transaction of $1,250 was detected. To cancel it, please reply immediately and share your OTP verification code sent to your phone.',
      redFlags: [
        'Asks you to share a one-time password (OTP)',
        'Real support teams never ask for SMS/2FA codes',
        'Uses panic over a large fake transaction'
      ]
    },
    {
      id: 'crypto-task',
      title: 'Task Commission & Crypto Returns Scam',
      badge: 'Crypto / Task',
      mode: 'job',
      summary: 'Combines easy online tasks with crypto deposits or guaranteed daily profit.',
      sampleUrl: 'https://coinbase-vip-bonus.top/claim',
      sampleText:
        'Part-time online job: Earn $800 weekly by liking and reviewing apps from home for 30 minutes a day! Recharge your account balance with USDT to unlock higher task commission and guaranteed returns: https://coinbase-vip-bonus.top/claim',
      redFlags: [
        'Requires depositing crypto (USDT) to "unlock" job tasks',
        'Promises guaranteed returns and high pay for 30 mins/day',
        'Impersonates Coinbase on a suspicious .top domain'
      ]
    },
    {
      id: 'safe-reference',
      title: 'Legitimate Message (Safe Reference)',
      badge: 'Safe Example',
      mode: 'message',
      summary: 'Example of a normal, non-scam message so you can compare how Low Risk looks.',
      sampleUrl: 'https://github.com/features',
      sampleText:
        'Hey Alex, thanks for sending over the project notes! I uploaded the updated agenda on GitHub (https://github.com/features). Let me know if Thursday at 3 PM works for our team sync.',
      redFlags: [
        'No urgency threats, credential requests, or upfront fees',
        'Clean HTTPS URL pointing to a genuine domain'
      ]
    }
  ];

  const SAFETY_TIPS = [
    {
      title: 'Check the Domain Before the First "/"',
      description: 'In "https://paypal.verify-user.xyz/login", the real domain is verify-user.xyz — not PayPal.'
    },
    {
      title: 'Never Pay to Get Paid',
      description: 'Real employers do not charge training, equipment, or onboarding fees, nor ask you to deposit checks and wire money back.'
    },
    {
      title: 'Guard Your OTP & Recovery Phrases',
      description: 'A 6-digit OTP or crypto seed phrase gives an attacker full access. Never share it with anyone, even "support".'
    },
    {
      title: 'Switch to an Official Channel',
      description: 'Instead of clicking links in texts or emails, open the company’s official app or type its address yourself.'
    }
  ];

  const EMERGENCY_STEPS = [
    'Stop communicating immediately and do not send any further payments or codes.',
    'If you clicked a link and entered a password, change that password immediately (and anywhere else you reused it) and enable 2FA.',
    'If you shared bank, card, or gift card details, call your bank’s official fraud line right away to freeze or replace the card.',
    'Keep screenshots of messages, URLs, and receipts to report to local cybercrime authorities or the FTC/ActionFraud.'
  ];

  return {
    COMMON_SCAMS,
    SAFETY_TIPS,
    EMERGENCY_STEPS
  };
}));
