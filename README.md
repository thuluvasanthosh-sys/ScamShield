<<<<<<< HEAD
# ScamShield – Online Scam & Message Safety Checker

ScamShield is a privacy-first, client-side web application that helps users inspect suspicious URLs, detect scam wording in messages, identify fake job offer red flags, view a calibrated **Low / Medium / High** risk score, read tailored safety recommendations, and explore common online scam examples.

## Features

- **Suspicious Website URL Checker**: Flags brand impersonation and typosquatting (`paypa1`, lookalike domains), raw IP hosts, `@` credential tricks, Punycode/homoglyph characters, URL shorteners, high-risk TLDs (`.xyz`, `.top`, `.click`, etc.), excessive subdomains, insecure `http://` auth links, and phishing URL keywords.
- **Scam Message & Keyword Detection**: Scans SMS, email, and chat messages for urgency threats, OTP/password/seed-phrase harvesting, delivery customs lures, gift card/crypto payment demands, investment promises, and legal impersonation, while automatically extracting and scanning embedded URLs.
- **Fake Job Offer Warning Signs**: Identifies upfront training/equipment fees, Telegram/WhatsApp-only interviews, unrealistic daily pay, "no experience" instant-hiring traps, task/optimization deposit scams, fake-check/reshipping mule roles, and free consumer recruiter emails.
- **Risk Score Dashboard (Low, Medium, High)**: Visual 0–100 gauge categorized into **Low (0–24)**, **Medium (25–59)**, and **High (60–100)** with inline phrase highlighting and technical breakdown.
- **Safety Tips & Incident Response**: Dynamic recommendations tailored to each scan plus core safety rules and emergency steps if someone already clicked or replied.
- **Common Online Scams Library**: Interactive real-world style scam examples with one-click **Test in Scanner**.

## Project Structure

```text
scamshield/
├── index.html                  # Main application page
├── styles.css                  # Responsive dark-slate UI styling
├── README.md                   # Documentation
├── src/
│   ├── app.js                  # UI state, safe DOM rendering, history & examples
│   └── engine/
│       ├── rules.js            # Scam lexicons, brand list, TLDs, job scam rules
│       ├── urlAnalyzer.js      # URL parsing, typosquatting & structural checks
│       ├── messageAnalyzer.js  # Message, job red-flag, and combined risk scoring
│       └── examples.js         # Common scam examples & safety guidance
└── tests/
    └── analyzer.test.js        # Automated Node.js unit tests
```

## Running the App

No build step or external dependencies are required:

1. Open `index.html` directly in any modern browser (Chrome, Edge, Firefox), **or**
2. Serve the folder with any static server.

## Running the Tests

Using Node.js:

```powershell
node tests/analyzer.test.js
```
=======
# ScamShield
ScamShield is a website that helps users identify potentially fraudulent messages, suspicious links, fake job offers, and online scams before they become victims.
>>>>>>> 0557a2771d290a589ee72605dae95b0bd84a3194
