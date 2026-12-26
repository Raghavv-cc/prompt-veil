# PromptVeil

**A 100% client-side, reversible privacy shield for AI chats.**

Mask personal info, client names, government IDs, payment cards, and API keys *before* pasting text into ChatGPT, Gemini, or Claude—then paste the AI's reply back in to restore your real details in one click.

> **Zero Servers · Zero Tracking · Zero Dependencies**  
> All detection and restoration runs strictly in your browser tab. Refreshing the page clears the local token vault completely.

## Live Demo

Open the live web app on GitHub Pages:  
https://Raghavv-cc.github.io/prompt-veil/

## Why PromptVeil?

Every day, people paste contracts, resumes, customer emails, invoices, and code snippets into AI tools—accidentally exposing sensitive personal or business data. Standard redactors replace values with `[REDACTED]`, forcing you to manually fix the AI's response afterward.

**PromptVeil makes privacy reversible:**

1. **Sanitize:** `aarav@company.io` → `[[EMAIL_1]]`, `Northstar Labs` → `[[CUSTOM_1]]`
2. **Prompt any AI safely** with the masked text.
3. **Restore:** Paste the AI's reply back into PromptVeil and instantly swap your real details back in.

## What It Detects

- **Custom Names & Brands:** Comma-separated names, clients, or confidential project terms
- **API Keys & Secrets:** OpenAI (`sk-...`), GitHub (`ghp_...`), Google (`AIza...`), AWS (`AKIA...`), Slack, and Bearer tokens
- **Email Addresses & Phone Numbers:** International and local formats
- **Payment Cards:** Validated using the Luhn checksum to avoid false positives
- **Government & Tax IDs:** US SSN, India PAN, and standalone 12-digit spaced IDs (e.g., Aadhaar)
- **IPv4 Addresses** (octet-validated) & optional **Currency Amounts**

## Local Usage & Testing

No build step or `npm install` required. Open `index.html` directly in any browser, or run the automated test suite with Node 18+:

    node --test tests/engine.test.js

You can also import `src/engine.js` directly inside Node.js scripts or browser extensions:

    const { sanitize, restore } = require("./src/engine.js");
    const { sanitized, vault } = sanitize("Email Priya at priya@example.com", { customTerms: ["Priya"] });
    const finalReply = restore("Hi [[CUSTOM_1]], replying to [[EMAIL_1]].", vault);

## Contributing

Pull requests are welcome—especially new regional ID detectors (with unit tests), browser extension wrappers, and localization. Please run `node --test` before opening a PR.

## License

MIT
