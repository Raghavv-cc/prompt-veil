/**
 * PromptVeil Core Engine
 * Zero-dependency, deterministic, reversible PII & secret sanitizer.
 * Works identically in browsers (window.PromptVeilEngine) and Node.js (module.exports).
 */
(function (root, factory) {
  if (typeof module !== "undefined" && module.exports) {
    module.exports = factory();
  } else {
    root.PromptVeilEngine = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const DEFAULT_OPTIONS = {
    secrets: true,
    emails: true,
    cards: true,
    govIds: true,
    phones: true,
    ips: true,
    amounts: false,
    customTerms: [],
  };

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function passesLuhn(raw) {
    const digits = raw.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  function isValidIPv4(ip) {
    const parts = ip.split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => {
      if (p.length > 1 && p.startsWith("0")) return false;
      const n = Number(p);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }

  function isLikelyPhone(raw) {
    const digits = raw.replace(/\D/g, "");
    if (digits.length < 10 || digits.length > 15) return false;
    // Avoid matching ISO dates like 2026-12-26 or repeated single digits
    if (/^\d{4}[-/.]\d{2}[-/.]\d{2}$/.test(raw.trim())) return false;
    if (/^(\d)\1+$/.test(digits)) return false;
    return true;
  }

  function collectMatches(text, regex, category, priority, validator) {
    const results = [];
    let match;
    regex.lastIndex = 0;
    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      if (!value) {
        regex.lastIndex++;
        continue;
      }
      if (!validator || validator(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          category,
          priority,
          value,
        });
      }
    }
    return results;
  }

  function resolveSpans(candidates) {
    // Prefer higher-priority categories, then longer matches, then earlier positions
    const sorted = candidates.slice().sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      const lenDiff = b.end - b.start - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const accepted = [];
    for (const span of sorted) {
      const overlaps = accepted.some(
        (other) => span.start < other.end && span.end > other.start
      );
      if (!overlaps) accepted.push(span);
    }
    return accepted.sort((a, b) => a.start - b.start);
  }

  function sanitize(text, userOptions) {
    const opts = Object.assign({}, DEFAULT_OPTIONS, userOptions || {});
    if (!text) {
      return {
        sanitized: "",
        vault: {},
        counts: {},
        totalMasked: 0,
      };
    }

    const candidates = [];

    // 1. Custom names, brands, or confidential keywords (highest priority)
    const customList = Array.isArray(opts.customTerms)
      ? opts.customTerms
      : String(opts.customTerms || "")
          .split(/[\n,]/)
          .map((s) => s.trim())
          .filter(Boolean);

    const uniqueCustom = Array.from(new Set(customList)).sort(
      (a, b) => b.length - a.length
    );
    for (const term of uniqueCustom) {
      if (term.length < 2) continue;
      const re = new RegExp(`(?<![\\w])${escapeRegExp(term)}(?![\\w])`, "gi");
      candidates.push(...collectMatches(text, re, "CUSTOM", 1));
    }

    // 2. API Keys, Bearer Tokens & Secrets
    if (opts.secrets) {
      const secretRegex =
        /\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._-]{20,})\b/g;
      candidates.push(...collectMatches(text, secretRegex, "SECRET", 2));
    }

    // 3. Email addresses
    if (opts.emails) {
      const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
      candidates.push(...collectMatches(text, emailRegex, "EMAIL", 3));
    }

    // 4. Payment cards (verified via Luhn algorithm)
    if (opts.cards) {
      const cardRegex = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
      candidates.push(
        ...collectMatches(text, cardRegex, "CARD", 4, passesLuhn)
      );
    }

    // 5. Government / Tax IDs (US SSN, India PAN, 12-digit spaced IDs like Aadhaar)
    if (opts.govIds) {
      const govIdRegex =
        /\b(?:\d{3}-\d{2}-\d{4}|[A-Z]{5}\d{4}[A-Z]|\d{4}[\s-]\d{4}[\s-]\d{4})\b/g;
      candidates.push(...collectMatches(text, govIdRegex, "ID", 5));
    }

    // 6. Phone numbers (international & local formats)
    if (opts.phones) {
      const phoneRegex =
        /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,5}[\s.-])\d{3,5}[\s.-]?\d{3,5}(?!\d)|(?<!\d)\+\d{10,15}(?!\d)/g;
      candidates.push(
        ...collectMatches(text, phoneRegex, "PHONE", 6, isLikelyPhone)
      );
    }

    // 7. IPv4 addresses
    if (opts.ips) {
      const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
      candidates.push(...collectMatches(text, ipRegex, "IP", 7, isValidIPv4));
    }

    // 8. Currency amounts (optional)
    if (opts.amounts) {
      const amountRegex =
        /(?:₹|\$|€|£|USD|INR|EUR|GBP)\s?\d{1,3}(?:[,\d]*)(?:\.\d{1,2})?\b/gi;
      candidates.push(...collectMatches(text, amountRegex, "AMOUNT", 8));
    }

    const spans = resolveSpans(candidates);
    const valueToToken = new Map();
    const counters = {};
    const vault = {};
    const counts = {};

    let output = "";
    let cursor = 0;

    for (const span of spans) {
      output += text.slice(cursor, span.start);
      const key = `${span.category}:${span.value.toLowerCase()}`;
      let token = valueToToken.get(key);
      if (!token) {
        counters[span.category] = (counters[span.category] || 0) + 1;
        token = `[[${span.category}_${counters[span.category]}]]`;
        valueToToken.set(key, token);
        vault[token] = span.value;
      }
      counts[span.category] = (counts[span.category] || 0) + 1;
      output += token;
      cursor = span.end;
    }

    output += text.slice(cursor);

    return {
      sanitized: output,
      vault,
      counts,
      totalMasked: spans.length,
    };
  }

  function restore(aiResponse, vault) {
    if (!aiResponse || !vault) return aiResponse || "";
    return aiResponse.replace(/\[\[[A-Z]+_\d+\]\]/g, (token) => {
      return Object.prototype.hasOwnProperty.call(vault, token)
        ? vault[token]
        : token;
    });
  }

  return {
    DEFAULT_OPTIONS,
    sanitize,
    restore,
    passesLuhn,
    isValidIPv4,
  };
});
