const test = require("node:test");
const assert = require("node:assert/strict");
const engine = require("../src/engine.js");

test("masks emails, phones, gov IDs, secrets, and restores identically", () => {
  const input =
    "Contact Maya at maya@example.com or +1-415-555-0199. Tax ID: ABCDE1234F. Key: sk-proj-1234567890abcdef1234.";
  const res = engine.sanitize(input, { customTerms: ["Maya"] });

  assert.equal(res.sanitized.includes("maya@example.com"), false);
  assert.equal(res.sanitized.includes("+1-415-555-0199"), false);
  assert.equal(res.sanitized.includes("ABCDE1234F"), false);
  assert.equal(res.sanitized.includes("sk-proj-1234567890abcdef1234"), false);
  assert.equal(res.sanitized.includes("Maya"), false);

  const restored = engine.restore(res.sanitized, res.vault);
  assert.equal(restored, input);
});

test("reuses the same placeholder for duplicate occurrences", () => {
  const input = "Email a@b.co and cc a@b.co immediately.";
  const res = engine.sanitize(input);
  assert.equal(res.sanitized, "Email [[EMAIL_1]] and cc [[EMAIL_1]] immediately.");
  assert.equal(Object.keys(res.vault).length, 1);
});

test("uses Luhn validation so normal long numbers are not falsely masked as cards", () => {
  const notACard = "Order reference: 1234 5678 9012 3456";
  const res = engine.sanitize(notACard, { phones: false });
  assert.equal(res.totalMasked, 0);
});

test("validates IPv4 octets properly", () => {
  const text = "Valid IP 10.0.0.42 and invalid version 999.1.2.3.";
  const res = engine.sanitize(text);
  assert.equal(res.sanitized, "Valid IP [[IP_1]] and invalid version 999.1.2.3.");
});

test("restores tokens safely inside AI-rewritten prose", () => {
  const input = "Client: Acme Corp (billing@acme.io)";
  const { vault } = engine.sanitize(input, { customTerms: ["Acme Corp"] });
  const aiDraft = "Dear [[CUSTOM_1]], we sent the receipt to [[EMAIL_1]].";
  assert.equal(
    engine.restore(aiDraft, vault),
    "Dear Acme Corp, we sent the receipt to billing@acme.io."
  );
});
