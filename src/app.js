(function () {
  "use strict";

  const engine = window.PromptVeilEngine;
  let activeVault = {};
  let revealSecrets = false;

  const rawInput = document.getElementById("rawInput");
  const safeOutput = document.getElementById("safeOutput");
  const aiInput = document.getElementById("aiInput");
  const restoredOutput = document.getElementById("restoredOutput");
  const customTermsInput = document.getElementById("customTerms");
  const summaryChips = document.getElementById("summaryChips");
  const vaultBody = document.getElementById("vaultBody");
  const vaultEmpty = document.getElementById("vaultEmpty");
  const revealBtn = document.getElementById("revealVaultBtn");

  const toggles = {
    emails: document.getElementById("optEmails"),
    phones: document.getElementById("optPhones"),
    cards: document.getElementById("optCards"),
    govIds: document.getElementById("optGovIds"),
    secrets: document.getElementById("optSecrets"),
    ips: document.getElementById("optIps"),
    amounts: document.getElementById("optAmounts"),
  };

  function getOptions() {
    return {
      emails: toggles.emails.checked,
      phones: toggles.phones.checked,
      cards: toggles.cards.checked,
      govIds: toggles.govIds.checked,
      secrets: toggles.secrets.checked,
      ips: toggles.ips.checked,
      amounts: toggles.amounts.checked,
      customTerms: customTermsInput.value,
    };
  }

  function renderVault() {
    const entries = Object.entries(activeVault);
    vaultBody.innerHTML = "";
    vaultEmpty.style.display = entries.length ? "none" : "block";

    for (const [token, original] of entries) {
      const tr = document.createElement("tr");
      const tdToken = document.createElement("td");
      tdToken.textContent = token;

      const tdVal = document.createElement("td");
      tdVal.textContent = revealSecrets
        ? original
        : "•".repeat(Math.min(14, Math.max(6, original.length)));

      tr.appendChild(tdToken);
      tr.appendChild(tdVal);
      vaultBody.appendChild(tr);
    }
  }

  function runSanitize() {
    const result = engine.sanitize(rawInput.value, getOptions());
    activeVault = result.vault;
    safeOutput.value = result.sanitized;

    summaryChips.innerHTML = "";
    if (result.totalMasked === 0) {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = "0 sensitive items detected";
      summaryChips.appendChild(chip);
    } else {
      const totalChip = document.createElement("span");
      totalChip.className = "chip";
      totalChip.textContent = `${result.totalMasked} item${result.totalMasked === 1 ? "" : "s"} masked`;
      summaryChips.appendChild(totalChip);

      for (const [cat, count] of Object.entries(result.counts)) {
        const chip = document.createElement("span");
        chip.className = "chip";
        chip.textContent = `${cat}: ${count}`;
        summaryChips.appendChild(chip);
      }
    }

    renderVault();
    runRestore();
  }

  function runRestore() {
    restoredOutput.value = engine.restore(aiInput.value, activeVault);
  }

  function flashButton(btn, label) {
    const original = btn.textContent;
    btn.textContent = label;
    setTimeout(() => {
      btn.textContent = original;
    }, 1400);
  }

  document.getElementById("copySafeBtn").addEventListener("click", (e) => {
    if (!safeOutput.value) return;
    navigator.clipboard.writeText(safeOutput.value).then(() => {
      flashButton(e.target, "Copied!");
    });
  });

  document.getElementById("copyRestoredBtn").addEventListener("click", (e) => {
    if (!restoredOutput.value) return;
    navigator.clipboard.writeText(restoredOutput.value).then(() => {
      flashButton(e.target, "Copied!");
    });
  });

  revealBtn.addEventListener("click", () => {
    revealSecrets = !revealSecrets;
    revealBtn.textContent = revealSecrets ? "Hide Real Values" : "Reveal Real Values";
    renderVault();
  });

  document.getElementById("loadDemoBtn").addEventListener("click", () => {
    customTermsInput.value = "Aarav Mehta, Northstar Labs";
    toggles.amounts.checked = true;
    rawInput.value = [
      "Please draft a polite follow-up email for this client invoice:",
      "",
      "Client: Aarav Mehta (Northstar Labs)",
      "Email: aarav.mehta@northstarlabs.io",
      "Phone: +91 98450 12345",
      "PAN: ABCDE1234F",
      "Amount Due: ₹48,500",
      "Server IP: 192.168.14.22",
      "API Key (do not share): sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e",
    ].join("\n");

    runSanitize();

    aiInput.value = [
      "Subject: Friendly Reminder — Invoice for [[CUSTOM_2]]",
      "",
      "Hi [[CUSTOM_1]],",
      "",
      "Hope you're doing well. Just following up on the pending balance of [[AMOUNT_1]] linked to tax ID [[ID_1]].",
      "Feel free to reply to [[EMAIL_1]] or call me at [[PHONE_1]] if you need anything else.",
    ].join("\n");

    runRestore();
  });

  document.getElementById("clearAllBtn").addEventListener("click", () => {
    rawInput.value = "";
    aiInput.value = "";
    customTermsInput.value = "";
    runSanitize();
  });

  rawInput.addEventListener("input", runSanitize);
  customTermsInput.addEventListener("input", runSanitize);
  aiInput.addEventListener("input", runRestore);
  Object.values(toggles).forEach((el) => el.addEventListener("change", runSanitize));

  runSanitize();
})();
