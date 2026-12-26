(() => {
  const loginView = document.querySelector("#loginView");
  const dashboardView = document.querySelector("#dashboardView");
  const loginForm = document.querySelector("#loginForm");
  const passcodeInput = document.querySelector("#passcodeInput");
  const loginError = document.querySelector("#loginError");
  const refreshBtn = document.querySelector("#refreshBtn");
  const exportCsvBtn = document.querySelector("#exportCsvBtn");
  const logoutBtn = document.querySelector("#logoutBtn");
  const leadCount = document.querySelector("#leadCount");
  const inquiryList = document.querySelector("#inquiryList");
  const filterBar = document.querySelector("#filterBar");
  const searchInput = document.querySelector("#searchInput");
  const portalBrand = document.querySelector("#portalBrand");
  const persistenceNotice = document.querySelector("#persistenceNotice");

  const portalTabs = document.querySelector("#portalTabs");
  const inquiriesTab = document.querySelector("#inquiriesTab");
  const settingsTab = document.querySelector("#settingsTab");
  const securityTab = document.querySelector("#securityTab");

  const settingsForm = document.querySelector("#settingsForm");
  const cfgBrandName = document.querySelector("#cfgBrandName");
  const cfgNotifyChannel = document.querySelector("#cfgNotifyChannel");
  const cfgWhatsappNumber = document.querySelector("#cfgWhatsappNumber");
  const cfgContactEmail = document.querySelector("#cfgContactEmail");
  const cfgGmailUser = document.querySelector("#cfgGmailUser");
  const cfgNotifyEmail = document.querySelector("#cfgNotifyEmail");
  const cfgGmailPass = document.querySelector("#cfgGmailPass");
  const gmailPassHint = document.querySelector("#gmailPassHint");
  const cfgWaPhoneId = document.querySelector("#cfgWaPhoneId");
  const cfgWaTo = document.querySelector("#cfgWaTo");
  const cfgWaToken = document.querySelector("#cfgWaToken");
  const waTokenHint = document.querySelector("#waTokenHint");
  const settingsFeedback = document.querySelector("#settingsFeedback");
  const saveSettingsBtn = document.querySelector("#saveSettingsBtn");
  const testGmailBtn = document.querySelector("#testGmailBtn");
  const testWaBtn = document.querySelector("#testWaBtn");
  const clearGmailPassBtn = document.querySelector("#clearGmailPassBtn");
  const clearWaTokenBtn = document.querySelector("#clearWaTokenBtn");

  const passcodeForm = document.querySelector("#passcodeForm");
  const curPassInput = document.querySelector("#curPassInput");
  const newPassInput = document.querySelector("#newPassInput");
  const confirmPassInput = document.querySelector("#confirmPassInput");
  const passcodeFeedback = document.querySelector("#passcodeFeedback");
  const changePassBtn = document.querySelector("#changePassBtn");

  const isLocalStaticDev =
    location.protocol === "file:" ||
    ((location.hostname === "127.0.0.1" || location.hostname === "localhost") && location.port !== "3000");
  const isBackendOrigin = !isLocalStaticDev;
  const API_BASE = isLocalStaticDev ? "http://127.0.0.1:3000" : "";
  const FETCH_CREDS = isBackendOrigin ? "same-origin" : "include";

  const COLLECTIONS = [
    "Complete Wedding (All Rasams)",
    "Haldi & Mehendi",
    "Sangeet & Baraat",
    "Pheras & Reception"
  ];

  let csrfToken = "";
  let allInquiries = [];
  let activeFilter = "all";
  let searchTerm = "";
  let editingId = null;
  let pollTimer = 0;
  let currentBrand = "Vivaha Atelier";

  async function ensureCsrf(forceRefresh = false) {
    if (csrfToken && !forceRefresh) return csrfToken;
    const res = await fetch(`${API_BASE}/api/csrf-token`, { credentials: FETCH_CREDS, cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      csrfToken = data.csrfToken || "";
    }
    return csrfToken;
  }

  async function fetchWithCsrf(url, options = {}) {
    let token = await ensureCsrf();
    const doFetch = (t) => fetch(`${API_BASE}${url}`, {
      ...options,
      credentials: FETCH_CREDS,
      headers: {
        ...(options.headers || {}),
        "X-CSRF-Token": t
      }
    });
    let res = await doFetch(token);
    if (res.status === 403) {
      token = await ensureCsrf(true);
      res = await doFetch(token);
    }
    return res;
  }

  function setStatus(el, msg, isErr = false) {
    el.textContent = msg;
    el.classList.toggle("err", isErr);
  }

  // Neutralize Excel/Sheets CSV formula injection (=, +, -, @, tab, CR)
  function csvCell(value) {
    const raw = String(value ?? "");
    const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
    return `"${safe.replace(/"/g, '""')}"`;
  }

  function exportCsv() {
    const headers = ["Reference ID", "Names", "Phone", "Email", "Wedding Month & City", "Event Focus", "Status", "Notes", "Submitted At"];
    const rows = allInquiries.map((i) => [
      csvCell(i.id),
      csvCell(i.names),
      csvCell(i.phone),
      csvCell(i.email),
      csvCell(i.date),
      csvCell(i.collection),
      csvCell(i.status),
      csvCell(i.notes),
      csvCell(i.createdAt)
    ].join(","));
    const csv = [headers.map(csvCell).join(","), ...rows].join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vivaha-inquiries-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function formatTimestamp(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }

  function createEditForm(item) {
    const box = document.createElement("form");
    box.className = "edit-box form-grid";

    const makeField = (labelText, inputEl, full = false) => {
      const wrap = document.createElement("div");
      if (full) wrap.className = "full";
      const lbl = document.createElement("label");
      lbl.textContent = labelText;
      wrap.append(lbl, inputEl);
      return wrap;
    };

    const namesIn = document.createElement("input");
    namesIn.type = "text";
    namesIn.maxLength = 100;
    namesIn.required = true;
    namesIn.value = item.names || "";

    const phoneIn = document.createElement("input");
    phoneIn.type = "tel";
    phoneIn.maxLength = 25;
    phoneIn.required = true;
    phoneIn.value = item.phone || "";

    const emailIn = document.createElement("input");
    emailIn.type = "email";
    emailIn.maxLength = 120;
    emailIn.value = item.email || "";

    const dateIn = document.createElement("input");
    dateIn.type = "text";
    dateIn.maxLength = 80;
    dateIn.required = true;
    dateIn.value = item.date || "";

    const colSel = document.createElement("select");
    COLLECTIONS.forEach((c) => {
      const o = document.createElement("option");
      o.value = c;
      o.textContent = c;
      if (item.collection === c) o.selected = true;
      colSel.append(o);
    });

    const notesIn = document.createElement("textarea");
    notesIn.rows = 2;
    notesIn.maxLength = 1000;
    notesIn.value = item.notes || "";

    const errMsg = document.createElement("p");
    errMsg.className = "error-msg full";
    errMsg.style.margin = "0";

    const btnRow = document.createElement("div");
    btnRow.className = "full";
    btnRow.style.cssText = "display:flex;gap:10px;flex-wrap:wrap;";

    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.className = "btn primary sm";
    saveBtn.textContent = "Save Changes";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn sm";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", () => {
      editingId = null;
      renderInquiries();
    });

    btnRow.append(saveBtn, cancelBtn);
    box.append(
      makeField("Couple Names", namesIn),
      makeField("Phone / WhatsApp", phoneIn),
      makeField("Email", emailIn),
      makeField("Wedding Month & City", dateIn),
      makeField("Event Focus", colSel, true),
      makeField("Notes", notesIn, true),
      errMsg,
      btnRow
    );

    box.addEventListener("submit", async (e) => {
      e.preventDefault();
      errMsg.textContent = "";
      saveBtn.disabled = true;
      const res = await fetchWithCsrf(`/api/admin/inquiries/${encodeURIComponent(item.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          names: namesIn.value.trim(),
          phone: phoneIn.value.trim(),
          email: emailIn.value.trim(),
          date: dateIn.value.trim(),
          collection: colSel.value,
          notes: notesIn.value.trim()
        })
      });
      const data = await res.json().catch(() => ({}));
      saveBtn.disabled = false;
      if (!res.ok) {
        errMsg.textContent = data.error || "Could not update inquiry.";
        return;
      }
      const idx = allInquiries.findIndex((x) => x.id === item.id);
      if (idx !== -1 && data.inquiry) allInquiries[idx] = data.inquiry;
      editingId = null;
      renderInquiries();
    });

    return box;
  }

  function renderInquiries() {
    const q = searchTerm.trim().toLowerCase();
    const filtered = allInquiries.filter((item) => {
      if (activeFilter !== "all" && item.status !== activeFilter) return false;
      if (!q) return true;
      return [item.id, item.names, item.phone, item.email, item.date, item.collection, item.notes]
        .some((v) => String(v || "").toLowerCase().includes(q));
    });

    leadCount.textContent = `${filtered.length} ${filtered.length === 1 ? "Inquiry" : "Inquiries"}`;

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "No wedding inquiries match this view yet.";
      inquiryList.replaceChildren(empty);
      return;
    }

    const cards = filtered.map((item) => {
      const card = document.createElement("article");
      card.className = "card";

      const info = document.createElement("div");

      const top = document.createElement("div");
      top.className = "card-top";
      const ref = document.createElement("span");
      ref.className = "ref";
      ref.textContent = item.id;
      const names = document.createElement("h2");
      names.className = "names";
      names.textContent = item.names;
      top.append(ref, names);

      const meta = document.createElement("p");
      meta.className = "meta";
      const contactParts = [
        item.phone,
        item.email,
        item.date,
        item.collection,
        formatTimestamp(item.createdAt)
      ].filter(Boolean);
      meta.textContent = contactParts.join("  \u00b7  ");

      const notes = document.createElement("p");
      notes.className = "notes";
      notes.textContent = item.notes || "No additional notes provided.";

      const quickLinks = document.createElement("div");
      quickLinks.style.cssText = "display:flex;flex-wrap:wrap;gap:8px;margin-top:12px;align-items:center;";

      const phoneDigits = String(item.phone || "").replace(/\D/g, "");
      if (phoneDigits.length >= 7) {
        const waBtn = document.createElement("a");
        waBtn.className = "btn sm";
        waBtn.style.background = "rgba(95,104,79,.35)";
        const replyMsg = `Namaste ${item.names}! Thank you for contacting ${currentBrand} regarding your ${item.collection} (${item.date}). Your reference ID is ${item.id}. When is a good time for a quick consultation call?`;
        waBtn.href = `https://wa.me/${encodeURIComponent(phoneDigits)}?text=${encodeURIComponent(replyMsg)}`;
        waBtn.target = "_blank";
        waBtn.rel = "noopener noreferrer";
        waBtn.textContent = "Reply on WhatsApp";
        quickLinks.append(waBtn);
      }

      if (item.email) {
        const gmailBtn = document.createElement("a");
        gmailBtn.className = "btn sm";
        gmailBtn.style.background = "rgba(195,164,123,.2)";
        const su = `${currentBrand} — Wedding Consultation (${item.id})`;
        const body = `Namaste ${item.names},\n\nThank you for sharing your wedding plans for ${item.date} (${item.collection}). We have received your inquiry (${item.id}) and would love to schedule a consultation call.\n\nWarm regards,\n${currentBrand}`;
        gmailBtn.href = `https://mail.google.com/mail/?view=cm&fs=1&to=${encodeURIComponent(item.email)}&su=${encodeURIComponent(su)}&body=${encodeURIComponent(body)}`;
        gmailBtn.target = "_blank";
        gmailBtn.rel = "noopener noreferrer";
        gmailBtn.textContent = "Reply via Gmail";
        quickLinks.append(gmailBtn);
      }

      const resendBtn = document.createElement("button");
      resendBtn.type = "button";
      resendBtn.className = "btn sm";
      resendBtn.textContent = "Resend Alerts";
      resendBtn.addEventListener("click", async () => {
        resendBtn.disabled = true;
        resendBtn.textContent = "Sending...";
        const res = await fetchWithCsrf(`/api/admin/inquiries/${encodeURIComponent(item.id)}/resend`, {
          method: "POST"
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.inquiry) {
          const idx = allInquiries.findIndex((x) => x.id === item.id);
          if (idx !== -1) allInquiries[idx] = data.inquiry;
        }
        renderInquiries();
      });
      quickLinks.append(resendBtn);

      if (item.notifications) {
        const alertTag = document.createElement("span");
        alertTag.style.cssText = "font-size:11px;color:#c5b79e;";
        alertTag.textContent = `Alerts: Gmail (${item.notifications.gmail || "n/a"}) \u00b7 WhatsApp (${item.notifications.whatsapp || "n/a"})`;
        quickLinks.append(alertTag);
      }

      info.append(top, meta, notes, quickLinks);
      if (editingId === item.id) {
        info.append(createEditForm(item));
      }

      const actions = document.createElement("div");
      actions.className = "card-actions";

      const select = document.createElement("select");
      select.setAttribute("aria-label", `Status for ${item.names}`);
      ["new", "contacted", "booked", "archived"].forEach((st) => {
        const opt = document.createElement("option");
        opt.value = st;
        opt.textContent = st.charAt(0).toUpperCase() + st.slice(1);
        if (item.status === st) opt.selected = true;
        select.append(opt);
      });

      select.addEventListener("change", async () => {
        const res = await fetchWithCsrf(`/api/admin/inquiries/${encodeURIComponent(item.id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: select.value })
        });
        if (res.ok) {
          item.status = select.value;
          renderInquiries();
        }
      });

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn sm";
      editBtn.textContent = editingId === item.id ? "Close Edit" : "Edit";
      editBtn.addEventListener("click", () => {
        editingId = editingId === item.id ? null : item.id;
        renderInquiries();
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "delete-btn";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        if (!window.confirm(`Delete inquiry ${item.id} (${item.names})?`)) return;
        const res = await fetchWithCsrf(`/api/admin/inquiries/${encodeURIComponent(item.id)}`, {
          method: "DELETE"
        });
        if (res.ok) {
          allInquiries = allInquiries.filter((x) => x.id !== item.id);
          renderInquiries();
        }
      });

      actions.append(select, editBtn, delBtn);
      card.append(info, actions);
      return card;
    });

    inquiryList.replaceChildren(...cards);
  }

  function applySettingsToForm(s) {
    if (!s) return;
    currentBrand = s.brandName || "Vivaha Atelier";
    portalBrand.textContent = currentBrand;
    cfgBrandName.value = currentBrand;
    cfgNotifyChannel.value = s.defaultNotifyChannel || "both";
    cfgWhatsappNumber.value = s.whatsappNumber || "";
    cfgContactEmail.value = s.contactEmail || "";
    cfgGmailUser.value = s.gmailUser || "";
    cfgNotifyEmail.value = s.notifyEmail || "";
    cfgGmailPass.value = "";
    gmailPassHint.textContent = s.hasGmailAppPassword
      ? `Saved App Password: ${s.gmailAppPasswordMasked} (leave blank to keep current)`
      : "Not configured yet.";

    cfgWaPhoneId.value = s.whatsappPhoneNumberId || "";
    cfgWaTo.value = s.whatsappToNumber || "";
    cfgWaToken.value = "";
    waTokenHint.textContent = s.hasWhatsappAccessToken
      ? `Saved Access Token: ${s.whatsappAccessTokenMasked} (leave blank to keep current)`
      : "Not configured yet.";

    persistenceNotice.hidden = s.persistenceMode !== "ephemeral";
  }

  async function loadSettings() {
    const res = await fetch(`${API_BASE}/api/admin/settings`, { credentials: FETCH_CREDS, cache: "no-store" });
    if (!res.ok) return;
    const data = await res.json();
    applySettingsToForm(data.settings);
  }

  function setLoggedInUi(loggedIn) {
    loginView.hidden = loggedIn;
    dashboardView.hidden = !loggedIn;
    refreshBtn.hidden = !loggedIn;
    exportCsvBtn.hidden = !loggedIn;
    logoutBtn.hidden = !loggedIn;
    if (loggedIn && !pollTimer) {
      pollTimer = window.setInterval(() => {
        if (!document.hidden && !editingId) loadDashboard(false);
      }, 15000);
    } else if (!loggedIn && pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = 0;
    }
  }

  async function loadDashboard(alsoLoadSettings = true) {
    const res = await fetch(`${API_BASE}/api/admin/inquiries`, { credentials: FETCH_CREDS, cache: "no-store" });
    if (!res.ok) {
      setLoggedInUi(false);
      return false;
    }
    const data = await res.json();
    allInquiries = Array.isArray(data.inquiries) ? data.inquiries : [];
    persistenceNotice.hidden = data.persistenceMode !== "ephemeral";
    setLoggedInUi(true);
    renderInquiries();
    if (alsoLoadSettings) loadSettings();
    return true;
  }

  portalTabs.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-tab]");
    if (!btn) return;
    const tab = btn.dataset.tab;
    [...portalTabs.querySelectorAll(".tab-btn")].forEach((b) => b.classList.toggle("active", b === btn));
    inquiriesTab.hidden = tab !== "inquiries";
    settingsTab.hidden = tab !== "settings";
    securityTab.hidden = tab !== "security";
    if (tab === "settings") loadSettings();
  });

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.textContent = "";
    const res = await fetchWithCsrf("/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passcode: passcodeInput.value })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      loginError.textContent = data.error || "Sign in failed.";
      return;
    }
    passcodeInput.value = "";
    await loadDashboard(true);
  });

  settingsForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    saveSettingsBtn.disabled = true;
    setStatus(settingsFeedback, "Saving settings...");
    const payload = {
      brandName: cfgBrandName.value.trim(),
      defaultNotifyChannel: cfgNotifyChannel.value,
      whatsappNumber: cfgWhatsappNumber.value.trim(),
      contactEmail: cfgContactEmail.value.trim(),
      gmailUser: cfgGmailUser.value.trim(),
      notifyEmail: cfgNotifyEmail.value.trim(),
      gmailAppPassword: cfgGmailPass.value,
      whatsappPhoneNumberId: cfgWaPhoneId.value.trim(),
      whatsappToNumber: cfgWaTo.value.trim(),
      whatsappAccessToken: cfgWaToken.value
    };
    const res = await fetchWithCsrf("/api/admin/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    saveSettingsBtn.disabled = false;
    if (!res.ok) {
      setStatus(settingsFeedback, data.error || "Failed to save settings.", true);
      return;
    }
    applySettingsToForm(data.settings);
    setStatus(settingsFeedback, "Settings saved. Live site and alerts updated.");
  });

  clearGmailPassBtn.addEventListener("click", async () => {
    const res = await fetchWithCsrf("/api/admin/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ clearGmailAppPassword: true })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      applySettingsToForm(data.settings);
      setStatus(settingsFeedback, "Saved Gmail App Password cleared.");
    }
  });

  clearWaTokenBtn.addEventListener("click", async () => {
    const res = await fetchWithCsrf("/api/admin/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ clearWhatsappAccessToken: true })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      applySettingsToForm(data.settings);
      setStatus(settingsFeedback, "Saved WhatsApp Access Token cleared.");
    }
  });

  testGmailBtn.addEventListener("click", async () => {
    testGmailBtn.disabled = true;
    setStatus(settingsFeedback, "Sending test email...");
    const res = await fetchWithCsrf("/api/admin/test-gmail", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    testGmailBtn.disabled = false;
    setStatus(settingsFeedback, res.ok ? (data.message || "Test email sent.") : (data.error || "Gmail test failed."), !res.ok);
  });

  testWaBtn.addEventListener("click", async () => {
    testWaBtn.disabled = true;
    setStatus(settingsFeedback, "Sending test WhatsApp...");
    const res = await fetchWithCsrf("/api/admin/test-whatsapp", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    testWaBtn.disabled = false;
    setStatus(settingsFeedback, res.ok ? (data.message || "Test WhatsApp sent.") : (data.error || "WhatsApp test failed."), !res.ok);
  });

  passcodeForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (newPassInput.value !== confirmPassInput.value) {
      setStatus(passcodeFeedback, "New passcode and confirmation do not match.", true);
      return;
    }
    changePassBtn.disabled = true;
    setStatus(passcodeFeedback, "Updating passcode...");
    const res = await fetchWithCsrf("/api/admin/change-passcode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        currentPasscode: curPassInput.value,
        newPasscode: newPassInput.value
      })
    });
    const data = await res.json().catch(() => ({}));
    changePassBtn.disabled = false;
    if (!res.ok) {
      setStatus(passcodeFeedback, data.error || "Could not change passcode.", true);
      return;
    }
    curPassInput.value = "";
    newPassInput.value = "";
    confirmPassInput.value = "";
    setStatus(passcodeFeedback, "Admin passcode updated successfully.");
  });

  refreshBtn.addEventListener("click", () => loadDashboard(true));
  exportCsvBtn.addEventListener("click", exportCsv);

  logoutBtn.addEventListener("click", async () => {
    await fetchWithCsrf("/api/admin/logout", { method: "POST" });
    allInquiries = [];
    setLoggedInUi(false);
  });

  filterBar.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-filter]");
    if (!btn) return;
    activeFilter = btn.dataset.filter;
    [...filterBar.querySelectorAll(".filter-pill")].forEach((p) => {
      p.classList.toggle("active", p === btn);
    });
    renderInquiries();
  });

  searchInput.addEventListener("input", () => {
    searchTerm = searchInput.value;
    renderInquiries();
  });

  ensureCsrf().then(() => loadDashboard(true));
})();
