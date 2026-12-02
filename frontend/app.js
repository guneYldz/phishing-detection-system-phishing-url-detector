const API_BASE = window.location.protocol === "file:" ? "http://127.0.0.1:8000" : "";

const STORAGE_HISTORY_KEY = "phishguard_history_v1";
const STORAGE_THEME_KEY = "phishguard_theme";
const MAX_HISTORY_ITEMS = 100;
const GAUGE_CIRCUMFERENCE = 270.18;

let lastSingleData = null;
let lastBatchData = null;
let modelInfoCache = null;
let batchFilter = "all";
let batchSearchQuery = "";
let featureViewMode = "all";
let selectedCmModel = "xgboost";
let historyFilter = "all";
let historySearchQuery = "";

const FEATURE_CATALOG = [
  {
    id: "structure",
    title: "Yapısal & Uzunluk Metrikleri",
    items: [
      { key: "url_length", label: "URL Uzunluğu" },
      { key: "domain_length", label: "Domain Uzunluğu" },
      { key: "path_length", label: "Path Uzunluğu" },
      { key: "query_length", label: "Sorgu (Query) Uzunluğu" },
      { key: "num_subdomains", label: "Subdomain Sayısı" }
    ]
  },
  {
    id: "chars",
    title: "Karakter Dağılımı & Entropi",
    items: [
      { key: "num_dots", label: "Nokta (.) Sayısı" },
      { key: "num_hyphens", label: "Tire (-) Sayısı" },
      { key: "num_underscore", label: "Alt Çizgi (_) Sayısı" },
      { key: "num_slash", label: "Bölü (/) Sayısı" },
      { key: "num_question", label: "Soru İşareti (?) Sayısı" },
      { key: "num_equal", label: "Eşittir (=) Sayısı" },
      { key: "num_at", label: "@ Sembolü Sayısı", warnAbove: 0 },
      { key: "num_percent", label: "Yüzde (%) Sayısı" },
      { key: "num_ampersand", label: "VE (&) Sayısı" },
      { key: "num_digits", label: "Rakam Sayısı" },
      { key: "num_letters", label: "Harf Sayısı" },
      { key: "digit_ratio", label: "Rakam Oranı" },
      { key: "shannon_entropy", label: "Shannon Entropisi", warnAbove: 4.59 }
    ]
  },
  {
    id: "flags",
    title: "Güvenlik & Heuristik Bayraklar",
    items: [
      { key: "is_https", label: "HTTPS Şeması", binaryType: "goodIfOne" },
      { key: "has_ip", label: "IPv4 Adresi", binaryType: "alertIfOne" },
      { key: "brand_spoofing", label: "Marka Taklidi", binaryType: "alertIfOne" },
      { key: "has_action_keywords", label: "Eylem Anahtar Kelimesi", binaryType: "alertIfOne" },
      { key: "prefix_suffix", label: "Domainde Tire (-)", binaryType: "warnIfOne" },
      { key: "tld_in_path_or_sub", label: "Yolda/Altta Yanıltıcı TLD", binaryType: "alertIfOne" },
      { key: "has_double_slash_path", label: "Path İçinde '//'", binaryType: "alertIfOne" },
      { key: "is_shortened", label: "URL Kısaltma Servisi", binaryType: "warnIfOne" }
    ]
  }
];

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function createEl(tag, className, textContent) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (textContent !== undefined && textContent !== null) {
    node.textContent = String(textContent);
  }
  return node;
}

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const toast = createEl("div", "toast toast-" + type, message);
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transition = "opacity 0.2s ease";
    setTimeout(() => toast.remove(), 220);
  }, 3400);
}

function showError(elemId, msg) {
  const el = document.getElementById(elemId);
  if (!el) return;
  el.style.display = msg ? "block" : "none";
  el.textContent = msg || "";
}

/* ---------------- Theme Management ---------------- */
function applyTheme(theme) {
  const resolved = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", resolved);
  try {
    localStorage.setItem(STORAGE_THEME_KEY, resolved);
  } catch (_) {}
}

function initTheme() {
  let saved = "dark";
  try {
    saved = localStorage.getItem(STORAGE_THEME_KEY) || "dark";
  } catch (_) {}
  applyTheme(saved);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  const next = current === "dark" ? "light" : "dark";
  applyTheme(next);
  showToast(next === "light" ? "Aydınlık tema etkinleştirildi." : "Karanlık SOC teması etkinleştirildi.", "info");
}

/* ---------------- Tabs ---------------- */
function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === "tab-" + tabName);
  });
}

/* ---------------- System Health & Model Info ---------------- */
async function loadSystemStatus() {
  const healthBadge = document.getElementById("badge-health");
  const mhStatus = document.getElementById("mh-status");

  try {
    const [healthRes, infoRes, rootRes] = await Promise.all([
      fetch(API_BASE + "/api/health"),
      fetch(API_BASE + "/api/model-info"),
      fetch(API_BASE + "/api").catch(() => null)
    ]);

    if (healthRes.ok) {
      const h = await healthRes.json();
      if (h.model_loaded) {
        healthBadge.className = "badge badge-ok";
        healthBadge.textContent = "";
        healthBadge.appendChild(createEl("span", "dot"));
        healthBadge.appendChild(document.createTextNode(" XGBoost Aktif (" + h.feature_count + " Özellik)"));
        if (mhStatus) {
          mhStatus.textContent = "Aktif & Hazır";
          mhStatus.className = "stat-value text-safe";
        }
      } else {
        healthBadge.className = "badge badge-err";
        healthBadge.textContent = "";
        healthBadge.appendChild(createEl("span", "dot"));
        healthBadge.appendChild(document.createTextNode(" Model Yüklenemedi"));
        if (mhStatus) {
          mhStatus.textContent = "Yüklenemedi";
          mhStatus.className = "stat-value text-danger";
        }
      }

      if (h.sla_max_latency_ms) {
        document.getElementById("badge-sla").textContent = "SLA: <" + h.sla_max_latency_ms + " ms";
        const mhSla = document.getElementById("mh-sla");
        if (mhSla) mhSla.textContent = "<" + h.sla_max_latency_ms + " ms";
      }
      const mhType = document.getElementById("mh-model-type");
      if (mhType && h.model_type) mhType.textContent = h.model_type;
      const mhFeat = document.getElementById("mh-feature-count");
      if (mhFeat && h.feature_count) mhFeat.textContent = String(h.feature_count);
    }

    if (infoRes.ok) {
      const info = await infoRes.json();
      modelInfoCache = info;
      const xg = info.evaluation && info.evaluation.xgboost;
      if (xg) {
        document.getElementById("badge-acc").textContent = "Doğruluk: %" + (xg.accuracy * 100).toFixed(2);
        document.getElementById("badge-f1").textContent = "F1: %" + (xg.f1_score * 100).toFixed(2);
        document.getElementById("badge-fpr").textContent = "FPR: %" + (xg.fpr * 100).toFixed(2);
      }
      renderModelPanel(info);
    }

    if (rootRes && rootRes.ok) {
      const apiMeta = await rootRes.json();
      const footerVer = document.getElementById("footer-api-version");
      if (footerVer && apiMeta.version) {
        footerVer.textContent = "API v" + apiMeta.version + " • FastAPI + XGBoost";
      }
    }
  } catch (_) {
    healthBadge.className = "badge badge-err";
    healthBadge.textContent = "";
    healthBadge.appendChild(createEl("span", "dot"));
    healthBadge.appendChild(document.createTextNode(" API Kapalı (Backend Bekleniyor)"));
    if (mhStatus) {
      mhStatus.textContent = "Bağlantı Yok";
      mhStatus.className = "stat-value text-danger";
    }
  }
}

function renderModelPanel(info) {
  const evalData = info && info.evaluation;
  if (!evalData) return;

  const totalEl = document.getElementById("mh-total-samples");
  const splitEl = document.getElementById("mh-split-info");
  const tsEl = document.getElementById("mh-timestamp");
  if (totalEl && evalData.total_samples) {
    totalEl.textContent = Number(evalData.total_samples).toLocaleString("tr-TR");
  }
  if (splitEl && evalData.train_samples && evalData.test_samples) {
    splitEl.textContent =
      Number(evalData.train_samples).toLocaleString("tr-TR") +
      " Eğitim / " +
      Number(evalData.test_samples).toLocaleString("tr-TR") +
      " Test";
  }
  if (tsEl && evalData.timestamp) {
    tsEl.textContent = "Eğitim: " + evalData.timestamp;
  }

  const xg = evalData.xgboost;
  const rf = evalData.random_forest;
  const compContainer = document.getElementById("model-comparison-bars");
  const notesContainer = document.getElementById("model-perf-notes");
  if (compContainer && xg && rf) {
    compContainer.innerHTML = "";
    const metrics = [
      { label: "Doğruluk (Accuracy)", xVal: xg.accuracy * 100, rVal: rf.accuracy * 100, unit: "%" },
      { label: "Kesinlik (Precision)", xVal: xg.precision * 100, rVal: rf.precision * 100, unit: "%" },
      { label: "Duyarlılık (Recall)", xVal: xg.recall * 100, rVal: rf.recall * 100, unit: "%" },
      { label: "F1 Skoru", xVal: xg.f1_score * 100, rVal: rf.f1_score * 100, unit: "%" },
      { label: "Yanlış Pozitif Oranı (FPR - Düşük iyi)", xVal: xg.fpr * 100, rVal: rf.fpr * 100, unit: "%", scaleMax: 5 }
    ];

    metrics.forEach((m) => {
      const item = createEl("div", "comp-item");
      const head = createEl("div", "comp-head");
      head.appendChild(createEl("span", "", m.label));

      const vals = createEl("div", "comp-vals");
      vals.appendChild(createEl("span", "val-xgb", "XGB: " + m.xVal.toFixed(2) + m.unit));
      vals.appendChild(createEl("span", "val-rf", "RF: " + m.rVal.toFixed(2) + m.unit));
      head.appendChild(vals);

      const bars = createEl("div", "comp-bars");
      const maxVal = m.scaleMax || 100;

      const t1 = createEl("div", "bar-track");
      const f1 = createEl("div", "bar-xgb");
      f1.style.width = Math.min(100, (m.xVal / maxVal) * 100).toFixed(1) + "%";
      t1.appendChild(f1);

      const t2 = createEl("div", "bar-track");
      const f2 = createEl("div", "bar-rf");
      f2.style.width = Math.min(100, (m.rVal / maxVal) * 100).toFixed(1) + "%";
      t2.appendChild(f2);

      bars.appendChild(t1);
      bars.appendChild(t2);
      item.appendChild(head);
      item.appendChild(bars);
      compContainer.appendChild(item);
    });

    if (notesContainer) {
      notesContainer.innerHTML = "";
      notesContainer.appendChild(createEl("span", "", "XGBoost Eğitim: " + xg.train_time_sec + " sn (" + xg.latency_per_sample_ms + " ms/örnek)"));
      notesContainer.appendChild(createEl("span", "", "•"));
      notesContainer.appendChild(createEl("span", "", "Random Forest Eğitim: " + rf.train_time_sec + " sn (" + rf.latency_per_sample_ms + " ms/örnek)"));
    }
  }

  renderConfusionAndImportance(selectedCmModel);
}

function renderConfusionAndImportance(modelKey) {
  selectedCmModel = modelKey;
  if (!modelInfoCache || !modelInfoCache.evaluation) return;
  const modelObj = modelInfoCache.evaluation[modelKey];
  if (!modelObj) return;

  const cm = modelObj.confusion_matrix || {};
  const total = (cm.TN || 0) + (cm.FP || 0) + (cm.FN || 0) + (cm.TP || 0) || 1;
  const setCell = (idVal, idPct, val) => {
    const vEl = document.getElementById(idVal);
    const pEl = document.getElementById(idPct);
    if (vEl) vEl.textContent = Number(val || 0).toLocaleString("tr-TR");
    if (pEl) pEl.textContent = "%" + (((val || 0) / total) * 100).toFixed(2);
  };
  setCell("cm-tn-val", "cm-tn-pct", cm.TN);
  setCell("cm-fp-val", "cm-fp-pct", cm.FP);
  setCell("cm-fn-val", "cm-fn-pct", cm.FN);
  setCell("cm-tp-val", "cm-tp-pct", cm.TP);

  const fiLabel = document.getElementById("fi-model-label");
  if (fiLabel) fiLabel.textContent = modelObj.model_name || modelKey;

  const fiContainer = document.getElementById("feature-importance-bars");
  if (fiContainer) {
    fiContainer.innerHTML = "";
    const top10 = modelObj.top_10_features || [];
    const maxImp = top10.length > 0 ? Math.max(...top10.map((f) => f.importance || 0), 0.01) : 1;
    top10.forEach((f, idx) => {
      const row = createEl("div", "fi-row");
      const lr = createEl("div", "fi-label-row");
      lr.appendChild(createEl("span", "fi-name", (idx + 1) + ". " + f.feature));
      lr.appendChild(createEl("span", "fi-val", "%" + ((f.importance || 0) * 100).toFixed(2)));
      const track = createEl("div", "bar-track");
      const fill = createEl("div", "fi-fill");
      fill.style.width = (((f.importance || 0) / maxImp) * 100).toFixed(1) + "%";
      track.appendChild(fill);
      row.appendChild(lr);
      row.appendChild(track);
      fiContainer.appendChild(row);
    });
  }
}

/* ---------------- Single URL Analysis ---------------- */
function fillSingleSample(url) {
  const input = document.getElementById("single-url-input");
  input.value = url;
  toggleSingleClearBtn();
  switchTab("single");
  analyzeSingleUrl();
}

function toggleSingleClearBtn() {
  const input = document.getElementById("single-url-input");
  const clearBtn = document.getElementById("btn-clear-single");
  if (!input || !clearBtn) return;
  clearBtn.classList.toggle("hidden", !input.value.trim());
}

async function analyzeSingleUrl() {
  const input = document.getElementById("single-url-input");
  const btn = document.getElementById("btn-single-analyze");
  const spinner = document.getElementById("single-spinner");
  const btnText = document.getElementById("single-btn-text");
  const skeleton = document.getElementById("single-loading-skeleton");

  const url = input.value.trim();
  showError("single-error", "");

  if (!url) {
    const msg = "Lütfen analiz edilecek bir URL veya alan adı girin.";
    showError("single-error", msg);
    showToast(msg, "warn");
    input.focus();
    return;
  }
  if (url.length < 4 || /[\r\n]/.test(url)) {
    const msg = "Geçersiz URL biçimi. En az 4 karakterli geçerli bir alan adı veya URL girin.";
    showError("single-error", msg);
    showToast(msg, "warn");
    input.focus();
    return;
  }

  btn.disabled = true;
  if (spinner) spinner.classList.remove("hidden");
  if (btnText) btnText.textContent = "Analiz Ediliyor...";
  if (skeleton) skeleton.classList.remove("hidden");

  try {
    const resp = await fetch(API_BASE + "/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    const data = await resp.json();
    if (!resp.ok) {
      const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join(", ") : data.detail;
      throw new Error(detail || "Analiz sırasında hata oluştu.");
    }
    renderSingleResult(data);
    saveToHistory(data);
  } catch (err) {
    const msg = err instanceof TypeError
      ? "API sunucusuna bağlanılamadı. FastAPI sunucusunu (127.0.0.1:8000) başlatın."
      : err.message;
    showError("single-error", msg);
    showToast(msg, "error");
  } finally {
    btn.disabled = false;
    if (spinner) spinner.classList.add("hidden");
    if (btnText) btnText.textContent = "Analiz Et";
    if (skeleton) skeleton.classList.add("hidden");
  }
}

function renderSingleResult(data) {
  lastSingleData = data;
  document.getElementById("single-result-area").classList.remove("hidden");
  const isPhish = Boolean(data.is_phishing);
  const phishProb = Math.max(0, Math.min(1, Number(data.phishing_probability || 0)));
  const benignProb = Math.max(0, Math.min(1, Number(data.benign_probability || 0)));

  const verdictBox = document.getElementById("verdict-box");
  verdictBox.className = "verdict-box " + (isPhish ? "verdict-phish" : "verdict-safe");

  const verdictIcon = document.getElementById("verdict-icon");
  if (verdictIcon) {
    verdictIcon.innerHTML = isPhish
      ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
      : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>';
  }

  document.getElementById("verdict-label").textContent = isPhish ? "KİMLİK AVI (PHISHING)" : "GÜVENLİ (BENIGN)";

  const riskPill = document.getElementById("verdict-risk-pill");
  riskPill.textContent = "Risk: " + (data.risk_level || "-");
  riskPill.className = "pill " + (isPhish ? "pill-phish" : phishProb >= 0.25 ? "pill-warn" : "pill-safe");

  const slaPill = document.getElementById("verdict-sla-pill");
  if (slaPill) {
    const meetsSla = data.meets_latency_sla !== false && Number(data.latency_ms) < 100;
    slaPill.textContent = meetsSla ? "SLA <100ms: Başarılı" : "SLA: Aşıldı";
    slaPill.className = "pill " + (meetsSla ? "pill-safe" : "pill-warn");
  }

  document.getElementById("verdict-url").textContent = data.url;

  const normNote = document.getElementById("verdict-normalized-note");
  if (normNote) {
    if (data.normalized_url && data.normalized_url !== data.url) {
      normNote.textContent = "Normalize edilmiş URL: " + data.normalized_url;
      normNote.classList.remove("hidden");
    } else {
      normNote.classList.add("hidden");
      normNote.textContent = "";
    }
  }

  document.getElementById("verdict-phish-prob").textContent = "%" + (phishProb * 100).toFixed(2);
  document.getElementById("verdict-benign-prob").textContent = "%" + (benignProb * 100).toFixed(2);
  document.getElementById("verdict-latency").textContent = data.latency_ms + " ms";

  // SVG Gauge update
  const gaugeArc = document.getElementById("gauge-arc");
  const gaugePct = document.getElementById("gauge-pct");
  if (gaugeArc && gaugePct) {
    const offset = GAUGE_CIRCUMFERENCE * (1 - phishProb);
    gaugeArc.style.strokeDashoffset = offset.toFixed(2);
    if (phishProb >= 0.5) {
      gaugeArc.setAttribute("stroke", "url(#gaugeGradDanger)");
    } else if (phishProb >= 0.25) {
      gaugeArc.setAttribute("stroke", "url(#gaugeGradWarn)");
    } else {
      gaugeArc.setAttribute("stroke", "url(#gaugeGradSafe)");
    }
    gaugePct.textContent = "%" + (phishProb * 100).toFixed(1);
    gaugePct.style.color = isPhish ? "var(--danger-text)" : phishProb >= 0.25 ? "var(--warn-text)" : "var(--safe-text)";
  }

  const bar = document.getElementById("prob-bar-fill");
  bar.style.width = Math.max(4, Math.min(100, phishProb * 100)) + "%";
  bar.style.backgroundColor = isPhish ? "var(--danger)" : phishProb >= 0.25 ? "var(--warn)" : "var(--safe)";

  // Risk Factors
  const factorsList = document.getElementById("single-factors-list");
  factorsList.innerHTML = "";
  const factors = data.risk_factors || [];
  const fCountPill = document.getElementById("factors-count-pill");
  if (fCountPill) fCountPill.textContent = factors.length + " Bulgu";

  const sevLabels = {
    high: { text: "YÜKSEK", cls: "pill-phish" },
    medium: { text: "ORTA", cls: "pill-warn" },
    low: { text: "BİLGİ", cls: "pill-info" },
    safe: { text: "GÜVENLİ", cls: "pill-safe" }
  };

  factors.forEach((f) => {
    const sev = ["high", "medium", "low", "safe"].includes(f.severity) ? f.severity : "low";
    const div = createEl("div", "factor-item factor-" + sev);
    const head = createEl("div", "factor-head");
    head.appendChild(createEl("div", "factor-title", f.factor));
    const badgeInfo = sevLabels[sev];
    head.appendChild(createEl("span", "pill " + badgeInfo.cls, badgeInfo.text));
    div.appendChild(head);
    div.appendChild(createEl("div", "factor-desc", f.description));
    factorsList.appendChild(div);
  });

  renderLexicalFeatures(data.lexical_features || {});
}

function getFeatureStatusClass(itemDef, val) {
  if (itemDef.binaryType === "goodIfOne") {
    return Number(val) === 1 ? "feat-good" : "feat-warn";
  }
  if (itemDef.binaryType === "alertIfOne") {
    return Number(val) === 1 ? "feat-alert" : "";
  }
  if (itemDef.binaryType === "warnIfOne") {
    return Number(val) === 1 ? "feat-warn" : "";
  }
  if (itemDef.warnAbove !== undefined && Number(val) > itemDef.warnAbove) {
    return "feat-warn";
  }
  return "";
}

function buildFeatureChip(key, label, val, statusClass) {
  const chip = createEl("div", "feat-chip" + (statusClass ? " " + statusClass : ""));
  const meta = createEl("div", "feat-meta");
  const nameEl = createEl("span", "feat-name", label || key);
  nameEl.title = key;
  meta.appendChild(nameEl);
  meta.appendChild(createEl("span", "feat-sub", key));

  let displayVal = val;
  if (key === "is_https" || key === "has_ip" || key === "brand_spoofing" || key === "has_action_keywords" ||
      key === "prefix_suffix" || key === "tld_in_path_or_sub" || key === "has_double_slash_path" || key === "is_shortened") {
    displayVal = Number(val) === 1 ? "1 (Evet)" : "0 (Hayır)";
  }
  chip.appendChild(meta);
  chip.appendChild(createEl("span", "feat-val", displayVal));
  return chip;
}

function renderLexicalFeatures(features) {
  const container = document.getElementById("single-features-grid");
  if (!container) return;
  container.innerHTML = "";

  const entries = Object.entries(features);
  if (entries.length === 0) return;

  if (featureViewMode === "flat") {
    const grid = createEl("div", "features-grid");
    entries.forEach(([k, v]) => {
      let def = { key: k, label: k };
      for (const cat of FEATURE_CATALOG) {
        const found = cat.items.find((i) => i.key === k);
        if (found) {
          def = found;
          break;
        }
      }
      grid.appendChild(buildFeatureChip(k, def.label, v, getFeatureStatusClass(def, v)));
    });
    container.appendChild(grid);
    return;
  }

  const seenKeys = new Set();
  FEATURE_CATALOG.forEach((cat) => {
    const chips = [];
    cat.items.forEach((def) => {
      if (!(def.key in features)) return;
      seenKeys.add(def.key);
      const val = features[def.key];
      const statusCls = getFeatureStatusClass(def, val);
      if (featureViewMode === "alerts" && statusCls !== "feat-alert" && statusCls !== "feat-warn") {
        return;
      }
      chips.push(buildFeatureChip(def.key, def.label, val, statusCls));
    });

    if (chips.length > 0) {
      const block = createEl("div", "feat-category-block");
      const title = createEl("div", "feat-category-title");
      title.appendChild(createEl("span", "", cat.title));
      title.appendChild(createEl("span", "", chips.length + " Özellik"));
      const grid = createEl("div", "features-grid");
      chips.forEach((c) => grid.appendChild(c));
      block.appendChild(title);
      block.appendChild(grid);
      container.appendChild(block);
    }
  });

  // Fallback for any unexpected feature key returned by API
  const extraKeys = entries.filter(([k]) => !seenKeys.has(k));
  if (extraKeys.length > 0 && featureViewMode !== "alerts") {
    const block = createEl("div", "feat-category-block");
    block.appendChild(createEl("div", "feat-category-title", "Ek Özellikler"));
    const grid = createEl("div", "features-grid");
    extraKeys.forEach(([k, v]) => grid.appendChild(buildFeatureChip(k, k, v, "")));
    block.appendChild(grid);
    container.appendChild(block);
  }

  if (featureViewMode === "alerts" && container.children.length === 0) {
    const empty = createEl("div", "empty-state");
    empty.appendChild(createEl("p", "", "Tetiklenen risk bayrağı bulunmadı."));
    empty.appendChild(createEl("span", "", "Bu URL için şüpheli leksikal bayrak aktif değil."));
    container.appendChild(empty);
  }
}

/* ---------------- Batch URL Scan ---------------- */
function updateBatchCounter() {
  const ta = document.getElementById("batch-urls-input");
  const counter = document.getElementById("batch-line-counter");
  if (!ta || !counter) return;
  const count = ta.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).length;
  counter.textContent = count + " / 100 URL";
  counter.className = "pill " + (count > 100 ? "pill-phish" : "pill-info");
}

function fillBatchSample() {
  document.getElementById("batch-urls-input").value = [
    "google.com",
    "https://www.firat.edu.tr/",
    "https://www.youtube.com/watch?v=Z7_fQqhQfto",
    "https://github.com/torvalds/linux",
    "http://192.168.1.105/banking/login.php?session=98123",
    "http://paypal-secure-login.account-update.xyz/verify?user=admin",
    "https://apple-id-support-verify.serveo.net/signin",
    "https://bit.ly/secure-login"
  ].join("\n");
  updateBatchCounter();
}

function clearBatch() {
  document.getElementById("batch-urls-input").value = "";
  document.getElementById("batch-result-area").classList.add("hidden");
  const skippedCard = document.getElementById("batch-skipped-card");
  if (skippedCard) skippedCard.classList.add("hidden");
  showError("batch-error", "");
  lastBatchData = null;
  updateBatchCounter();
}

async function analyzeBatchUrls() {
  const raw = document.getElementById("batch-urls-input").value;
  const urls = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const btn = document.getElementById("btn-batch-analyze");
  const spinner = document.getElementById("batch-spinner");
  const btnText = document.getElementById("batch-btn-text");
  showError("batch-error", "");

  if (urls.length === 0) {
    const msg = "Lütfen her satıra en az bir URL girin.";
    showError("batch-error", msg);
    showToast(msg, "warn");
    return;
  }
  if (urls.length > 100) {
    const msg = "Tek seferde en fazla 100 URL taranabilir (şu an: " + urls.length + ").";
    showError("batch-error", msg);
    showToast(msg, "warn");
    return;
  }

  btn.disabled = true;
  if (spinner) spinner.classList.remove("hidden");
  if (btnText) btnText.textContent = "Taranıyor...";

  try {
    const resp = await fetch(API_BASE + "/api/batch-analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls })
    });
    const data = await resp.json();
    if (!resp.ok) {
      const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join(", ") : data.detail;
      throw new Error(detail || "Toplu tarama sırasında hata oluştu.");
    }
    lastBatchData = data;
    batchFilter = "all";
    batchSearchQuery = "";
    const searchInput = document.getElementById("batch-search-input");
    if (searchInput) searchInput.value = "";
    syncFilterPills("#batch-filter-pills .filter-pill", "bfilter", "all");
    renderBatchResults(data);
    if (data.skipped_count > 0) {
      showToast(data.total_urls + " geçerli URL tarandı, " + data.skipped_count + " geçersiz satır atlandı.", "warn");
    } else {
      showToast(data.total_urls + " URL tarandı (" + data.phishing_count + " phishing tespit edildi).", "success");
    }
  } catch (err) {
    const msg = err instanceof TypeError
      ? "API sunucusuna bağlanılamadı. FastAPI sunucusunu (127.0.0.1:8000) başlatın."
      : err.message;
    showError("batch-error", msg);
    showToast(msg, "error");
  } finally {
    btn.disabled = false;
    if (spinner) spinner.classList.add("hidden");
    if (btnText) btnText.textContent = "Toplu Taramayı Başlat";
  }
}

function renderBatchResults(data) {
  document.getElementById("batch-result-area").classList.remove("hidden");
  const total = data.total_urls || 0;
  const phishCount = data.phishing_count || 0;
  const benignCount = data.benign_count || 0;

  document.getElementById("stat-total").textContent = total;
  document.getElementById("stat-phishing").textContent = phishCount;
  document.getElementById("stat-benign").textContent = benignCount;
  document.getElementById("stat-avg-latency").textContent = data.avg_latency_per_url_ms + " ms";

  const phishPct = total > 0 ? ((phishCount / total) * 100).toFixed(1) : "0.0";
  const benignPct = total > 0 ? ((benignCount / total) * 100).toFixed(1) : "0.0";
  document.getElementById("stat-phishing-pct").textContent = "%" + phishPct + " oranında";
  document.getElementById("stat-benign-pct").textContent = "%" + benignPct + " oranında";
  document.getElementById("stat-sla-badge").textContent = data.meets_latency_sla ? "SLA (<100ms): Sağlandı" : "SLA: Aşıldı";

  document.getElementById("batch-ratio-phish").style.width = phishPct + "%";
  document.getElementById("batch-ratio-safe").style.width = benignPct + "%";
  document.getElementById("batch-total-time-info").textContent =
    "Toplam Süre: " + data.total_latency_ms + " ms | Ort/URL: " + data.avg_latency_per_url_ms + " ms";

  document.getElementById("bf-all").textContent = total;
  document.getElementById("bf-phish").textContent = phishCount;
  document.getElementById("bf-safe").textContent = benignCount;

  const skippedCard = document.getElementById("batch-skipped-card");
  const skippedPill = document.getElementById("batch-skipped-pill");
  const skippedList = document.getElementById("batch-skipped-list");
  const skippedItems = Array.isArray(data.skipped_invalid) ? data.skipped_invalid : [];
  if (skippedCard && skippedList) {
    skippedList.innerHTML = "";
    if (skippedItems.length > 0) {
      skippedCard.classList.remove("hidden");
      if (skippedPill) skippedPill.textContent = skippedItems.length + " Atlandı";
      skippedItems.forEach((sk) => {
        const li = createEl("li", "skipped-item");
        li.appendChild(createEl("span", "skipped-url", sk.url));
        li.appendChild(createEl("span", "skipped-err", sk.error));
        skippedList.appendChild(li);
      });
    } else {
      skippedCard.classList.add("hidden");
    }
  }

  renderBatchTableRows();
}

function renderBatchTableRows() {
  const tbody = document.getElementById("batch-results-tbody");
  if (!tbody || !lastBatchData) return;
  tbody.innerHTML = "";

  const q = batchSearchQuery.toLowerCase();
  const filtered = (lastBatchData.results || []).filter((item) => {
    if (batchFilter === "phishing" && !item.is_phishing) return false;
    if (batchFilter === "benign" && item.is_phishing) return false;
    if (q && !String(item.url || "").toLowerCase().includes(q)) return false;
    return true;
  });

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = createEl("td", "", "Seçili filtreye uygun kayıt bulunamadı.");
    td.colSpan = 8;
    td.style.textAlign = "center";
    td.style.color = "var(--text-muted)";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach((item, idx) => {
    const tr = document.createElement("tr");
    const isPhish = Boolean(item.is_phishing);
    const topFactor = item.risk_factors && item.risk_factors.length > 0 ? item.risk_factors[0].factor : "-";

    tr.appendChild(createEl("td", "", idx + 1));
    tr.appendChild(createEl("td", "url-cell", item.url));

    const tdClass = document.createElement("td");
    tdClass.appendChild(createEl("span", "pill " + (isPhish ? "pill-phish" : "pill-safe"), isPhish ? "PHISHING" : "BENIGN"));
    tr.appendChild(tdClass);

    tr.appendChild(createEl("td", "", "%" + (Number(item.phishing_probability || 0) * 100).toFixed(2)));
    tr.appendChild(createEl("td", "", item.risk_level));
    tr.appendChild(createEl("td", "", topFactor));
    tr.appendChild(createEl("td", "", item.latency_ms + " ms"));

    const tdAct = document.createElement("td");
    const detailBtn = createEl("button", "btn btn-secondary btn-xs", "İncele");
    detailBtn.type = "button";
    detailBtn.addEventListener("click", () => {
      document.getElementById("single-url-input").value = item.url;
      toggleSingleClearBtn();
      renderSingleResult(item);
      switchTab("single");
    });
    tdAct.appendChild(detailBtn);
    tr.appendChild(tdAct);

    tbody.appendChild(tr);
  });
}

/* ---------------- Session Query History (localStorage) ---------------- */
function loadHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_HISTORY_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function saveHistoryList(items) {
  try {
    localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY_ITEMS)));
  } catch (_) {}
}

function saveToHistory(data) {
  const list = loadHistory();
  const entry = {
    id: Date.now() + "-" + Math.random().toString(36).slice(2, 7),
    timestamp: new Date().toLocaleString("tr-TR"),
    url: data.url,
    label: data.label,
    is_phishing: Boolean(data.is_phishing),
    phishing_probability: data.phishing_probability,
    benign_probability: data.benign_probability,
    risk_level: data.risk_level,
    latency_ms: data.latency_ms,
    meets_latency_sla: data.meets_latency_sla,
    risk_factors: data.risk_factors || [],
    lexical_features: data.lexical_features || {}
  };
  list.unshift(entry);
  saveHistoryList(list);
  renderHistory();
}

function renderHistory() {
  const items = loadHistory();
  const badge = document.getElementById("history-count-badge");
  if (badge) badge.textContent = String(items.length);

  const emptyEl = document.getElementById("history-empty-state");
  const tableWrap = document.getElementById("history-table-wrap");
  const tbody = document.getElementById("history-tbody");
  if (!tbody || !emptyEl || !tableWrap) return;

  if (items.length === 0) {
    emptyEl.classList.remove("hidden");
    tableWrap.classList.add("hidden");
    tbody.innerHTML = "";
    return;
  }

  emptyEl.classList.add("hidden");
  tableWrap.classList.remove("hidden");
  tbody.innerHTML = "";

  const q = historySearchQuery.toLowerCase();
  const filtered = items.filter((item) => {
    if (historyFilter === "phishing" && !item.is_phishing) return false;
    if (historyFilter === "benign" && item.is_phishing) return false;
    if (q && !String(item.url || "").toLowerCase().includes(q)) return false;
    return true;
  });

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = createEl("td", "", "Filtreye uyan geçmiş kaydı yok.");
    td.colSpan = 7;
    td.style.textAlign = "center";
    td.style.color = "var(--text-muted)";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach((item) => {
    const tr = document.createElement("tr");
    tr.appendChild(createEl("td", "", item.timestamp || "-"));
    tr.appendChild(createEl("td", "url-cell", item.url));

    const tdCls = document.createElement("td");
    tdCls.appendChild(createEl("span", "pill " + (item.is_phishing ? "pill-phish" : "pill-safe"), item.is_phishing ? "PHISHING" : "BENIGN"));
    tr.appendChild(tdCls);

    tr.appendChild(createEl("td", "", "%" + (Number(item.phishing_probability || 0) * 100).toFixed(2)));
    tr.appendChild(createEl("td", "", item.risk_level || "-"));
    tr.appendChild(createEl("td", "", (item.latency_ms || 0) + " ms"));

    const tdAct = document.createElement("td");
    const grp = createEl("div", "btn-group");

    const reBtn = createEl("button", "btn btn-secondary btn-xs", "Tekrar Analiz");
    reBtn.type = "button";
    reBtn.addEventListener("click", () => fillSingleSample(item.url));

    const delBtn = createEl("button", "btn btn-danger-outline btn-xs", "Sil");
    delBtn.type = "button";
    delBtn.addEventListener("click", () => {
      const updated = loadHistory().filter((x) => x.id !== item.id);
      saveHistoryList(updated);
      renderHistory();
    });

    grp.appendChild(reBtn);
    grp.appendChild(delBtn);
    tdAct.appendChild(grp);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

function clearHistory() {
  saveHistoryList([]);
  renderHistory();
  showToast("Sorgu geçmişi temizlendi.", "info");
}

function exportHistoryCSV() {
  const items = loadHistory();
  if (items.length === 0) {
    showToast("Dışa aktarılacak geçmiş kaydı bulunamadı.", "warn");
    return;
  }
  const headers = ["Tarih", "URL", "Sinif", "Phishing_Olasiligi", "Risk_Seviyesi", "Sure_ms"];
  const rows = items.map((r) =>
    [r.timestamp, r.url, r.label, r.phishing_probability, r.risk_level, r.latency_ms]
      .map((c) => '"' + String(c ?? "").replace(/"/g, '""') + '"')
      .join(",")
  );
  downloadFile("phishguard_history.csv", headers.join(",") + "\n" + rows.join("\n"), "text/csv;charset=utf-8;");
  showToast("Geçmiş CSV olarak indirildi.", "success");
}

/* ---------------- Exports ---------------- */
function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function exportBatchCSV() {
  if (!lastBatchData || !lastBatchData.results) {
    showToast("Önce toplu tarama çalıştırın.", "warn");
    return;
  }
  const headers = ["Sira", "URL", "Sinif", "Phishing_Olasiligi", "Risk_Seviyesi", "Risk_Faktoru", "Sure_ms"];
  const rows = lastBatchData.results.map((r, i) => {
    const topFactor = r.risk_factors && r.risk_factors.length > 0 ? r.risk_factors[0].factor : "-";
    return [i + 1, r.url, r.label, r.phishing_probability, r.risk_level, topFactor, r.latency_ms]
      .map((c) => '"' + String(c ?? "").replace(/"/g, '""') + '"')
      .join(",");
  });
  downloadFile("phishguard_batch_report.csv", headers.join(",") + "\n" + rows.join("\n"), "text/csv;charset=utf-8;");
  showToast("Toplu tarama raporu CSV olarak indirildi.", "success");
}

function exportBatchJSON() {
  if (!lastBatchData) {
    showToast("Önce toplu tarama çalıştırın.", "warn");
    return;
  }
  downloadFile("phishguard_batch_report.json", JSON.stringify(lastBatchData, null, 2), "application/json;charset=utf-8;");
  showToast("Toplu tarama raporu JSON olarak indirildi.", "success");
}

function syncFilterPills(selector, dataKey, activeVal) {
  document.querySelectorAll(selector).forEach((btn) => {
    btn.classList.toggle("active", btn.dataset[dataKey] === activeVal);
  });
}

/* ---------------- Event Bindings ---------------- */
function bindEvents() {
  const themeBtn = document.getElementById("btn-theme-toggle");
  if (themeBtn) themeBtn.addEventListener("click", toggleTheme);

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  const singleInput = document.getElementById("single-url-input");
  if (singleInput) {
    singleInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") analyzeSingleUrl();
    });
    singleInput.addEventListener("input", toggleSingleClearBtn);
  }

  const clearSingleBtn = document.getElementById("btn-clear-single");
  if (clearSingleBtn) {
    clearSingleBtn.addEventListener("click", () => {
      singleInput.value = "";
      toggleSingleClearBtn();
      singleInput.focus();
    });
  }

  const singleAnalyzeBtn = document.getElementById("btn-single-analyze");
  if (singleAnalyzeBtn) singleAnalyzeBtn.addEventListener("click", analyzeSingleUrl);

  document.querySelectorAll("[data-sample-url]").forEach((chip) => {
    chip.addEventListener("click", () => fillSingleSample(chip.dataset.sampleUrl));
  });

  const copyUrlBtn = document.getElementById("btn-copy-url");
  if (copyUrlBtn) {
    copyUrlBtn.addEventListener("click", async () => {
      const txt = document.getElementById("verdict-url").textContent;
      if (!txt || txt === "-") return;
      try {
        await navigator.clipboard.writeText(txt);
        showToast("URL panoya kopyalandı.", "success");
      } catch (_) {
        showToast("Pano erişimi engellendi.", "warn");
      }
    });
  }

  document.querySelectorAll("#feature-category-tabs .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      featureViewMode = btn.dataset.fcat;
      syncFilterPills("#feature-category-tabs .filter-pill", "fcat", featureViewMode);
      if (lastSingleData) renderLexicalFeatures(lastSingleData.lexical_features || {});
    });
  });

  const batchInput = document.getElementById("batch-urls-input");
  if (batchInput) batchInput.addEventListener("input", updateBatchCounter);

  const btnBatchSample = document.getElementById("btn-batch-sample");
  if (btnBatchSample) btnBatchSample.addEventListener("click", fillBatchSample);

  const btnBatchClear = document.getElementById("btn-batch-clear");
  if (btnBatchClear) btnBatchClear.addEventListener("click", clearBatch);

  const btnBatchAnalyze = document.getElementById("btn-batch-analyze");
  if (btnBatchAnalyze) btnBatchAnalyze.addEventListener("click", analyzeBatchUrls);

  document.querySelectorAll("#batch-filter-pills .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      batchFilter = btn.dataset.bfilter;
      syncFilterPills("#batch-filter-pills .filter-pill", "bfilter", batchFilter);
      renderBatchTableRows();
    });
  });

  const batchSearch = document.getElementById("batch-search-input");
  if (batchSearch) {
    batchSearch.addEventListener("input", (e) => {
      batchSearchQuery = e.target.value.trim();
      renderBatchTableRows();
    });
  }

  const btnCsv = document.getElementById("btn-export-csv");
  if (btnCsv) btnCsv.addEventListener("click", exportBatchCSV);

  const btnJson = document.getElementById("btn-export-json");
  if (btnJson) btnJson.addEventListener("click", exportBatchJSON);

  document.querySelectorAll("#cm-model-switch .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      syncFilterPills("#cm-model-switch .filter-pill", "cm", btn.dataset.cm);
      renderConfusionAndImportance(btn.dataset.cm);
    });
  });

  document.querySelectorAll("#history-filter-pills .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      historyFilter = btn.dataset.hfilter;
      syncFilterPills("#history-filter-pills .filter-pill", "hfilter", historyFilter);
      renderHistory();
    });
  });

  const histSearch = document.getElementById("history-search-input");
  if (histSearch) {
    histSearch.addEventListener("input", (e) => {
      historySearchQuery = e.target.value.trim();
      renderHistory();
    });
  }

  const btnHistClear = document.getElementById("btn-history-clear");
  if (btnHistClear) btnHistClear.addEventListener("click", clearHistory);

  const btnHistCsv = document.getElementById("btn-history-csv");
  if (btnHistCsv) btnHistCsv.addEventListener("click", exportHistoryCSV);
}

/* ---------------- Initialize ---------------- */
initTheme();
bindEvents();
updateBatchCounter();
renderHistory();
loadSystemStatus();
