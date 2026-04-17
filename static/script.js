/**
 * PassForge — Password Strength Analyzer
 * script.js — UI Logic, Live Analysis, Rendering
 */

// ── State ────────────────────────────────────────────────────────────────────
let currentLang = 'en';
let debounceTimer = null;
let lastResult = null;

// ── DOM refs ─────────────────────────────────────────────────────────────────
const passwordInput  = document.getElementById('passwordInput');
const analyzeBtn     = document.getElementById('analyzeBtn');
const eyeBtn         = document.getElementById('eyeBtn');
const eyeIcon        = document.getElementById('eyeIcon');
const resultsPanel   = document.getElementById('resultsPanel');
const miniBar        = document.getElementById('miniBar');
const miniLabel      = document.getElementById('miniLabel');
const themeToggle    = document.getElementById('themeToggle');
const langToggle     = document.getElementById('langToggle');

// Results elements
const scoreNum       = document.getElementById('scoreNum');
const ringFill       = document.getElementById('ringFill');
const strengthLabel  = document.getElementById('strengthLabel');
const strengthLabelAr= document.getElementById('strengthLabelAr');
const entropyIcon    = document.getElementById('entropyIcon');
const entropyVal     = document.getElementById('entropyVal');
const entropyInterp  = document.getElementById('entropyInterp');
const charBadges     = document.getElementById('charBadges');
const meterFill      = document.getElementById('meterFill');
const meterThumb     = document.getElementById('meterThumb');
const breakdownGrid  = document.getElementById('breakdownGrid');
const issuesList     = document.getElementById('issuesList');
const suggestionsList= document.getElementById('suggestionsList');
const commonWarning  = document.getElementById('commonWarning');
const copyBtn        = document.getElementById('copyBtn');

// ── Theme Toggle ─────────────────────────────────────────────────────────────
themeToggle.addEventListener('click', () => {
  const html = document.documentElement;
  const isDark = html.getAttribute('data-theme') === 'dark';
  html.setAttribute('data-theme', isDark ? 'light' : 'dark');
  themeToggle.textContent = isDark ? '🌙' : '☀';
});

// ── Language Toggle ───────────────────────────────────────────────────────────
langToggle.addEventListener('click', () => {
  currentLang = currentLang === 'en' ? 'ar' : 'en';
  document.documentElement.dir = currentLang === 'ar' ? 'rtl' : 'ltr';
  applyLang();
  if (lastResult) renderResults(lastResult);
});

function applyLang() {
  document.querySelectorAll('[data-en]').forEach(el => {
    el.textContent = currentLang === 'ar'
      ? (el.getAttribute('data-ar') || el.getAttribute('data-en'))
      : el.getAttribute('data-en');
  });
  passwordInput.placeholder = currentLang === 'ar'
    ? 'أدخل كلمة المرور...'
    : 'Type your password...';
}

// ── Show / Hide password ──────────────────────────────────────────────────────
eyeBtn.addEventListener('click', () => {
  const isPass = passwordInput.type === 'password';
  passwordInput.type = isPass ? 'text' : 'password';
  eyeIcon.textContent = isPass ? '🙈' : '👁';
});

// ── Live (debounced) analysis on input ───────────────────────────────────────
passwordInput.addEventListener('input', () => {
  const val = passwordInput.value;

  // Instant mini-bar update
  updateMiniBar(val);

  // Debounce full analysis by 350ms
  clearTimeout(debounceTimer);
  if (val.length > 0) {
    debounceTimer = setTimeout(() => analyzePassword(val), 350);
  } else {
    resultsPanel.hidden = true;
    miniLabel.textContent = '';
  }
});

// ── Analyze button click ──────────────────────────────────────────────────────
analyzeBtn.addEventListener('click', () => {
  const val = passwordInput.value;
  if (val) analyzePassword(val);
});

passwordInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    const val = passwordInput.value;
    if (val) analyzePassword(val);
  }
});

// ── Mini bar (client-side heuristic) ─────────────────────────────────────────
function updateMiniBar(password) {
  if (!password) {
    miniBar.style.width = '0%';
    miniLabel.textContent = '';
    return;
  }

  let score = 0;
  if (password.length >= 8)  score += 20;
  if (password.length >= 12) score += 10;
  if (password.length >= 16) score += 10;
  if (/[a-z]/.test(password)) score += 10;
  if (/[A-Z]/.test(password)) score += 10;
  if (/\d/.test(password))    score += 10;
  if (/[^a-zA-Z\d]/.test(password)) score += 20;
  score = Math.min(score, 100);

  miniBar.style.width = score + '%';
  const labels = { en: ['', 'Weak', 'Fair', 'Medium', 'Strong', 'Very Strong'],
                   ar: ['', 'ضعيف', 'مقبول', 'متوسط', 'قوي', 'قوي جداً'] };
  const idx = score < 20 ? 1 : score < 40 ? 2 : score < 60 ? 3 : score < 80 ? 4 : 5;
  miniLabel.textContent = labels[currentLang][idx];
  miniLabel.style.color = scoreColor(score);
}

// ── Full analysis API call ────────────────────────────────────────────────────
async function analyzePassword(password) {
  analyzeBtn.classList.add('loading');

  try {
    const resp = await fetch('/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password })
    });

    if (!resp.ok) throw new Error('API error');
    const result = await resp.json();
    lastResult = result;
    renderResults(result);
  } catch (err) {
    console.error('Analysis failed:', err);
  } finally {
    analyzeBtn.classList.remove('loading');
  }
}

// ── Render results ────────────────────────────────────────────────────────────
function renderResults(result) {
  const score = result.score;
  const color = result.color;

  // Show panel
  resultsPanel.hidden = false;

  // ── Score ring ──
  animateCounter(scoreNum, 0, score, 800);
  scoreNum.style.color = color;

  const circumference = 326.7;
  const offset = circumference - (score / 100) * circumference;
  ringFill.style.strokeDashoffset = offset;
  ringFill.style.stroke = color;

  // ── Labels ──
  strengthLabel.textContent = currentLang === 'ar' ? result.label_ar : result.label;
  strengthLabel.style.color = color;
  strengthLabelAr.textContent = currentLang === 'en' ? result.label_ar : result.label;

  // ── Entropy ──
  const ei = result.entropy_interpretation;
  entropyIcon.textContent = ei.icon;
  entropyVal.textContent  = result.entropy.toFixed(2) + ' bits';
  entropyInterp.textContent = currentLang === 'ar'
    ? `— ${ei.label_ar}: ${ei.description_ar}`
    : `— ${ei.label}: ${ei.description}`;

  // ── Char badges ──
  charBadges.innerHTML = '';
  const badges = [
    { key: 'has_lower',  label_en: 'a-z',    label_ar: 'أحرف صغيرة' },
    { key: 'has_upper',  label_en: 'A-Z',    label_ar: 'أحرف كبيرة' },
    { key: 'has_digit',  label_en: '0-9',    label_ar: 'أرقام'      },
    { key: 'has_symbol', label_en: '!@#',    label_ar: 'رموز'       },
  ];
  badges.forEach(b => {
    const el = document.createElement('span');
    el.className = 'badge ' + (result[b.key] ? 'badge-on' : 'badge-off');
    el.textContent = currentLang === 'ar' ? b.label_ar : b.label_en;
    charBadges.appendChild(el);
  });

  // ── Meter bar ──
  meterFill.style.width  = score + '%';
  meterThumb.style.left  = score + '%';

  // ── Breakdown ──
  breakdownGrid.innerHTML = '';
  const bkLabels = {
    length:          { en: 'Length',          ar: 'الطول'             },
    variety:         { en: 'Variety',          ar: 'التنوع'            },
    pattern_penalty: { en: 'Pattern Penalty',  ar: 'عقوبة النمط'       },
    entropy_bonus:   { en: 'Entropy Bonus',    ar: 'مكافأة الإنتروبيا' },
  };
  const bd = result.breakdown;
  Object.entries(bkLabels).forEach(([key, labels]) => {
    if (bd[key] === undefined) return;
    const pts = bd[key];
    const card = document.createElement('div');
    card.className = 'breakdown-card';
    const lbl = document.createElement('div');
    lbl.className = 'breakdown-label';
    lbl.textContent = currentLang === 'ar' ? labels.ar : labels.en;
    const val = document.createElement('div');
    val.className = 'breakdown-val ' + (pts < 0 ? 'val-neg' : pts > 0 ? 'val-pos' : 'val-neu');
    val.textContent = (pts >= 0 ? '+' : '') + pts + ' pts';
    card.appendChild(lbl);
    card.appendChild(val);
    breakdownGrid.appendChild(card);
  });

  // ── Issues ──
  issuesList.innerHTML = '';
  const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  const sortedIssues = [...result.issues].sort(
    (a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9)
  );
  if (sortedIssues.length === 0) {
    issuesList.innerHTML = `<li class="issue-item" style="color:var(--text-muted)">
      ${currentLang === 'ar' ? 'لا توجد مشكلات! 🎉' : 'No issues found! 🎉'}
    </li>`;
  } else {
    sortedIssues.forEach(item => {
      const li = document.createElement('li');
      li.className = 'issue-item';
      const dot = document.createElement('span');
      dot.className = `issue-dot sev-${item.severity || 'medium'}`;
      const text = document.createElement('span');
      text.textContent = currentLang === 'ar'
        ? (item.issue_ar || item.issue)
        : item.issue;
      li.appendChild(dot);
      li.appendChild(text);
      issuesList.appendChild(li);
    });
  }

  // ── Suggestions ──
  suggestionsList.innerHTML = '';
  result.suggestions.forEach(item => {
    const li = document.createElement('li');
    li.className = 'suggestion-item';
    const arrow = document.createElement('span');
    arrow.className = 'suggestion-arrow';
    arrow.textContent = '→';
    const text = document.createElement('span');
    text.textContent = currentLang === 'ar'
      ? (item.suggestion_ar || item.suggestion)
      : item.suggestion;
    li.appendChild(arrow);
    li.appendChild(text);
    suggestionsList.appendChild(li);
  });

  // ── Common warning ──
  commonWarning.hidden = !result.is_common;
  if (!result.is_common) {
    const warnText = commonWarning.querySelector('.warn-text');
    if (warnText) {
      warnText.textContent = currentLang === 'ar'
        ? 'كلمة المرور هذه موجودة في قواعد بيانات الاختراق المعروفة!'
        : 'This password appears in known breach databases!';
    }
  }

  // Scroll into view smoothly
  resultsPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ── Copy suggestions ──────────────────────────────────────────────────────────
copyBtn.addEventListener('click', () => {
  if (!lastResult) return;
  const lines = lastResult.suggestions.map(s =>
    currentLang === 'ar' ? (s.suggestion_ar || s.suggestion) : s.suggestion
  );
  navigator.clipboard.writeText(lines.join('\n')).then(() => {
    const original = copyBtn.textContent;
    copyBtn.textContent = currentLang === 'ar' ? '✓ تم النسخ' : '✓ Copied!';
    copyBtn.style.color = '#22c55e';
    setTimeout(() => {
      copyBtn.textContent = original;
      copyBtn.style.color = '';
    }, 2000);
  });
});

// ── Utilities ─────────────────────────────────────────────────────────────────
function scoreColor(score) {
  if (score < 20) return '#ef4444';
  if (score < 40) return '#f97316';
  if (score < 60) return '#eab308';
  if (score < 80) return '#22c55e';
  return '#00d4ff';
}

function animateCounter(el, from, to, duration) {
  const start = performance.now();
  const update = (now) => {
    const elapsed = now - start;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3); // ease-out-cubic
    el.textContent = Math.round(from + (to - from) * eased);
    if (progress < 1) requestAnimationFrame(update);
  };
  requestAnimationFrame(update);
}
