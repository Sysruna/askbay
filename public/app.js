(() => {
  const I18N = {
    en: {
      title: "Open Issue Intake Portal",
      subtitle: "Submit bug reports or feature ideas without creating a GitHub account. Duplicate search & AI-agent safety built in.",
      repoLabel: "Target Repository",
      loadingRepos: "Loading repositories...",
      catLabel: "Category",
      catBug: "Bug Report",
      catEnhancement: "Feature Request",
      catQuestion: "Question",
      titleLabel: "Issue Title (5–120 chars)",
      titlePh: "Brief summary of the bug or request",
      checkDup: "Search Similar",
      bodyLabel: "Description (10–4000 chars, max 3 URLs)",
      bodyPh: "Steps to reproduce, expected behavior, and observed outcome...",
      zeroPii: "Do not include secrets, passwords, or private emails.",
      contactLabel: "Private Reply Contact (never posted publicly)",
      consentText: "I agree to share this contact privately via webhook under the privacy policy.",
      privacyLink: "Privacy Policy",
      submitBtn: "Submit Issue",
      noDup: "No similar issues found.",
      similarFound: "Similar existing issues (check before submitting):",
      submitting: "Submitting...",
      submitted: "Created issue"
    },
    ko: {
      title: "오픈소스 이슈 제보 포털",
      subtitle: "GitHub 계정이 없어도 버그 제보·기능 제안을 등록할 수 있습니다. 중복 이슈 검색과 AI 에이전트 보안 정화 내장.",
      repoLabel: "대상 저장소",
      loadingRepos: "저장소 목록 불러오는 중...",
      catLabel: "유형",
      catBug: "버그 제보",
      catEnhancement: "기능 제안",
      catQuestion: "문의",
      titleLabel: "제목 (5–120자)",
      titlePh: "문제 현상이나 제안 요약을 입력하세요",
      checkDup: "유사 이슈 검색",
      bodyLabel: "상세 설명 (10–4000자, URL 최대 3개)",
      bodyPh: "재현 절차, 기대 동작, 실제 발생한 문제를 적어주세요...",
      zeroPii: "비밀번호·토큰·개인정보는 입력하지 마세요.",
      contactLabel: "비공개 회신 연락처 (공개 이슈에 미노출)",
      consentText: "개인정보 처리방침에 따라 웹훅으로 비공개 전달하는 데 동의합니다.",
      privacyLink: "개인정보 처리방침",
      submitBtn: "이슈 제출하기",
      noDup: "유사한 기존 이슈가 없습니다.",
      similarFound: "유사한 기존 이슈 (제출 전 먼저 확인해 주세요):",
      submitting: "제출 중...",
      submitted: "이슈가 등록되었습니다"
    }
  };

  let lang = "en";
  let turnstileToken = "";
  const renderedAt = Date.now();
  const $ = (id) => document.getElementById(id);

  function applyLang(next) {
    lang = next === "ko" ? "ko" : "en";
    document.documentElement.lang = lang;
    const dict = I18N[lang];
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (dict[k]) el.textContent = dict[k];
    });
    document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
      const k = el.getAttribute("data-i18n-ph");
      if (dict[k]) el.placeholder = dict[k];
    });
    document.querySelectorAll(".lang-switch button").forEach((b) => {
      b.classList.toggle("active", b.dataset.lang === lang);
    });
  }

  document.querySelectorAll(".lang-switch button").forEach((b) => {
    b.addEventListener("click", () => applyLang(b.dataset.lang));
  });

  $("body").addEventListener("input", () => {
    $("charCount").textContent = `${$("body").value.length} / 4000`;
  });

  async function searchSimilar() {
    const repo = $("repo").value;
    const q = $("title").value.trim();
    const box = $("dupBox");
    if (!repo || q.length < 4) { box.classList.add("hidden"); return; }
    try {
      const res = await fetch(`/api/search?repo=${encodeURIComponent(repo)}&q=${encodeURIComponent(q)}`);
      if (!res.ok) return;
      const data = await res.json();
      const items = data.items || [];
      box.textContent = "";
      box.classList.remove("hidden");
      const head = document.createElement("div");
      head.textContent = items.length ? I18N[lang].similarFound : I18N[lang].noDup;
      box.appendChild(head);
      if (items.length) {
        const ul = document.createElement("ul");
        for (const it of items) {
          const li = document.createElement("li");
          const a = document.createElement("a");
          a.href = it.html_url;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = `#${it.number} [${it.state}] ${it.title}`;
          li.appendChild(a);
          ul.appendChild(li);
        }
        box.appendChild(ul);
      }
    } catch { /* ignore transient search failure */ }
  }

  // Only search on explicit blur or button click (never per-keystroke!)
  $("title").addEventListener("blur", searchSimilar);
  $("checkDupBtn").addEventListener("click", searchSimilar);

  async function init() {
    const [cfgRes, reposRes] = await Promise.all([fetch("/api/config"), fetch("/api/repos")]);
    if (cfgRes.ok) {
      const cfg = await cfgRes.json();
      if (cfg.contactEnabled) {
        $("contactBlock").classList.remove("hidden");
        $("privacyLink").href = cfg.privacyPolicyUrl || "#";
      }
      const mountWidget = () => {
        if (window.turnstile && cfg.turnstileSiteKey) {
          window.turnstile.render("#turnstileMount", {
            sitekey: cfg.turnstileSiteKey,
            action: "askbay_submit",
            callback: (tok) => { turnstileToken = tok; }
          });
        } else {
          setTimeout(mountWidget, 150);
        }
      };
      mountWidget();
    }
    const sel = $("repo");
    sel.textContent = "";
    if (reposRes.ok) {
      const data = await reposRes.json();
      for (const r of data.repos || []) {
        const opt = document.createElement("option");
        opt.value = r.full_name;
        opt.textContent = `${r.full_name}${r.description ? " — " + r.description.slice(0, 60) : ""}`;
        sel.appendChild(opt);
      }
    }
  }

  $("intakeForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = $("statusBox");
    const btn = $("submitBtn");
    btn.disabled = true;
    status.className = "status";
    status.textContent = I18N[lang].submitting;
    status.classList.remove("hidden");

    const payload = {
      repo: $("repo").value,
      category: $("category").value,
      title: $("title").value,
      body: $("body").value,
      website: $("website").value,
      elapsedMs: Date.now() - renderedAt,
      turnstileToken: turnstileToken || "missing",
      contact: $("contact").value || undefined,
      privacyConsent: $("privacyConsent").checked
    };

    try {
      const resp = await fetch("/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload)
      });
      const out = await resp.json();
      if (!resp.ok) {
        status.className = "status err";
        status.textContent = out.detail || out.title || `HTTP ${resp.status}`;
      } else {
        status.className = "status ok";
        status.textContent = `${I18N[lang].submitted} #${out.number} (Ref: ${out.ref_id}) `;
        const a = document.createElement("a");
        a.href = out.url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = out.url;
        status.appendChild(a);
        $("intakeForm").reset();
        $("charCount").textContent = "0 / 4000";
      }
    } catch (err) {
      status.className = "status err";
      status.textContent = String(err);
    } finally {
      btn.disabled = false;
    }
  });

  applyLang(navigator.language && navigator.language.startsWith("ko") ? "ko" : "en");
  init();
})();
