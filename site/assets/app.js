(function () {
  "use strict";

  const ICON_SUN =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
  const ICON_MOON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
  const ICON_COPY =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  const ICON_CHECK =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>';

  function escapeHtml(text) {
    return text
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Theme management (defaults to user's saved choice or OS preference)
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("pys-theme");
  const prefersDark =
    window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  root.setAttribute("data-theme", savedTheme || (prefersDark ? "dark" : "light"));

  const themeBtn = document.getElementById("theme-toggle");
  function syncThemeButton() {
    if (!themeBtn) return;
    const isDark = root.getAttribute("data-theme") === "dark";
    themeBtn.innerHTML =
      (isDark ? ICON_SUN : ICON_MOON) + "<span>" + (isDark ? "Light" : "Dark") + "</span>";
    themeBtn.setAttribute(
      "aria-label",
      isDark ? "Switch to light mode" : "Switch to dark mode"
    );
  }
  syncThemeButton();
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("pys-theme", next);
      syncThemeButton();
    });
  }

  // Mobile menu toggle
  const menuBtn = document.getElementById("mobile-menu-btn");
  const navLinks = document.getElementById("nav-links");
  if (menuBtn && navLinks) {
    menuBtn.addEventListener("click", () => {
      const open = navLinks.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    navLinks.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => navLinks.classList.remove("open"));
    });
  }

  // Single-pass deterministic syntax tokenizer (never mutates already-inserted HTML tags)
  const PY_REGEX =
    /(#[^\n]*)|("""[\s\S]*?"""|'''[\s\S]*?'''|f?"(?:\\.|[^"\\\n])*"|f?'(?:\\.|[^'\\\n])*')|(@[A-Za-z_][A-Za-z0-9_]*)|(\b(?:interface|def|async|await|return|if|elif|else|for|in|while|import|from|as|class|pass|break|continue|and|or|not|is|None|True|False)\b)|(\b(?:int|float|str|bool|bytes|bytearray|memoryview|list|dict|tuple|set|Optional|Union|Callable|Final|Awaitable|TypedDict|Any|i64_array|f64_array|par_range|parse_json|schema_of|range|isinstance|print|open|len)\b)|(\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b)|(\b[A-Za-z_][A-Za-z0-9_]*(?=\s*\())/g;

  const CPP_REGEX =
    /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:\\.|[^"\\\n])*")|(\b(?:extern|if|return|for|while|struct|inline|static|const|sizeof|using|namespace|constexpr|nullptr)\b)|(\b(?:int64_t|uint64_t|double|bool|void|size_t|PysTrapInfo|PysStrView|PysSliceI64|PysSliceF64)\b)|(\b(?:PYS_OK|PYS_ERR_[A-Z0-9_]+)\b)|(\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:LL|ULL|f)?)\b)|(\b[A-Za-z_][A-Za-z0-9_]*(?=\s*\())/g;

  const JSON_REGEX =
    /("(?:\\.|[^"\\])*")(\s*:)|("(?:\\.|[^"\\])*")|(\b(?:true|false|null)\b)|(-?\d+(?:\.\d+)?)/g;

  function highlightLinePysOrPy(text) {
    return highlightWithRegex(text, PY_REGEX, (m) => {
      if (m[1]) return '<span class="tok-com">' + escapeHtml(m[1]) + "</span>";
      if (m[2]) return '<span class="tok-str">' + escapeHtml(m[2]) + "</span>";
      if (m[3]) return '<span class="tok-dec">' + escapeHtml(m[3]) + "</span>";
      if (m[4]) return '<span class="tok-kw">' + escapeHtml(m[4]) + "</span>";
      if (m[5]) return '<span class="tok-ty">' + escapeHtml(m[5]) + "</span>";
      if (m[6]) return '<span class="tok-num">' + escapeHtml(m[6]) + "</span>";
      if (m[7]) return '<span class="tok-fn">' + escapeHtml(m[7]) + "</span>";
      return escapeHtml(m[0]);
    });
  }

  function highlightCpp(text) {
    return highlightWithRegex(text, CPP_REGEX, (m) => {
      if (m[1]) return '<span class="tok-com">' + escapeHtml(m[1]) + "</span>";
      if (m[2]) return '<span class="tok-str">' + escapeHtml(m[2]) + "</span>";
      if (m[3]) return '<span class="tok-kw">' + escapeHtml(m[3]) + "</span>";
      if (m[4]) return '<span class="tok-ty">' + escapeHtml(m[4]) + "</span>";
      if (m[5]) return '<span class="tok-const">' + escapeHtml(m[5]) + "</span>";
      if (m[6]) return '<span class="tok-num">' + escapeHtml(m[6]) + "</span>";
      if (m[7]) return '<span class="tok-fn">' + escapeHtml(m[7]) + "</span>";
      return escapeHtml(m[0]);
    });
  }

  function highlightJson(text) {
    return highlightWithRegex(text, JSON_REGEX, (m) => {
      if (m[1]) {
        return (
          '<span class="tok-key">' +
          escapeHtml(m[1]) +
          "</span>" +
          escapeHtml(m[2] || "")
        );
      }
      if (m[3]) return '<span class="tok-str">' + escapeHtml(m[3]) + "</span>";
      if (m[4]) return '<span class="tok-const">' + escapeHtml(m[4]) + "</span>";
      if (m[5]) return '<span class="tok-num">' + escapeHtml(m[5]) + "</span>";
      return escapeHtml(m[0]);
    });
  }

  function highlightBash(text) {
    const BASH_TOKENS =
      /(#[^\n]*)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(--?[A-Za-z0-9_-]+)|(\b(?:git|cd|sabik|pys|pip|uv|irm|curl|cargo|python3|ln|export|check|run|explain|inspect|emit-py|init|build|fmt|add|context|schema|test|docs|lsp|mcp)\b)/g;
    return text
      .split("\n")
      .map((line) => {
        if (!line.trim()) return "";
        const prefix = line.trimStart().startsWith("#")
          ? ""
          : '<span class="tok-prompt" aria-hidden="true">$</span>';
        const body = highlightWithRegex(line, BASH_TOKENS, (m) => {
          if (m[1]) return '<span class="tok-com">' + escapeHtml(m[1]) + "</span>";
          if (m[2]) return '<span class="tok-str">' + escapeHtml(m[2]) + "</span>";
          if (m[3]) return '<span class="tok-flag">' + escapeHtml(m[3]) + "</span>";
          if (m[4]) return '<span class="tok-cmd">' + escapeHtml(m[4]) + "</span>";
          return escapeHtml(m[0]);
        });
        return '<span class="code-line">' + prefix + body + "</span>";
      })
      .join("\n");
  }

  function highlightWithRegex(text, regex, formatter) {
    regex.lastIndex = 0;
    let out = "";
    let last = 0;
    let match;
    while ((match = regex.exec(text)) !== null) {
      if (match.index > last) {
        out += escapeHtml(text.slice(last, match.index));
      }
      out += formatter(match);
      last = match.index + match[0].length;
      if (match[0].length === 0) regex.lastIndex += 1;
    }
    if (last < text.length) {
      out += escapeHtml(text.slice(last));
    }
    return out;
  }

  function wrapLines(html) {
    return html
      .split("\n")
      .map(
        (line, idx) =>
          '<span class="code-line"><span class="code-ln" aria-hidden="true">' +
          (idx + 1) +
          "</span>" +
          line +
          "</span>"
      )
      .join("\n");
  }

  function renderCode(raw, lang, withLines) {
    const clean = raw.replace(/\n$/, "");
    let html;
    if (lang === "bash" || lang === "sh") {
      return highlightBash(clean);
    } else if (lang === "cpp") {
      html = highlightCpp(clean);
    } else if (lang === "json") {
      html = highlightJson(clean);
    } else {
      html = highlightLinePysOrPy(clean);
    }
    return withLines ? wrapLines(html) : html;
  }

  function makeCopyButton(getRawText) {
    const btn = document.createElement("button");
    btn.className = "copy-btn";
    btn.type = "button";
    btn.innerHTML = ICON_COPY + "<span>Copy</span>";
    let timer = null;
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(getRawText());
        btn.classList.add("copied");
        btn.innerHTML = ICON_CHECK + "<span>Copied</span>";
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          btn.classList.remove("copied");
          btn.innerHTML = ICON_COPY + "<span>Copy</span>";
        }, 1500);
      } catch (_) {
        // Ignore clipboard denial on non-HTTPS previews
      }
    });
    return btn;
  }

  // Upgrade every <pre data-lang> block with syntax highlighting + window chrome
  document.querySelectorAll("pre[data-lang]").forEach((pre) => {
    const codeEl = pre.querySelector("code") || pre;
    const raw = (codeEl.textContent || "").replace(/^\n/, "").replace(/\n$/, "");
    pre.dataset.raw = raw;

    const lang = (pre.getAttribute("data-lang") || "text").toLowerCase();
    const withLines = pre.getAttribute("data-lines") === "true";
    codeEl.innerHTML = renderCode(raw, lang, withLines);

    // Panels inside .code-showcase share the single top tab bar copy button
    if (pre.closest(".code-showcase")) {
      return;
    }

    const title = pre.getAttribute("data-title") || lang;
    const win = document.createElement("div");
    win.className = "code-window";

    const header = document.createElement("div");
    header.className = "code-header";

    const left = document.createElement("div");
    left.className = "code-header-left";
    left.innerHTML =
      '<span class="win-dots" aria-hidden="true"><span></span><span></span><span></span></span>' +
      '<span class="code-title">' +
      escapeHtml(title) +
      "</span>";

    const right = document.createElement("div");
    right.className = "code-header-right";
    const pill = document.createElement("span");
    pill.className = "lang-pill";
    pill.textContent = lang;
    right.appendChild(pill);
    if (pre.hasAttribute("data-copy")) {
      right.appendChild(makeCopyButton(() => pre.dataset.raw || ""));
    }

    header.appendChild(left);
    header.appendChild(right);
    pre.parentNode.insertBefore(win, pre);
    win.appendChild(header);
    win.appendChild(pre);
  });

  // Wire single showcase Copy button + interactive Tabs
  const showcase = document.querySelector(".code-showcase");
  if (showcase) {
    const tabBtns = Array.from(showcase.querySelectorAll("[data-tab]"));
    const tabPanels = Array.from(showcase.querySelectorAll("[data-panel]"));
    const tabMeta = showcase.querySelector(".tab-meta");
    const langLabel = showcase.querySelector("[data-active-lang]");

    if (tabMeta) {
      tabMeta.appendChild(
        makeCopyButton(() => {
          const activePre = showcase.querySelector(".tab-panel.active pre");
          return activePre ? activePre.dataset.raw || "" : "";
        })
      );
    }

    function activateTab(btn) {
      const target = btn.getAttribute("data-tab");
      tabBtns.forEach((b) => {
        const isActive = b === btn;
        b.classList.toggle("active", isActive);
        b.setAttribute("aria-selected", isActive ? "true" : "false");
      });
      tabPanels.forEach((p) =>
        p.classList.toggle("active", p.getAttribute("data-panel") === target)
      );
      if (langLabel) {
        langLabel.textContent = target;
      }
    }

    tabBtns.forEach((btn, index) => {
      btn.addEventListener("click", () => activateTab(btn));
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          e.preventDefault();
          const next = tabBtns[(index + 1) % tabBtns.length];
          next.focus();
          activateTab(next);
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          const prev = tabBtns[(index - 1 + tabBtns.length) % tabBtns.length];
          prev.focus();
          activateTab(prev);
        }
      });
    });
  }

  // Scroll-reveal + Benchmark progress bars
  const revealEls = document.querySelectorAll(".reveal");
  const benchBars = document.querySelectorAll(".bench-bar-fill[data-width]");

  if ("IntersectionObserver" in window) {
    const revealObs = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -24px 0px" }
    );
    revealEls.forEach((el) => revealObs.observe(el));

    const barObs = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.style.width = entry.target.getAttribute("data-width") + "%";
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.25 }
    );
    benchBars.forEach((bar) => barObs.observe(bar));
  } else {
    revealEls.forEach((el) => el.classList.add("is-visible"));
    benchBars.forEach((bar) => {
      bar.style.width = bar.getAttribute("data-width") + "%";
    });
  }

  // Docs: bareJS-style edge-to-edge sidebar, mobile bottom-sheet drawer, inline TOC & instant search
  const docsSections = Array.from(document.querySelectorAll(".docs-section"));
  const filterInput = document.getElementById("docs-filter");
  const searchResults = document.getElementById("docs-search-results");
  const emptyState = document.getElementById("docs-empty");
  const navItems = Array.from(document.querySelectorAll(".docs-nav a.side-link"));
  const tocWrap = document.getElementById("docs-toc-wrap");
  const docsMenu = document.getElementById("docs-menu");
  const docsMenuToggle = document.getElementById("docs-menu-toggle");
  const docsMenuClose = document.getElementById("docs-menu-close");
  const docsBackdrop = document.getElementById("docs-backdrop");
  const docsSearchToggle = document.getElementById("docs-search-toggle");

  // Build search index across sections (h2 & h3)
  const docsSearchIndex = [];
  docsSections.forEach((sec) => {
    const h2 = sec.querySelector("h2");
    if (h2) {
      docsSearchIndex.push({
        id: sec.id,
        title: h2.textContent.trim(),
        snippet: (sec.querySelector("p")?.textContent || "").trim(),
        hay: (sec.textContent || "").toLowerCase(),
      });
    }
    sec.querySelectorAll("h3").forEach((h3) => {
      docsSearchIndex.push({
        id: h3.id || sec.id,
        title: (h2 ? h2.textContent.split(".")[0] + " · " : "") + h3.textContent.trim(),
        snippet: h2 ? h2.textContent.trim() : "",
        hay: (h3.textContent + " " + (h3.nextElementSibling?.textContent || "")).toLowerCase(),
      });
    });
  });

  function setSheetOpen(open) {
    if (!docsMenu) return;
    docsMenu.style.transform = "";
    docsMenu.classList.remove("still");
    docsMenu.classList.toggle("open", open);
    document.documentElement.classList.toggle("menu-open", open);
    if (docsMenuToggle) docsMenuToggle.setAttribute("aria-expanded", String(open));
  }

  function closeSheet() {
    setSheetOpen(false);
    if (docsMenuToggle) docsMenuToggle.focus({ preventScroll: true });
  }

  let currentSecId = "";
  let currentSubId = null;

  function keepVisibleInContainer(container, el) {
    if (!container || !el || container.scrollHeight <= container.clientHeight) return;
    const cRect = container.getBoundingClientRect();
    const eRect = el.getBoundingClientRect();
    const pad = 12;
    if (eRect.top < cRect.top + pad) {
      container.scrollTop -= cRect.top + pad - eRect.top;
    } else if (eRect.bottom > cRect.bottom - pad) {
      container.scrollTop += eRect.bottom - (cRect.bottom - pad);
    }
  }

  function setActiveSubHeading(subId) {
    if (!tocWrap || currentSubId === subId) return;
    currentSubId = subId;
    const links = Array.from(tocWrap.querySelectorAll(".toc-link"));
    let activeEl = null;
    links.forEach((a) => {
      const isCur = Boolean(subId) && a.getAttribute("href") === "#" + subId;
      a.classList.toggle("current", isCur);
      if (isCur) activeEl = a;
    });
    if (activeEl) {
      keepVisibleInContainer(tocWrap, activeEl);
      if (window.innerWidth >= 821) {
        keepVisibleInContainer(docsMenu, activeEl);
      }
    }
  }

  function updateInlineToc(activeSecId) {
    if (!tocWrap || navItems.length === 0) return;
    if (currentSecId === activeSecId) return;
    currentSecId = activeSecId;
    currentSubId = null;
    const activeLink = navItems.find((a) => a.getAttribute("href") === "#" + activeSecId);
    const activeSec = document.getElementById(activeSecId);
    if (!activeLink || !activeSec) {
      tocWrap.hidden = true;
      return;
    }
    if (window.innerWidth >= 821) {
      keepVisibleInContainer(docsMenu, activeLink);
    }
    const subHeadings = Array.from(activeSec.querySelectorAll("h3[id]"));
    if (subHeadings.length === 0) {
      tocWrap.hidden = true;
      tocWrap.innerHTML = "";
      return;
    }
    tocWrap.innerHTML = "";
    subHeadings.forEach((h) => {
      const a = document.createElement("a");
      a.className = "toc-link";
      a.href = "#" + h.id;
      a.textContent = h.textContent.trim();
      a.addEventListener("click", () => {
        setActiveSubHeading(h.id);
      });
      tocWrap.appendChild(a);
    });
    activeLink.insertAdjacentElement("afterend", tocWrap);
    tocWrap.hidden = false;
  }

  if (docsSections.length > 0 && navItems.length > 0) {
    updateInlineToc(docsSections[0].id);
    navItems.forEach((a) => {
      a.addEventListener("click", () => {
        const id = (a.getAttribute("href") || "").replace(/^#/, "");
        if (id) {
          navItems.forEach((item) => item.classList.toggle("active", item === a));
          updateInlineToc(id);
          setActiveSubHeading(null);
        }
      });
    });
  }

  if (docsMenu) {
    if (docsMenuToggle) {
      docsMenuToggle.addEventListener("click", () => {
        if (tocWrap && !tocWrap.hidden) {
          docsMenu.scrollTop = Math.max(
            0,
            tocWrap.offsetTop + tocWrap.offsetHeight + 16 - docsMenu.clientHeight
          );
        }
        setSheetOpen(true);
        if (docsMenuClose) docsMenuClose.focus({ preventScroll: true });
      });
    }
    if (docsMenuClose) docsMenuClose.addEventListener("click", closeSheet);
    if (docsBackdrop) docsBackdrop.addEventListener("click", closeSheet);
    // Capture phase: unlock page scroll before anchor jumps
    docsMenu.addEventListener(
      "click",
      (e) => {
        if (e.target.closest("a") && docsMenu.classList.contains("open")) {
          setSheetOpen(false);
        }
      },
      true
    );
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && docsMenu.classList.contains("open")) {
        closeSheet();
      }
    });
    if (window.matchMedia) {
      window.matchMedia("(min-width: 821px)").addEventListener("change", (e) => {
        if (e.matches) setSheetOpen(false);
      });
    }
    // Swipe-down drag gesture on sheet header
    const sheetHead = docsMenu.querySelector(".sheet-head");
    if (sheetHead) {
      let dragFrom = null;
      sheetHead.addEventListener("pointerdown", (e) => {
        if (e.target.closest("button")) return;
        dragFrom = e.clientY;
        sheetHead.setPointerCapture(e.pointerId);
        docsMenu.classList.add("still");
      });
      sheetHead.addEventListener("pointermove", (e) => {
        if (dragFrom !== null) {
          docsMenu.style.transform = `translateY(${Math.max(0, e.clientY - dragFrom)}px)`;
        }
      });
      const endDrag = (e) => {
        if (dragFrom === null) return;
        const far = e.type === "pointerup" && e.clientY - dragFrom > 90;
        dragFrom = null;
        docsMenu.classList.remove("still");
        if (far) closeSheet();
        else docsMenu.style.transform = "";
      };
      sheetHead.addEventListener("pointerup", endDrag);
      sheetHead.addEventListener("pointercancel", endDrag);
    }
    if (docsSearchToggle && filterInput) {
      docsSearchToggle.addEventListener("click", () => {
        docsMenu.scrollTop = 0;
        setSheetOpen(true);
        docsMenu.classList.add("still");
        filterInput.focus({ preventScroll: true });
      });
    }
  }

  if (filterInput && docsSections.length > 0) {
    filterInput.addEventListener("input", () => {
      const q = filterInput.value.trim().toLowerCase();
      let visible = 0;
      docsSections.forEach((sec) => {
        const match = !q || (sec.textContent || "").toLowerCase().includes(q);
        sec.style.display = match ? "" : "none";
        if (match) visible += 1;
      });
      if (emptyState) emptyState.style.display = visible === 0 ? "block" : "none";

      if (searchResults) {
        if (!q) {
          searchResults.classList.remove("open");
          searchResults.innerHTML = "";
          return;
        }
        const hits = docsSearchIndex
          .filter((item) => item.hay.includes(q) || item.title.toLowerCase().includes(q))
          .slice(0, 10);
        searchResults.innerHTML = "";
        if (hits.length === 0) {
          searchResults.innerHTML =
            '<div class="docs-search-hit"><small>No matches found</small></div>';
        } else {
          hits.forEach((h) => {
            const a = document.createElement("a");
            a.className = "docs-search-hit";
            a.href = "#" + h.id;
            a.innerHTML =
              escapeHtml(h.title) +
              "<small>" +
              escapeHtml(h.snippet || "#" + h.id) +
              "</small>";
            a.addEventListener("click", (ev) => {
              ev.preventDefault();
              searchResults.classList.remove("open");
              filterInput.value = "";
              docsSections.forEach((sec) => {
                sec.style.display = "";
              });
              if (emptyState) emptyState.style.display = "none";
              if (docsMenu && docsMenu.classList.contains("open")) {
                setSheetOpen(false);
              }
              const target = document.getElementById(h.id);
              if (target) {
                target.scrollIntoView({ behavior: "smooth", block: "start" });
                history.replaceState(null, "", "#" + h.id);
              }
            });
            searchResults.appendChild(a);
          });
        }
        searchResults.classList.add("open");
      }
    });
  }

  if (docsSections.length > 0 && navItems.length > 0) {
    const threshold = 115;
    let spyTick = false;

    function syncScrollSpy() {
      spyTick = false;
      const visible = docsSections.filter((sec) => sec.style.display !== "none");
      if (visible.length === 0) return;

      const atBottom =
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 8;
      let activeSec = visible[0];
      if (atBottom) {
        activeSec = visible[visible.length - 1];
      } else {
        for (const sec of visible) {
          if (sec.getBoundingClientRect().top <= threshold) {
            activeSec = sec;
          } else {
            break;
          }
        }
      }

      const secId = activeSec.id;
      navItems.forEach((a) =>
        a.classList.toggle("active", a.getAttribute("href") === "#" + secId)
      );
      updateInlineToc(secId);

      const subHeadings = Array.from(activeSec.querySelectorAll("h3[id]"));
      let activeSubId = null;
      if (atBottom && subHeadings.length > 0) {
        activeSubId = subHeadings[subHeadings.length - 1].id;
      } else {
        for (const h of subHeadings) {
          if (h.getBoundingClientRect().top <= threshold) {
            activeSubId = h.id;
          } else {
            break;
          }
        }
      }
      setActiveSubHeading(activeSubId);
    }

    function scheduleScrollSpy() {
      if (!spyTick) {
        spyTick = true;
        requestAnimationFrame(syncScrollSpy);
      }
    }

    window.addEventListener("scroll", scheduleScrollSpy, { passive: true });
    window.addEventListener("resize", scheduleScrollSpy, { passive: true });
    window.addEventListener("hashchange", scheduleScrollSpy);
    syncScrollSpy();
  }

  // Command Palette Modal on Docs
  const cmdkBackdrop = document.getElementById("cmdk-modal");
  const cmdkInput = document.getElementById("cmdk-input");
  const cmdkResults = document.getElementById("cmdk-results");
  const openCmdkBtns = document.querySelectorAll("[data-open-cmdk]");

  if (cmdkBackdrop && cmdkInput && cmdkResults && docsSections.length > 0) {
    const index = docsSearchIndex;

    let activeIdx = 0;
    let currentMatches = [];

    function renderResults(query) {
      const q = query.trim().toLowerCase();
      currentMatches = (
        q
          ? index.filter((item) => item.hay.includes(q) || item.title.toLowerCase().includes(q))
          : index.slice(0, 8)
      ).slice(0, 10);

      activeIdx = 0;
      cmdkResults.innerHTML = "";
      if (currentMatches.length === 0) {
        cmdkResults.innerHTML =
          '<div style="padding:1rem;color:var(--fg-muted);font-size:0.9rem;">No matching sections found.</div>';
        return;
      }

      currentMatches.forEach((item, i) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cmdk-item" + (i === 0 ? " active" : "");
        btn.innerHTML =
          '<span class="cmdk-item-title">' +
          escapeHtml(item.title) +
          '</span><span class="cmdk-item-sub">' +
          escapeHtml(item.snippet || "#" + item.id) +
          "</span>";
        btn.addEventListener("click", () => jumpTo(item));
        cmdkResults.appendChild(btn);
      });
    }

    function jumpTo(item) {
      closeModal();
      const target = document.getElementById(item.id);
      if (target) {
        target.style.display = "";
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        history.replaceState(null, "", "#" + item.id);
      }
    }

    function openModal() {
      cmdkBackdrop.classList.add("open");
      cmdkInput.value = "";
      renderResults("");
      setTimeout(() => cmdkInput.focus(), 10);
    }

    function closeModal() {
      cmdkBackdrop.classList.remove("open");
    }

    openCmdkBtns.forEach((b) => b.addEventListener("click", openModal));
    cmdkBackdrop.addEventListener("click", (e) => {
      if (e.target === cmdkBackdrop) closeModal();
    });
    cmdkInput.addEventListener("input", () => renderResults(cmdkInput.value));

    cmdkInput.addEventListener("keydown", (e) => {
      const items = Array.from(cmdkResults.querySelectorAll(".cmdk-item"));
      if (e.key === "ArrowDown" && items.length > 0) {
        e.preventDefault();
        activeIdx = (activeIdx + 1) % items.length;
        items.forEach((el, i) => el.classList.toggle("active", i === activeIdx));
        items[activeIdx].scrollIntoView({ block: "nearest" });
      } else if (e.key === "ArrowUp" && items.length > 0) {
        e.preventDefault();
        activeIdx = (activeIdx - 1 + items.length) % items.length;
        items.forEach((el, i) => el.classList.toggle("active", i === activeIdx));
        items[activeIdx].scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter" && currentMatches[activeIdx]) {
        e.preventDefault();
        jumpTo(currentMatches[activeIdx]);
      } else if (e.key === "Escape") {
        e.preventDefault();
        closeModal();
      }
    });

    document.addEventListener("keydown", (e) => {
      const tag = (document.activeElement || {}).tagName;
      const inInput = tag === "INPUT" || tag === "TEXTAREA";
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (cmdkBackdrop.classList.contains("open")) closeModal();
        else openModal();
      } else if (e.key === "/" && !inInput && !cmdkBackdrop.classList.contains("open")) {
        e.preventDefault();
        openModal();
      } else if (e.key === "Escape" && cmdkBackdrop.classList.contains("open")) {
        closeModal();
      }
    });
  }
})();
