(() => {
  // Zero-DOM-mutation AX-Ref Distiller:
  // NEVER calls setAttribute or mutates page globals, remaining 100% invisible
  // to MutationObserver, React hydration, Cloudflare Turnstile, and DataDome.

  function isHidden(el, allowFileInput = false) {
    if (!el || el.nodeType !== 1) return true;
    const tag = (el.tagName || "").toLowerCase();
    const type = (el.getAttribute("type") || "").toLowerCase();
    const isFile = allowFileInput && tag === "input" && type === "file";

    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (cur.getAttribute("aria-hidden") === "true" && !isFile) return true;
      if (cur.hasAttribute("hidden") && !isFile) return true;
      const st = window.getComputedStyle(cur);
      if (!st) break;
      if (!isFile) {
        if (st.display === "none" || st.visibility === "hidden" || st.visibility === "collapse") {
          return true;
        }
        if (parseFloat(st.opacity || "1") <= 0.01) return true;
        if (parseFloat(st.fontSize || "12") === 0 && cur === el && tag !== "input") return true;
      } else {
        // Even for hidden <input type="file">, skip if an ancestor container/modal is completely display:none
        if (cur !== el && cur !== el.parentElement && st.display === "none") return true;
      }
      cur = cur.parentElement;
    }

    if (!isFile) {
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return true;
    }
    return false;
  }

  function cssEscapeIdent(s) {
    if (window.CSS && typeof window.CSS.escape === "function") return window.CSS.escape(s);
    return String(s).replace(/([^a-zA-Z0-9_-])/g, "\\$1");
  }

  function buildUniqueSelector(el) {
    if (el.id && typeof el.id === "string" && el.id.trim()) {
      const candidate = "#" + cssEscapeIdent(el.id.trim());
      try {
        if (document.querySelectorAll(candidate).length === 1) return candidate;
      } catch (_) {}
    }
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement) {
      const tag = cur.tagName.toLowerCase();
      if (cur.id && typeof cur.id === "string" && cur.id.trim()) {
        const idSel = "#" + cssEscapeIdent(cur.id.trim());
        try {
          if (document.querySelectorAll(idSel).length === 1) {
            parts.unshift(idSel);
            break;
          }
        } catch (_) {}
      }
      let nth = 1;
      let sib = cur.previousElementSibling;
      while (sib) {
        if (sib.tagName === cur.tagName) nth++;
        sib = sib.previousElementSibling;
      }
      parts.unshift(`${tag}:nth-of-type(${nth})`);
      cur = cur.parentElement;
    }
    return parts.join(" > ");
  }

  function cleanText(s, maxLen = 140) {
    const norm = String(s || "").replace(/\s+/g, " ").trim();
    return norm.length > maxLen ? norm.slice(0, maxLen - 1) + "…" : norm;
  }

  function resolveLabel(el) {
    const aria = el.getAttribute("aria-label");
    if (aria && aria.trim()) return cleanText(aria);

    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      const txt = labelledBy
        .split(/\s+/)
        .map((id) => document.getElementById(id))
        .filter((n) => n && !isHidden(n, false))
        .map((n) => n.innerText || n.textContent || "")
        .join(" ");
      if (txt.trim()) return cleanText(txt);
    }

    if (el.id) {
      try {
        const lbl = document.querySelector(`label[for="${cssEscapeIdent(el.id)}"]`);
        if (lbl && !isHidden(lbl, false)) return cleanText(lbl.innerText || lbl.textContent);
      } catch (_) {}
    }

    const parentLabel = el.closest("label");
    if (parentLabel && !isHidden(parentLabel, false)) {
      const cloneTxt = parentLabel.innerText || parentLabel.textContent || "";
      if (cloneTxt.trim()) return cleanText(cloneTxt);
    }

    const ph = el.getAttribute("placeholder");
    if (ph && ph.trim()) return cleanText(ph);

    const inner = el.innerText || el.value || el.getAttribute("title") || el.getAttribute("name") || "";
    if (inner && String(inner).trim()) return cleanText(inner);

    const prev = el.previousElementSibling;
    if (prev && !isHidden(prev, false)) {
      const pt = prev.innerText || prev.textContent || "";
      if (pt.trim()) return cleanText(pt, 90);
    }
    return "";
  }

  function detectSubmitCandidate(el, tag, type, label) {
    const combined = `${label} ${el.getAttribute("name") || ""} ${el.id || ""} ${el.getAttribute("data-ui") || ""}`.toLowerCase();
    // Never lock navigation links or "Apply for this job" anchor tags that merely open the form
    if (tag === "a") return false;
    if (/\b(search|filter|cookie|accept|reject|next step|continue|hledat|hľadať|pesquisar)\b/i.test(combined)) {
      return false;
    }
    if (type === "submit") return true;
    if ((tag === "button" || el.getAttribute("role") === "button") &&
        /(submit|submit application|send application|apply now|complete application|odeslat|odoslať|enviar candidatura|submeter|candidatar-me|create account|sign up|register|registrovat|registrovať|registar|criar conta|отправить заявку|отправить)/i.test(combined)) {
      return true;
    }
    return false;
  }

  function extractVisibleSummary(maxChars = 3200) {
    const root =
      document.querySelector("main") ||
      document.querySelector("article") ||
      document.querySelector('[role="main"]') ||
      document.body;
    if (!root) return "";

    const chunks = [];
    let total = 0;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const p = node.parentElement;
        if (!p) return NodeFilter.FILTER_REJECT;
        const pTag = p.tagName.toLowerCase();
        if (["script", "style", "noscript", "svg", "nav", "footer"].includes(pTag)) {
          return NodeFilter.FILTER_REJECT;
        }
        if (isHidden(p, false)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });

    let n;
    while ((n = walker.nextNode())) {
      const t = String(n.nodeValue || "").replace(/\s+/g, " ").trim();
      if (!t) continue;
      chunks.push(t);
      total += t.length + 1;
      if (total >= maxChars) break;
    }
    return chunks.join(" ").slice(0, maxChars);
  }

  const query = [
    "input",
    "textarea",
    "select",
    "button",
    "a[href]",
    '[role="button"]',
    '[role="checkbox"]',
    '[role="radio"]',
    '[role="combobox"]',
    '[contenteditable="true"]'
  ].join(",");

  const nodes = Array.from(document.querySelectorAll(query));
  const elements = [];
  const seen = new Set();
  let idx = 1;

  for (const el of nodes) {
    if (seen.has(el)) continue;
    seen.add(el);

    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute("type") || (tag === "textarea" ? "textarea" : "")).toLowerCase();
    if (tag === "input" && type === "hidden") continue;
    if (isHidden(el, true)) continue;

    const label = resolveLabel(el);
    const role = el.getAttribute("role") || "";
    if (tag === "a" && !label) continue;

    const ref = `e${idx++}`;
    let val = "";
    if (tag === "input" || tag === "textarea" || tag === "select") {
      if (type === "checkbox" || type === "radio") {
        val = el.checked ? "checked" : "unchecked";
      } else if (type !== "password" && type !== "file") {
        val = cleanText(el.value || "", 80);
      }
    }

    let options = undefined;
    if (tag === "select") {
      options = Array.from(el.options || [])
        .slice(0, 15)
        .map((o) => cleanText(o.text || o.value, 50));
    }

    const submitLock = detectSubmitCandidate(el, tag, type, label);
    elements.push({
      ref,
      tag,
      type: type || tag,
      role,
      name: el.getAttribute("name") || "",
      id: el.id || "",
      required: el.required || el.getAttribute("aria-required") === "true" || /\*/.test(label),
      accept: tag === "input" && type === "file" ? (el.getAttribute("accept") || "") : "",
      label,
      value: val,
      options,
      href: tag === "a" ? (el.getAttribute("href") || "").slice(0, 140) : "",
      submit_lock: submitLock,
      selector: buildUniqueSelector(el)
    });

    if (elements.length >= 90) break;
  }

  const formErrors = [];
  const errSeen = new Set();
  const errNodes = document.querySelectorAll(
    '[role="alert"], [aria-invalid="true"], .error, .field-error, .invalid-feedback, .form-error, [class*="error-message"], [class*="ErrorMessage"]'
  );
  for (const en of errNodes) {
    if (isHidden(en, false)) continue;
    let txt = cleanText(en.innerText || en.textContent || "", 140);
    if (!txt && en.getAttribute("aria-invalid") === "true") {
      const lbl = resolveLabel(en);
      txt = lbl ? `Invalid/required field: ${lbl}` : "Invalid form field";
    }
    if (txt && txt.length >= 3 && !errSeen.has(txt)) {
      errSeen.add(txt);
      formErrors.push(txt);
      if (formErrors.length >= 12) break;
    }
  }

  return {
    url: String(window.location.href || ""),
    title: cleanText(document.title || "", 160),
    summary: extractVisibleSummary(3000),
    form_errors: formErrors,
    elements
  };
})()
