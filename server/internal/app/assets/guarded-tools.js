(() => {
  "use strict";
  const page = document.getElementById("guarded-tools");
  if (!page) return;
  const root = document.getElementById("tool-root");
  const csrf = document.querySelector('meta[name="mounvix-csrf"]');
  const forms = [...page.querySelectorAll("form[data-tool]")];
  const ru = page.dataset.lang === "ru";
  const label = (en, russian) => ru ? russian : en;
  const invalid = label("Invalid selection or filter.", "Некорректный выбор или фильтр.");
  const unknown = label("Unavailable or unknown. No result is certified.", "Недоступно или неизвестно. Результат не подтверждён.");
  const encoder = new TextEncoder();
  const bytes = value => encoder.encode(value).length;
  let busy = false;

  function clear(form) {
    const status = form.querySelector("[data-status]");
    const output = form.querySelector("[data-output]");
    const link = form.querySelector("[data-preview-link]");
    if (status) status.textContent = "";
    if (output) output.textContent = "";
    if (link) {
      link.removeAttribute("href");
      link.hidden = true;
    }
  }

  function relativePath(value) {
    if (!value || bytes(value) > 512 || /[\\\u0000-\u001f\u007f]/.test(value)) throw Error(invalid);
    const parts = value.split("/");
    if (parts.length > 12 || parts.some(p => !p || p === "." || p === ".." || bytes(p) > 255)) throw Error(invalid);
    return value;
  }

  function selectedPaths(value, limit) {
    const paths = value.split(/\r?\n/).filter(p => p.length > 0);
    if (!paths.length || paths.length > limit) throw Error(invalid);
    return paths.map(relativePath);
  }

  function sameOriginEndpoint(value) {
    const url = new URL(value, window.location.origin);
    if (url.origin !== window.location.origin || url.username || url.password || url.search || url.hash) throw Error(invalid);
    return url;
  }

  function dataFor(form) {
    const val = name => form.elements.namedItem(name).value;
    const body = {root: root.value};
    switch (form.dataset.tool) {
      case "zip-manifest":
        body.paths = selectedPaths(val("paths"), 32);
        break;
      case "rename":
        body.paths = selectedPaths(val("paths"), 64);
        body.operation = val("operation");
        body.text = val("text");
        if (!body.text || bytes(body.text) > 64 || !["prefix", "suffix", "replace"].includes(body.operation)) throw Error(invalid);
        if (body.operation === "replace") {
          body.replacement = val("replacement");
          if (bytes(body.replacement) > 64) throw Error(invalid);
        }
        break;
      case "usage":
        body.subtree = relativePath(val("subtree"));
        break;
      case "search": {
        body.subdir = relativePath(val("subdir"));
        let filters = 0;
        for (const key of ["kind", "extension", "name_contains", "modified_after", "modified_before"]) {
          const value = val(key);
          if (value) {
            body[key] = value;
            filters++;
          }
        }
        for (const key of ["min_bytes", "max_bytes"]) {
          const value = val(key);
          if (!value) continue;
          if (!/^\d{1,16}$/.test(value) || !Number.isSafeInteger(Number(value))) throw Error(invalid);
          body[key] = Number(value);
          filters++;
        }
        if (!filters) throw Error(invalid);
        break;
      }
      default: throw Error(invalid);
    }
    const text = JSON.stringify(body);
    const limits = {"zip-manifest": 32 * 1024, rename: 40 * 1024, usage: 2048, search: 4096};
    if (!body.root || bytes(text) > limits[form.dataset.tool]) throw Error(invalid);
    return text;
  }

  async function boundedText(response, limit) {
    if (!response.body) throw Error(unknown);
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", {fatal: true});
    let size = 0;
    let text = "";
    try {
      while (true) {
        const {done, value} = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > limit) throw Error(unknown);
        text += decoder.decode(value, {stream: true});
      }
      return text + decoder.decode();
    } finally {
      try { await reader.cancel(); } catch (_) { /* no retry */ }
      reader.releaseLock();
    }
  }

  function renameStatus(report, request) {
    const paths = request.paths;
    // The server checks exactly these selected paths in order, never a partial
    // batch. A malformed response must not be presented as a completed plan.
    if (report.dry_run !== true || !Array.isArray(paths) || !paths.length || paths.length > 64 ||
        new Set(paths).size !== paths.length || !Array.isArray(report.items) || report.items.length !== paths.length) {
      throw Error(unknown);
    }
    const destinations = new Set();
    let unchanged = 0;
    for (let i = 0; i < paths.length; i++) {
      const item = report.items[i];
      if (!item || typeof item !== "object" || Array.isArray(item) || item.source !== paths[i] ||
          typeof item.destination !== "string" || typeof item.directory !== "boolean" ||
          typeof item.unchanged !== "boolean" || item.unchanged !== (item.source === item.destination) ||
          destinations.has(item.destination)) {
        throw Error(unknown);
      }
      try { relativePath(item.destination); } catch (_) { throw Error(unknown); }
      // Rename preview is only within the source's parent directory.
      const parent = value => value.slice(0, value.lastIndexOf("/") + 1);
      if (parent(item.source) !== parent(item.destination)) throw Error(unknown);
      destinations.add(item.destination);
      if (item.unchanged) unchanged++;
    }
    return label("Dry-run only. No changes were made.", "Только предпросмотр. Изменений нет.") + " " +
      label("Selected items", "Выбрано элементов") + ": " + paths.length + ". " +
      label("Proposed changes", "Предлагаемых изменений") + ": " + (paths.length - unchanged) + ". " +
      label("Unchanged", "Без изменений") + ": " + unchanged + ".";
  }

  function responseStatus(kind, report, body) {
    if (kind === "rename") return renameStatus(report, JSON.parse(body));
    if ((kind === "usage" || kind === "search") && typeof report.traversal_complete === "boolean" &&
      Array.isArray(report.partial_reasons) && ((kind === "usage" && report.basis === "logical_namespace_bytes_per_path_not_physical" &&
      Array.isArray(report.groups) && report.groups.length <= 25) ||
      (kind === "search" && Array.isArray(report.items) && report.items.length <= 64))) {
      const summary = report.traversal_complete ?
        label("Observed traversal complete (not a snapshot).", "Обход завершён по наблюдениям (не снимок диска).") :
        label("Partial / unknown: observed data only, missing is not zero.", "Частично / неизвестно: только наблюдения, отсутствие данных не равно нулю.");
      if (kind !== "search") return summary;
      // This is the size of the already bounded response, never a total or
      // an estimate of unseen matches. No additional search is performed.
      const count = label("Observed matches", "Наблюдаемые совпадения") + ": " + report.items.length + ".";
      if (report.traversal_complete) return summary + " " + count;
      const reasons = [
        ["entry_limit", label("entry limit", "лимит записей")],
        ["result_limit", label("result limit", "лимит результатов")],
        ["time_limit", label("time limit", "лимит времени")],
        ["directory_read", label("directory read incomplete", "чтение каталога не завершено")],
        ["unsupported_entry", label("unsupported entry", "неподдерживаемая запись")],
        ["unknown_metadata", label("metadata unavailable", "метаданные недоступны")]
      ];
      // Only fixed localized reason labels may appear in the status. Keep
      // the original raw payload as inert diagnostic text, as before.
      const keys = report.partial_reasons;
      const bounded = keys.length <= 16;
      const observed = bounded ? reasons.filter(([key]) => keys.includes(key)).map(([, text]) => text) : [];
      if (!bounded || !keys.length || keys.some(key => !reasons.some(([known]) => key === known))) {
        observed.push(label("other or unknown reason", "другая или неизвестная причина"));
      }
      return summary + " " + count + " " + label("Reasons", "Причины") + ": " + observed.join(", ") + ".";
    }
    throw Error(unknown);
  }

  function setBusy(value) {
    busy = value;
    root.disabled = value;
    for (const form of forms) {
      for (const button of form.querySelectorAll('button[type="submit"]')) button.disabled = value;
    }
  }

  root.addEventListener("change", () => forms.forEach(clear));
  for (const form of forms) {
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (busy) return;
      clear(form);
      const status = form.querySelector("[data-status]");
      const output = form.querySelector("[data-output]");
      const kind = form.dataset.tool;
      try {
        if (!root.value || !csrf || !csrf.content) throw Error(unknown);
        if (kind === "preview") {
          const url = sameOriginEndpoint(form.dataset.endpoint);
          url.searchParams.set("root", root.value);
          url.searchParams.set("path", relativePath(form.elements.namedItem("path").value));
          const link = form.querySelector("[data-preview-link]");
          link.href = url.href;
          link.hidden = false;
          status.textContent = label("Text link prepared; access is checked when opened.", "Ссылка создана; доступ проверяется при открытии.");
          return;
        }
        const body = dataFor(form);
        if (kind === "zip-manifest") {
          // No fetch, blob, download, or assertion of archive completeness.
          output.textContent = body;
          status.textContent = label("Request prepared only. Transfer not started.", "Только запрос. Передача не начата.");
          return;
        }
        const url = sameOriginEndpoint(form.dataset.endpoint);
        setBusy(true);
        status.textContent = label("Checking...", "Проверка...");
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 45000);
        try {
          const res = await fetch(url.href, {method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
            headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf.content}, body, signal: controller.signal});
          if (!res.ok) {
            if (res.body) await res.body.cancel();
            status.textContent = unknown + " HTTP " + res.status;
            return;
          }
          if (!/^application\/json(?:;|$)/i.test(res.headers.get("Content-Type") || "")) throw Error(unknown);
          const caps = {rename: 512 * 1024, usage: 64 * 1024, search: 128 * 1024};
          const raw = await boundedText(res, caps[kind]);
          const report = JSON.parse(raw);
          status.textContent = responseStatus(kind, report, body);
          // Keep the exact server numeric text, including uint64 values that
          // JavaScript Numbers cannot round-trip. Never render result HTML.
          output.textContent = raw;
        } finally {
          clearTimeout(timer);
        }
      } catch (error) {
        // Never echo exception strings or backend paths.
        status.textContent = error && error.message === invalid ? invalid : unknown;
      } finally {
        if (busy) setBusy(false);
      }
    });
  }
})();
