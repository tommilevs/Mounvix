// Optional browser helper for future File Drop UI. This source is not routed,
// embedded, or executed by the server. No QR/panel or public exposure here.
const tokenPattern = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const encoder = new TextEncoder();
const encodeBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
const encodeBase64URL = (bytes) => encodeBase64(bytes)
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// A creator UI can assemble the trusted public landing URL with #<token>.
// The fragment is cleared immediately (before any requests), and the bearer
// is held only in this closure. Nothing is written to storage or cookies.
// The application supplies a server-chosen relative endpoint under the
// existing same-origin public base path, never a request parameter.
export function createGuestUploader({
  location = globalThis.location,
  history = globalThis.history,
  send = globalThis.fetch,
  uploadPath = "/guestdrop/upload",
} = {}) {
  let token = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  // No query/fragment in the visible/current history entry or referrers.
  history.replaceState(null, "", location.pathname);
  if (!tokenPattern.test(token)) token = "";
  let url;
  try {
    url = new URL(uploadPath, location.origin);
    if (!uploadPath.startsWith("/") || uploadPath.startsWith("//") ||
        url.origin !== location.origin ||
        !url.pathname.endsWith("/guestdrop/upload") ||
        url.pathname.includes("%") || url.search || url.hash ||
        url.username || url.password) url = null;
  } catch {
    url = null;
  }
  return {
    ready: () => Boolean(token && url),
    forget: () => { token = ""; },
    // POST exactly the File bytes; browser sets Content-Length. Do not send an
    // ambient cookie, referrer, multipart body, or credentials in the URL.
    // Unknown/uncertain results are never automatically retried.
    async upload(file, password = "", signal) {
      if (!token || !url || typeof password !== "string" ||
          !file || typeof file.name !== "string" ||
          !Number.isSafeInteger(file.size) || file.size < 0) return { status: "refused" };
      const name = encoder.encode(file.name);
      const pass = encoder.encode(password);
      if (name.length === 0 || name.length > 255 || pass.length > 72) {
        return { status: "refused" };
      }
      try {
        const response = await send(url.href, {
          method: "POST",
          headers: {
            Authorization: "Basic " + encodeBase64(encoder.encode(token + ":" + password)),
            "Content-Type": "application/octet-stream",
            "X-Drop-Filename": encodeBase64URL(name),
          },
          body: file,
          credentials: "omit",
          cache: "no-store",
          mode: "same-origin",
          redirect: "error",
          referrerPolicy: "no-referrer",
          signal,
        });
        if (response.status === 429) return { status: "limited" };
        if (response.status === 201 || response.status === 202) {
          const receipt = await response.json();
          if (receipt?.uploaded !== true || receipt.bytes !== file.size ||
              typeof receipt.durability_confirmed !== "boolean") {
            return { status: "unknown" };
          }
          return { status: response.status === 202 || !receipt.durability_confirmed
            ? "published-unconfirmed" : "uploaded" };
        }
        // An interrupted transfer may still have reached publication if the
        // response was lost. Keep ambiguities distinct from explicit refusal.
        if (response.status >= 500 || response.status === 408) return { status: "unknown" };
        return { status: "refused" };
      } catch {
        return { status: "unknown" };
      }
    },
  };
}
