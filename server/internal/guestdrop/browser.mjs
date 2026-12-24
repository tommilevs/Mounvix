// Optional browser helper for the explicitly opted-in File Drop landing.
// Embedded as a module, but no default route, QR or panel is enabled here.
const tokenPattern = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const encoder = new TextEncoder();
// Only the direct adapter/route's documented explicit refusal responses mean
// no publication. Other statuses could be a lost or rewritten success.
const definiteRefusals = new Set([400, 403, 404, 405, 411, 413]);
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
  let inFlight = false;
  function stop(status) {
    // An uncertain or unconfirmed publication cannot safely reuse this
    // in-memory bearer. Ask the owner to reconcile before reopening a link.
    token = "";
    return { status };
  }
  return {
    ready: () => Boolean(token && url && !inFlight),
    forget: () => { token = ""; },
    // POST exactly the File bytes; browser sets Content-Length. Do not send an
    // ambient cookie, referrer, multipart body, or credentials in the URL.
    // Unknown/uncertain results are never automatically retried.
    async upload(file, password = "", signal) {
      if (inFlight || !token || !url || typeof password !== "string" ||
          !file || typeof file.name !== "string" ||
          !Number.isSafeInteger(file.size) || file.size < 0) return { status: "refused" };
      const name = encoder.encode(file.name);
      const pass = encoder.encode(password);
      if (name.length === 0 || name.length > 255 || pass.length > 72) {
        return { status: "refused" };
      }
      inFlight = true;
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
          const confirmed = response.status === 201;
          if (receipt?.uploaded !== true || receipt.bytes !== file.size ||
              receipt.durability_confirmed !== confirmed) {
            return stop("unknown");
          }
          return confirmed ? { status: "uploaded" } : stop("published-unconfirmed");
        }
        // Unexpected status, network loss or an interrupted transfer may
        // still have reached publication. Never turn it into definite refusal.
        return definiteRefusals.has(response.status)
          ? { status: "refused" } : stop("unknown");
      } catch {
        return stop("unknown");
      } finally {
        inFlight = false;
      }
    },
  };
}
