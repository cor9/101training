/* CA101 credential verification page.
 * The verification token arrives in the URL FRAGMENT (#t=...), which browsers never send to servers, CDNs or analytics.
 * It is removed from the address bar immediately, then sent once in a POST body. No query strings, no storage. */
(function () {
  "use strict";
  var cfg = window.CA101_VERIFY || {};
  var $ = function (id) { return document.getElementById(id); };
  var TOKEN_RE = /^[A-Za-z0-9_-]{32}$/;
  var enabled = cfg.enabled === true && typeof cfg.endpoint === "string" && /^https?:\/\//.test(cfg.endpoint);

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function card(kind, title, lines) {
    var box = el("div", "result" + (kind === "ok" ? "" : " bad"));
    if (kind === "ok") { var img = el("img", "seal-sm"); img.src = "../assets/ca101-certified-graduate-seal.svg"; img.alt = "CA101 Certified Graduate official seal"; box.appendChild(img); }
    box.appendChild(el("h2", null, title));
    (lines || []).forEach(function (l) { box.appendChild(el("p", null, l)); });
    return box;
  }

  function render(status, data) {
    var out = $("result"); clear(out);
    if (status === "verified") {
      var box = card("ok", "CA101 Certified Graduate");
      box.appendChild(el("span", "status ok", "Verified"));
      var dl = el("dl");
      [["Graduate", data.display_name || "Name withheld (private)"], ["Designation", data.designation], ["Credential status", data.credential_status],
       ["Achievement date", data.achievement_date], ["Completed program", data.program], ["Curriculum", data.curriculum],
       ["Credential reference", data.reference], ["Issued by", data.issuer], ["Program director", data.program_director]].forEach(function (p) {
        if (p[1]) { dl.appendChild(el("dt", null, p[0])); dl.appendChild(el("dd", null, String(p[1]))); }
      });
      box.appendChild(dl); out.appendChild(box);
    } else if (status === "revoked") out.appendChild(card("bad", "Credential revoked", ["This credential has been revoked by Child Actor 101 and is no longer valid."]));
    else if (status === "not_found") out.appendChild(card("bad", "Not found", ["No credential matches this code. Please check the link or code and try again."]));
    else if (status === "rate_limited") out.appendChild(card("bad", "Please try again later", ["Too many verification attempts. Please wait a while and try again."]));
    else out.appendChild(card("bad", "Verification temporarily unavailable", ["Please try again later."]));
  }

  function verify(token) {
    var out = $("result"); clear(out); out.appendChild(el("p", null, "Checking credential…"));
    fetch(cfg.endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: token }),
      cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { render(j && j.status ? j.status : "unavailable", j); }); })
      .catch(function () { render("unavailable"); });
  }

  // Read and immediately scrub the fragment (even when verification is disabled).
  var m = /^#t=([^&]*)$/.exec(location.hash || "");
  if (location.hash) { try { history.replaceState(null, "", location.pathname); } catch (e) { /* ignore */ } }
  var fragToken = m ? m[1] : null;

  if (!enabled) { $("panel-unavailable").classList.remove("hidden"); return; }
  $("panel-unavailable").classList.add("hidden");
  $("panel-lookup").classList.remove("hidden");

  $("lookup-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var v = $("code").value.trim(); $("code").value = "";
    if (!v) return;
    verify(v);    // malformed codes get the same generic server response as unknown ones
  });
  if (fragToken !== null) verify(TOKEN_RE.test(fragToken) ? fragToken : "invalid");
})();
