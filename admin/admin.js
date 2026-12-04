/* CA101 Graduate Administration. No framework, no third-party calls. All data is rendered with textContent (no innerHTML).
 * Authorization is enforced server-side (Edge Function + database); hiding UI here is cosmetic only.
 * Tokens/links are held in memory only and cleared when the detail dialog closes. */
(function () {
  "use strict";
  // Clickjacking defense (GitHub Pages cannot send X-Frame-Options / frame-ancestors): refuse to run inside a frame.
  if (window.top !== window.self) { document.documentElement.textContent = "This page cannot be displayed in a frame."; return; }
  var cfg = window.CA101_ADMIN || {};
  var $ = function (id) { return document.getElementById(id); };
  var state = { access: null, graduates: [], current: null };
  var REFRESH_KEY = "ca101_admin_rt";

  function h(tag, attrs) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") el.textContent = attrs[k];
      else if (k.indexOf("on") === 0) el.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] !== false && attrs[k] !== null && attrs[k] !== undefined) el.setAttribute(k, attrs[k] === true ? "" : attrs[k]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined) continue;
      el.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return el;
  }
  function show(id, on) { $(id).hidden = !on; }
  function say(id, text, ok) { var e = $(id); e.textContent = text || ""; e.className = "msg" + (ok ? " ok" : ""); }

  // ---------- auth (Supabase Auth REST; signups are disabled server-side) ----------
  function authCall(grant, body) {
    return fetch(cfg.supabaseUrl + "/auth/v1/token?grant_type=" + grant, {
      method: "POST", headers: { "Content-Type": "application/json", apikey: cfg.publishableKey }, body: JSON.stringify(body)
    }).then(function (r) { return r.json().then(function (j) { if (!r.ok || !j.access_token) throw new Error("auth"); return j; }); });
  }
  function adoptSession(j) { state.access = j.access_token; if (j.refresh_token) sessionStorage.setItem(REFRESH_KEY, j.refresh_token); }
  function refresh() {
    var rt = sessionStorage.getItem(REFRESH_KEY);
    if (!rt) return Promise.reject(new Error("no session"));
    return authCall("refresh_token", { refresh_token: rt }).then(adoptSession);
  }
  function signOut() { state.access = null; sessionStorage.removeItem(REFRESH_KEY); state.graduates = []; closeDetail(); boot(); }

  // ---------- API ----------
  function call(action, payload, retried) {
    var body = Object.assign({ action: action }, payload || {});
    return fetch(cfg.functionsUrl + "/admin-api", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + state.access }, body: JSON.stringify(body)
    }).then(function (r) {
      if (r.status === 401 && !retried) return refresh().then(function () { return call(action, payload, true); });
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 401) { signOut(); throw new Error("Session expired. Please sign in again."); }
        if (!r.ok) throw new Error(j.error || ("Request failed (" + r.status + ")"));
        return j;
      });
    });
  }

  // ---------- list ----------
  function courses(g) { return [g.audition_mastery_complete, g.character_lab_complete, g.master_methods_complete].filter(Boolean).length + "/3"; }
  function renderGrid() {
    var q = $("filter").value.trim().toLowerCase(), sf = $("status-filter").value;
    var tb = $("grid").querySelector("tbody"); tb.textContent = "";
    state.graduates.filter(function (g) {
      if (sf && g.credential_status !== sf) return false;
      return !q || (g.internal_name + " " + (g.public_display_name || "") + " " + (g.credential_reference || "")).toLowerCase().indexOf(q) >= 0;
    }).forEach(function (g) {
      var tr = h("tr", { tabindex: "0", role: "button", "aria-label": "Open " + g.internal_name },
        h("td", { text: g.internal_name }),
        h("td", {}, h("span", { class: "badge " + g.credential_status, text: g.credential_status === "none" ? "No credential" : g.credential_status })),
        h("td", { text: g.credential_reference || "-" }),
        h("td", { text: courses(g) }),
        h("td", { text: g.instructor_approved ? "Yes" : "No" }),
        h("td", { text: g.public_display_authorized ? "Authorized" : "Private" }),
        h("td", { text: g.achievement_date || "-" }));
      var open = function () { openDetail(g.id); };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      tb.appendChild(tr);
    });
  }
  function loadList() {
    return call("list").then(function (j) { state.graduates = j.graduates || []; renderGrid(); say("app-msg", ""); })
      .catch(function (e) { say("app-msg", e.message); });
  }

  // ---------- detail ----------
  function closeDetail() { state.current = null; var d = $("dlg-detail"); if (d.open) d.close(); $("detail").textContent = ""; }
  function openDetail(id) {
    call("get", { id: id }).then(function (g) { state.current = g; renderDetail(g, null); var d = $("dlg-detail"); if (!d.open) d.showModal(); })
      .catch(function (e) { say("app-msg", e.message); });
  }
  function field(label, input, id) { return h("div", {}, h("label", { for: id, text: label }), input); }
  function chk(id, label, val) { var i = h("input", { type: "checkbox", id: id }); i.checked = !!val; return h("label", { class: "check" }, i, label); }

  function renderDetail(g, link, okMsg) {
    var root = $("detail"); root.textContent = "";
    var msg = h("p", { class: "msg" + (okMsg ? " ok" : ""), role: "alert", id: "d-msg", text: okMsg || "" });
    function flash(t, ok) { msg.textContent = t || ""; msg.className = "msg" + (ok ? " ok" : ""); }

    var name = h("input", { id: "d-name", maxlength: "200", value: g.internal_name });
    var disp = h("input", { id: "d-disp", maxlength: "100", value: g.public_display_name || "" });
    var date = h("input", { id: "d-date", type: "date", value: g.achievement_date || "" });
    var note = h("input", { id: "d-note", maxlength: "300", value: g.guardian_authorization_note || "", placeholder: "Where the authorization is filed (no personal details)" });
    var f = {
      minor: chk("d-minor", "Graduate is a minor", g.is_minor),
      am: chk("d-am", "Audition Mastery completed", g.audition_mastery_complete),
      cl: chk("d-cl", "Character Lab completed", g.character_lab_complete),
      mm: chk("d-mm", "Master Methods completed", g.master_methods_complete),
      appr: chk("d-appr", "Instructor approval recorded", g.instructor_approved),
      gd: chk("d-gd", "Parent/guardian authorization documented", g.guardian_authorization_documented),
      pd: chk("d-pd", "Public display of professional name authorized", g.public_display_authorized)
    };
    function val(el) { return el.querySelector("input").checked; }

    var save = h("button", { type: "button", class: "primary", id: "d-save", text: "Save changes", onclick: function () {
      var patch = {
        internal_name: name.value, public_display_name: disp.value.trim() || null, is_minor: val(f.minor), achievement_date: date.value || null,
        audition_mastery_complete: val(f.am), character_lab_complete: val(f.cl), master_methods_complete: val(f.mm), instructor_approved: val(f.appr),
        guardian_authorization_documented: val(f.gd), guardian_authorization_note: note.value.trim() || null, public_display_authorized: val(f.pd)
      };
      call("update", { id: g.id, patch: patch }).then(function (ng) { state.current = ng; renderDetail(ng, link, "Saved."); loadList(); })
        .catch(function (e) { flash(e.message); });
    } });

    var ready = g.audition_mastery_complete && g.character_lab_complete && g.master_methods_complete && g.instructor_approved && !!g.achievement_date;
    var cred = h("fieldset", {}, h("legend", { text: "Credential" }));
    cred.appendChild(h("p", {}, "Status: ", h("span", { class: "badge " + g.credential_status, text: g.credential_status === "none" ? "No credential" : g.credential_status }),
      g.credential_reference ? "  Reference: " + g.credential_reference : ""));
    if (g.credential_status === "none") {
      cred.appendChild(h("p", { class: "muted small", text: ready ? "All requirements met. Save any edits, then issue." : "Requires all three courses, instructor approval and an achievement date (saved)." }));
      cred.appendChild(h("button", { type: "button", class: "primary", id: "d-issue", disabled: !ready, text: "Issue credential", onclick: function () {
        call("issue", { id: g.id }).then(function (r) { return call("get", { id: g.id }).then(function (ng) { state.current = ng; renderDetail(ng, r.link, "Credential issued."); loadList(); }); })
          .catch(function (e) { flash(e.message); });
      } }));
    } else {
      var row = h("div", { class: "row" });
      if (g.credential_status === "issued") {
        row.appendChild(h("button", { type: "button", id: "d-getlink", text: "Show / copy verification link", onclick: function () {
          call("get_link", { id: g.id }).then(function (r) { renderDetail(g, r.link); }).catch(function (e) { flash(e.message); });
        } }));
        row.appendChild(h("button", { type: "button", class: "danger", id: "d-revoke", text: "Revoke", onclick: function () {
          var reason = window.prompt("Reason for revocation (internal, required):");
          if (!reason || !reason.trim()) return;
          if (!window.confirm("Revoke this credential? Its link will report 'Revoked'.")) return;
          call("revoke", { id: g.id, reason: reason.trim() }).then(function () { return call("get", { id: g.id }); })
            .then(function (ng) { state.current = ng; renderDetail(ng, null, "Credential revoked."); loadList(); }).catch(function (e) { flash(e.message); });
        } }));
      }
      row.appendChild(h("button", { type: "button", id: "d-reissue", text: g.credential_status === "revoked" ? "Reinstate with new link" : "Reissue (new link, old link stops working)", onclick: function () {
        var reason = window.prompt("Reason for reissue (internal, required):");
        if (!reason || !reason.trim()) return;
        call("reissue", { id: g.id, reason: reason.trim() }).then(function (r) { return call("get", { id: g.id }).then(function (ng) { state.current = ng; renderDetail(ng, r.link, "Credential reissued. The previous link no longer works."); loadList(); }); })
          .catch(function (e) { flash(e.message); });
      } }));
      cred.appendChild(row);
    }
    if (link) cred.appendChild(linkPanel(link, g.credential_reference));

    root.appendChild(h("h2", { text: g.internal_name }));
    root.appendChild(h("div", { class: "grid2" }, field("Name (internal, admin-only)", name, "d-name"), field("Professional display name", disp, "d-disp"),
      field("Achievement date", date, "d-date"), h("div", {}, h("label", { text: "Age group" }), f.minor)));
    root.appendChild(h("fieldset", {}, h("legend", { text: "Requirements" }), f.am, f.cl, f.mm, f.appr,
      h("p", { class: "muted small", text: g.instructor_approved_at ? "Approval recorded " + g.instructor_approved_at.slice(0, 10) : "Not yet approved" })));
    root.appendChild(h("fieldset", {}, h("legend", { text: "Public display (private by default)" }), f.gd, field("Where authorization is documented", note, "d-note"), f.pd,
      h("p", { class: "muted small", text: "The verification page shows a name only when this is authorized. Minors require documented guardian authorization (enforced by the database)." })));
    root.appendChild(h("div", { class: "row" }, save, h("button", { type: "button", id: "d-close", text: "Close", onclick: closeDetail })));
    root.appendChild(msg);
    root.appendChild(cred);

    var hist = h("fieldset", {}, h("legend", { text: "History" }), h("ul", { class: "hist", id: "d-hist" }));
    root.appendChild(hist);
    call("history", { id: g.id }).then(function (j) {
      var ul = $("d-hist"); if (!ul) return; ul.textContent = "";
      (j.events || []).forEach(function (e) {
        var extra = e.details && e.details.fields ? " (" + e.details.fields.join(", ") + ")" : (e.details && e.details.reason ? " - " + e.details.reason : "");
        ul.appendChild(h("li", { text: e.occurred_at.replace("T", " ").slice(0, 19) + "  " + e.action.replace(/_/g, " ") + extra }));
      });
      if (!ul.children.length) ul.appendChild(h("li", { text: "No events yet." }));
    }).catch(function () {});
  }

  function linkPanel(link, ref) {
    var box = h("div", {});
    var inp = h("input", { id: "d-link", readonly: true, value: link, "aria-label": "Verification link" });
    var copy = h("button", { type: "button", id: "d-copy", text: "Copy link", onclick: function () {
      (navigator.clipboard ? navigator.clipboard.writeText(link) : Promise.reject()).then(function () { copy.textContent = "Copied"; }, function () { inp.select(); copy.textContent = "Press Ctrl/Cmd+C"; });
    } });
    box.appendChild(h("label", { for: "d-link", text: "Verification link" }));
    box.appendChild(h("div", { class: "linkbox" }, inp, copy));
    var qr = window.qrcode(0, "M"); qr.addData(link); qr.make();
    var png = qrPng(qr, 8, 4);
    box.appendChild(h("div", { class: "qr" }, h("img", { id: "d-qr", src: png, alt: "QR code for the verification link" })));
    box.appendChild(h("div", { class: "row" },
      h("button", { type: "button", id: "d-qr-png", text: "Download QR (PNG)", onclick: function () { download(dataUrlToBlob(png), (ref || "credential") + "-qr.png"); } }),
      h("button", { type: "button", id: "d-qr-svg", text: "Download QR (SVG)", onclick: function () { download(new Blob([qrSvg(qr, 4)], { type: "image/svg+xml" }), (ref || "credential") + "-qr.svg"); } })));
    box.appendChild(h("p", { class: "muted small", text: "Treat this link like a password: anyone holding it can verify this credential. It is generated in your browser only." }));
    return box;
  }
  function qrPng(qr, cell, quiet) {
    var n = qr.getModuleCount(), size = (n + quiet * 2) * cell, c = document.createElement("canvas"); c.width = c.height = size;
    var x = c.getContext("2d"); x.fillStyle = "#fff"; x.fillRect(0, 0, size, size); x.fillStyle = "#000";
    for (var r = 0; r < n; r++) for (var q = 0; q < n; q++) if (qr.isDark(r, q)) x.fillRect((q + quiet) * cell, (r + quiet) * cell, cell, cell);
    return c.toDataURL("image/png");
  }
  function qrSvg(qr, quiet) {
    var n = qr.getModuleCount(), s = n + quiet * 2, d = "";
    for (var r = 0; r < n; r++) for (var q = 0; q < n; q++) if (qr.isDark(r, q)) d += "M" + (q + quiet) + " " + (r + quiet) + "h1v1h-1z";
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + s + " " + s + '" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d="' + d + '"/></svg>';
  }
  function dataUrlToBlob(u) { var b = atob(u.split(",")[1]), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return new Blob([a], { type: "image/png" }); }
  function download(blob, name) { var a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000); }

  // ---------- add / export / audit ----------
  function csvCell(v) {
    var s = v === null || v === undefined ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;           // neutralize spreadsheet formula injection
    return '"' + s.replace(/"/g, '""') + '"';
  }
  function exportCsv() {
    call("export").then(function (j) {
      var rows = j.records || []; if (!rows.length) { say("app-msg", "No records to export."); return; }
      var cols = Object.keys(rows[0]);
      var csv = [cols.map(csvCell).join(",")].concat(rows.map(function (r) { return cols.map(function (c) { return csvCell(r[c]); }).join(","); })).join("\r\n");
      download(new Blob([csv], { type: "text/csv" }), "ca101-graduate-records-" + new Date().toISOString().slice(0, 10) + ".csv");
      say("app-msg", "Exported " + rows.length + " records (contains private names; handle accordingly).", true);
    }).catch(function (e) { say("app-msg", e.message); });
  }

  function boot() {
    ["view-config", "view-login", "view-app"].forEach(function (v) { show(v, false); });
    show("btn-logout", false); show("btn-audit", false); $("who").textContent = "";
    if (!cfg.supabaseUrl || !cfg.publishableKey || !cfg.functionsUrl) { show("view-config", true); return; }
    if (!state.access) {
      var rt = sessionStorage.getItem(REFRESH_KEY);
      if (rt) { refresh().then(boot, function () { sessionStorage.removeItem(REFRESH_KEY); boot(); }); return; }
      show("view-login", true); return;
    }
    call("whoami").then(function () {
      show("view-app", true); show("btn-logout", true); show("btn-audit", true); $("who").textContent = "Signed in as administrator"; loadList();
    }).catch(function (e) {
      state.access = null; sessionStorage.removeItem(REFRESH_KEY); show("view-login", true);
      say("login-msg", "This account is not authorized for graduate administration.");
    });
  }

  $("login-form").addEventListener("submit", function (ev) {
    ev.preventDefault(); say("login-msg", "");
    authCall("password", { email: $("email").value.trim(), password: $("password").value })
      .then(function (j) { adoptSession(j); $("password").value = ""; boot(); })
      .catch(function () { say("login-msg", "Sign in failed."); });
  });
  $("btn-logout").addEventListener("click", signOut);
  $("btn-audit").addEventListener("click", function () {
    call("verify_audit").then(function (r) { say("app-msg", r.ok ? "Audit log verified: " + r.checked + " events, chain intact." : "AUDIT LOG INTEGRITY FAILURE at event " + r.broken_at, r.ok); })
      .catch(function (e) { say("app-msg", e.message); });
  });
  $("btn-export").addEventListener("click", exportCsv);
  $("filter").addEventListener("input", renderGrid);
  $("status-filter").addEventListener("change", renderGrid);
  $("btn-add").addEventListener("click", function () { $("add-form").reset(); say("add-msg", ""); $("dlg-add").showModal(); });
  $("add-cancel").addEventListener("click", function () { $("dlg-add").close(); });
  $("add-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    call("create", { internal_name: $("add-name").value, public_display_name: $("add-display").value.trim() || null, is_minor: $("add-minor").checked, achievement_date: $("add-date").value || null })
      .then(function (g) { $("dlg-add").close(); return loadList().then(function () { openDetail(g.id); }); })
      .catch(function (e) { say("add-msg", e.message); });
  });
  $("dlg-detail").addEventListener("close", function () { state.current = null; $("detail").textContent = ""; });

  boot();
})();
