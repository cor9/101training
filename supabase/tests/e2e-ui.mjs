// Browser end-to-end test of the admin UI and verification page against the real handlers + local Postgres.
import { createRequire } from "node:module";
const require = createRequire(process.env.PW_REQUIRE ?? import.meta.url);
const { chromium } = require("playwright");
const SITE = "http://127.0.0.1:8123", API = "http://127.0.0.1:54400";
let pass = 0;
const ok = (c, m) => { if (!c) { console.error("FAIL: " + m); process.exitCode = 1; throw new Error(m); } pass++; console.log("PASS: " + m); };

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, permissions: ["clipboard-read", "clipboard-write"] });
const reqs = [];
ctx.on("request", (r) => reqs.push(r.url()));

// serve live config for the local backend (the committed config.js files stay empty/disabled)
await ctx.route("**/admin/config.js", (r) => r.fulfill({ contentType: "text/javascript", body: `window.CA101_ADMIN={supabaseUrl:"${API}",publishableKey:"sb_publishable_local_test",functionsUrl:"${API}/functions/v1"};` }));
await ctx.route("**/verify/config.js", (r) => r.fulfill({ contentType: "text/javascript", body: `window.CA101_VERIFY={enabled:true,endpoint:"${API}/functions/v1/verify-credential"};` }));

const page = await ctx.newPage();
const errors = []; page.on("pageerror", (e) => errors.push(e.message)); page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
page.on("dialog", (d) => d.type() === "prompt" ? d.accept("UI test reason") : d.accept());

// ---- non-admin login is refused ----
await page.goto(SITE + "/admin/");
await page.fill("#email", "other@example.test"); await page.fill("#password", "battery-staple"); await page.click("#login-form button[type=submit]");
await page.waitForSelector("#login-msg:not(:empty)");
ok((await page.textContent("#login-msg")).includes("not authorized"), "valid non-admin user is told they are not authorized and sees no data");
ok(await page.isHidden("#view-app"), "dashboard stays hidden for non-admin");
await page.reload();
await page.fill("#email", "admin@example.test"); await page.fill("#password", "wrong"); await page.click("#login-form button[type=submit]");
await page.waitForFunction(() => document.getElementById("login-msg").textContent.includes("failed"));
ok(true, "wrong password rejected");

// ---- admin login ----
await page.fill("#email", "admin@example.test"); await page.fill("#password", "correct-horse"); await page.click("#login-form button[type=submit]");
await page.waitForSelector("#view-app:not([hidden])");
ok(true, "administrator signs in");

// ---- add graduate ----
await page.click("#btn-add");
await page.fill("#add-name", "UI Legal Name"); await page.fill("#add-display", "UI Stage Name"); await page.fill("#add-date", "2026-09-01");
await page.click("#add-form button[type=submit]");
await page.waitForSelector("#d-issue");
ok(await page.isDisabled("#d-issue"), "Issue is disabled until requirements are met");
ok(!(await page.isChecked("#d-pd")), "public display defaults to unchecked");

// minor + display authorization without guardian doc -> server rejects
await page.check("#d-pd"); await page.click("#d-save");
await page.waitForFunction(() => document.getElementById("d-msg").textContent.length > 0);
ok((await page.textContent("#d-msg")).includes("guardian"), "UI surfaces the database rule: minors need documented guardian authorization");
await page.uncheck("#d-pd");

for (const id of ["#d-am", "#d-cl", "#d-mm", "#d-appr"]) await page.check(id);
await page.click("#d-save"); await page.waitForFunction(() => document.getElementById("d-msg").textContent === "Saved.");
ok(await page.isEnabled("#d-issue"), "Issue enabled once courses + approval are saved");

await page.click("#d-issue");
await page.waitForSelector("#d-link");
const link = await page.inputValue("#d-link");
ok(link.startsWith(SITE + "/verify/#t=") && !link.includes("?"), "issued link uses a fragment token: " + link.replace(/#t=.+/, "#t=…"));
ok((await page.getAttribute("#d-qr", "src")).startsWith("data:image/png"), "QR code rendered locally");
const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#d-qr-png")]);
ok(dl.suggestedFilename().endsWith("-qr.png"), "QR PNG downloads");
const [dl2] = await Promise.all([page.waitForEvent("download"), page.click("#d-qr-svg")]);
ok(dl2.suggestedFilename().endsWith("-qr.svg"), "QR SVG downloads");
await page.click("#d-copy");
ok((await page.evaluate(() => navigator.clipboard.readText())) === link, "Copy link works");

if (process.env.SHOT_DIR) await page.screenshot({ path: process.env.SHOT_DIR + "/admin-detail.png" });
// the link remains retrievable later (encrypted-token design)
await page.click("#d-close"); await page.waitForSelector("#grid tbody tr");
await page.click("#grid tbody tr"); await page.waitForSelector("#d-getlink");
await page.click("#d-getlink"); await page.waitForSelector("#d-link");
ok((await page.inputValue("#d-link")) === link, "link can be re-copied after the dialog is closed and reopened");
ok(await page.locator("#d-hist li").count() > 2, "history/audit list shown");

// ---- public verification in a fresh context (no admin session) ----
async function openVerify(l) {
  const c2 = await browser.newContext(); const net = []; c2.on("request", (r) => net.push({ url: r.url(), method: r.method(), post: r.postData() }));
  await c2.route("**/verify/config.js", (r) => r.fulfill({ contentType: "text/javascript", body: `window.CA101_VERIFY={enabled:true,endpoint:"${API}/functions/v1/verify-credential"};` }));
  const p = await c2.newPage(); await p.goto(l); await p.waitForSelector("#result h2"); return { c2, p, net };
}
let v = await openVerify(link);
ok((await v.p.textContent("#result")).includes("Verified"), "verification link shows Verified");
ok((await v.p.textContent("#result")).includes("Name withheld"), "name is withheld by default (private)");
ok(!(await v.p.textContent("body")).includes("UI Legal Name") && !(await v.p.textContent("body")).includes("UI Stage Name"), "no names on the page");
ok(v.p.url() === SITE + "/verify/", "token fragment is stripped from the address bar immediately");
ok(!v.net.some((n) => n.url.includes("#t=") || n.url.includes("token=")), "token never appears in any request URL");
const posts = v.net.filter((n) => n.method === "POST");
ok(posts.length === 1 && JSON.parse(posts[0].post).token === link.split("#t=")[1], "token sent once, in a POST body");
const storageDump = await v.p.evaluate(() => JSON.stringify({ l: { ...localStorage }, s: { ...sessionStorage } }));
ok(!storageDump.includes(link.split("#t=")[1]), "token not stored in web storage");
await v.c2.close();

// ---- authorize public display (guardian documented) -> name appears ----
await page.check("#d-gd"); await page.fill("#d-note", "Form on file 2026-08-30"); await page.check("#d-pd");
await page.click("#d-save"); await page.waitForFunction(() => document.getElementById("d-msg").textContent === "Saved.");
v = await openVerify(link);
if (process.env.SHOT_DIR) await v.p.screenshot({ path: process.env.SHOT_DIR + "/verify-result.png", fullPage: true });
ok((await v.p.textContent("#result")).includes("UI Stage Name") && !(await v.p.textContent("#result")).includes("UI Legal Name"), "professional name shows only after authorization; legal name never");
await v.c2.close();

// ---- manual code entry + invalid code ----
const c3 = await browser.newContext(); await c3.route("**/verify/config.js", (r) => r.fulfill({ contentType: "text/javascript", body: `window.CA101_VERIFY={enabled:true,endpoint:"${API}/functions/v1/verify-credential"};` }));
const p3 = await c3.newPage(); await fetch(API + "/__reset");
await p3.goto(SITE + "/verify/"); await p3.fill("#code", "A".repeat(32)); await p3.click("#verify-btn"); await p3.waitForSelector("#result h2");
ok((await p3.textContent("#result")).includes("Not found"), "invalid code shows the generic not-found result");
await c3.close();

// ---- revoke -> revoked ; reissue -> old dead, new works ----
await page.click("#d-revoke"); await page.waitForFunction(() => document.getElementById("d-msg").textContent.includes("revoked"));
v = await openVerify(link); ok((await v.p.textContent("#result")).includes("revoked"), "revoked credential page says revoked"); ok(!(await v.p.textContent("#result")).includes("UI Stage Name"), "revoked page shows no name"); await v.c2.close();
await page.click("#d-reissue"); await page.waitForSelector("#d-link");
const link2 = await page.inputValue("#d-link"); ok(link2 !== link, "reissue produced a new link");
v = await openVerify(link); ok((await v.p.textContent("#result")).includes("Not found"), "old link no longer works"); await v.c2.close();
v = await openVerify(link2); ok((await v.p.textContent("#result")).includes("Verified"), "new link verifies"); await v.c2.close();

// ---- export + audit ----
await page.click("#d-close");
const [csv] = await Promise.all([page.waitForEvent("download"), page.click("#btn-export")]);
ok(csv.suggestedFilename().endsWith(".csv"), "CSV export downloads");
await page.click("#btn-audit"); await page.waitForFunction(() => document.getElementById("app-msg").textContent.includes("chain intact"));
ok(true, "audit chain verification reported intact");
ok(errors.filter((e) => !/Failed to load resource/.test(e)).length === 0, "no page script errors " + JSON.stringify(errors));

// ---- disabled-by-default shipped config ----
const c4 = await browser.newContext(); const p4 = await c4.newPage(); await p4.goto(SITE + "/verify/#t=" + "A".repeat(32));
ok(await p4.isVisible("#panel-unavailable") && await p4.isHidden("#panel-lookup"), "shipped /verify config shows 'temporarily unavailable' and makes no lookup");
const p5 = await c4.newPage(); await p5.goto(SITE + "/admin/"); ok(await p5.isVisible("#view-config"), "shipped /admin config shows 'Not configured'");
await browser.close();
console.log(`UI E2E: ${pass} checks passed`);
