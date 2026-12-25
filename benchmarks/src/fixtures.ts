// SPDX-License-Identifier: Apache-2.0

import { cleanHtmlString } from "../../packages/executor/src/content.ts";

export interface FixtureServer {
  readonly url: string;
  readonly port: number;
  close(): void;
}

export interface MarkdownFidelityEvaluation {
  readonly score: number;
  readonly requiredHits: number;
  readonly requiredTotal: number;
  readonly missingRequired: readonly string[];
  readonly bloatLeaks: readonly string[];
  readonly shadowDomCaptured: boolean;
  readonly rawHtmlChars: number;
  readonly outputChars: number;
  readonly approxTokens: number;
  readonly rawHtmlApproxTokens: number;
  readonly tokenReductionPct: number;
  readonly latencyMs: number;
}

export type MarkdownFixtureId = "docs-complex" | "dashboard-heavy-bloat" | "product-shadow-iframe";

export interface MarkdownFixtureSpec {
  readonly id: MarkdownFixtureId;
  readonly title: string;
  readonly route: string;
  readonly requiredPhrases: readonly string[];
  readonly shadowPhrases: readonly string[];
  readonly iframePhrases: readonly string[];
  readonly forbiddenBloat: readonly string[];
  readonly buildHtml: () => string;
}

export interface MarkdownSpecEvaluation extends MarkdownFidelityEvaluation {
  readonly fixtureId: MarkdownFixtureId;
  readonly shadowHits: number;
  readonly shadowTotal: number;
  readonly shadowCoveragePct: number;
  readonly iframeHits: number;
  readonly iframeTotal: number;
  readonly iframeCoveragePct: number;
}

export const DOCS_MARKDOWN_REQUIRED_PHRASES = [
  "# Oxi Browser Use Architecture Reference",
  "## Transport & Security Model",
  "## Protocol Wire Contract",
  "| Method | Scope | Policy |",
  "| Page.navigate | Tab | Allowed (non-protected) |",
  "| Network.getAllCookies | Profile | Blocked fail-closed |",
  "| Browser.setDownloadBehavior | Session | Allowed (contained) |",
  "```rust",
  "pub fn check_cdp_method_allowed(method: &str)",
  "```typescript",
  "resolveContainedArtifactPath",
  "[x] Enforce chromiumSandbox: true",
  "[ ] Evaluate optional external Markdown library",
  "#### Shadow Architecture Callout",
  "Shadow Internal Policy: Never send HTTP Origin headers on cdp.sock upgrades.",
  "Shadow Migration Note: Zero-TCP Unix socket transport is mandatory for local daemons.",
  "Pipe escaping check: a \\| b",
] as const;

export const DOCS_MARKDOWN_FORBIDDEN_BLOAT = [
  "COOKIE_BANNER_ACCEPT_ALL_TRACKERS",
  "HIDDEN_PROMO_DISCOUNT_99",
  "ANALYTICS_BOOT_SENTINEL",
  "SIDEBAR_NAV_ITEM_37",
  "FOOTER_COPYRIGHT_NOISE_TOKEN",
] as const;

export const DOCS_MARKDOWN_SHADOW_PHRASES = [
  "#### Shadow Architecture Callout",
  "Shadow Internal Policy: Never send HTTP Origin headers on cdp.sock upgrades.",
  "Shadow Migration Note: Zero-TCP Unix socket transport is mandatory for local daemons.",
] as const;

export const DASHBOARD_MARKDOWN_REQUIRED_PHRASES = [
  "# Platform Operations Dashboard",
  "## Cluster Health Summary",
  "## Active Incident Timeline",
  "## Escalation Runbook",
  "| Service | Region | Latency p95 | Status |",
  "| edge-gateway | us-east-1 | 18ms | Healthy |",
  "| session-broker | eu-central-1 | 42ms | Degraded |",
  "| artifact-store | ap-northeast-1 | 27ms | Healthy |",
  "[x] Alert routing active for tier-1 incidents",
  "[ ] Maintenance window freeze enabled",
  "```bash",
  "oxi-browser-use doctor --offline --json",
  "SLA Policy: Investigate p95 latency spikes above 40ms within 15 minutes.",
] as const;

export const DASHBOARD_MARKDOWN_FORBIDDEN_BLOAT = [
  "DASH_TOP_NAV_LINK_48",
  "DASH_SIDEBAR_ITEM_29",
  "DASH_COOKIE_TRACKING_MODAL_TOKEN",
  "DASH_HIDDEN_PROMO_CSS_DISPLAY_NONE",
  "DASH_HIDDEN_VISIBILITY_STALE_BANNER",
  "DASH_ARIA_HIDDEN_SPARKLINE_NOISE",
  "DASH_INLINE_SCRIPT_TELEMETRY_TOKEN",
  "DASH_MAIN_CSS_HIDDEN_MODAL_LEAK",
  "DASH_FOOTER_LEGAL_BOILERPLATE_99",
] as const;

export const PRODUCT_MARKDOWN_REQUIRED_PHRASES = [
  "# Edge Compute Appliance Pro",
  "## Hardware Specifications",
  "## Enterprise Support Plan",
  "| Component | Specification | Tier |",
  "| Processor | 16-core ARM64 | Standard |",
  "| Memory | 64 GiB ECC LPDDR5X | Standard |",
  "| Storage | 2 TB NVMe Raid-1 | Redundant |",
  "Shadow Spec Note: Hardware attestation keys are provisioned at boot.",
  "Projected Tier Guarantee: Zero-downtime rolling firmware updates.",
  "#### Nested Shadow Security Review",
  "Verified isolated execution sandbox with hardware-backed integrity checks.",
  "[x] Include 24x7 hardware replacement SLA",
  "[ ] Add air-gapped offline update mirror",
] as const;

export const PRODUCT_MARKDOWN_SHADOW_PHRASES = [
  "| Component | Specification | Tier |",
  "| Processor | 16-core ARM64 | Standard |",
  "| Memory | 64 GiB ECC LPDDR5X | Standard |",
  "| Storage | 2 TB NVMe Raid-1 | Redundant |",
  "Shadow Spec Note: Hardware attestation keys are provisioned at boot.",
  "Projected Tier Guarantee: Zero-downtime rolling firmware updates.",
  "#### Nested Shadow Security Review",
  "Verified isolated execution sandbox with hardware-backed integrity checks.",
] as const;

export const PRODUCT_MARKDOWN_IFRAME_PHRASES = [
  "Embedded Warranty Addendum",
  "99.95% uptime SLA",
  "30-day enterprise refund window",
] as const;

export const PRODUCT_MARKDOWN_FORBIDDEN_BLOAT = [
  "PROD_HEADER_NAV_CATEGORY_35",
  "PROD_COOKIE_CONSENT_TRACKER_BANNER",
  "PROD_HIDDEN_UPSELL_OVERLAY_CSS",
  "PROD_SHADOW_HIDDEN_COUPON_SECRET",
  "PROD_SCRIPT_PIXEL_TRACKER_SENTINEL",
  "PROD_FOOTER_SITEMAP_NOISE_42",
] as const;

function buildFormFixtureHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Synthetic Multi-Step Checkout Form</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 680px; }
    .hidden { display: none; }
    .error-banner { background: #fee2e2; color: #991b1b; padding: 10px; border-radius: 6px; margin-bottom: 12px; }
    label { display: block; margin: 8px 0 4px; font-weight: 600; }
    input, select, textarea { padding: 6px 8px; width: 100%; box-sizing: border-box; }
    button { margin-top: 12px; padding: 8px 14px; }
  </style>
</head>
<body>
  <header role="banner"><nav aria-label="Primary"><a href="/form">Checkout</a> <a href="/dashboard">Dashboard</a></nav></header>
  <main>
    <h1>Workspace Onboarding</h1>
    <div id="error-banner" role="alert" class="error-banner hidden"></div>

    <section id="step-1" aria-label="Step 1 Account">
      <h2>Step 1: Account</h2>
      <label for="full-name">Full Name</label>
      <input id="full-name" name="fullName" type="text" required placeholder="Ada Lovelace">

      <label for="work-email">Work Email</label>
      <input id="work-email" name="workEmail" type="email" required placeholder="ada@example.org">

      <label for="plan-select">Plan</label>
      <select id="plan-select" name="plan">
        <option value="starter">Starter</option>
        <option value="pro">Pro</option>
        <option value="enterprise">Enterprise</option>
      </select>

      <label><input id="accept-terms" type="checkbox" required> Accept Terms of Service</label>
      <button id="btn-step1-next" type="button">Continue to Shipping</button>
    </section>

    <section id="step-2" aria-label="Step 2 Organization" class="hidden">
      <h2>Step 2: Organization</h2>
      <label for="org-name">Organization</label>
      <input id="org-name" name="orgName" type="text" required placeholder="Analytical Engine Labs">

      <fieldset>
        <legend>Deployment Region</legend>
        <label><input type="radio" name="region" value="us" checked> US East</label>
        <label><input type="radio" name="region" value="eu"> EU Central</label>
        <label><input type="radio" name="region" value="apac"> APAC</label>
      </fieldset>

      <label for="notes">Notes</label>
      <textarea id="notes" rows="2" placeholder="Optional notes"></textarea>

      <button id="btn-step2-back" type="button">Back</button>
      <button id="btn-step2-submit" type="button">Complete Onboarding</button>
    </section>

    <section id="step-3" aria-label="Confirmation" class="hidden">
      <h2>Onboarding Confirmed</h2>
      <p>Receipt code: <strong data-testid="receipt-code" id="receipt-code"></strong></p>
      <p id="receipt-summary"></p>
    </section>
  </main>

  <script>
    const banner = document.getElementById("error-banner");
    const step1 = document.getElementById("step-1");
    const step2 = document.getElementById("step-2");
    const step3 = document.getElementById("step-3");

    function showError(msg) {
      banner.textContent = msg;
      banner.classList.remove("hidden");
    }
    function clearError() {
      banner.textContent = "";
      banner.classList.add("hidden");
    }

    document.getElementById("btn-step1-next").addEventListener("click", () => {
      const name = document.getElementById("full-name").value.trim();
      const email = document.getElementById("work-email").value.trim();
      const terms = document.getElementById("accept-terms").checked;
      if (!name) return showError("Full Name is required");
      if (!email.includes("@")) return showError("Valid Work Email is required");
      if (!terms) return showError("You must accept Terms of Service");
      clearError();
      step1.classList.add("hidden");
      step2.classList.remove("hidden");
    });

    document.getElementById("btn-step2-back").addEventListener("click", () => {
      clearError();
      step2.classList.add("hidden");
      step1.classList.remove("hidden");
    });

    document.getElementById("btn-step2-submit").addEventListener("click", () => {
      const org = document.getElementById("org-name").value.trim();
      if (!org) return showError("Organization is required");
      clearError();
      const name = document.getElementById("full-name").value.trim();
      const plan = document.getElementById("plan-select").value;
      const regionEl = document.querySelector('input[name="region"]:checked');
      const region = regionEl ? regionEl.value : "us";
      document.getElementById("receipt-code").textContent = "OXI-ORDER-2026-8841";
      document.getElementById("receipt-summary").textContent = name + " / " + org + " / " + plan + " / " + region;
      step2.classList.add("hidden");
      step3.classList.remove("hidden");
    });
  </script>
</body>
</html>`;
}

function buildDashboardFixtureHtml(inlineStylesAllowed: boolean): string {
  const styleBlock = inlineStylesAllowed
    ? `<style>
    * { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; font-family: system-ui, sans-serif; height: 2200px; background: #f8fafc; }
    .edge-btn { position: fixed; z-index: 20; padding: 6px 10px; background: #0f172a; color: #fff; border: 0; }
    #btn-edge-tl { top: 0; left: 0; }
    #btn-edge-tr { top: 0; right: 0; }
    #btn-edge-bl { bottom: 0; left: 0; }
    #btn-edge-br { bottom: 0; right: 0; }
    .layout { padding: 64px 24px 24px; display: grid; grid-template-columns: 220px 1fr; gap: 16px; }
    .clip-card { position: relative; width: 320px; height: 140px; overflow: hidden; border: 2px solid #cbd5e1; background: #fff; padding: 12px; }
    .scroll-panel { width: 420px; height: 180px; overflow: auto; border: 2px solid #94a3b8; background: #fff; padding: 12px; }
    .clipped-off { position: absolute; left: 380px; top: 20px; width: 120px; height: 32px; }
    .tall-spacer { height: 700px; padding-top: 320px; }
  </style>`
    : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>High-DPR Scrollable &amp; Clipped Dashboard</title>
  ${styleBlock}
</head>
<body>
  <button id="btn-edge-tl" class="edge-btn" type="button">Edge TL</button>
  <button id="btn-edge-tr" class="edge-btn" type="button">Edge TR</button>
  <button id="btn-edge-bl" class="edge-btn" type="button">Edge BL</button>
  <button id="btn-edge-br" class="edge-btn" type="button">Edge BR</button>

  <main class="layout">
    <aside aria-label="Sidebar">
      <h2>Metrics</h2>
      <button id="btn-refresh" type="button">Refresh Metrics</button>
      <a id="link-audit" href="/docs-markdown">Audit Log</a>
    </aside>

    <section aria-label="Primary Widgets">
      <h1>Operations Dashboard</h1>
      <div id="clip-card" class="clip-card">
        <h3>Clipped Container</h3>
        <button id="btn-visible-card" type="button">Visible Inside Card</button>
        <button id="btn-clipped-card" class="clipped-off" type="button">Fully Clipped Off Card</button>
      </div>

      <div id="scroll-panel" class="scroll-panel">
        <p>Scrollable panel row 1</p>
        <button id="btn-scroll-top" type="button">Top Row Action</button>
        <div class="tall-spacer">
          <button id="btn-scroll-bottom" type="button">Bottom Row Action</button>
        </div>
      </div>

      <div class="tall-spacer">
        <h2 id="below-fold-heading">Below The Fold Section</h2>
        <button id="btn-below-fold" type="button">Below Fold Submit</button>
      </div>
    </section>
  </main>
</body>
</html>`;
}

function buildShadowIframeFixtureHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Shadow DOM &amp; Nested Iframe Fixture</title>
</head>
<body>
  <main>
    <h1>Composite Shell</h1>
    <button id="light-btn" type="button">Light DOM Button</button>
    <oxi-outer-card id="outer-host"></oxi-outer-card>
    <iframe name="child-widget" title="Embedded Billing Panel" src="/iframe-child" width="520" height="220"></iframe>
  </main>

  <script>
    class OxiInnerBadge extends HTMLElement {
      constructor() {
        super();
        const root = this.attachShadow({ mode: "open" });
        const box = document.createElement("div");
        const slot = document.createElement("slot");
        const btn = document.createElement("button");
        btn.id = "nested-shadow-approve";
        btn.setAttribute("data-testid", "nested-shadow-approve");
        btn.type = "button";
        btn.textContent = "Approve Nested";
        const status = document.createElement("span");
        status.id = "nested-status";
        status.textContent = "Pending";
        btn.addEventListener("click", () => {
          status.textContent = "Nested Approved";
        });
        box.appendChild(slot);
        box.appendChild(btn);
        box.appendChild(status);
        root.appendChild(box);
      }
    }

    class OxiOuterCard extends HTMLElement {
      constructor() {
        super();
        const root = this.attachShadow({ mode: "open" });
        const section = document.createElement("section");
        const h2 = document.createElement("h2");
        h2.textContent = "Shadow Workspace";
        const input = document.createElement("input");
        input.id = "shadow-search";
        input.setAttribute("aria-label", "Filter Shadow Items");
        input.placeholder = "Filter items";
        const btn = document.createElement("button");
        btn.id = "shadow-action";
        btn.type = "button";
        btn.textContent = "Apply Shadow Filter";
        const out = document.createElement("p");
        out.id = "shadow-output";
        out.textContent = "Idle";
        btn.addEventListener("click", () => {
          out.textContent = "Shadow filter applied: " + (input.value || "all");
        });
        const inner = document.createElement("oxi-inner-badge");
        const slotText = document.createElement("span");
        slotText.textContent = "Slotted Approval Label";
        inner.appendChild(slotText);

        section.appendChild(h2);
        section.appendChild(input);
        section.appendChild(btn);
        section.appendChild(out);
        section.appendChild(inner);
        root.appendChild(section);
      }
    }

    customElements.define("oxi-inner-badge", OxiInnerBadge);
    customElements.define("oxi-outer-card", OxiOuterCard);
  </script>
</body>
</html>`;
}

function buildIframeChildHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Embedded Billing Panel</title>
</head>
<body>
  <main>
    <h2>Embedded Billing Panel</h2>
    <label for="invoice-id">Invoice ID</label>
    <input id="invoice-id" aria-label="Invoice ID" type="text" placeholder="INV-42">
    <button id="confirm-invoice" type="button">Confirm Invoice</button>
    <p id="invoice-status">Waiting</p>
  </main>
  <script>
    document.getElementById("confirm-invoice").addEventListener("click", () => {
      const val = document.getElementById("invoice-id").value || "INV-DEFAULT";
      document.getElementById("invoice-status").textContent = "Invoice confirmed: " + val;
    });
  </script>
</body>
</html>`;
}

function buildMutationsFixtureHtml(): string {
  const rows = Array.from(
    { length: 20 },
    (_, i) => `<li id="row-${i + 1}">Row item ${i + 1}: steady</li>`,
  ).join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Dynamic Mutations &amp; Toasts</title>
</head>
<body>
  <main>
    <h1>Live Feed</h1>
    <button id="btn-toast" type="button">Emit Toast</button>
    <button id="btn-mutate-row" type="button">Mutate Row 3</button>
    <button id="btn-rewrite" type="button">Rewrite Feed</button>
    <div id="toasts" role="status" aria-live="polite"></div>
    <ul id="feed">${rows}</ul>
  </main>
  <script>
    let count = 0;
    document.getElementById("btn-toast").addEventListener("click", () => {
      count += 1;
      const div = document.createElement("div");
      div.textContent = "Toast notification #" + count;
      document.getElementById("toasts").appendChild(div);
      console.log("toast-heartbeat");
      console.log("toast-heartbeat");
      console.log("toast-heartbeat");
    });
    document.getElementById("btn-mutate-row").addEventListener("click", () => {
      document.getElementById("row-3").textContent = "Row item 3: updated-state";
    });
    document.getElementById("btn-rewrite").addEventListener("click", () => {
      const feed = document.getElementById("feed");
      feed.innerHTML = "";
      for (let i = 1; i <= 20; i += 1) {
        const li = document.createElement("li");
        li.textContent = "Rewritten item " + i + ": batch-v2";
        feed.appendChild(li);
      }
    });
  </script>
</body>
</html>`;
}

export function buildDocsMarkdownFixtureHtml(): string {
  const navItems = Array.from(
    { length: 45 },
    (_, idx) => `<li><a href="/nav/${idx + 1}">SIDEBAR_NAV_ITEM_${idx + 1}</a></li>`,
  ).join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Oxi Browser Use Architecture Reference</title>
  <style>
    .hidden-modal { display: none; }
    nav { width: 240px; }
    table { border-collapse: collapse; }
  </style>
  <script>
    window.__analytics = "ANALYTICS_BOOT_SENTINEL";
  </script>
</head>
<body>
  <header role="banner">
    <nav aria-label="Site navigation">
      <ul>${navItems}</ul>
    </nav>
  </header>

  <aside data-cookie-banner="1" aria-label="Cookie consent">
    <p>COOKIE_BANNER_ACCEPT_ALL_TRACKERS We use cookies to personalize ads.</p>
    <button type="button">Accept All</button>
  </aside>

  <div class="hidden-modal" style="display:none">
    <p>HIDDEN_PROMO_DISCOUNT_99 Subscribe now!</p>
  </div>

  <div aria-hidden="true">Decorative hidden ticker</div>

  <main>
    <article>
      <h1>Oxi Browser Use Architecture Reference</h1>
      <p><strong>oxi-browser-use</strong> pairs a pure-Rust multi-profile local daemon with an isolated stock <code>playwright-core</code> Bun executor. See the <a href="/dashboard">Operations Dashboard</a> for live visual telemetry.</p>

      <h2>Transport &amp; Security Model</h2>
      <blockquote>
        <p>Every local control and CDP WebSocket channel binds strictly to private 0700/0600 Unix domain sockets with zero TCP listeners and HTTP Origin rejection.</p>
      </blockquote>

      <h3>Core Security Checklist</h3>
      <ul>
        <li><input type="checkbox" checked> Enforce chromiumSandbox: true across all isolated browser runs</li>
        <li><input type="checkbox"> Evaluate optional external Markdown library after pure-DOM baseline measurement</li>
        <li>Verify <em>realpath</em> artifact containment:
          <ul>
            <li>Reject lexical traversal (<code>../</code>)</li>
            <li>Reject existing and dangling symlinks escaping the session directory</li>
          </ul>
        </li>
      </ul>

      <doc-shadow-callout id="migration-callout">
        <p>Shadow Migration Note: Zero-TCP Unix socket transport is mandatory for local daemons.</p>
      </doc-shadow-callout>

      <h2>Protocol Wire Contract</h2>
      <table>
        <thead>
          <tr><th>Method</th><th>Scope</th><th>Policy</th></tr>
        </thead>
        <tbody>
          <tr><td>Page.navigate</td><td>Tab</td><td>Allowed (non-protected)</td></tr>
          <tr><td>Network.getAllCookies</td><td>Profile</td><td>Blocked fail-closed</td></tr>
          <tr><td>Browser.setDownloadBehavior</td><td>Session</td><td>Allowed (contained)</td></tr>
          <tr><td>Pipe escaping check: a | b</td><td>Cell</td><td>Escaped cleanly</td></tr>
        </tbody>
      </table>

      <h3>Rust Policy Filter</h3>
      <pre><code class="language-rust">pub fn check_cdp_method_allowed(method: &amp;str) -&gt; Result&lt;(), Refusal&gt; {
    if method == "Network.getAllCookies" {
        return Err(Refusal::CookiePolicyBlocked { method: method.to_owned() });
    }
    Ok(())
}</code></pre>

      <h3>Executor Artifact Containment</h3>
      <pre><code class="language-typescript">const safePath = resolveContainedArtifactPath(sessionDir, "shots/view.png");</code></pre>

      <h2>Benchmark Targets</h2>
      <table>
        <thead>
          <tr><th>Scenario</th><th>Metric</th><th>Target</th></tr>
        </thead>
        <tbody>
          <tr><td>High-DPR Screenshot</td><td>DPR Pixel Match</td><td>100%</td></tr>
          <tr><td>Parallel Sessions</td><td>Surviving Owned Tabs</td><td>0</td></tr>
          <tr><td>Smart Diff</td><td>Unchanged Response</td><td>No changes</td></tr>
        </tbody>
      </table>

      <ol>
        <li>Boot isolated local fixture server on <code>127.0.0.1:0</code>.</li>
        <li>Execute scenarios with <code>chromiumSandbox: true</code>.</li>
        <li>Export JSON and Markdown benchmark reports.</li>
      </ol>
    </article>
  </main>

  <footer role="contentinfo">
    <p>FOOTER_COPYRIGHT_NOISE_TOKEN © 2026 Synthetic Fixture</p>
  </footer>

  <script>
    class DocShadowCallout extends HTMLElement {
      constructor() {
        super();
        const root = this.attachShadow({ mode: "open" });
        const wrapper = document.createElement("section");
        const heading = document.createElement("h4");
        heading.textContent = "Shadow Architecture Callout";
        const policy = document.createElement("p");
        policy.textContent = "Shadow Internal Policy: Never send HTTP Origin headers on cdp.sock upgrades.";
        const slot = document.createElement("slot");
        wrapper.appendChild(heading);
        wrapper.appendChild(policy);
        wrapper.appendChild(slot);
        root.appendChild(wrapper);
      }
    }
    customElements.define("doc-shadow-callout", DocShadowCallout);
  </script>
</body>
</html>`;
}

export function buildDashboardMarkdownFixtureHtml(): string {
  const topNav = Array.from(
    { length: 50 },
    (_, idx) => `<li><a href="/top/${idx + 1}">DASH_TOP_NAV_LINK_${idx + 1}</a></li>`,
  ).join("\n");
  const sidebarNav = Array.from(
    { length: 35 },
    (_, idx) => `<li><a href="/side/${idx + 1}">DASH_SIDEBAR_ITEM_${idx + 1}</a></li>`,
  ).join("\n");
  const footerLinks = Array.from(
    { length: 24 },
    (_, idx) => `<a href="/legal/${idx + 1}">Legal Link ${idx + 1}</a>`,
  ).join(" | ");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Platform Operations Dashboard</title>
  <style>
    .promo-hidden { display: none; }
    .stale-invisible { visibility: hidden; }
    .sr-decorative { opacity: 0.2; }
  </style>
  <script>
    window.__dashTelemetry = "DASH_INLINE_SCRIPT_TELEMETRY_TOKEN";
  </script>
</head>
<body>
  <header role="banner">
    <nav aria-label="Global workspace navigation">
      <ul>${topNav}</ul>
    </nav>
  </header>

  <aside aria-label="Sidebar links">
    <ul>${sidebarNav}</ul>
  </aside>

  <aside data-cookie-banner="1" aria-label="Cookie preferences">
    <p>DASH_COOKIE_TRACKING_MODAL_TOKEN Manage advertising and cross-site cookies.</p>
    <button type="button">Accept Tracking Cookies</button>
  </aside>

  <div class="promo-hidden">
    <p>DASH_HIDDEN_PROMO_CSS_DISPLAY_NONE Upgrade your seat bundle today!</p>
  </div>

  <div class="stale-invisible">
    <p>DASH_HIDDEN_VISIBILITY_STALE_BANNER Archived alert from last quarter.</p>
  </div>

  <div aria-hidden="true" class="sr-decorative">
    <span>DASH_ARIA_HIDDEN_SPARKLINE_NOISE 12 19 42 18 33</span>
  </div>

  <svg width="24" height="24" viewBox="0 0 24 24">
    <title>Decorative status icon</title>
    <circle cx="12" cy="12" r="10"></circle>
  </svg>

  <main>
    <h1>Platform Operations Dashboard</h1>
    <p>Live service telemetry snapshot across regional control planes. Review degraded nodes before initiating failover.</p>

    <div class="promo-hidden">
      <p>DASH_MAIN_CSS_HIDDEN_MODAL_LEAK Closed modal dialog hidden via stylesheet display:none.</p>
    </div>

    <blockquote>
      <p>SLA Policy: Investigate p95 latency spikes above 40ms within 15 minutes.</p>
    </blockquote>

    <h2>Cluster Health Summary</h2>
    <table>
      <thead>
        <tr><th>Service</th><th>Region</th><th>Latency p95</th><th>Status</th></tr>
      </thead>
      <tbody>
        <tr><td>edge-gateway</td><td>us-east-1</td><td>18ms</td><td>Healthy</td></tr>
        <tr><td>session-broker</td><td>eu-central-1</td><td>42ms</td><td>Degraded</td></tr>
        <tr><td>artifact-store</td><td>ap-northeast-1</td><td>27ms</td><td>Healthy</td></tr>
      </tbody>
    </table>

    <h2>Active Incident Timeline</h2>
    <ol>
      <li><strong>08:12 UTC</strong> — Elevated TLS handshake latency detected on <code>session-broker</code>.</li>
      <li><strong>08:16 UTC</strong> — Automatic traffic drain shifted 35% of sessions to standby pool.</li>
      <li><strong>08:21 UTC</strong> — On-call engineer verified queue depth stabilized below threshold.</li>
    </ol>

    <h3>Operational Controls</h3>
    <ul>
      <li><input type="checkbox" checked> Alert routing active for tier-1 incidents</li>
      <li><input type="checkbox"> Maintenance window freeze enabled</li>
    </ul>

    <h2>Escalation Runbook</h2>
    <pre><code class="language-bash">oxi-browser-use doctor --offline --json
oxi-browser-use session list --status active</code></pre>
  </main>

  <footer role="contentinfo">
    <p>DASH_FOOTER_LEGAL_BOILERPLATE_99 All rights reserved. ${footerLinks}</p>
  </footer>
</body>
</html>`;
}

export function buildProductIframeWarrantyHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Embedded Warranty Addendum</title>
</head>
<body>
  <main>
    <h2>Embedded Warranty Addendum</h2>
    <p>Enterprise units ship with a <strong>99.95% uptime SLA</strong> and a <strong>30-day enterprise refund window</strong>.</p>
    <table>
      <thead>
        <tr><th>Coverage</th><th>Window</th></tr>
      </thead>
      <tbody>
        <tr><td>Advance Hardware Swap</td><td>Next Business Day</td></tr>
        <tr><td>Security Patches</td><td>5 Years</td></tr>
      </tbody>
    </table>
  </main>
</body>
</html>`;
}

export function buildProductShadowIframeFixtureHtml(): string {
  const navCategories = Array.from(
    { length: 40 },
    (_, idx) => `<li><a href="/cat/${idx + 1}">PROD_HEADER_NAV_CATEGORY_${idx + 1}</a></li>`,
  ).join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Edge Compute Appliance Pro</title>
  <style>
    .hidden-upsell { display: none; }
  </style>
  <script>
    window.__pixelTracker = "PROD_SCRIPT_PIXEL_TRACKER_SENTINEL";
  </script>
</head>
<body>
  <header role="banner">
    <nav aria-label="Catalog navigation">
      <ul>${navCategories}</ul>
    </nav>
  </header>

  <aside data-cookie-banner="1" aria-label="Cookie consent notice">
    <p>PROD_COOKIE_CONSENT_TRACKER_BANNER Enable third-party marketing pixels.</p>
  </aside>

  <div class="hidden-upsell">
    <p>PROD_HIDDEN_UPSELL_OVERLAY_CSS Limited flash discount!</p>
  </div>

  <main>
    <article>
      <h1>Edge Compute Appliance Pro</h1>
      <p>Compact deterministic automation appliance designed for isolated local execution and verified audit trails.</p>

      <h2>Hardware Specifications</h2>
      <product-shadow-specs id="appliance-specs">
        <p>Projected Tier Guarantee: Zero-downtime rolling firmware updates.</p>
      </product-shadow-specs>

      <h2>Enterprise Support Plan</h2>
      <ul>
        <li><input type="checkbox" checked> Include 24x7 hardware replacement SLA</li>
        <li><input type="checkbox"> Add air-gapped offline update mirror</li>
      </ul>

      <iframe title="Embedded Warranty Addendum" src="/product-iframe-warranty" width="560" height="220"></iframe>
    </article>
  </main>

  <footer role="contentinfo">
    <p>PROD_FOOTER_SITEMAP_NOISE_42 Synthetic Storefront Catalog</p>
  </footer>

  <script>
    class ProductShadowReview extends HTMLElement {
      constructor() {
        super();
        const root = this.attachShadow({ mode: "open" });
        const box = document.createElement("section");
        const h4 = document.createElement("h4");
        h4.textContent = "Nested Shadow Security Review";
        const p = document.createElement("p");
        p.textContent = "Verified isolated execution sandbox with hardware-backed integrity checks.";
        box.appendChild(h4);
        box.appendChild(p);
        root.appendChild(box);
      }
    }

    class ProductShadowSpecs extends HTMLElement {
      constructor() {
        super();
        const root = this.attachShadow({ mode: "open" });
        const style = document.createElement("style");
        style.textContent = ".shadow-hidden { display: none; }";
        const container = document.createElement("div");

        const hiddenCoupon = document.createElement("div");
        hiddenCoupon.className = "shadow-hidden";
        hiddenCoupon.textContent = "PROD_SHADOW_HIDDEN_COUPON_SECRET";

        const table = document.createElement("table");
        const thead = document.createElement("thead");
        const headRow = document.createElement("tr");
        for (const label of ["Component", "Specification", "Tier"]) {
          const th = document.createElement("th");
          th.textContent = label;
          headRow.appendChild(th);
        }
        thead.appendChild(headRow);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        const specRows = [
          ["Processor", "16-core ARM64", "Standard"],
          ["Memory", "64 GiB ECC LPDDR5X", "Standard"],
          ["Storage", "2 TB NVMe Raid-1", "Redundant"],
        ];
        for (const cells of specRows) {
          const tr = document.createElement("tr");
          for (const text of cells) {
            const td = document.createElement("td");
            td.textContent = text;
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);

        const note = document.createElement("p");
        note.textContent = "Shadow Spec Note: Hardware attestation keys are provisioned at boot.";

        const slot = document.createElement("slot");
        const nestedReview = document.createElement("product-shadow-review");

        container.appendChild(hiddenCoupon);
        container.appendChild(table);
        container.appendChild(note);
        container.appendChild(slot);
        container.appendChild(nestedReview);
        root.appendChild(style);
        root.appendChild(container);
      }
    }

    customElements.define("product-shadow-review", ProductShadowReview);
    customElements.define("product-shadow-specs", ProductShadowSpecs);
  </script>
</body>
</html>`;
}

export const MARKDOWN_EVAL_FIXTURES: readonly MarkdownFixtureSpec[] = [
  {
    id: "docs-complex",
    title: "Complex Docs (Code Blocks, Tables, Shadow Callout)",
    route: "/docs-markdown",
    requiredPhrases: DOCS_MARKDOWN_REQUIRED_PHRASES,
    shadowPhrases: DOCS_MARKDOWN_SHADOW_PHRASES,
    iframePhrases: [],
    forbiddenBloat: DOCS_MARKDOWN_FORBIDDEN_BLOAT,
    buildHtml: buildDocsMarkdownFixtureHtml,
  },
  {
    id: "dashboard-heavy-bloat",
    title: "Multi-Section Dashboard (Heavy Nav/Footer/Hidden Bloat)",
    route: "/dashboard-markdown",
    requiredPhrases: DASHBOARD_MARKDOWN_REQUIRED_PHRASES,
    shadowPhrases: [],
    iframePhrases: [],
    forbiddenBloat: DASHBOARD_MARKDOWN_FORBIDDEN_BLOAT,
    buildHtml: buildDashboardMarkdownFixtureHtml,
  },
  {
    id: "product-shadow-iframe",
    title: "Shadow DOM + Nested Iframe Product View",
    route: "/product-shadow-iframe",
    requiredPhrases: PRODUCT_MARKDOWN_REQUIRED_PHRASES,
    shadowPhrases: PRODUCT_MARKDOWN_SHADOW_PHRASES,
    iframePhrases: PRODUCT_MARKDOWN_IFRAME_PHRASES,
    forbiddenBloat: PRODUCT_MARKDOWN_FORBIDDEN_BLOAT,
    buildHtml: buildProductShadowIframeFixtureHtml,
  },
] as const;

function buildParallelTabHtml(tabId: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Parallel Tab ${tabId}</title>
</head>
<body>
  <main>
    <h1>Parallel Worker Tab ${tabId}</h1>
    <button id="ping-btn" type="button">Ping Tab ${tabId}</button>
    <p id="ping-out">Clicks: 0</p>
  </main>
  <script>
    let clicks = 0;
    document.getElementById("ping-btn").addEventListener("click", () => {
      clicks += 1;
      document.getElementById("ping-out").textContent = "Clicks: " + clicks;
      console.log("tab-${tabId}-click-" + clicks);
    });
  </script>
</body>
</html>`;
}

function buildReactDevtoolsHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>React &amp; DevTools Fixture</title>
  <style id="app-styles">
    .checkout-card { color: rgb(15, 23, 42); background-color: rgb(241, 245, 249); padding: 16px; }
  </style>
</head>
<body>
  <main>
    <div id="checkout-summary" data-testid="checkout-summary" class="checkout-card" style="font-weight: 700;">
      Total: $42.00
    </div>
  </main>
  <script src="/react-devtools.js"></script>
</body>
</html>`;
}

function buildReactDevtoolsScript(): string {
  return `function App() {}
function CartPanel() {}
function CheckoutSummary() {}
function computeSubtotal(price, qty) {
  return price * qty;
}
window.computeSubtotal = computeSubtotal;

const target = document.getElementById("checkout-summary");
if (target) {
  const appFiber = { type: App, return: null };
  const cartFiber = { type: CartPanel, return: appFiber };
  const summaryFiber = {
    type: CheckoutSummary,
    return: cartFiber,
    memoizedProps: {
      currency: "USD",
      itemCount: 2,
      secretToken: "synthetic-fixture-secret-value",
      onSubmit: function handleCheckout() {},
    },
    memoizedState: { next: { next: { next: null } } },
    _debugSource: {
      fileName: "src/components/CheckoutSummary.tsx",
      lineNumber: 42,
      columnNumber: 6,
    },
  };
  target.__reactFiber$bench123 = summaryFiber;
}
`;
}

const STATIC_HTML_ENTITIES: Readonly<Record<string, string>> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#39;": "'",
};

function decodeHtmlEntitiesOnce(input: string): string {
  return input.replace(
    /&(?:amp|lt|gt|quot|#39);/g,
    (entity) => STATIC_HTML_ENTITIES[entity] ?? entity,
  );
}

const STATIC_SKIP_SECTIONS = new Set<string>([
  "script",
  "style",
  "noscript",
  "template",
  "svg",
  "header",
  "footer",
  "nav",
  "aside",
  "head",
]);

/**
 * Single-pass static HTML-string-only baseline simulating what a string-based HTML->Markdown
 * converter (without live Shadow DOM piercing or computed CSS visibility) extracts from raw HTML.
 */
export function extractStaticHtmlMarkdownBaseline(rawHtml: string): string {
  const cleaned = cleanHtmlString(rawHtml);
  const out: string[] = [];
  const skipStack: string[] = [];
  let inPre = false;
  let inRow = false;
  let cellCountInRow = 0;

  let i = 0;
  const len = cleaned.length;
  while (i < len) {
    const lt = cleaned.indexOf("<", i);
    if (lt === -1) {
      if (skipStack.length === 0) {
        out.push(decodeHtmlEntitiesOnce(cleaned.slice(i)));
      }
      break;
    }
    if (lt > i && skipStack.length === 0) {
      const textChunk = decodeHtmlEntitiesOnce(cleaned.slice(i, lt));
      out.push(inPre ? textChunk : textChunk.replace(/\s+/g, " "));
    }

    const gt = cleaned.indexOf(">", lt + 1);
    if (gt === -1) {
      break;
    }
    const inside = cleaned.slice(lt + 1, gt).trim();
    const isClosing = inside.startsWith("/");
    const body = isClosing ? inside.slice(1).trim() : inside;
    const spaceIdx = body.search(/[\s/]/);
    const tag = (spaceIdx === -1 ? body : body.slice(0, spaceIdx)).toLowerCase();

    if (STATIC_SKIP_SECTIONS.has(tag)) {
      if (!isClosing) {
        skipStack.push(tag);
      } else if (skipStack.at(-1) === tag) {
        skipStack.pop();
      }
      i = gt + 1;
      continue;
    }

    if (skipStack.length === 0) {
      const heading = /^h([1-6])$/.exec(tag);
      if (heading?.[1] !== undefined) {
        out.push(isClosing ? "\n\n" : `\n\n${"#".repeat(Number(heading[1]))} `);
      } else if (tag === "pre") {
        inPre = !isClosing;
        out.push(isClosing ? "\n```\n\n" : "\n\n```\n");
      } else if (tag === "li") {
        out.push(isClosing ? "\n" : "\n- ");
      } else if (tag === "p" || tag === "blockquote") {
        out.push("\n\n");
      } else if (tag === "tr") {
        if (!isClosing) {
          inRow = true;
          cellCountInRow = 0;
          out.push("\n| ");
        } else {
          inRow = false;
          out.push(" |\n");
        }
      } else if ((tag === "td" || tag === "th") && inRow && !isClosing) {
        if (cellCountInRow > 0) {
          out.push(" | ");
        }
        cellCountInRow += 1;
      }
    }
    i = gt + 1;
  }

  return out
    .join("")
    .split("\n")
    .map((line) => line.trim())
    .filter((line, idx, arr) => line.length > 0 || (idx > 0 && (arr[idx - 1]?.length ?? 0) > 0))
    .join("\n")
    .trim();
}

/**
 * Score a Markdown extraction output objectively against any `MarkdownFixtureSpec`.
 */
export function evaluateMarkdownAgainstSpec(
  markdown: string,
  rawHtml: string,
  spec: MarkdownFixtureSpec,
  latencyMs: number,
): MarkdownSpecEvaluation {
  const missingRequired: string[] = [];
  for (const phrase of spec.requiredPhrases) {
    if (!markdown.includes(phrase)) {
      missingRequired.push(phrase);
    }
  }

  const unescapedForBloatCheck = markdown.replaceAll("\\_", "_");
  const bloatLeaks: string[] = [];
  for (const bloat of spec.forbiddenBloat) {
    if (markdown.includes(bloat) || unescapedForBloatCheck.includes(bloat)) {
      bloatLeaks.push(bloat);
    }
  }

  const shadowHits = spec.shadowPhrases.filter((phrase) => markdown.includes(phrase)).length;
  const shadowTotal = spec.shadowPhrases.length;
  const shadowCoveragePct =
    shadowTotal > 0 ? Math.round((shadowHits / shadowTotal) * 1000) / 10 : 100;

  const iframeHits = spec.iframePhrases.filter((phrase) => markdown.includes(phrase)).length;
  const iframeTotal = spec.iframePhrases.length;
  const iframeCoveragePct =
    iframeTotal > 0 ? Math.round((iframeHits / iframeTotal) * 1000) / 10 : 100;

  const requiredTotal = spec.requiredPhrases.length;
  const requiredHits = requiredTotal - missingRequired.length;
  const recallScore = requiredTotal > 0 ? requiredHits / requiredTotal : 1;
  const cleanlinessScore =
    spec.forbiddenBloat.length > 0 ? 1 - bloatLeaks.length / spec.forbiddenBloat.length : 1;
  const score = Math.round((recallScore * 0.75 + cleanlinessScore * 0.25) * 1000) / 1000;

  const rawHtmlApproxTokens = Math.ceil(rawHtml.length / 4);
  const approxTokens = Math.ceil(markdown.length / 4);
  const tokenReductionPct =
    rawHtmlApproxTokens > 0
      ? Math.round(((rawHtmlApproxTokens - approxTokens) / rawHtmlApproxTokens) * 1000) / 10
      : 0;

  return {
    fixtureId: spec.id,
    score,
    requiredHits,
    requiredTotal,
    missingRequired,
    bloatLeaks,
    shadowDomCaptured: shadowTotal > 0 ? shadowHits === shadowTotal : true,
    shadowHits,
    shadowTotal,
    shadowCoveragePct,
    iframeHits,
    iframeTotal,
    iframeCoveragePct,
    rawHtmlChars: rawHtml.length,
    outputChars: markdown.length,
    approxTokens,
    rawHtmlApproxTokens,
    tokenReductionPct,
    latencyMs: Math.round(latencyMs * 100) / 100,
  };
}

/**
 * Score a Markdown extraction output objectively against ground-truth semantic requirements
 * and bloat-leak checks on `/docs-markdown`.
 */
export function evaluateMarkdownFidelity(
  markdown: string,
  rawHtml: string,
  latencyMs: number,
): MarkdownFidelityEvaluation {
  const docsSpec = MARKDOWN_EVAL_FIXTURES[0];
  if (docsSpec === undefined) {
    throw new Error("missing default docs-complex markdown fixture specification");
  }
  const result = evaluateMarkdownAgainstSpec(markdown, rawHtml, docsSpec, latencyMs);
  return {
    score: result.score,
    requiredHits: result.requiredHits,
    requiredTotal: result.requiredTotal,
    missingRequired: result.missingRequired,
    bloatLeaks: result.bloatLeaks,
    shadowDomCaptured: result.shadowDomCaptured,
    rawHtmlChars: result.rawHtmlChars,
    outputChars: result.outputChars,
    approxTokens: result.approxTokens,
    rawHtmlApproxTokens: result.rawHtmlApproxTokens,
    tokenReductionPct: result.tokenReductionPct,
    latencyMs: result.latencyMs,
  };
}

/**
 * Start the local loopback (`127.0.0.1:0`) multi-page synthetic fixture server.
 */
export function startFixtureServer(): FixtureServer {
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req: Request): Response {
      const url = new URL(req.url);
      switch (url.pathname) {
        case "/":
        case "/form":
          return new Response(buildFormFixtureHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/dashboard":
          return new Response(buildDashboardFixtureHtml(true), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/dashboard-strict-csp":
          return new Response(buildDashboardFixtureHtml(false), {
            headers: {
              "content-type": "text/html; charset=utf-8",
              "content-security-policy":
                "default-src 'self'; style-src 'none'; style-src-attr 'none';",
            },
          });
        case "/shadow-iframe":
          return new Response(buildShadowIframeFixtureHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/iframe-child":
          return new Response(buildIframeChildHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/mutations":
          return new Response(buildMutationsFixtureHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/docs-markdown":
          return new Response(buildDocsMarkdownFixtureHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/dashboard-markdown":
          return new Response(buildDashboardMarkdownFixtureHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/product-shadow-iframe":
          return new Response(buildProductShadowIframeFixtureHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/product-iframe-warranty":
          return new Response(buildProductIframeWarrantyHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/parallel-tab": {
          const id = (url.searchParams.get("id") ?? "1").replace(/[^a-zA-Z0-9_-]/g, "");
          return new Response(buildParallelTabHtml(id || "1"), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        case "/react-devtools":
          return new Response(buildReactDevtoolsHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/react-devtools.js":
          return new Response(buildReactDevtoolsScript(), {
            headers: { "content-type": "application/javascript; charset=utf-8" },
          });
        case "/download-sample":
          return new Response("metric,value\nlatency_ms,12.4\nsurviving_tabs,0\n", {
            headers: {
              "content-type": "text/csv; charset=utf-8",
              "content-disposition": 'attachment; filename="report-2026.csv"',
            },
          });
        default:
          return new Response("Not Found", { status: 404 });
      }
    },
  });

  const port = server.port ?? 0;
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    close(): void {
      server.stop(true);
    },
  };
}
