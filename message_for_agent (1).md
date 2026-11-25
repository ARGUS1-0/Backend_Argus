Thanks, the plan is good. Answers and changes:

Answers
1. Where it runs: the Quarkus backend will run in production on this same Windows machine, not on argus1 (contexto.md says otherwise; for this work, use this machine). Network access: Tailscale is already installed and working on this machine (/health works). Don't change network settings. If the backend will run in Docker or as a Windows service here, tell me, because the key must then be passed into that process's own environment.
2. Database: yes, add the tables and a SQL file in docs/migrations. Use (item_id, component_id) as the unique key for decisions.
3. Pages: a new section called "Inteligencia de amenazas", with its own page and menu entry next to the current dashboard. It will hold all the information from the API. Do not change the existing dashboard code.
4. Refresh: every 15 minutes is fine. The data is rebuilt by hand with no schedule, and the updated guide explains that feed_built_at is build time, not data freshness.
5. Tiers and priorities: do NOT map tiers to CRÍTICA/ALTA or to SLAs. Show the tier next to Argus's own priority and never replace it.
6. Claude agent: only structured fields (tier, score, ids, flags) may go into its prompt. Never description, rationale_llm or article titles.
7. Inventories: link by CVE id only, for now.
8. Live lookup limit: use your own cache and a per-user limit below 20 per minute, as you planned.

Changes to your plan
- A tier badge on a Nessus finding reflects Lyft's inferred components, not the scanned host. Label it "Prioridad según el modelo de Lyft (inventario inferido)".
- The report iframe cannot send the Firebase token. Fetch the report with the token and use <iframe sandbox="" srcdoc=...> with no allow-scripts. The Quarkus report endpoint must also send: Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'.
- Build in this order, and report back to me after step 4 before going on: (1) API client and settings, (2) sync job, (3) summary and decision table, (4) CVE search box. After I confirm, continue with the report, the components list, the articles page, the Nessus badges and the tests, in that order.

The key is now set in my user environment. Check it without printing it: run `if ($env:LYFT_TI_API_KEY) { "set, length " + $env:LYFT_TI_API_KEY.Length } else { "not set" }`, then call /summary and tell me only the status code. Then start with step 1 of your plan.
