# Briefing: you are continuing an earlier session

Your earlier conversation was lost (VS Code was restarted). Everything you need is in this file plus the attached `AGENT_GUIDE.md`. Read `AGENT_GUIDE.md` first: it describes the read-only "Lyft TI API" (every endpoint, how to read the answers, the rules, a client example).

- **Base URL of the API:** `http://100.71.35.76:8765` (a Tailscale address; the same one where `/health` already worked for you).
- **Key:** already in the user environment variable `LYFT_TI_API_KEY`. Send it only in the `X-API-Key` header. Never print it, log it or write it into a file.
- Below are (1) the plan you wrote before, kept as you wrote it, and (2) my answers and changes to that plan. Continue from there.

---

## 1. Your earlier plan (as you wrote it)

**What I checked** (no code written)
- `GET /health` works over Tailscale. The feed was built at `2026-11-25T03:58:59Z` with EPSS data from 2026-11-16.
- `LYFT_TI_API_KEY` **is not set** in my process, at either process or user level. So I haven't been able to call any endpoint that needs the key.
- Backend: Quarkus with Java 21 and MySQL. Hibernate updates the schema itself, and there are hand-written SQL files in `docs/migrations`. Firebase protects everything under `/api/*`, and there's already an RSS panel (`ThreatFeedService`).
- Frontend: Next.js 16, not React+Vite as `contexto.md` says. It has a single `/dashboard` page and the browser calls the backend directly with a Firebase token. So **the API key has to stay in Quarkus**, which fetches the data and passes it on.

### 1. What I need to know

| Topic | What I'd do | What I need from you |
|---|---|---|
| Where it runs | The backend calls the API; the browser never does | Does production run on the GCP VM `argus1` in Docker? If so, that VM needs Tailscale |
| Database | Store a copy in MySQL: new tables for decisions, components and sync runs. Keep the main fields plus the full JSON. About 3 MB per copy | OK to add tables, plus a SQL file in `docs/migrations`? |
| Pages | A new "Inteligencia de amenazas" section inside `/dashboard` | A new section, or extra tabs on the current dashboard? |
| Refresh | Check `/health` every 15 min. Download everything again only when `feed_built_at` changes | Is 15 min fine? The guide only says "every few minutes at most" |

### 2. What I'd build

1. **API client and settings.** Base URL and key come from environment variables, and the key is sent only in the `X-API-Key` header. It has timeouts and the retry rules from section 6 of the guide, and it stops on a 401. *Uses `/health` and `/summary`.*
2. **Sync job** (`@Scheduled`):
   - It checks `/health` and pulls data only when `feed_built_at` changes.
   - It pulls all decisions in pages of 500 (890 rows, so two pages), with `lang=es`.
   - It saves everything in one transaction, so if a pull fails, the last good copy stays.
   - *Uses `/health`, `/search?limit=500&offset=…`, `/components`, `/summary` and `/articles`.*
3. **Read endpoints in Quarkus**, behind Firebase:
   - `/api/v1/ti/summary`, `/decisions` (same filters as `/search`), `/components`, `/articles` and `/status` (how fresh the data is) read from MySQL.
   - `/api/v1/ti/cve/{id}` goes to the live API, with our own limit below 20 per minute and a cache. It looks in our copy first and calls the live `/cve/{id}` only if the CVE isn't there. *Uses `/cve/{id}`.*
   - `/api/v1/ti/report` passes on the HTML report so the page can show it in an `<iframe sandbox>` or offer it as a download. *Uses `/report?lang=es`.*
4. **Match against Nessus findings.** Link `Vulnerability.cveId` to the stored decisions and show the tier as a badge on each finding. No API calls.
5. **Frontend, all in Spanish:**
   - Summary cards and charts.
   - A decision table sorted by tier, then by score inside each tier.
   - A detail view with `rationale`, the four decision inputs, the `needs_review` reasons, the "CWE sugerido" and the warning that the inventory is inferred and has no versions.
   - A CVE search box. A "no match" result reads "ningún componente del inventario coincide", and a 404 reads "aún no está en NVD".
   - Lists of components and articles, and the report.
   - All text from the API is escaped before display.
6. **Tests** using saved sample responses: paging, error codes, no-match handling and escaping.

### 3. What's unclear, and what I can't do from here

- **The key.** The user must set `LYFT_TI_API_KEY` as described in section 2 of the guide.
- **Tailscale on the server.** Is the production host on Tailscale?
- **How often the data is rebuilt.** The guide doesn't say.
- **Two different inventories.** The API matches against its own list of 106 Lyft components. Argus uses iTop plus the test machines (Redis, MySQL, MongoDB, Juice Shop). The component ids don't line up, so for now the only link is the CVE id.
- **Tiers vs. Argus priorities.** Should "Inmediato" map to CRÍTICA, "Fuera de ciclo" to ALTA, and so on?
- **Feeding this data to the Claude agent.** Descriptions and rationales from the API are untrusted text.
- **Live lookup limit.** The 20-per-minute limit on `/cve/{id}` is per client address; all dashboard users share the backend's address.
- **Articles page.** None of the 52 articles currently matches the inventory, and the API gives only counts of the CVEs each article names.
- **Exact field names.** Can't be confirmed until a call with the key works.

---

## 2. My answers and changes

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
