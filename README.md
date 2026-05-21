# Studio IRIS

Persoonlijke planning-app voor school, werk en gewoontes — met IRIS als
denkpartner. Vrouwelijke variant van Kantoor TARS, met een rustige,
warm-precieze stem en een blush-rose palet.

> Eén gebruiker. Geen accounts. State leeft in de browser. AI-API-keys
> blijven server-side in een eigen Cloudflare Worker. Volledig herstartbaar
> door localStorage te wissen.

---

## Wat je hier vindt

```
studio-iris/
├── index.html              ← de hele frontend (één bestand, ~5200 regels)
├── cloudflare-worker.js    ← de proxy-Worker (Claude + Gemini + Apple Agenda)
├── manifest.json           ← PWA manifest
├── icon.svg                ← bron-icoon (alle PNG's hieronder zijn hieruit gerenderd)
├── icon-32.png
├── icon-192.png
├── icon-512.png
├── apple-touch-icon.png    ← 180×180, voor iOS home-screen
├── favicon.ico
└── README.md               ← dit bestand
```

---

## Wat je nodig hebt voordat je begint

- Een **GitHub-account** — voor het hosten van de frontend (GitHub Pages,
  gratis)
- Een **Cloudflare-account** — voor de Worker (gratis tier is genoeg)
- Eén van deze API-keys (minimaal één — beide is beter):
  - **Anthropic Claude key** — verkrijgbaar bij https://console.anthropic.com
  - **Google Gemini key** — verkrijgbaar bij https://ai.google.dev

---

## Stappenplan

### 1. GitHub repo + Pages

1. Maak een nieuwe (lege) repo op GitHub, bijv. `studio-iris`.
2. Upload alle bestanden uit deze map naar de `main` branch.
3. Repo → **Settings → Pages** → Source: *Deploy from branch* → `main` /
   `(root)` → Save.
4. Wacht 1–2 minuten. Je app is live op
   `https://<jouw-username>.github.io/studio-iris/`.

### 2. Cloudflare Worker

1. Log in op https://dash.cloudflare.com → **Workers & Pages** → *Create*
   → *Create Worker*.
2. Kies een subdomein-naam (bv. `studio-iris-<naam>`). De volledige URL
   wordt `https://studio-iris-<naam>.<account>.workers.dev`.
3. *Quick edit* → plak de volledige inhoud van `cloudflare-worker.js` →
   *Save and Deploy*.

#### KV namespace (verplicht — anders crasht de Worker)

4. Linkermenu → **Workers KV** → *Create namespace*. Naam: maakt niet
   uit, bv. `iris-store`.
5. Terug naar je Worker → **Settings → Variables and Secrets** → scroll
   naar *KV Namespace Bindings* → *Add binding*.
6. Variable name: `SUBSCRIPTIONS` (exact zo, hoofdletters, geen variatie
   — code zoekt op deze naam).
   KV namespace: kies de net aangemaakte namespace. *Save*.

#### Secrets (API-keys)

7. Settings → Variables and Secrets → *Add variable* → kies **Secret**
   (niet Plaintext! anders zie je je key in het dashboard).
8. Voeg toe — minimaal één:
   - `CLAUDE_API_KEY` → je Anthropic key (begint met `sk-ant-...`)
   - `GEMINI_API_KEY` → je Google key
9. *Save and deploy*.

#### Verifiëren

10. Open in je browser: `https://<jouw-worker>.workers.dev/health`
    Je krijgt JSON terug. Check dat `features.claude` (of `features.gemini`)
    op `true` staat. Anders is je secret niet goed gezet.

### 3. App koppelen aan Worker

1. Open de live URL van je GitHub Pages site op je telefoon of desktop.
2. Onderaan → **Instellingen** → *AI provider*:
   - Kies *Claude* of *Gemini* (welke je een key voor hebt).
   - **Worker URL**: plak de URL uit stap 2 (zónder trailing slash, zónder
     `/health`).
   - Druk *test*. Je krijgt een groen vinkje als het werkt.
3. (Optioneel) Apple Agenda koppelen — zie hieronder.
4. Voeg je vakken, vaste bezigheden en taken toe en open de IRIS-tab voor
   je eerste gesprek.

### 4. PWA installeren (telefoon/desktop)

- **iOS Safari**: deel-knop → *Add to Home Screen*.
- **Android Chrome**: menu → *Toevoegen aan startscherm*.
- **Desktop Chrome/Edge**: installatie-icoon in adresbalk.

---

## Apple iCloud Agenda koppelen (optioneel)

In de Apple Agenda-app: long-press op een kalender → *Share Calendar* →
maak hem *publiek*. Apple geeft je een `webcal://...` URL. Kopieer die.

In Studio IRIS: **Instellingen → Apple Agenda** → *agenda toevoegen* →
naam + URL plakken. De Worker haalt 'm op (CORS omzeilen), parsed iCal
incl. recurring events, en IRIS ziet je rooster.

Read-only: IRIS leest wel, schrijft niet.

---

## Hoe het werkt — kort

```
[browser PWA]                   [Cloudflare Worker]            [externe diensten]
 index.html       ──POST──▶  /claude/v1/messages   ──────▶   api.anthropic.com
 + manifest.json  ──POST──▶  /gemini/messages      ──────▶   generativelanguage.googleapis.com
 + icons          ──GET───▶  /calendar/fetch       ──────▶   *.icloud.com (publieke ICS)
                                                              
 state: localStorage           KV: SUBSCRIPTIONS
 ('studio-iris-v1')
```

De Worker bestaat puur om:
1. API-keys server-side te houden (niet in browser-code)
2. CORS op te lossen voor Apple ICS feeds
3. Anthropic ↔ Gemini shape-conversie te doen

Alle planning-logica draait in de browser. Geen database, geen accounts.

---

## Kosten

- GitHub Pages: gratis.
- Cloudflare Worker: gratis tier (100.000 requests/dag) is meer dan zat.
- Claude API: ~€0.02–0.04 per gesprek met Sonnet, of ~€0.001–0.003 met
  Gemini Flash. Reken op €1–3/maand bij normaal gebruik.
- Dashboards voor uitgaven: console.anthropic.com / ai.google.dev.

---

## Personalisatie (later)

Wil je IRIS' karakter aanpassen? In `index.html`:

| Element | Locatie |
|---|---|
| Naam + identiteit | `const IRIS_IDENTITY` (~regel 3946) |
| Expertise/domein | `const IRIS_EXPERTISE` |
| Modes / gedrag | `const IRIS_MODES` |
| Slider-defaults | `DEFAULT_STATE.settings.irisParams` |
| Kleurpalet | `:root { --bg, --accent, ... }` (begint regel 30) |
| Logo SVG | `<symbol id="iris-logo">` in HTML |

Tool-schema (`IRIS_TOOLS` + `<plan_changes>` JSON) **niet** wijzigen —
daar leunt de goedkeuringsflow op.

---

## Gotchas

1. **KV namespace MOET `SUBSCRIPTIONS` heten** — geen typo, hoofdletters
   exact zo. De Worker crasht anders.
2. **Secrets altijd type *Secret*, niet *Plaintext*** — anders is je key
   zichtbaar in het Cloudflare-dashboard.
3. **Worker URL in app: geen trailing slash, geen typo.** Test eerst via
   `/health` voordat je het invult.
4. **State leeft in localStorage** — bij telefoonwissel of browser-data
   wissen ben je alles kwijt. Er is een *Export JSON* knop in de
   instellingen voor backups.
5. **iCal RRULE-support is minimaal** — WEEKLY+BYDAY (typische
   college-roosters) werkt, exotische patronen kunnen scheef vallen.

---

## Licentie

MIT. Doe ermee wat je wilt. Vragen of bugs? Open een issue.
