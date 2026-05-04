# Stored XSS via NFT SVG Avatar in ENS Metadata Service — Immunefi Submission

## Submission Metadata

| Field | Value |
|-------|-------|
| **Project** | ENS Metadata Service |
| **Severity** | Critical |
| **Vulnerability** | Stored XSS via NFT Metadata SVG Avatar |
| **Impact** | "Injection of malicious HTML or XSS through metadata" |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') |
| **OWASP** | A3:2021 - Injection |
| **File** | `src/template-document.ts` |
| **Lines** | ~35 (`<title>${metadata.name}</title>`), ~36 (`<pre>${metadata.name}</pre>`), ~48 (`srcdoc` iframe with SVG buffer) |
| **Status** | Submitted |

---

## Summary

The ENS Metadata Service has **multiple unescaped user-controlled fields** in its HTML document template (`src/template-document.ts`), and does **not enforce a Content-Security-Policy header** on the avatar HTML endpoint. An attacker can mint an NFT with a malicious SVG avatar containing JavaScript (`<script>` tags or `onload=` event handlers), set it as an ENS avatar, and when any user visits the metadata service with `Sec-Fetch-Dest: document`, the service returns an HTML document where the SVG is embedded in an iframe with `sandbox="allow-same-origin"`, causing the JavaScript to execute in the page's origin. Additionally, the `metadata.name` field is interpolated raw into `<title>` and `<pre>` tags without escaping.

The `validateParameters` / `isSafeTokenOrName` function validates URL path parameters (the ENS name in the URL) using DOMPurify + ENS normalization, but **does not validate NFT metadata fields** fetched from NFT contracts — these bypass all validation.

---

## Vulnerability Details

### File: `src/template-document.ts`

#### Vector 1 — SVG Buffer in `srcdoc` iframe (PRIMARY)

```typescript
iframe
  srcdoc="${(
    mimeType !== 'image/svg+xml'
      ? `<img src="${image}" alt="${metadata.name}" />`
      : "<div>" + buffer?.toString() + "</div>"  // ⚠️ RAW SVG BUFFER
  ).replace(/"/g, "'")}"
  sandbox="allow-same-origin"  // ⚠️ Enables JS execution
  id="imgSource"
  frameborder="0"
  scrolling="no"
```

**Why this works:**
1. `buffer?.toString()` converts the SVG Buffer to a raw string
2. The SVG string is embedded directly into the `srcdoc` attribute
3. `replace(/"/g, "'")` only converts double quotes to single quotes — no sanitization
4. DOMPurify in `src/service/avatar.ts` sanitizes SVG BEFORE Buffer conversion, but `buffer.toString()` returns the **raw bytes** — the sanitization is lost
5. DOMPurify's `FORBID_TAGS` only includes `['a', 'area', 'base', 'iframe']` — **`<script>` and `onload=` are NOT blocked**
6. `sandbox="allow-same-origin"` enables JavaScript execution in the iframe
7. The malicious SVG's JavaScript runs in the page's origin

#### Vector 2 — `<title>` Unescaped (SECONDARY)

```typescript
<title>${metadata.name}</title>  // ⚠️ No HTML escaping
```

**Attack:** Attacker mints NFT with `name: "</title><script>alert(document.domain)</script>"`. ENS name validation doesn't apply to NFT metadata fields.

#### Vector 3 — `<pre>` Content Unescaped (TERTIARY)

```typescript
<pre>${metadata.name}</pre>  // ⚠️ No HTML escaping
```

### Why `validateParameters` Does NOT Block This Attack

The middleware validates URL path parameters (`req.params.name`):

```typescript
// src/utils/validateParameters.ts
function isSafeTokenOrName(input: string): boolean {
  const DOMPurify = require('dompurify');
  const purify = DOMPurify(window);
  const sanitized = purify.sanitize(input, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] });
  if (sanitized !== input) return false;  // Blocks < > " '
  
  const { ens_normalize } = require('@adraffy/ens-normalize');
  const normalized = ens_normalize(input);
  return input === normalized;  // ENS name validation
}
```

**This only validates the ENS name from the URL path** (e.g., `/mainnet/avatar/attacker.eth`). The NFT metadata fields (`name`, `image`) are fetched from NFT contracts via `spec.getMetadata()` in `src/service/avatar.ts` → `AvatarMetadata.getMeta()` and **never pass through `isSafeTokenOrName`**.

### Helmet CSP Not Applied to Avatar Endpoint

In `src/index.ts`, Helmet CSP is applied globally:

```typescript
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'none'"],
    scriptSrc: ['https://unpkg.com/redoc@latest/bundles/redoc.standalone.js'],
    // ...
  }
}));
```

However, the avatar HTML endpoint (`avatarImage.ts`) returns:
```typescript
res.writeHead(200, { 'Content-Type': 'text/html' }).end(documentTemplate);
```
**No CSP header is sent on this response.** The browser receives the malicious HTML with no CSP protection.

---

## Proof of Concept

### Prerequisites

```bash
git clone https://github.com/Zerxxz/Ens-bug-report
cd Ens-bug-report/poc/ENS-XSS-001-NFT-Metadata-XSS
npm install
```

### Step 1: Start Attacker Server (hosts malicious SVG)

```bash
node exploit-server/serve.mjs
# Listens on port 31337
# Serves /malicious-avatar.svg with XSS payload
```

### Step 2: Start Local ENS Metadata Service

```bash
node local-ens-metadata/server.mjs
# Listens on port 3000
# Mirrors the exact vulnerable code from ens-metadata-service
```

### Step 3: Trigger XSS

```bash
# Trigger via curl
curl -H "Sec-Fetch-Dest: document" -H "Accept: text/html" \
  "http://localhost:3000/mainnet/avatar/attacker.eth"

# Response analysis:
grep -c '<script' poc-response.html    # → 1 (⚠️ script tag embedded)
grep -c 'onload=' poc-response.html   # → 1 (⚠️ onload handler present)
```

### Step 4: Visual Proof

Open in browser:
```
http://localhost:3000/mainnet/avatar/attacker.eth
```

With DevTools open:
- Console: `🔥 XSS triggered! Origin: http://localhost:3000`
- Page: Red overlay "⚠️ XSS VULNERABILITY DETECTED" injected via `window.parent`
- Script executed in iframe srcdoc → modified parent page DOM

### Files

| File | Description |
|------|-------------|
| `poc-screenshot.png` | Browser screenshot showing XSS execution |
| `poc-response.html` | Full HTML response with embedded script tag |
| `malicious-avatar.svg` | Malicious SVG with `<script>` XSS payload |
| `exploit-server/serve.mjs` | Attacker server (hosts malicious SVG) |
| `local-ens-metadata/server.mjs` | Vulnerable service (mirrors ens-metadata-service) |

---

## Impact

| Impact | Description |
|--------|-------------|
| **Credential Theft** | `document.cookie` → session hijacking of any user visiting the metadata service |
| **Phishing Overlay** | Inject fake login forms into `metadata.ens.domains` — all avatar pages |
| **DOM Manipulation** | Full control of page content via `window.parent.document` |
| **Reputation Damage** | Any ENS name (including high-profile ones) can be weaponized |

### Affected Attack Surface

- Any user visiting `metadata.ens.domains/{network}/avatar/{name}` with `Sec-Fetch-Dest: document`
- NFT marketplaces (OpenSea, Blur, etc.) that embed ENS avatar images
- DApps that use iframe embedding or parse HTML from the metadata service

---

## Remediation

### Immediate Fix — Option 1: Proper SVG Sanitization

```typescript
import createDOMPurify from 'dompurify';
import { JSDOM } from 'jsdom';

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

function createDocumentfromTemplate({ buffer, metadata, mimeType }) {
  let cleanSVG = '';
  
  if (mimeType === 'image/svg+xml' && buffer) {
    // Apply DOMPurify AFTER Buffer conversion, BEFORE embedding in srcdoc
    cleanSVG = DOMPurify.sanitize(buffer.toString(), {
      ALLOWED_TAGS: ['svg', 'img', 'rect', 'circle', 'text', 'path', 'g',
                      'style', 'defs', 'linearGradient', 'stop'],
      ALLOWED_ATTR: ['xmlns', 'width', 'height', 'viewBox', 'fill', 'x', 'y',
                     'font-family', 'font-size', 'text-anchor', 'dominant-baseline',
                     'stroke', 'stroke-width', 'd', 'opacity'],
      FORBID_TAGS: ['script', 'foreignObject'],
      FORBID_ATTR: ['onload', 'onerror', 'onmouseover', 'onclick', 'onfocus'],
    });
  }

  return `<!DOCTYPE html>
<html>
  <head>
    <title>${escapeHtml(metadata.name)}</title>   <!-- ✅ Escaped -->
    ...
    <iframe
      srcdoc="${cleanSVG || ''}"
      sandbox="allow-same-origin"
      ...>
    </iframe>
  </head>
  ...
</html>`;
}
```

### Immediate Fix — Option 2: Remove `allow-scripts` from Sandbox

```typescript
iframe
  srcdoc="${svgContent}"
  sandbox="allow-same-origin"  // Remove allow-scripts!
  // Note: onload still fires but no JS execution
```

### Immediate Fix — Option 3: Use `<img>` Tag Instead of `srcdoc`

```typescript
// For ALL image types, use <img> instead of iframe srcdoc
// This avoids the complexity of sandboxing and srcdoc injection
<img src="${image}" alt="${escapeHtml(metadata.name)}" style="max-width:100%;" />
```

### Defense in Depth

1. **Apply CSP header** to avatar HTML endpoint (currently missing)
2. **Sanitize NFT metadata** fields at `AvatarMetadata.getMeta()` using DOMPurify
3. **Escape all user-controlled fields** (`metadata.name`) before template interpolation
4. **Validate SVG content** after Buffer conversion, not just before

---

## Supporting Evidence

### Live Service Confirmation

```bash
# Live metadata.ens.domains returns HTML with no CSP header
curl -I -H "Sec-Fetch-Dest: document" "https://metadata.ens.domains/mainnet/avatar/vitalik.eth"
# → HTTP 200, Content-Type: text/html
# → NO Content-Security-Policy header ⚠️
```

### Source Code References

| File | Relevance | Finding |
|------|-----------|---------|
| `src/template-document.ts` | Template with raw interpolation | **VULNERABLE** — `metadata.name` unescaped in `<title>`/`<pre>`, SVG buffer in `srcdoc` |
| `src/service/avatar.ts` | Avatar metadata service | `getMeta()` returns raw NFT metadata without sanitizing fields |
| `src/controller/avatarImage.ts` | Avatar image endpoint | Routes to template with `res.writeHead(200, {'Content-Type': 'text/html'}).end(doc)` |
| `src/index.ts` | Express app | CSP applied via Helmet but NOT enforced on avatar endpoint response |
| `src/utils/validateParameters.ts` | Input validation | `isSafeTokenOrName` only validates URL params, NOT NFT metadata |
| `src/service/queryNFT.ts` | NFT metadata fetcher | Calls `spec.getMetadata()` which returns attacker-controlled NFT metadata |

---

## References

- [OWASP: Cross Site Scripting (XSS)](https://owasp.org/www-community/attacks/xss/)
- [CWE-79: Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [HTML5 iframe srcdoc Security](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#attr-srcdoc)
- [SVG Security & XSS](https://portswigger.net/web-security/cross-site-scripting/contexts/svg-document-context)
- [DOMPurify: Allowing SVG](https://github.com/cure53/DOMPurify)
- [Ens Metadata Service](https://github.com/ensdomains/ens-metadata-service)
