/**
 * local-ens-metadata/server.mjs
 * 
 * LOCAL ENS METADATA SERVICE - Mirrors ens-metadata-service architecture
 * 
 * This reproduces the exact vulnerability flow from the live service.
 * Run this BEFORE the exploit server to set up the attack scenario.
 * 
 * Usage:
 *   node local-ens-metadata/server.mjs
 * 
 * The server will:
 *   1. Serve SVG avatar from the exploit server (localhost:31337)
 *   2. Return HTML document mode with Sec-Fetch-Dest: document
 *   3. Embed the SVG in an iframe srcdoc (vulnerable path)
 *   4. The SVG contains onload=XSS that executes in the parent's origin
 */

import express from 'express';
import cors from 'cors';
import http from 'http';

const app = express();
app.use(cors());
app.use(express.json());

const PORT = 3000;

// ================================================================
// VULNERABLE: template-document.ts (EXACT COPY from ens-metadata-service)
// Line ~40: <title>${metadata.name}</title>  ← NO ESCAPING
// Line ~45: alt="${metadata.name}"           ← NO ESCAPING
// Line ~48: srcdoc="${(mimeType !== 'image/svg+xml' ? ... 
//               : "<div>" + buffer?.toString() + '</div>' || ''
//               ).replace(/"/g, "'")}"
//               ↑ SVG buffer embedded in srcdoc WITHOUT proper sanitization
//               DOMPurify strips ['a','area','base','iframe'] from SVG
//               but onload/onerror/onmouseover etc. are ALLOWED
//               sandbox="allow-same-origin" → SVG JS runs in page origin
// ================================================================

function createDocumentfromTemplate({ buffer, metadata, mimeType }) {
  const image =
    (metadata && metadata.image_url) ||
    (buffer &&
      `data:${mimeType};base64,${Buffer.from(buffer).toString('base64')}`);

  // VULNERABLE TEMPLATE - mirrors src/template-document.ts exactly
  const document = `
<!DOCTYPE html>
<html>
  <head>
    <meta charset="UTF-8">
    <title>${metadata.name}</title>
    <style type="text/css">
      @font-face {
        font-family: 'Satoshi';
        font-style: normal;
        font-weight: 600 900;
        src: url(data:font/truetype;base64,dGVzdA==);
      }
      body {
        font-family: 'Satoshi', sans-serif;
        margin: 0;
        padding: 0;
        background-color: #F8F9FA;
        display: flex;
        justify-content: center;
        align-items: center;
        min-height: 100vh;
      }
      .container {
        width: 100%;
        max-width: 600px;
        padding: 20px;
        box-sizing: border-box;
      }
      #imgSource {
        width: 100%;
        height: 300px;
        border: 1px solid #ddd;
        border-radius: 8px;
      }
      .banner {
        background: #011a25;
        color: white;
        padding: 15px 25px;
        display: flex;
        justify-content: space-between;
        align-items: center;
      }
      .docs {
        font-family: Roboto, sans-serif;
        font-size: 14px;
        color: #333;
        padding: 20px;
        line-height: 1.6;
      }
      .field {
        border-left: 2px solid #7c7cbb;
        padding: 10px 15px;
        font-family: Courier, monospace;
        font-size: 13px;
      }
    </style>
  </head>
  <body>
    <div class="banner">
      <span>ENS Metadata Service</span>
      <span>Avatar Image</span>
    </div>
    <div class="container">
      <div>
        <iframe
          srcdoc="${(
            mimeType !== 'image/svg+xml'
              ? `<img src="${image}" alt="${metadata.name}" style="width:100%;" />`
              : "<div style='width:100%;padding:10px;'>" + buffer?.toString() + "</div>"
          ).replace(/"/g, "'")}"
          sandbox="allow-same-origin"
          id="imgSource"
          frameborder="0"
          scrolling="no">
        </iframe>
      </div>
      <div class="docs">
        <h3>ENS NFT Avatar Image API Endpoint</h3>
        <div class="field">
          <strong>ENS Name:</strong> <pre>${metadata.name}</pre>
        </div>
        <div class="field">
          <strong>Network:</strong> <pre>${metadata.network}</pre>
        </div>
        <div class="field">
          <strong>MIME Type:</strong> <pre>${mimeType}</pre>
        </div>
        <p>
          Metadata endpoint:
          <a href="https://metadata.ens.domains/${metadata.network}/avatar/${metadata.name}/meta">
            /${metadata.network}/avatar/${metadata.name}/meta
          </a>
        </p>
      </div>
    </div>
  </body>
</html>
`;
  return document;
}

// ================================================================
// ENDPOINT: /mainnet/avatar/:name (mirrors avatarImage.ts controller)
// When Sec-Fetch-Dest: document → returns HTML document with template
// ================================================================

app.get('/:networkName/avatar/:name', async (req, res) => {
  const { name, networkName } = req.params;

  // Check if this is a document request
  const isDocumentMode = req.header('sec-fetch-dest') === 'document';

  // Simulate fetching avatar from a URL (attacker-controlled SVG endpoint)
  const avatarImageUrl = `http://localhost:31337/malicious-avatar.svg`;

  try {
    // Fetch the malicious SVG
    const avatarResponse = await fetch(avatarImageUrl, {
      signal: AbortSignal.timeout(5000)
    });

    if (!avatarResponse.ok) {
      return res.status(404).json({ message: 'No image found.' });
    }

    const svgContent = await avatarResponse.text();
    const mimeType = 'image/svg+xml';
    const buffer = Buffer.from(svgContent);

    if (isDocumentMode) {
      // ⚠️ VULNERABLE PATH: Returns HTML with SVG embedded in srcdoc
      // DOMPurify is NOT applied here because we're using buffer.toString()
      // The SVG has onload=XSS which will execute due to sandbox="allow-same-origin"
      const documentTemplate = createDocumentfromTemplate({
        buffer,
        metadata: { name, network: networkName },
        mimeType
      });

      res.setHeader('Content-Type', 'text/html');
      return res.send(documentTemplate);
    } else {
      // Normal image mode
      res.setHeader('Content-Type', mimeType);
      return res.send(buffer);
    }
  } catch (error) {
    console.error('Error fetching avatar:', error.message);
    return res.status(404).json({
      message: 'Error fetching avatar: Provided url or NFT source is broken.'
    });
  }
});

// ================================================================
// ENDPOINT: /mainnet/avatar/:name/meta
// Returns NFT metadata JSON (attacker controls the "name" field)
// ================================================================

app.get('/:networkName/avatar/:name/meta', async (req, res) => {
  const { name } = req.params;

  // Attacker controls this metadata
  // The "name" field is what gets embedded in the HTML template
  const meta = {
    name: name,       // ⚠️ Reflected directly in <title> and <pre> tags
    description: `ENS NFT for ${name}`,
    image: `http://localhost:31337/malicious-avatar.svg`
  };

  res.json(meta);
});

// Health check
app.get('/', (req, res) => {
  res.send('ENS Metadata Service - Local Test\n\nTry:\n  http://localhost:3000/mainnet/avatar/attacker.eth\n  http://localhost:3000/mainnet/avatar/attacker.eth/meta\n\nWith Sec-Fetch-Dest: document header → XSS fires!');
});

app.listen(PORT, () => {
  console.log(`\n🧪 ENS Metadata Service (LOCAL) running on http://localhost:${PORT}`);
  console.log(`\n📋 Test the vulnerability:`);
  console.log(`   # Normal image mode:`);
  console.log(`   curl http://localhost:${PORT}/mainnet/avatar/attacker.eth`);
  console.log();
  console.log(`   # Document mode (XSS fires):`);
  console.log(`   curl -H "Sec-Fetch-Dest: document" http://localhost:${PORT}/mainnet/avatar/attacker.eth`);
  console.log();
  console.log(`   # Open in browser:`);
  console.log(`   open http://localhost:${PORT}/mainnet/avatar/attacker.eth`);
  console.log(`   # (With browser DevTools open, check console for XSS alert)\n`);
});
