"""MCP App HTML view for interactive product browsing and `ui/update-model-context` sharing.

Implements the MCP Apps (SEP-1865 / Microsoft & Antigravity compatible) JSON-RPC 2.0
over `postMessage` bridge in a single self-contained HTML document (no external CDN
scripts or styles, complying with strict iframe CSP `default-src 'none'`).
"""

APP_URI = "ui://shopdesk/products-app.html"

PRODUCTS_APP_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ShopDesk MCP App — Context Sharing</title>
  <style>
    :root {
      --bg: var(--color-background-primary, #0f172a);
      --bg-card: var(--color-background-secondary, #1e293b);
      --text: var(--color-text-primary, #f8fafc);
      --muted: var(--color-text-secondary, #94a3b8);
      --border: var(--color-border-primary, #334155);
      --accent: #38bdf8;
      --accent-text: #0f172a;
      --success: #22c55e;
      --font: var(--font-sans, system-ui, -apple-system, sans-serif);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 14px;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font);
      font-size: 13px;
      line-height: 1.45;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 12px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--border);
    }
    h1 { font-size: 15px; margin: 0; }
    .subtitle { color: var(--muted); font-size: 12px; }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
    }
    input[type="search"] {
      flex: 1;
      min-width: 160px;
      padding: 6px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg-card);
      color: var(--text);
      font-size: 13px;
    }
    button {
      padding: 6px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg-card);
      color: var(--text);
      cursor: pointer;
      font-size: 12px;
      font-weight: 600;
    }
    button.primary {
      background: var(--accent);
      color: var(--accent-text);
      border-color: var(--accent);
    }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .list {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 10px;
    }
    .card {
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding: 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg-card);
      cursor: pointer;
      transition: border-color 0.15s;
    }
    .card.selected {
      border-color: var(--accent);
      box-shadow: 0 0 0 1px var(--accent);
    }
    .card-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }
    .tag {
      font-size: 11px;
      padding: 2px 6px;
      border-radius: 4px;
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .price { font-weight: 700; }
    .status {
      margin-top: 10px;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg-card);
      font-size: 12px;
      color: var(--muted);
    }
    .status.ok { border-color: var(--success); color: var(--success); }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>ShopDesk Catalog (MCP App)</h1>
      <div class="subtitle">Select products to share as model context via <code>ui/update-model-context</code></div>
    </div>
    <span id="capBadge" class="tag">Connecting…</span>
  </header>

  <div class="controls">
    <input id="filterInput" type="search" placeholder="Filter products…" />
    <button id="refreshBtn" type="button">Refresh</button>
    <button id="shareBtn" class="primary" type="button" disabled>Share Selected (0)</button>
    <button id="clearBtn" type="button" disabled>Clear Context</button>
  </div>

  <div id="productList" class="list"></div>
  <div id="statusBar" class="status">Waiting for host initialization…</div>

  <script>
    (() => {
      let nextId = 1;
      const pending = new Map();
      let products = [];
      const selectedIds = new Set();
      let supportsContextUpdate = true;

      const listEl = document.getElementById('productList');
      const statusEl = document.getElementById('statusBar');
      const capBadge = document.getElementById('capBadge');
      const shareBtn = document.getElementById('shareBtn');
      const clearBtn = document.getElementById('clearBtn');
      const filterInput = document.getElementById('filterInput');
      const refreshBtn = document.getElementById('refreshBtn');

      function setStatus(msg, ok = false) {
        statusEl.textContent = msg;
        statusEl.className = ok ? 'status ok' : 'status';
      }

      function applyHostStyles(ctx) {
        if (!ctx) return;
        if (ctx.theme) document.documentElement.dataset.theme = ctx.theme;
        const vars = ctx.styles && ctx.styles.variables;
        if (vars && typeof vars === 'object') {
          for (const [k, v] of Object.entries(vars)) {
            if (typeof v === 'string') document.documentElement.style.setProperty(k, v);
          }
        }
      }

      function sendRequest(method, params = {}) {
        const id = nextId++;
        return new Promise((resolve, reject) => {
          pending.set(id, { resolve, reject });
          window.parent.postMessage({ jsonrpc: '2.0', id, method, params }, '*');
        });
      }

      function sendNotification(method, params = {}) {
        window.parent.postMessage({ jsonrpc: '2.0', method, params }, '*');
      }

      function escapeHtml(s) {
        return String(s).replace(/[&<>"']/g, (c) => ({
          '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        }[c]));
      }

      function updateButtons() {
        shareBtn.textContent = `Share Selected (${selectedIds.size})`;
        shareBtn.disabled = !supportsContextUpdate || selectedIds.size === 0;
        clearBtn.disabled = !supportsContextUpdate;
      }

      function render() {
        const q = filterInput.value.trim().toLowerCase();
        const visible = q
          ? products.filter((p) =>
              p.name.toLowerCase().includes(q) ||
              p.category.toLowerCase().includes(q) ||
              (p.description || '').toLowerCase().includes(q))
          : products;

        listEl.innerHTML = visible.map((p) => {
          const checked = selectedIds.has(p.id);
          return `
            <label class="card ${checked ? 'selected' : ''}" data-id="${escapeHtml(p.id)}">
              <div class="card-top">
                <span class="tag">${escapeHtml(p.category)}</span>
                <input type="checkbox" ${checked ? 'checked' : ''} data-id="${escapeHtml(p.id)}" />
              </div>
              <strong>${escapeHtml(p.name)}</strong>
              <span class="subtitle">${escapeHtml(p.description || 'No description')}</span>
              <div class="card-top">
                <span class="price">PKR ${Number(p.price).toLocaleString('en-PK')}</span>
                <span class="subtitle">${p.stock} in stock</span>
              </div>
            </label>`;
        }).join('');
        updateButtons();
      }

      listEl.addEventListener('change', (e) => {
        const id = e.target && e.target.dataset && e.target.dataset.id;
        if (!id) return;
        if (e.target.checked) selectedIds.add(id);
        else selectedIds.delete(id);
        render();
      });

      filterInput.addEventListener('input', render);

      refreshBtn.addEventListener('click', async () => {
        try {
          setStatus('Refreshing products from MCP server…');
          const res = await sendRequest('tools/call', {
            name: 'app_list_products',
            arguments: { search: filterInput.value.trim() || null }
          });
          if (res && res.structuredContent && Array.isArray(res.structuredContent.products)) {
            products = res.structuredContent.products;
            render();
            setStatus(`Loaded ${products.length} products.`, true);
          }
        } catch (err) {
          setStatus(`Refresh failed: ${err.message || err}`);
        }
      });

      shareBtn.addEventListener('click', async () => {
        const chosen = products.filter((p) => selectedIds.has(p.id));
        if (!chosen.length) return;
        const lines = chosen.map((p) =>
          `- ${p.name} (id: ${p.id}, category: ${p.category}, price: PKR ${p.price}, stock: ${p.stock}): ${p.description || ''}`
        );
        const contextText = `User selected ShopDesk products for context:\\n${lines.join('\\n')}`;
        try {
          await sendRequest('ui/update-model-context', {
            content: [{ type: 'text', text: contextText }]
          });
          setStatus(`Shared ${chosen.length} product(s) with AI model context via ui/update-model-context.`, true);
        } catch (err) {
          setStatus(`ui/update-model-context failed: ${err.message || err}`);
        }
      });

      clearBtn.addEventListener('click', async () => {
        try {
          await sendRequest('ui/update-model-context', { content: [] });
          selectedIds.clear();
          render();
          setStatus('Cleared shared model context.', true);
        } catch (err) {
          setStatus(`Failed to clear context: ${err.message || err}`);
        }
      });

      window.addEventListener('message', (event) => {
        const msg = event.data;
        if (!msg || msg.jsonrpc !== '2.0') return;
        if (msg.id !== undefined && pending.has(msg.id)) {
          const { resolve, reject } = pending.get(msg.id);
          pending.delete(msg.id);
          if (msg.error) reject(new Error(msg.error.message || 'JSON-RPC error'));
          else resolve(msg.result);
          return;
        }
        if (msg.method === 'ui/notifications/tool-result' && msg.params) {
          const sc = msg.params.structuredContent;
          if (sc && Array.isArray(sc.products)) {
            products = sc.products;
            render();
            setStatus(`Showing ${products.length} products. Select items to share context.`);
          }
        } else if (msg.method === 'ui/notifications/host-context-changed' && msg.params) {
          applyHostStyles(msg.params);
        }
      });

      async function init() {
        try {
          const initRes = await sendRequest('ui/initialize', {
            protocolVersion: '2026-01-26',
            appInfo: { name: 'ShopDesk Products App', version: '2.0.0' },
            appCapabilities: {}
          });
          sendNotification('ui/notifications/initialized', {});
          applyHostStyles(initRes && initRes.hostContext);
          const caps = (initRes && initRes.hostCapabilities) || {};
          supportsContextUpdate = caps.updateModelContext !== false;
          capBadge.textContent = supportsContextUpdate ? 'Context Sharing Ready' : 'No Context Capability';
          setStatus('Connected to MCP host. Waiting for product data…');
        } catch (err) {
          capBadge.textContent = 'Standalone Preview';
          setStatus('Running outside an MCP App host (postMessage bridge inactive).');
        }
      }

      init();
    })();
  </script>
</body>
</html>
"""
