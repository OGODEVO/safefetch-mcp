# safe-fetch MCP

OASIS safe-fetch — fetch URLs through a security gateway with prompt-injection/exfiltration scanning and HTML active-content stripping.

## Components

- **`src/index.js`** — HTTP service that fetches URLs safely.
- **`src/mcp.js`** — MCP server exposing `safe_fetch` as a tool.

## Running the HTTP service

```bash
node src/index.js
```

Listens on `SAFE_FETCH_PORT` (default `8088`).

## Using as an MCP server

```json
{
  "mcp": {
    "safe-fetch": {
      "type": "local",
      "command": ["node", "path/to/safefetch-mcp/src/mcp.js"],
      "env": {
        "SAFE_FETCH_URL": "http://your-host:8088"
      }
    }
  }
}
```

## Endpoints

### `POST /safe-fetch`

```json
{
  "url": "https://example.com",
  "reason": "research"
}
```

Response:

```json
{
  "status": "ok" | "blocked" | "error",
  "content": "cleaned text...",
  "meta": {
    "source": "http" | "cache",
    "riskFlags": [],
    "fetchMs": 123,
    "totalMs": 456
  }
}
```

## Security

- Blocks localhost, `.internal`, and `.localhost` domains
- Blocks private/internal IPs (RFC1918, loopback, link-local, metadata)
- DNS rebinding protection (resolves hostname, checks every returned IP)
- Validates redirect targets at every hop (no redirect-to-private bypass)
- Rejects non-HTTP protocols (`file://`, `ftp://`, etc.)
- Accepts only `text/html` and `text/plain` content types
- Enforces body size limit (default 2MB)
- Enforces fetch timeout (default 5s)
- Limits redirect chain depth (max 5)
- Strips potentially executable or active HTML content: `<script>`, `<style>`, `<iframe>`, `<noscript>`, inline event handlers
- Decodes HTML entities to plain text
- Scans cleaned text for prompt-injection/exfiltration patterns
- Does **not** perform full malware or antivirus scanning; treat it as an agent-safe web retrieval guard, not a binary/code security scanner
- Returns flagged pages with a warning banner instead of hard-blocking
- Caches clean results (configurable TTL) for fast repeat access

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `SAFE_FETCH_PORT` | `8088` | HTTP listen port |
| `SAFE_FETCH_TIMEOUT_MS` | `5000` | Fetch timeout |
| `SAFE_FETCH_MAX_BYTES` | `2000000` | Max response body size |
| `SAFE_FETCH_CACHE_TTL_SECONDS` | `300` | Cache duration |
| `SAFE_FETCH_URL` | `http://127.0.0.1:8088` | MCP backend URL |

## License

Apache-2.0
