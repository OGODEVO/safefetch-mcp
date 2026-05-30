# safe-fetch MCP

OASIS safe-fetch — fetch URLs through a security gateway with prompt-injection scanning.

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

- Blocks private/internal IPs and localhost
- Strips scripts, styles, iframes
- Scans for prompt-injection patterns
- Caches clean results (configurable TTL)
- Returns flagged pages with warnings, not hard blocks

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
