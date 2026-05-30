#!/usr/bin/env node
const SAFE_FETCH_URL = process.env.SAFE_FETCH_URL || "http://127.0.0.1:8088"

let buf = Buffer.alloc(0)
process.stdin.on("data", (c) => { buf = Buffer.concat([buf, c]); processMessages() })
process.stdin.resume()

function processMessages() {
  while (true) {
    const end = buf.indexOf("\r\n\r\n")
    if (end === -1) return
    const hdr = buf.subarray(0, end).toString()
    const m = hdr.match(/Content-Length:\s*(\d+)/i)
    if (!m) { buf = buf.subarray(end + 4); continue }
    const len = Number(m[1])
    const start = end + 4
    if (buf.length < start + len) return
    handle(JSON.parse(buf.subarray(start, start + len).toString())).catch(e => process.stderr.write((e?.stack || String(e)) + "\n"))
    buf = buf.subarray(start + len)
  }
}

async function handle(msg) {
  if (!msg.id) return
  if (msg.method === "initialize") {
    send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "safe-fetch", version: "0.1.0" } } })
    return
  }
  if (msg.method === "tools/list") {
    send({ jsonrpc: "2.0", id: msg.id, result: { tools: [{
      name: "safe_fetch",
      description: "Fetch a URL through OASIS safe-fetch. Blocks private/internal targets, strips HTML/scripts, scans for prompt-injection patterns. Returns cleaned text + latency/risk metadata. Use for web pages, search results, docs, news.",
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string", description: "Absolute http(s) URL to fetch" },
          reason: { type: "string", description: "Short reason why this page is needed" },
        },
        required: ["url"],
        additionalProperties: false,
      },
    }] } })
    return
  }
  if (msg.method === "tools/call") {
    const p = msg.params || {}
    if (p.name !== "safe_fetch") { sendErr(msg.id, -32602, "Unknown tool"); return }
    const args = p.arguments || {}
    try {
      const ctrl = new AbortController()
      const t = setTimeout(() => ctrl.abort(), 15000)
      const res = await fetch(`${SAFE_FETCH_URL}/safe-fetch`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(args), signal: ctrl.signal })
      clearTimeout(t)
      const json = await res.json()
      send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: JSON.stringify(json, null, 2) }], isError: json.status !== "ok" } })
    } catch (err) {
      send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: `Safe fetch error: ${err.message}` }], isError: true } })
    }
    return
  }
  sendErr(msg.id, -32601, "Method not found")
}

function sendErr(id, code, message) { send({ jsonrpc: "2.0", id, error: { code, message } }) }
function send(obj) {
  const body = JSON.stringify(obj)
  process.stdout.write(`Content-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`)
}
