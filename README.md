# 403 Bypass Pro — Burp Suite Extension

> Automated HTTP 403 bypass testing as a Burp Suite extension, written in Python/Jython.  
> Right-click any request → **Try 403 Bypass** → let it do the work.

![Python](https://img.shields.io/badge/language-Python%2FJython-blue?style=flat-square)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Compatible-orange?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

---

## What is it?

**403 Bypass 4Community** is a Burp Suite extension that automates some common techniques used to bypass HTTP 403 Forbidden responses. Instead of manually crafting each request variant, you simply right-click on any request inside Burp and select **"Try 403 Bypass"**. The extension fires every known bypass technique in parallel, colors the results by status code, and lets you inspect each request/response in detail.

---

## Features

- ✅ **18+ path manipulation** payloads (trailing slash, dot tricks, URL encoding, null bytes, case changes, double encoding…)
- ✅ **24+ header injection** payloads (`X-Forwarded-For`, `X-Original-URL`, `X-Real-IP`, `Referer`, `Origin`, internal flags…)
- ✅ **9 HTTP method** switches (POST, HEAD, OPTIONS, PUT, DELETE, TRACE, PATCH, CONNECT, PROPFIND)
- ✅ **Protocol/Host** manipulation (HTTP/1.0 downgrade, port tricks, `Host: localhost`)
- ✅ **Automatic API version hopping** (detects `/v1/` and tests v0, v2, beta, alpha, dev, legacy…)
- ✅ **4 header combo** attacks (multiple bypass headers sent together)
- ✅ **Color-coded results** table (green = 2xx bypass, yellow = redirect, red = still 403)
- ✅ **Click-to-inspect** any row to see the full raw request and response
- ✅ **Live progress bar** and statistics footer (total / bypass / redirect)
- ✅ Runs entirely in a **background thread** — Burp stays responsive

---

## Installation

### Prerequisites

| Requirement | Version |
|---|---|
| Burp Suite | Pro or Community Edition |
| Jython | 2.7.x standalone JAR |

### Steps

1. **Download Jython** standalone JAR from [jython.org](https://www.jython.org/download)

2. **Configure Jython in Burp:**
   ```
   Extender → Options → Python Environment → Select Jython JAR file
   ```

3. **Load the extension:**
   ```
   Extender → Extensions → Add
   Extension Type: Python
   Extension File: bypass403.py
   ```

4. **Verify** — you should see a `403 Bypass` tab appear in the Burp Suite top bar and a success message in the Output console.

---

## Usage

1. Intercept or browse to any endpoint that returns **403 Forbidden**
2. Find the request in **Proxy**, **Repeater**, **Target**, or **Logger**
3. Right-click the request → **Try 403 Bypass**
4. Switch to the **"403 Bypass"** tab to watch results populate in real time

### Reading the results

| Color | Meaning |
|---|---|
| 🟢 Green | 2xx response — potential bypass found |
| 🟡 Yellow | 3xx redirect — worth investigating |
| 🔴 Red | Still 403 — technique didn't work |
| 🟣 Purple | 500 Server Error — possible info leak |
| ⬜ Gray | Other response code |

Click any row to see the **full raw request and response** in the detail panel below the table.

---

## Bypass Techniques Reference

### Path Manipulation
```
GET /admin/              trailing slash
GET /admin/.             trailing dot
GET //admin              double slash
GET /./admin             dot-slash
GET /admin;/             semicolon (Tomcat/Spring)
GET /ADMIN               uppercase (Windows IIS)
GET /admin%20            space encoded
GET /admin%00            null byte
GET /admin%09            tab encoded
GET /%61dmin             first char URL-encoded
GET /admin%2F            slash encoded
GET /admin/../admin      path traversal
... and more
```

### Header Injection
```
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Internal: true
X-Forwarded-Host: localhost
True-Client-IP: 127.0.0.1
CF-Connecting-IP: 127.0.0.1
Referer: https://target.com/admin
... and more
```

### Method Switching
```
POST, HEAD, OPTIONS, PUT, DELETE,
TRACE, PATCH, CONNECT, PROPFIND
```

### Protocol / Host
```
HTTP/1.0 downgrade
Host: localhost
Host: 127.0.0.1
Host: target.com:80 / :443 / :8080
```

---

## How to Identify a Bypass Worth Trying

Before running the extension, confirm these signals on the target:

| Signal | What It Means |
|---|---|
| Response body has real HTML content | Access control is in middleware, not backend |
| High `Content-Length` on the 403 | Data exists, only access is blocked |
| `X-Cache: HIT` header present | CDN/proxy in front — header manipulation likely |
| Predictable path (`/admin`, `/api/v1/…`) | Path variations worth trying |
| 403 but not 404 on adjacent paths | Resource exists, just protected |

---

## Architecture

```
bypass403.py
├── BurpExtender          # Main class — registers extension, tab, context menu
├── _run_bypass()         # Background thread — builds and fires all test requests
├── _build_request()      # Mutates the original request per technique
├── StatusColorRenderer   # Swing cell renderer for color-coded status codes
└── Payloads (constants)
    ├── PATH_PAYLOADS
    ├── HEADER_PAYLOADS
    ├── METHOD_PAYLOADS
    ├── PROTOCOL_PAYLOADS
    ├── API_VERSION_PATTERNS
    └── HEADER_COMBOS
```

---

## Contributing

Pull requests are welcome! Some ideas for future improvements:

- [ ] Export results to CSV/JSON
- [ ] Filter results by status code
- [ ] Custom payload wordlist support
- [ ] Auto-highlight the most promising bypass


---

## Legal Disclaimer

This tool is intended for **authorized security testing only**. Only use it against systems you own or have explicit written permission to test. The authors are not responsible for any misuse or damage caused by this tool.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

this readme file was written by claude, just ignore it, install on your burp and happy hunting
