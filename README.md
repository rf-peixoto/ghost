# GHOST·MAIL — Local EML Viewer

A minimalist, cyberpunk-terminal EML file viewer.
Runs 100% locally. No data ever leaves your machine.

## Setup

```bash
pip install flask
python app.py
# → open http://localhost:5000
```

Max file size: 25 MB. Only `.eml` files accepted.

---

## Features

### ⬡ Reader
Load a single EML and inspect it end-to-end.

- **HTML body** rendered in a sandboxed iframe (scripts blocked). Inline images referenced via `cid:` are resolved server-side into `data:` URIs so they render correctly without any network requests.
- **Plain text** and **Raw source** tabs alongside HTML.
- **Key headers panel** — From, To, Subject, Date, Reply-To, Message-ID at a glance.
- **Attachments** — listed with size and content-type; one-click local save.
- **All headers table** — full raw header dump, filterable by key or value.
- **Copy body** to clipboard; **Print / Save as PDF** opens a clean print window.

### ⚠ Security Analysis
Runs automatically on every loaded file.

| Check | What it detects |
|---|---|
| SPF | `Received-SPF` header pass/fail |
| DKIM | Signature presence + `Authentication-Results` verdict |
| DMARC | `Authentication-Results` DMARC verdict |
| Reply-To | Domain mismatch between `From:` and `Reply-To:` |
| Tracking | External `<img>` tags that may beacon on open |

### ◎ Hop Chain
Visualises the full `Received:` header chain as a node timeline.

- Hops shown in chronological order (oldest first).
- Each node shows: originating host → relay host, protocol (ESMTP / ESMTPS / etc.), and timestamp.
- Inter-hop **delay** calculated and colour-coded: normal → amber (>5 min) → red (>1 hr).
- Expand any hop to see the raw `Received:` value.
- Total transit time shown in the meta bar.

### ⬡ Link Map
Extracts every hyperlink from HTML and plain-text body.

- Lists URL, anchor text, and source (html / text).
- **Hover** any link to see a tooltip with the resolved domain — no clicking required.
- **Mismatch detection**: if the anchor text domain differs from the actual `href` domain, the entry is flagged red. Classic phishing tell.
- Filter by: All / Mismatch only / HTML / Plain text.

### ≠ Diff
Compare two EML files header-by-header.

- Drag-drop or click to load File A and File B independently.
- Colour-coded diff table: same (dim) / differ (green vs red borders) / only in A (green) / only in B (red).
- Summary counters at top; filterable by status and free-text search.

---

## Notes

- Nothing stored on disk; all parsing happens in memory per request.
- HTML bodies render in a sandboxed iframe — external scripts cannot execute.
- External images in HTML bodies (non-`cid:`) may still load from the network if the email references them; this matches what a real mail client would show.
