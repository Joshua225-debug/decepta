# Privacy

This describes what Decepta does **today** (January 2027).

Decepta runs in two places, which work the same way:

- https://decepta-8aaa2.web.app: the website is hosted on Google Firebase
  Hosting and the checking server on Render.
- The Vercel version: the website and the checking server are both hosted on Vercel.

## What happens to what you paste

- Your text is sent over HTTPS to the Decepta server and analyzed in memory.
- Decepta does **not** store submitted links or messages. There is no database.
- Decepta does **not** send your text to any third-party service (no AI services,
  no threat-intelligence lookups, no analytics).
- Decepta does **not** open or visit the links you submit. Links are only read as text.
- The "Share on WhatsApp" and "Copy result" buttons share only Decepta's verdict,
  never the message you pasted, and only when you tap them.

## IP addresses

- To prevent abuse, the server counts requests per IP address **in memory** (20
  checks per minute). The count is never written to disk and disappears when the
  server restarts or after a minute.
- On Vercel, the server can run as several short-lived copies and each copy keeps
  its own count, so the limit there is less strict. The counts are still only in memory.
- Decepta's code does **not** write visitor IP addresses to its logs. Errors are
  still logged, without the content you pasted.
- Our hosting providers (Render, Vercel and Google Firebase) handle the network
  connection and may keep their own technical logs under their own privacy policies.

## Before adding new features

Any feature that sends data to a third party (for example Google Safe Browsing,
an AI service, or a shared rate-limit store) or stores history must be disclosed
here first, and made opt-in where possible.
