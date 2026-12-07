# Privacy

This describes what Decepta does **today** (December 2026).

Decepta is live at https://decepta-8aaa2.web.app. The website is hosted on
Google Firebase Hosting and the checking server on Render.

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
- The live server does **not** write visitor IP addresses to its logs. Errors are
  still logged, without the content you pasted.
- Our hosting providers (Render and Google Firebase) handle the network connection
  and may keep their own technical logs under their own privacy policies.

## Before adding new features

Any feature that sends data to a third party (for example Google Safe Browsing or
another threat-intelligence API) or stores history must be disclosed here first,
and made opt-in where possible.
