# Privacy

This describes what Decepta does **today**.

## What happens to what you paste

- Your text is sent to the Decepta server you are running and analyzed in memory.
- Decepta does **not** store submitted links or messages. There is no database yet.
- Decepta does **not** send your text to any third-party service.
- Decepta does **not** open the links you submit.
- To prevent abuse, the server temporarily counts requests per IP address in memory. This is not written to disk and is cleared when the server restarts.

## What is not yet protected

- The server is currently run locally, over plain HTTP, with no accounts and no rate limiting.
- Server logs may record request metadata (time, address, route). They do not record the body.

## Before adding new features

Any feature that sends data to a third party (for example a threat-intelligence API)
or stores history must be disclosed here first, and made opt-in where possible.
