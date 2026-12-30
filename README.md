# Hash vs HMAC demo

A web page that shows why a plain hash cannot stop a changed message and why HMAC can.

It runs in the browser with the Web Crypto API. Nothing is sent to a server.

## Run it on your computer

```bash
python3 -m http.server 8000
```

Open http://localhost:8000

## Change the code

Edit `app.ts`, then build `app.js` again:

```bash
pnpm --package=typescript@5 dlx tsc --strict --target es2022 --module es2022 --lib es2022,dom app.ts
```
