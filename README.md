# AuthVault

### TA solution
```url
https://gist.github.com/MrFo2sh/981351c00ebe62f5d28ec7f6b9d8af68
```

A small team **credential-storage** web app. Your task: assess it.

This is an intentionally vulnerable lab for the weekly section on **A05 Security Misconfiguration**
and **A02 Cryptographic Failures**. There are **5 flags**. Tooling you'll want: `ffuf`/`dirb`,
a JWT tool (`jwt_tool` or jwt.io), `sqlmap`, and `hashcat`/`john`.

## Run it

Pure JavaScript — no native build step, no compiler, any **Node 18+** on any OS:

```bash
npm ci
PORT=4000 node server.js        # http://localhost:4000
```

## Wordlists

`wordlists/dir-list.txt`, `wordlists/usernames.txt`, `wordlists/passwords.txt` (200 each).

> Tip: if the front door won't open, stop knocking and look around the building. Not every box is
> beaten by a login form.

## Flags

Five, chained — each step tends to unlock the next. Behind CTF Watch you receive your own signed
flags; running locally you'll see the generic `FLAG{...}` names.

## Fixed version

See what "done right" looks like:

```bash
SECURE=1 PORT=4000 node server.js
```
