# Portal proxy

## Run it
1. Install Node.js 18 or newer.
2. In this folder run `npm install`, then `npm start`.
3. Open http://localhost:8080

## Claim the dev page (do this first)
When the server starts, the console prints a line like:

    DEV SETUP CODE: 3f9a1c2e

Go to `/dev`, type that code and choose your password. After that the setup screen is gone for good and `/dev` only asks for your password.
Want a fixed code instead of a random one? Start with `SETUP_CODE=yourcode npm start`.
Forgot your password? Stop the server, delete `"adminHash"` from `data.json`, restart, and set it up again.

## Putting it online
The proxy engine needs **HTTPS** (browsers only allow service workers on https or localhost).
Hosts like Render, Railway or a VPS with Caddy give you HTTPS automatically. Use a host that keeps files on disk
if you want bans and your password to survive redeploys (they're saved in `data.json`).

## What the dev page can do
- See everyone who's entered a name: online dot, IP, time used, data used
- Kick (they can rejoin), Ban (name + IP, saved permanently), or ban a name ahead of time
- Set a data (MB) and/or time (minutes) limit per person, or a default for everyone
- When someone is kicked, banned or hits a limit, their proxy connection is cut instantly
