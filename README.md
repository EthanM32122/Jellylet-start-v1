# Jellylet

## Run locally

- Install Node.js 18 or newer.
- Run `npm install`.
- Set the environment variables below.
- Run `npm start`.

## Required owner setup

Set these environment variables in your hosting provider:

- `OWNER_USERNAME=Ethan32`
- `OWNER_PASSWORD` to a strong, private password (at least 8 characters).
- `ADMIN_USERNAMES=EthanM32` to give EthanM32 the Admin Panel. Add more usernames separated by commas if needed.

The owner account is created automatically on the first server start. The configured owner password is reset to the environment value on each restart. Never put this password in source code or commit it to GitHub.

## Persistent storage

The server stores account records, password hashes, profile picture selections, approval requests, and custom Blook grants in `accounts.json`. Configure a persistent disk/volume for the app and keep this file on that disk, or account data may be lost when the host replaces the container.

## Account changes

Players sign in through the server. Username changes, password changes, and account deletion are queued for owner approval in Settings. The owner can reset passwords, approve/reject requests, assign profile picture presets, and grant custom Blooks in Admin.

Passwords are stored as salted scrypt hashes. Session cookies are HttpOnly and SameSite=Lax.

## Existing accounts

Older Jellylet versions stored accounts in each player's browser. Those browser-only accounts are not automatically available to the new shared server. Players may need to register again. If an old server-side `accounts.json` exists, its legacy password fields are migrated to password hashes at startup.
