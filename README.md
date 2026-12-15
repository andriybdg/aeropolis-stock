# Aeropolis Stock Auto-Push

The site is static, so it cannot safely store GitHub credentials. `worker.js` is a Cloudflare Worker backend that authenticates administrators with a GitHub App, keeps short-lived sessions in Cloudflare KV, reads shared stock from `data/units.json`, and commits each inventory change to the configured GitHub branch.

## Deploy the backend

1. Install and log in to Wrangler with a Cloudflare account:

   ```powershell
   npm install --global wrangler
   wrangler login
   ```

2. Create the session KV namespace and copy its ID into `wrangler.toml`, replacing `REPLACE_WITH_CLOUDFLARE_KV_NAMESPACE_ID`:

   ```powershell
   wrangler kv namespace create AUTO_PUSH_SESSIONS
   ```

3. Replace the KV ID placeholder, then deploy once to obtain the Worker URL:

   ```powershell
   wrangler deploy
   ```

4. As the repository owner, create a GitHub App for this project at https://github.com/settings/apps/new. Set its homepage to `https://andriybdg.github.io/aeropolis-stock/`, grant **Contents: Read and write**, install it only on `andriybdg/aeropolis-stock`, and enable user authorization. Set its callback URL to `https://aeropolis-stock-api.<your-cloudflare-subdomain>.workers.dev/auth/callback`. The GitHub App must be created and installed by an account with access to the repository.

5. Put the GitHub App client ID in `GITHUB_APP_CLIENT_ID` in `wrangler.toml`. Set the client secret as a Worker secret, then redeploy:

   ```powershell
   wrangler secret put GITHUB_APP_CLIENT_SECRET
   wrangler deploy
   ```

6. In `index.html`, set `AUTO_PUSH_API_URL` to the deployed Worker origin, for example `https://aeropolis-stock-api.<your-cloudflare-subdomain>.workers.dev`. Publish the updated site.

## Use

Open the site, click **Hubungkan GitHub**, and authorize the GitHub App. Stock data is then read from the repository and every admin add, edit, or delete is committed to `data/units.json` on `main`. Without a valid GitHub session, edits remain saved in that browser only. If a simultaneous edit changes the remote file, the app reports the conflict instead of overwriting it; export or copy local changes before reloading and merging.

The Worker URL and Cloudflare secrets must be configured by the repository owner before Auto-Push can be used. Never put the GitHub App client secret or a personal access token in `index.html`.
