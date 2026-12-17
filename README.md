# NovaStore

NovaStore is a full-stack digital marketplace for Minecraft plugins, mods, utility clients, resource packs, and configurations. It uses React + Vite for the frontend, an Express API for server-side features, and Firebase Authentication / Firestore for app data.

## Important: deployment type

This project is **not a static-only website**. Its product catalogue, account features, orders, reviews, support tickets, and admin dashboard call the Express API under `/api`. GitHub Pages cannot run this Node.js server, so publishing only the `dist/` folder to GitHub Pages would leave those features unavailable.

Use GitHub to store the complete source code and deploy the full-stack application as a Render **Web Service**. The included `render.yaml` configures the service, and Render's Blueprint flow can read it from the repository.

## Deploy from GitHub

1. Create a **Public** or **Private** GitHub repository named `novastore` (either visibility is fine).
2. Upload the complete contents of this project to the repository root. Keep `render.yaml`, `package.json`, `firebase-applet-config.json`, `server.ts`, `server/`, and `src/` in their original locations.
3. Open the Render Dashboard and choose **New → Blueprint**. Connect the GitHub repository containing this project.
4. Render reads `render.yaml`, installs dependencies, builds the Vite frontend, and starts the Express server. The health check uses `/api/health`.
5. For initial administrator setup, add `SUPER_ADMIN_EMAILS`, `ADMIN_EMAIL`, and `INITIAL_ADMIN_PASSWORD` in the Render service environment. Add the Firebase Admin service-account JSON as a private secret file and set `GOOGLE_APPLICATION_CREDENTIALS` to that file path. Do not paste the service-account JSON into GitHub.
6. After deployment, open the public `onrender.com` address shown by Render.

The project uses npm for dependency installation. The repository also includes a GitHub Actions workflow that runs the frontend build on pushes to `main` and pull requests.

## Run locally

**Requirements:** Node.js 22.16 or newer and npm.

```bash
npm install
npm run dev
```

The development command starts the Express server and Vite middleware together. Open the local URL printed in the terminal (normally `http://localhost:3000`).

For a production-style local run:

```bash
npm install
npm run build
NODE_ENV=production npm start
```

On Windows Command Prompt, set the production variable with `set NODE_ENV=production` before `npm start`.

## Firebase and server configuration

- `firebase-applet-config.json` contains the Firebase **web client configuration** used by the browser SDK. Firebase web API keys are public project identifiers; they are not Admin SDK credentials. Keep the key restricted to the Firebase APIs this app needs and rely on Firestore Security Rules / App Check for access control.
- Publish the rules from `firestore.rules` to the Firestore database named in `firebase-applet-config.json`. Review the rules and test them before accepting real users or orders.
- In Firebase Authentication, enable the sign-in providers used by the app and add the deployed Render hostname to the Authorized domains list.
- Optional server-side settings are documented in `.env.example`. Set real values in the hosting provider's environment-variable dashboard, not in Git. Before the first admin bootstrap, set `SUPER_ADMIN_EMAILS` to the verified email allowed to initiate bootstrap; also set `ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD`.
- The bootstrap super-admin role is granted through a Firebase Admin SDK custom claim, not a hard-coded email address. After a successful bootstrap, sign out and sign in again so Firebase issues a refreshed ID token with the new claim.
- Never commit `.env`, `.env.local`, Firebase service-account JSON files, private keys, or real passwords.
- Admin bootstrap requires Firebase Admin SDK IAM access. Add the service-account JSON as a private secret file in Render and point `GOOGLE_APPLICATION_CREDENTIALS` to its mounted path. Do not upload a service-account key into the public repository.

## Project structure

```text
novastore/
├── .github/workflows/ci.yml
├── server/                 # API auth, validation, and Firestore helpers
├── src/                    # React frontend and assets
├── firestore.rules
├── firebase-applet-config.json
├── package.json
├── render.yaml             # Full-stack Render deployment blueprint
├── server.ts               # Express API + production static hosting
└── vite.config.ts
```
