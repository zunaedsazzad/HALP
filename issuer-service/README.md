Issuer service (Fastify + TypeScript, port 3001)

- src/app.ts: entry
- src/routes: credential request queue (/credentials/*), DID (/did/*)
- src/services: DID and key management

BBS+ blind signing (wallet-sdk BlindIssuance) is pending; /credentials/approve answers 501.

Run:

npm install
npm run dev
