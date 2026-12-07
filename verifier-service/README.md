Verifier service (Fastify + TypeScript)

Run:

npm install
VERIFIER_DOMAIN=localhost npm run dev      # required (G-12): the exact host wallets reach this verifier at

`VERIFIER_DOMAIN` is required. It is canonicalized (`wallet-sdk` `canonicalizeDomain`) and is the ONLY domain
this verifier issues challenges for and accepts proofs for; a client-supplied `domain` must canonicalize to it
or the request gets 400. Without it the service refuses to start, unless `NODE_ENV=development`, in which case
it falls back to `localhost` with a loud warning.
