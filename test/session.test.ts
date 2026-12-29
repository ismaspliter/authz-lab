// Tests de la validación de la sesión (cookie con el id_token), con un IAM Lab simulado.
import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/worker.ts";

const ISSUER = "https://iam.example";
const enc = new TextEncoder();
const b64url = (b: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
const pub = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
const env = {
  IAM_ISSUER: ISSUER,
  IAM: { fetch: async () => new Response(JSON.stringify({ keys: [{ ...pub, kid: "k1" }] })) },
};

async function sign(typ: string, payload: Record<string, unknown>) {
  const input = `${b64url(enc.encode(JSON.stringify({ alg: "ES256", typ, kid: "k1" })))}.${b64url(enc.encode(JSON.stringify(payload)))}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, enc.encode(input));
  return `${input}.${b64url(sig)}`;
}

const me = (token: string) =>
  worker.fetch(new Request("https://authz.example/api/me", { headers: { cookie: `__Host-authz_session=${token}` } }), env);
const claims = () => ({ iss: ISSUER, aud: "authz-lab", sub: "usr_ana", iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 600, amr: ["pwd", "mfa"] });

test("un id_token válido abre sesión", async () => {
  assert.equal((await me(await sign("JWT", claims()))).status, 200);
});

test("un código de autorización (typ authz-code) no sirve como sesión", async () => {
  assert.equal((await me(await sign("authz-code", claims()))).status, 401);
});

test("un token sin exp no sirve como sesión", async () => {
  const { exp, ...noExp } = claims();
  assert.equal((await me(await sign("JWT", noExp))).status, 401);
});

test("la cookie con el nombre antiguo (sin __Host-) ya no abre sesión", async () => {
  const token = await sign("JWT", claims());
  const res = await worker.fetch(new Request("https://authz.example/api/me", { headers: { cookie: `authz_session=${token}` } }), env);
  assert.equal(res.status, 401);
});

test("/login fija la transacción en una cookie __Host- y las respuestas llevan HSTS", async () => {
  const res = await worker.fetch(new Request("https://authz.example/login"), env);
  assert.equal(res.status, 302);
  const sc = res.headers.get("set-cookie") || "";
  assert.match(sc, /^__Host-authz_tx=[^;]+; Path=\/; HttpOnly; Secure; SameSite=Lax/);
  assert.doesNotMatch(sc, /Domain=/i);
  assert.match(res.headers.get("strict-transport-security") || "", /max-age=63072000/);
  assert.match((await me("x.y.z")).headers.get("strict-transport-security") || "", /includeSubDomains/);
});

test("una cookie de sesión mal formada devuelve 401, no 500", async () => {
  const [h, p] = (await sign("JWT", claims())).split(".");
  assert.equal((await me(`${h}.${p}.%%%`)).status, 401);
  const nul = b64url(enc.encode("null"));
  assert.equal((await me(`${nul}.${p}.aa`)).status, 401);
});

test("/api/authorize rechaza riesgos desconocidos y cuerpos no válidos", async () => {
  const token = await sign("JWT", claims());
  const authorize = (body: unknown) =>
    worker.fetch(new Request("https://authz.example/api/authorize", { method: "POST", body: JSON.stringify(body), headers: { cookie: `__Host-authz_session=${token}` } }), env);
  const grant = (risk?: string) => authorize({ resourceId: "agt_soporte", action: "conceder_permisos", risk });
  assert.equal((await grant("critico")).status, 400);
  assert.equal((await authorize(null)).status, 400);
  assert.equal((await (await grant("crítico")).json()).allowed, false);
  assert.equal((await (await grant("bajo")).json()).allowed, true);
  assert.equal((await grant()).status, 200);
});
