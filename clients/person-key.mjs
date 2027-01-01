// A person's own key, in their browser. The private half can't be read out, not even by the page that uses it. Its
// public half goes into the company's rules; from then on only this browser can make this person's passes.
//
//   const key = await personKey();
//   await key.publicKey()                                    // for the rules: [person."ada@example.com"] key = """…"""
//   await key.pass({ person: "ada@example.com", gate: "0f3c…", hours: 8 })

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const b64url = (bytes) => b64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const HOW = { name: "ECDSA", namedCurve: "P-256" };

function store(mode, use) {
  return new Promise((done, failed) => {
    const open = indexedDB.open("egress-gate", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => failed(open.error);
    open.onsuccess = () => {
      const ask = use(open.result.transaction("keys", mode).objectStore("keys"));
      ask.onsuccess = () => done(ask.result);
      ask.onerror = () => failed(ask.error);
    };
  });
}

export class PersonKey {
  constructor(pair) {
    this.pair = pair;
  }

  static async make() {
    return new PersonKey(await crypto.subtle.generateKey(HOW, false, ["sign", "verify"]));
  }

  async publicKey() {
    const lines = b64(await crypto.subtle.exportKey("spki", this.pair.publicKey)).match(/.{1,64}/g).join("\n");
    return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----`;
  }

  /** `atMost` records and `only` these fields: an AI agent's pass should carry no more than its task needs. */
  async pass({ person, gate, hours = 8, atMost, only }) {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      what: "pass", iss: "self", sub: person, aud: gate, iat: now, exp: now + hours * 3600,
      jti: crypto.randomUUID(), at_most: atMost, only,
    };
    const part = (v) => b64url(new TextEncoder().encode(JSON.stringify(v)));
    const text = `${part({ alg: "ES256", typ: "JWT" })}.${part(claims)}`;
    const how = { name: "ECDSA", hash: "SHA-256" };
    return `${text}.${b64url(await crypto.subtle.sign(how, this.pair.privateKey, new TextEncoder().encode(text)))}`;
  }
}

/** This browser's key: the one it has, or a new one. */
export async function personKey() {
  const kept = await store("readonly", (s) => s.get("mine"));
  if (kept) return new PersonKey(kept);
  const made = await PersonKey.make();
  await store("readwrite", (s) => s.put(made.pair, "mine"));
  return made;
}
