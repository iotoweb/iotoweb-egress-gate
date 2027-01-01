// Talk to an egress gate from JavaScript (Node, Deno, Bun). One file, nothing to install.
//
//   const gate = new Gate("http://127.0.0.1:7811");
//   const row = await gate.seal("customers", "42", { name: "Ada" });        // store what comes back
//   (await gate.open(pass, "customers", "42", { name: row.name })).name     // "Ada", if the rules agree

/** The gate said no. It never says why; people who may approve find the reason under the reference. */
export class NotReleased extends Error {
  constructor(reference) {
    super(`Not released. Reference ${reference}`);
    this.name = "NotReleased";
    this.reference = reference;
  }
}

export class Gate {
  constructor(at = "http://127.0.0.1:7811") {
    this.at = at;
  }

  async #post(path, ask) {
    const answer = await fetch(this.at + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(ask),
      signal: AbortSignal.timeout(30_000),
    });
    const said = await answer.json();
    if (answer.status === 403) throw new NotReleased(said.reference);
    if (!answer.ok) throw new Error(said.error ?? JSON.stringify(said));
    return said;
  }

  /** items: [{ table, record, fields: { name: value } }]. The same list comes back, encrypted. */
  async sealMany(items) {
    return (await this.#post("/v1/seal", { items })).items;
  }

  async seal(table, record, fields) {
    return (await this.sealMany([{ table, record: String(record), fields }]))[0].fields;
  }

  /** All of it, or NotReleased: a list is never quietly shorter. */
  async openMany(pass, items, { afterOutsideText = false } = {}) {
    return (await this.#post("/v1/open", { pass, items, after_outside_text: afterOutsideText })).items;
  }

  async open(pass, table, record, fields, options) {
    return (await this.openMany(pass, [{ table, record: String(record), fields }], options))[0].fields;
  }

  /** The gate puts the values where body says "{{table/record/field}}" and sends it. Gives the place's status. */
  async send(pass, to, items, body, { afterOutsideText = false } = {}) {
    return (await this.#post("/v1/send", { pass, to, items, body, after_outside_text: afterOutsideText })).status;
  }
}
