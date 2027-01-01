# Found a way around the gate?

Please tell us before you tell everybody: on GitHub under **Security → Report a vulnerability**, or by mail to
hello@iotoweb.com. A few lines and how to repeat it are enough.

What counts: anything that gets a value out that the rules don't allow, more of it than they allow, or the rules
themselves. Assume the attacker owns the app, its database, its network, and some people's keys.

What we know already stands in the README under *What it does not do*. Also known:

- The gate takes the time from its computer when it starts, and from then on goes by a clock nobody can set. Who can
  forge the computer's time and make the gate start again can begin a new day.
- Table names, field names and record numbers are not secret, and a value's length shows in steps of 32 bytes.
- Signatures (Ed25519, P-256, RSA) are not post-quantum. Who owns a large quantum computer one day could forge them from
  that day on. What is encrypted is: see *Quantum computers* in the README.
- The end of the journal can be cut off by somebody with access to the gate's computer. Changed or missing lines before
  the end are noticed.
