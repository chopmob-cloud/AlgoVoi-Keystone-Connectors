# algovoi-keystone-archive

Bind post-quantum archive writes to the AlgoVoi keystone. Open, Apache-2.0.

The keystone journal binds a commerce **decision** to an **execution**. This connector carries
that binding onward into durable, post-quantum-signed **storage** — joining the agentic-commerce
level to the secure-file-storing level so the whole chain is verifiable offline.

Wrap any async archive client exposing `notarize` (the reference implementation is
[`algovoi-doc-archive`](https://docs.algovoi.co.uk/verifiable-archive)'s `Archive`: ML-KEM-1024 +
AES-256-GCM at rest, Falcon-1024-signed hash-linked chain). Every sealed document produces two
content-addressed refs:

```python
from algovoi_keystone_archive import keystone_archive_client, verify_binding
from algovoi_keystone_runtime import Journal, Runtime

# decision_ref comes from the upstream keystone chain (passport -> mandate -> policy -> decision)
client = keystone_archive_client(archive, decision_ref=decision_ref)
result = await client.notarize(data=receipt_bytes, title="settlement receipt")

rec = client.executions[-1]
rec["execution_ref"]   # sha256:JCS({decision_ref, action_type, scope, outcome, executed_at_ms})
rec["binding_ref"]     # sha256:JCS({action_type:"archive:bind", execution_ref, doc_hash, entry_id, seq})

# anyone can recompute the storage binding offline:
assert verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                      doc_hash=result["doc_hash"], entry_id=result["entry_id"], seq=result["seq"])
```

- `action_type` is `archive:notarize`; `scope` is the content address (`sha256:<hex>`) of the
  notarized bytes, so the execution is bound to the exact document.
- `binding_ref` ties that execution to the archive entry (`doc_hash`, `entry_id`, `seq`).
- Reads (`retrieve`, `verify_chain`) pass through unbound.
- A notarize that raises is recorded `FAILED` with no storage binding, and the error re-raised.
- No archive dependency — the client is duck-typed; `algovoi-doc-archive` is an optional extra.

Both refs recompute with a stock RFC 8785 (JCS) implementation and SHA-256. `tamper_detected`
and `verify_binding` recompute and compare, so a mutated scope, outcome, timestamp, doc_hash,
entry_id or seq is caught.

## Where this fits: AV-RAILS -> Keystone -> AV-VCS

This connector is the storage binding between AlgoVoi's two operator suites:

- **[AV-RAILS](https://algovoi.co.uk/secure-agent-payments.html)** - the agentic-commerce
  payment rails. A payment or settlement decision is committed upstream as a keystone
  `decision_ref` (passport -> mandate -> policy -> decision); see
  [Agentic Payment Receipts](https://docs.algovoi.co.uk/agentic-payment-receipts) and the
  [e-commerce adapters](https://docs.algovoi.co.uk/integrations/ecommerce).
- **AV-VCS - the [Verifiable Compliance Suite](https://docs.algovoi.co.uk/verifiable-compliance-suite)**
  ([public repo](https://github.com/chopmob-cloud/algovoi-vcs)) - the downstream compliance
  evidence platform. It verifies and reports on the sealed records (Archive Auditor, Verifiable
  Audit Log, Records Vault, Compliance Command Center) built on the
  [Verifiable Archive](https://docs.algovoi.co.uk/verifiable-archive) engine this connector wraps.

```text
AV-RAILS decision_ref --> keystone-archive notarize --> sealed Falcon-1024 entry
                                                           |
                                           AV-VCS verifies -+  (offline, no vendor in the loop)
```

The `execution_ref` carries the AV-RAILS decision into storage; the `binding_ref` ties it to the
sealed entry that AV-VCS audits. Deployment guides:
[AV-RAILS payment rails](https://docs.algovoi.co.uk/payment-rails-deployment-guide) and
[AV-VCS](https://docs.algovoi.co.uk/vcs-deployment-guide).


## Bubble authority context and SCITT anchoring

Two optional layers sit on top of the binding, both additive and both optional:

- **Bubble PQC authority context.** Supply `bubble_authority_blob`, `bubble_habitat` and
  `bubble_epoch` together (all three or none). The context is stored on every committed record
  and forwarded to the archive: as dedicated `bubble_*` keyword arguments if its `notarize`
  declares them, otherwise through the `metadata` mapping under `bubble`, which the reference
  `algovoi-doc-archive` signs with Falcon-1024 and folds into its hash chain. The record says
  which happened in `bubble_forwarded` and `bubble_channel`. A caller can never seal a forged
  context: `bubble`, `bubble_*` kwargs and `metadata["bubble"]` are stripped on every path.
- **SCITT anchoring.** Supply `anchor`, a callable receiving the validated facts, returning
  whatever should be recorded (typically a receipt). It is called after the storage binding is
  computed and never changes the outcome: it runs off the event loop under `anchor_timeout`
  (10s by default), and if it raises or times out, `anchor_error` is recorded beside the
  binding and the sealed write still stands, because a transparency service is an
  attestation path rather than a gate. Async callables are awaited. `era` and `habitat`
  appear in the facts only when a Bubble context is bound, so the example below assumes one.
  A synchronous anchor runs in a worker thread, which a timeout cannot kill: keep the
  transport bounded inside the callable as well, or prefer an async anchor whose
  cancellation actually lands.

```python
import scitt_binding as sb

def anchor(facts):
    stmt = sb.make_statement(
        "bind", iss="keystone-archive", era=facts["era"], ts=facts["executed_at_ms"] // 1000,
        suite_id=suite_id, habitat=facts["habitat"],
        decision_ref=facts["decision_ref"].removeprefix("sha256:"),
        execution_ref=facts["execution_ref"].removeprefix("sha256:"),
        binding_ref=facts["binding_ref"].removeprefix("sha256:"),
        action_type=facts["action_type"], outcome=facts["outcome"])
    return sb.register(priv, stmt, key_id, transport)

client = keystone_archive_client(archive, decision_ref=decision_ref,
                                bubble_authority_blob=blob, bubble_habitat=habitat,
                                bubble_epoch=epoch, anchor=anchor)
```

The statement contents are recorded in
[`BUBBLE-SCITT-BIND-PROFILE.md`](https://github.com/chopmob-cloud/algovoi-bubble/blob/main/docs/BUBBLE-SCITT-BIND-PROFILE.md):
kind `bind`, the three refs as bare SHA-256 hex, the keystone outcome vocabulary, and the epoch
and habitat taken from the authority context rather than invented by the adapter. The statement
itself is SCITT as published (RFC 9943 architecture, RFC 9942 receipts); nothing here adds a
wire format or a conformance regime.

## Choosing an attestation back-end

`anchor=` is one option, not the only one. `attest=` selects a back-end from a small registry,
so a deployment can change standards without changing the connector. Every kind below is
injected: the transport arrives from the caller, so no SCITT, Rekor or TSA dependency enters the
package and no credential passes through it.

| `attest=` | What it attests with | Needs |
|---|---|---|
| `{"kind": "callable", "fn": fn}` | anything you like | a callable taking the facts; equivalent to `anchor=` |
| `{"kind": "scitt", ...}` | a SCITT statement, registered with a Transparency Service | `register`, plus `make_statement`, `issuer`, `suite_id` (or a custom `build`) |
| `{"kind": "rekor", "submit": fn}` | a hashedrekord entry over the binding digest | a submit callable |
| `{"kind": "rfc3161", "submit": fn}` | an RFC 3161 timestamp over the binding digest | a submit callable |
| `{"kind": "chain", "backends": [...], "require": "any"}` | several of the above, in order | at least one back-end |

Every back-end receives the same validated facts and the same digest the record carries in
`binding_ref`, and the record states which one ran:

```python
rec["attestation"] = {
    "backend": "scitt",              # or "rekor", "rfc3161", "chain[...]", "callable"
    "status": "OK",                  # "FAILED" opens no window on the verdict
    "target": "sha256:...",          # always equal to rec["binding_ref"]
    "receipt": {...},                # plain data, rebuilt rather than trusted
    "error": None,                   # type and message, token-like runs redacted
}
```

`anchor=` keeps writing the older `anchor` / `anchor_error` keys for compatibility; the new
`attestation` object is written either way. Rules that hold for every back-end:

- **One deadline.** The whole attestation, chain included, is bounded by `anchor_timeout` and run
  off the event loop. A sync transport cannot stall other notarizes.
- **No gate.** A raise, timeout, cancellation or `BaseException` is recorded with the binding and
  the sealed write keeps `COMMITTED`.
- **No aliasing, no secrets in errors.** The receipt is rebuilt as plain data before it is
  stored, and error text has URL userinfo, query strings and 32+ character token runs masked.
  Receipts themselves are stored as they arrive: masking them would destroy an RFC 3161 token
  or a signature, so a back-end must not put a credential in a receipt. Values must be plain
  data (str, int, float, bool, bytes, list, dict); an exotic object is refused and the record
  says so.
- **Our model is the default, not the standard.** The `scitt` back-end defaults to AlgoVoi's
  internal shape: statement kind `bind`, the fields Bubble's schema expects, the epoch and habitat
  from the bound authority context. That says nothing about the vocabulary the operator's own
  SCITT module uses, and nothing here imports Bubble: Bubble keeps its own kinds and schema, and
  a project with a different statement shape passes `build=`, a callable receiving the target and
  returning its own statement. `statement_kind=` renames the internal shape without touching the
  code, and no kind, issuer or suite id is imposed on a `build=` back-end.
- **Digests in, digests out.** The `scitt` back-end needs `decision_ref`, `execution_ref` and
  `binding_ref` as 64-character lowercase sha256 hex, because Bubble's statement schema
  rejects anything else; the `sha256:` prefix is stripped, not tolerated.
- **The facts are the binding, including the Bubble blob.** Every back-end receives
  `bubble.authority_blob`, `era` and `habitat` when a context is bound, so a back-end that only
  needs to timestamp a digest should read `binding_ref` and ignore the rest rather than forward
  the context onward. Only a chain's own report may declare a status; a plain callable that
  returns `{"status": "FAILED"}` is still recorded `OK`, because its receipt is not a report.
- **Fail at construction.** An unknown kind, a missing callable or an empty chain raises before
  the first sealed write, not during one.

## Install

```bash
pip install algovoi-keystone-archive
```

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
