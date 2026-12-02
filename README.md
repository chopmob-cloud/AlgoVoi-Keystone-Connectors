# AlgoVoi Keystone Connectors

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE) [![algovoi-vcs](https://img.shields.io/badge/algovoi--vcs-8A2BE2)](https://github.com/chopmob-cloud/algovoi-vcs)

One repository for the `algovoi-keystone-*` connector family: thin, compiled
adapters that bind a third-party SDK's outbound call to an AlgoVoi keystone
decision, so every send carries a content-addressed `execution_ref` that can be
recomputed offline.

Each connector wraps one SDK, binds every send to the `decision_ref` that
authorised it, and emits

```
execution_ref = "sha256:" + SHA-256(JCS({ decision_ref, action_type, scope, outcome, executed_at_ms }))
```

using RFC 8785 (JCS) canonicalisation and SHA-256. Records drop straight into
`algovoi-keystone-validate`. Receives pass through unbound.

## Packages

| Package | Binds | Wraps (no runtime dependency) |
|---|---|---|
| `algovoi-keystone-sqs` | AWS SQS `send_message`, `send_message_batch` | boto3 |
| `algovoi-keystone-sns` | AWS SNS publish | boto3 |
| `algovoi-keystone-dynamodb` | DynamoDB writes | boto3 |
| `algovoi-keystone-azure-blob` | Azure Blob uploads | azure-storage-blob |
| `algovoi-keystone-azure-servicebus` | Azure Service Bus sends | azure-servicebus |
| `algovoi-keystone-pubsub` | Google Pub/Sub publish | google-cloud-pubsub |
| `algovoi-keystone-celery` | Celery task dispatch | celery |
| `algovoi-keystone-httpx` | httpx request sends | httpx |
| `algovoi-keystone-pinecone` | Pinecone upserts | pinecone-client |
| `algovoi-keystone-qdrant` | Qdrant upserts | qdrant-client |
| `algovoi-keystone-archive` | post-quantum archive `notarize` (decision -> sealed entry) | any async archive client (e.g. algovoi-doc-archive) |
| `algovoi-keystone-auditor` | archive audit `report` / `attest` / `evidence_pack` (sealed state -> signed report) | any async archive-auditor client (e.g. algovoi-archive-auditor) |

Most connectors depend only on `algovoi-execution-ref`; the wrapped SDK is passed in by the
caller and is never imported. `algovoi-keystone-archive` additionally depends on
`algovoi-keystone-connect`, because it emits a second, storage-binding `binding_ref`
(`archive:bind`) built from the canonical `keystone_ref` primitive, tying the execution to the
sealed archive entry (`doc_hash`, `entry_id`, `seq`). It is pure Python (no compiled extension).
`algovoi-keystone-archive` is the storage binding between [AV-RAILS](https://algovoi.co.uk/secure-agent-payments.html) (agentic-commerce decisions) and [AV-VCS](https://docs.algovoi.co.uk/verifiable-compliance-suite) (the Verifiable Compliance Suite that verifies and reports the sealed evidence; [public repo](https://github.com/chopmob-cloud/algovoi-vcs)).

`algovoi-keystone-auditor` is the reporting binding that completes the chain: it wraps the
archive auditor's `audit_report`, `attest` and `evidence_pack`, and emits an `auditor:bind`
`binding_ref` tying each signed report to both the authorising decision and the sealed archive
state it covers (`archive_kid`, `head_receipt_hash`, `entries`, `chain_valid`). It refuses to
bind a report that attests a broken chain. Together with `algovoi-keystone-archive` it joins
[AV-RAILS](https://algovoi.co.uk/secure-agent-payments.html) decisions to [AV-VCS](https://docs.algovoi.co.uk/verifiable-compliance-suite) sealed storage and reporting.

Every package in this repository is the **keystone-only edition** (Apache-2.0):
it binds and emits evidence, and makes no policy decisions of its own.

## Install

```bash
pip install algovoi-keystone-sqs
```

Wheels are published for CPython 3.10–3.13 on `manylinux` (x86_64 and aarch64)
and Windows amd64, plus an sdist for everything else.

## Usage

```python
import boto3
from algovoi_keystone_sqs import bind

client = bind(boto3.client("sqs"), keystone=keystone, queue="orders")
client.send_message(QueueUrl=url, MessageBody="...")   # bound; returns execution_ref
```

The exact signature differs per connector — see each package's `README.md`.

## Building from source

```bash
python -m pip install build cibuildwheel
cibuildwheel --output-dir wheelhouse keystone-sqs
python -m build --sdist keystone-sqs
```

Or push a `v*` tag and let `.github/workflows/release.yml` build the full matrix
and publish. That workflow is the only supported publish path: hand-built
single-platform uploads are what left the 0.1.0 releases with no sdist at all.

## Licence

Apache-2.0. See `LICENSE` and each package's `NOTICE`.

## Related

<!-- related:begin -->
Part of the AlgoVoi **tooling** category — [browse the tooling category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Atooling).

- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK for building, governing and verifying agent actions
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): the Fabric composition spine over Keystone
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath
<!-- related:end -->
