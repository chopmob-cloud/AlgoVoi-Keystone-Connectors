"""Live integration against the real algovoi-doc-archive (Falcon-1024 + ML-KEM-1024).

Skipped when the optional archive extra is absent, so the unit contract stays dependency-free.
This proves the duck-typed connector matches the real Archive API and that the commerce->storage
chain verifies offline end to end: notarize -> execution_ref + binding_ref -> archive chain valid
-> decrypt round-trip -> journaled record recomputes.
"""
from __future__ import annotations

import hashlib

import pytest

da = pytest.importorskip("algovoi_doc_archive")

from algovoi_doc_archive import Archive, HybridPqcEncryptor, LocalFsBackend, signing
from algovoi_doc_archive.encryption import generate_mlkem_keypair
from algovoi_keystone_connect import synth_ref
from algovoi_keystone_runtime import Journal, verify_record

from algovoi_keystone_archive import keystone_archive_client, tamper_detected, verify_binding


def _h(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


@pytest.fixture()
def archive(tmp_path):
    pk, sk = signing.generate_keypair()
    kem_pk, kem_sk = generate_mlkem_keypair()
    return Archive(secret_key=sk, public_key=pk,
                   storage=LocalFsBackend(str(tmp_path / "archive")),
                   encryptor=HybridPqcEncryptor(kem_pk, kem_sk))


@pytest.mark.asyncio
async def test_real_notarize_binding_and_roundtrip(archive, tmp_path):
    decision = synth_ref("decision")
    client = keystone_archive_client(archive, decision_ref=decision)
    data = b"real settlement receipt bytes"
    result = await client.notarize(data=data, title="receipt",
                                   content_type="application/octet-stream")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["action_type"] == "archive:notarize"
    assert rec["doc_hash"] == result["doc_hash"] == _h(data)
    assert rec["scope"] == _h(data)
    # storage binding recomputes against the REAL archive entry identity
    assert verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                          doc_hash=result["doc_hash"], entry_id=result["entry_id"],
                          seq=result["seq"])
    # the archive's own Falcon-signed chain verifies
    assert (await archive.verify_chain()).valid
    # decrypt round-trip with integrity check
    assert await archive.retrieve(doc_hash=result["doc_hash"]) == data
    # journal the binding record; it recomputes and the chain verifies
    j = Journal(str(tmp_path / "keystone.db"))
    head = j.append(rec)
    assert verify_record(rec)
    assert j.verify(expect_head=head, expect_count=j.count()).ok


@pytest.mark.asyncio
async def test_real_binding_tamper_is_caught(archive):
    decision = synth_ref("decision")
    client = keystone_archive_client(archive, decision_ref=decision)
    result = await client.notarize(data=b"tamper target")
    rec = client.executions[-1]
    assert not verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                              doc_hash=result["doc_hash"], entry_id=result["entry_id"],
                              seq=result["seq"] + 1)
    assert tamper_detected(rec["execution_ref"], decision_ref=decision, scope=_h(b"other"),
                           outcome="COMMITTED", executed_at_ms=rec["executed_at_ms"])


@pytest.mark.asyncio
async def test_real_mismatch_notarize_is_failed(archive):
    decision = synth_ref("decision")
    client = keystone_archive_client(archive, decision_ref=decision)
    with pytest.raises(ValueError):
        await client.notarize(data=b"x", doc_hash=_h(b"different"))
    rec = client.executions[-1]
    assert rec["outcome"] == "FAILED"
    assert "binding_ref" not in rec


# --- Bubble PQC authority context on the real archive -------------------------

@pytest.mark.asyncio
async def test_real_archive_seals_bubble_context_in_signed_receipt(tmp_path):
    """The reference archive takes no bubble_* params, so the context rides in metadata.

    That mapping sits inside the payload the archive signs with Falcon-1024 and folds into its
    hash chain, so habitat and epoch become sealed evidence rather than a bare note. The archive
    is built here rather than taken from the fixture so the public key is in scope and the
    signature itself can be checked.
    """
    from algovoi_doc_archive import verifier as da_verifier

    pk, sk = signing.generate_keypair()
    kem_pk, kem_sk = generate_mlkem_keypair()
    archive = Archive(secret_key=sk, public_key=pk,
                      storage=LocalFsBackend(str(tmp_path / "sealed")),
                      encryptor=HybridPqcEncryptor(kem_pk, kem_sk))

    ctx = {"authority_blob": "OPAQUE-BLOB", "habitat": "evm:1:0xdeadbeef", "epoch": 7}
    decision = synth_ref("decision")
    client = keystone_archive_client(archive, decision_ref=decision,
                                     bubble_authority_blob=ctx["authority_blob"],
                                     bubble_habitat=ctx["habitat"],
                                     bubble_epoch=ctx["epoch"])
    result = await client.notarize(data=b"settlement with authority context")
    rec = client.executions[-1]

    # 1. the adapter picked the metadata channel against the real signature
    assert rec["bubble_forwarded"] is True
    assert rec["bubble_channel"] == "metadata"

    # 2. the context is inside the SIGNED payload, and the Falcon-1024 signature verifies
    entry = await archive.get_entry(result["seq"])
    payload, sig, _kid = signing.open_envelope(entry)
    assert payload["metadata"]["bubble"] == ctx
    assert signing.verify_payload(payload, sig, pk)
    assert da_verifier.verify_entry(entry, pk).verified

    # 3. the head chain hash covers that payload, so the context is hash-chained
    head = await archive.head()
    assert signing.payload_hash(payload) == head["last_receipt_hash"]

    # 4. mutating the habitat breaks the chain hash, AND a tampered stored receipt is rejected
    #    by the archive's own verifier (signature check, not just a hash comparison).
    import copy as _copy
    import json as _json
    tampered = _copy.deepcopy(payload)
    tampered["metadata"]["bubble"]["habitat"] = "evm:1:0xbeef"
    assert signing.payload_hash(tampered) != head["last_receipt_hash"]

    path = f"entry/{result['seq']:012d}.json"
    original = await archive.storage.get(path)
    env = _json.loads(signing.b64u_decode(entry))
    env["payload"] = tampered            # same Falcon signature, different payload
    await archive.storage.put(path, signing.b64u_encode(_json.dumps(env).encode()).encode())
    assert (await archive.verify_chain()).valid is False
    await archive.storage.put(path, original)  # restore the honest receipt
    assert (await archive.verify_chain()).valid is True

    # 5. the connector binding still recomputes and the archive chain verifies
    assert verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                          doc_hash=result["doc_hash"], entry_id=result["entry_id"],
                          seq=result["seq"])
    assert (await archive.verify_chain()).valid
