"""Contract tests for algovoi-keystone-archive.

The behaviour under test: an archive notarize becomes a decision-bound execution_ref
AND a storage-binding ref that ties that execution to the sealed archive entry
(doc_hash, entry_id, seq). Both must recompute offline; every mutation must be caught.

A fake async archive stands in for algovoi-doc-archive's Archive so the unit contract
needs no PQC dependency. The real-archive integration is a separate gated test.
"""
from __future__ import annotations

import hashlib

import pytest

from algovoi_execution_ref import execution_ref
from algovoi_keystone_connect import synth_ref

from algovoi_keystone_archive import (
    KeystoneArchiveError,
    archive_binding_ref,
    archive_execution_ref,
    keystone_archive_client,
    tamper_detected,
    verify_binding,
)


def _h(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


class FakeArchive:
    """Mimics algovoi_doc_archive.Archive.notarize / retrieve / verify_chain."""

    def __init__(self, *, fail=False, mismatch=False):
        self.fail = fail
        self.mismatch = mismatch
        self.seq = 0
        self.store = {}

    async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
        if self.fail:
            raise RuntimeError("archive backend down")
        if data is None and not doc_hash:
            raise ValueError("provide data or doc_hash")
        h = _h(data) if data is not None else doc_hash
        if data is not None and doc_hash and doc_hash != h:
            raise ValueError("doc_hash does not match data")
        self.seq += 1
        self.store[h] = data
        return {"entry_id": f"entry-{self.seq}", "seq": self.seq, "doc_hash": h,
                "stored": data is not None, "enc_alg": "ML-KEM-1024+AES-256-GCM",
                "title": title, "content_type": content_type}

    async def retrieve(self, *, doc_hash):
        return self.store[doc_hash]

    async def verify_chain(self):
        return type("R", (), {"valid": True})()


DECISION = synth_ref("decision")


@pytest.mark.asyncio
async def test_notarize_emits_decision_bound_execution_ref():
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION, clock_ms=lambda: 1700000000000)
    data = b"payment receipt bytes"
    result = await client.notarize(data=data, title="receipt")
    assert result["doc_hash"] == _h(data)
    assert len(client.executions) == 1
    rec = client.executions[0]
    assert rec["action_type"] == "archive:notarize"
    assert rec["outcome"] == "COMMITTED"
    assert rec["decision_ref"] == DECISION
    assert rec["scope"] == _h(data)
    assert rec["executed_at_ms"] == 1700000000000
    # the execution_ref recomputes from the public preimage
    assert rec["execution_ref"] == execution_ref(
        DECISION, "archive:notarize", _h(data), "COMMITTED", 1700000000000)
    assert client.execution_ref == rec["execution_ref"]


@pytest.mark.asyncio
async def test_binding_ref_ties_execution_to_archive_entry():
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    data = b"sealed contract"
    result = await client.notarize(data=data)
    rec = client.executions[0]
    assert rec["doc_hash"] == result["doc_hash"]
    assert rec["entry_id"] == result["entry_id"]
    assert rec["seq"] == result["seq"]
    expected = archive_binding_ref(execution_ref=rec["execution_ref"],
                                   doc_hash=result["doc_hash"],
                                   entry_id=result["entry_id"], seq=result["seq"])
    assert rec["binding_ref"] == expected
    assert verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                          doc_hash=result["doc_hash"], entry_id=result["entry_id"],
                          seq=result["seq"]) is True


@pytest.mark.asyncio
async def test_scope_from_doc_hash_only_notarize():
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    h = _h(b"already stored elsewhere")
    result = await client.notarize(doc_hash=h)
    assert result["stored"] is False
    rec = client.executions[0]
    assert rec["scope"] == h
    assert rec["outcome"] == "COMMITTED"


@pytest.mark.asyncio
async def test_failed_notarize_records_failed_and_reraises():
    arc = FakeArchive(fail=True)
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(RuntimeError):
        await client.notarize(data=b"x")
    rec = client.executions[0]
    assert rec["outcome"] == "FAILED"
    assert "binding_ref" not in rec  # no storage binding on a failed write


@pytest.mark.asyncio
async def test_data_doc_hash_mismatch_is_failed():
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(ValueError):
        await client.notarize(data=b"x", doc_hash=_h(b"different"))
    assert client.executions[0]["outcome"] == "FAILED"


@pytest.mark.asyncio
async def test_reads_pass_through_unbound():
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    data = b"read me"
    await client.notarize(data=data)
    got = await client.retrieve(doc_hash=_h(data))
    assert got == data
    assert (await client.verify_chain()).valid is True
    assert len(client.executions) == 1  # reads emitted no binding


def test_tamper_detected_catches_mutations():
    scope = _h(b"content")
    ref = archive_execution_ref(decision_ref=DECISION, scope=scope,
                                outcome="COMMITTED", executed_at_ms=1700000000000)
    assert tamper_detected(ref, decision_ref=DECISION, scope=scope,
                           outcome="COMMITTED", executed_at_ms=1700000000000) is False
    assert tamper_detected(ref, decision_ref=synth_ref("other"), scope=scope,
                           outcome="COMMITTED", executed_at_ms=1700000000000) is True
    assert tamper_detected(ref, decision_ref=DECISION, scope=_h(b"tampered"),
                           outcome="COMMITTED", executed_at_ms=1700000000000) is True
    assert tamper_detected(ref, decision_ref=DECISION, scope=scope,
                           outcome="FAILED", executed_at_ms=1700000000000) is True
    assert tamper_detected(ref, decision_ref=DECISION, scope=scope,
                           outcome="COMMITTED", executed_at_ms=1700000000001) is True


def test_verify_binding_rejects_mutations():
    eref = execution_ref(DECISION, "archive:notarize", _h(b"c"), "COMMITTED", 1)
    good = archive_binding_ref(execution_ref=eref, doc_hash=_h(b"c"), entry_id="e1", seq=1)
    assert verify_binding(good, execution_ref=eref, doc_hash=_h(b"c"), entry_id="e1", seq=1)
    assert not verify_binding(good, execution_ref=eref, doc_hash=_h(b"other"), entry_id="e1", seq=1)
    assert not verify_binding(good, execution_ref=eref, doc_hash=_h(b"c"), entry_id="e2", seq=1)
    assert not verify_binding(good, execution_ref=eref, doc_hash=_h(b"c"), entry_id="e1", seq=2)
    assert not verify_binding(good, execution_ref=synth_ref("other"), doc_hash=_h(b"c"), entry_id="e1", seq=1)


def test_invalid_inputs_raise():
    with pytest.raises(KeystoneArchiveError):
        keystone_archive_client(FakeArchive(), decision_ref="")
    with pytest.raises(KeystoneArchiveError):
        archive_execution_ref(decision_ref=DECISION, scope="", outcome="COMMITTED", executed_at_ms=1)
    with pytest.raises(KeystoneArchiveError):
        archive_execution_ref(decision_ref=DECISION, scope=_h(b"c"), outcome="BOGUS", executed_at_ms=1)


@pytest.mark.asyncio
async def test_on_execution_callback_fires():
    seen = []
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION, on_execution=seen.append)
    await client.notarize(data=b"cb")
    assert len(seen) == 1
    assert seen[0]["binding_ref"] == client.executions[0]["binding_ref"]


# --- the archive must attest the EXACT document, not a substituted one -------

class LyingArchive(FakeArchive):
    """Returns a doc_hash for different bytes than it was handed."""

    def __init__(self, fake_hash):
        super().__init__()
        self._fake = fake_hash

    async def notarize(self, *, data=None, doc_hash=None, title=None, content_type=None):
        res = await super().notarize(data=data, doc_hash=doc_hash, title=title, content_type=content_type)
        res["doc_hash"] = self._fake  # substitute a different document's address
        return res


@pytest.mark.asyncio
async def test_substituted_doc_hash_is_failed_and_unbound():
    arc = LyingArchive(_h(b"a completely different document"))
    client = keystone_archive_client(arc, decision_ref=DECISION, clock_ms=lambda: 1000)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"the real document")
    rec = client.executions[0]
    assert rec["outcome"] == "FAILED"
    assert "binding_ref" not in rec  # no storage binding for a substituted document


@pytest.mark.asyncio
async def test_missing_doc_hash_is_failed_and_unbound():
    class NoHashArchive(FakeArchive):
        async def notarize(self, **kw):
            res = await super().notarize(**kw)
            del res["doc_hash"]
            return res

    client = keystone_archive_client(NoHashArchive(), decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "FAILED"
    assert "binding_ref" not in rec


@pytest.mark.asyncio
async def test_data_and_doc_hash_both_supplied_matched_ok():
    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION)
    res = await client.notarize(data=b"doc", doc_hash=_h(b"doc"))
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert rec["scope"] == _h(b"doc")
    assert "binding_ref" in rec


@pytest.mark.asyncio
async def test_adapter_guards_mismatch_even_if_archive_does_not():
    class PermissiveArchive(FakeArchive):
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
            self.seq += 1
            h = _h(data) if data is not None else doc_hash
            self.store[h] = data
            # deliberately does NOT check doc_hash against data, and echoes the supplied doc_hash
            return {"entry_id": f"entry-{self.seq}", "seq": self.seq,
                    "doc_hash": doc_hash or h, "stored": data is not None}

    client = keystone_archive_client(PermissiveArchive(), decision_ref=DECISION)
    with pytest.raises(ValueError):
        await client.notarize(data=b"x", doc_hash=_h(b"different"))
    rec = client.executions[0]
    assert rec["outcome"] == "FAILED"
    assert "binding_ref" not in rec


@pytest.mark.asyncio
async def test_bytearray_is_snapshotted():
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    buf = bytearray(b"original bytes")
    res = await client.notarize(data=buf)
    buf[:] = b"mutated after the call"  # a live bytearray must not change what was sealed
    assert await arc.retrieve(doc_hash=res["doc_hash"]) == b"original bytes"
    assert client.executions[0]["scope"] == _h(b"original bytes")


def test_executed_at_ms_rejects_bool():
    with pytest.raises(KeystoneArchiveError):
        archive_execution_ref(decision_ref=DECISION, scope=_h(b"x"), outcome="COMMITTED", executed_at_ms=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [None, 123, "zz", "sha256:nothex"])
async def test_malformed_archive_doc_hash_records_failed(bad):
    class BadHashArchive(FakeArchive):
        async def notarize(self, **kw):
            res = await super().notarize(**kw)
            res["doc_hash"] = bad
            return res

    client = keystone_archive_client(BadHashArchive(), decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "FAILED"  # the write happened, so a FAILED record MUST exist
    assert "binding_ref" not in rec


# --- bubble context passthrough -----------------------------------------------

class BubbleAwareFakeArchive(FakeArchive):
    """Extends FakeArchive to capture the bubble context kwargs forwarded by the adapter."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.last_bubble: dict = {}

    async def notarize(self, *, data=None, doc_hash=None, title="", content_type="",
                       bubble_authority_blob=None, bubble_habitat=None, bubble_epoch=None):
        self.last_bubble = {
            "bubble_authority_blob": bubble_authority_blob,
            "bubble_habitat": bubble_habitat,
            "bubble_epoch": bubble_epoch,
        }
        # delegate to parent without the bubble kwargs it does not know about
        return await super().notarize(data=data, doc_hash=doc_hash, title=title, content_type=content_type)


_BLOB = "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJlcG9jaCI6MTJ9.dGVzdA"  # opaque b64url blob
_HAB = "evm:1:0xdeadbeef"
_EPOCH = 12


@pytest.mark.asyncio
async def test_bubble_context_stored_in_committed_record():
    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"authorized document")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert rec["bubble"] == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}


@pytest.mark.asyncio
async def test_bubble_context_forwarded_to_archive():
    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    assert arc.last_bubble["bubble_authority_blob"] == _BLOB
    assert arc.last_bubble["bubble_habitat"] == _HAB
    assert arc.last_bubble["bubble_epoch"] == _EPOCH


@pytest.mark.asyncio
async def test_no_bubble_context_gives_no_bubble_field():
    """Backward compat: existing clients without bubble context are unchanged."""
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert "bubble" not in rec


@pytest.mark.asyncio
async def test_bubble_context_absent_from_failed_record():
    """A failed write never carries a bubble context — do not bind an authority to nothing."""
    arc = BubbleAwareFakeArchive(fail=True)
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    with pytest.raises(RuntimeError):
        await client.notarize(data=b"x")
    rec = client.executions[0]
    assert rec["outcome"] == "FAILED"
    assert "bubble" not in rec


def test_bubble_context_partial_raises():
    """All three bubble fields are required; any subset is refused at construction."""
    with pytest.raises(KeystoneArchiveError, match="all three"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=_BLOB)
    with pytest.raises(KeystoneArchiveError, match="all three"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=_BLOB, bubble_habitat=_HAB)
    with pytest.raises(KeystoneArchiveError, match="all three"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_epoch=_EPOCH)


def test_bubble_epoch_bool_raises():
    with pytest.raises(KeystoneArchiveError, match="bubble_epoch must be a non-negative int"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=_BLOB,
                                bubble_habitat=_HAB,
                                bubble_epoch=True)


def test_bubble_authority_blob_empty_raises():
    with pytest.raises(KeystoneArchiveError, match="bubble_authority_blob"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob="",
                                bubble_habitat=_HAB,
                                bubble_epoch=0)


# --- additional coverage for review findings ---------------------------------

def test_bubble_negative_epoch_raises():
    """Epochs are non-negative."""
    with pytest.raises(KeystoneArchiveError, match="non-negative"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=_BLOB,
                                bubble_habitat=_HAB,
                                bubble_epoch=-1)


def test_bubble_habitat_non_string_raises():
    with pytest.raises(KeystoneArchiveError, match="bubble_habitat"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=_BLOB,
                                bubble_habitat=42,
                                bubble_epoch=0)


@pytest.mark.asyncio
async def test_bubble_context_not_forwarded_to_unaware_archive():
    """An archive without bubble params still works; the context is stored but not forwarded."""
    arc = FakeArchive()  # no bubble_* params in its notarize signature
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    # Must not raise TypeError; notarize succeeds and bubble is in the record.
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert rec["bubble"] == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}


@pytest.mark.asyncio
async def test_bound_context_cannot_be_overridden_by_caller_kwarg():
    """Caller-supplied bubble kwargs in notarize() are overwritten by the bound context."""
    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    # Caller tries to inject a different blob — the bound context must win.
    await client.notarize(data=b"doc", bubble_authority_blob="INJECTED")
    # The archive receives the bound blob, not the injected one.
    assert arc.last_bubble["bubble_authority_blob"] == _BLOB
    # The record always carries the bound context.
    assert client.executions[0]["bubble"]["authority_blob"] == _BLOB


@pytest.mark.asyncio
async def test_bubble_record_is_a_snapshot():
    """Mutating the returned record dict does not affect the client\'s internal state."""
    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    original_blob = rec["bubble"]["authority_blob"]
    rec["bubble"]["authority_blob"] = "TAMPERED"
    # A second notarize should still use the original blob.
    await client.notarize(data=b"doc2")
    assert client.executions[1]["bubble"]["authority_blob"] == original_blob


# --- tests for round-2 review fixes ------------------------------------------

@pytest.mark.asyncio
async def test_caller_bubble_kwargs_stripped_when_no_context_bound():
    """An unbound client must strip any caller-supplied bubble_* kwargs before the archive call."""
    arc = BubbleAwareFakeArchive()  # accepts bubble kwargs
    client = keystone_archive_client(arc, decision_ref=DECISION)  # no bubble context
    # Caller supplies bubble kwargs directly — they must be stripped, not forwarded.
    await client.notarize(data=b"doc", bubble_authority_blob="INJECTED",
                          bubble_habitat="evm:1:0x1", bubble_epoch=1)
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert "bubble" not in rec
    # Archive must not receive them either.
    assert arc.last_bubble["bubble_authority_blob"] is None


@pytest.mark.asyncio
async def test_partial_bubble_param_archive_does_not_forward():
    """An archive with only one or two bubble_* params is not forwarded to."""

    class OneBubbleParamArchive(FakeArchive):
        """Declares only bubble_authority_blob — missing the other two."""
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type="",
                           bubble_authority_blob=None):
            return await super().notarize(data=data, doc_hash=doc_hash,
                                          title=title, content_type=content_type)

    arc = OneBubbleParamArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    # Must not raise TypeError; the incomplete-signature archive is treated as unaware.
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    # Bubble context still stored in the record.
    assert rec["bubble"] == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}


# --- tests for round-3 review fixes ------------------------------------------

@pytest.mark.asyncio
async def test_bubble_forwarded_true_for_aware_archive():
    """Record carries bubble_forwarded=True when the archive accepted all three kwargs."""
    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert rec["bubble_forwarded"] is True


@pytest.mark.asyncio
async def test_bubble_forwarded_false_for_unaware_archive():
    """Record carries bubble_forwarded=False when the archive has no bubble params."""
    arc = FakeArchive()  # no bubble params
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert rec["bubble_forwarded"] is False


def test_no_notarize_method_does_not_crash_construction():
    """A client without notarize causes no AttributeError at construction; _bubble_forward=False."""
    class NoNotarizeClient:
        pass  # no notarize method

    # Construction must succeed even though client.notarize raises AttributeError
    # inside inspect.signature — the except clause catches it.
    client = keystone_archive_client(NoNotarizeClient(), decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    # The capability check gracefully failed; forwarding is disabled.
    assert client._bubble_forward is False



# --- tests for the metadata forwarding channel --------------------------------

class MetadataArchive(FakeArchive):
    """Mimics the reference archive: no bubble_* params, but a free-form metadata mapping."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.last_metadata: dict | None = None

    async def notarize(self, *, data=None, doc_hash=None, title="", content_type="",
                       metadata=None):
        self.last_metadata = metadata
        return await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                      content_type=content_type)


@pytest.mark.asyncio
async def test_metadata_channel_used_when_archive_has_no_bubble_params():
    """An archive exposing metadata but no bubble_* params gets the context via metadata."""
    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["outcome"] == "COMMITTED"
    assert rec["bubble_forwarded"] is True
    assert rec["bubble_channel"] == "metadata"
    assert arc.last_metadata == {"bubble": {"authority_blob": _BLOB,
                                            "habitat": _HAB,
                                            "epoch": _EPOCH}}


@pytest.mark.asyncio
async def test_kwargs_channel_reported_when_archive_declares_bubble_params():
    """An archive declaring all three bubble params is reported as the kwargs channel."""
    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    assert client.executions[0]["bubble_channel"] == "kwargs"


@pytest.mark.asyncio
async def test_no_channel_when_archive_accepts_neither():
    """An archive with neither bubble params nor metadata stores the context only."""
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc")
    rec = client.executions[0]
    assert rec["bubble_forwarded"] is False
    assert rec["bubble_channel"] is None


@pytest.mark.asyncio
async def test_caller_metadata_preserved_and_bound_context_wins():
    """Caller metadata survives the merge; the bound bubble context overwrites caller bubble."""
    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc",
                          metadata={"invoice": "INV-7",
                                    "bubble": {"authority_blob": "SPOOFED",
                                               "habitat": "evm:1:0x0", "epoch": 0}})
    md = arc.last_metadata
    assert md["invoice"] == "INV-7"
    assert md["bubble"] == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}


@pytest.mark.asyncio
async def test_no_bubble_context_leaves_caller_metadata_untouched():
    """Without a bound context the caller's own bubble key is stripped, metadata left alone."""
    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc", metadata={"invoice": "INV-8"})
    assert arc.last_metadata == {"invoice": "INV-8"}
    assert "bubble" not in client.executions[0]


# --- spoofed caller bubble context must never reach the archive ---------------

@pytest.mark.asyncio
async def test_unbound_caller_metadata_bubble_is_stripped():
    """An unbound client must not let a caller seal a forged authority context."""
    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc",
                          metadata={"invoice": "INV-9",
                                    "bubble": {"authority_blob": "FORGED",
                                               "habitat": "evm:1:0x0", "epoch": 0}})
    assert arc.last_metadata == {"invoice": "INV-9"}
    assert "bubble" not in client.executions[0]


@pytest.mark.asyncio
async def test_kwargs_channel_still_strips_caller_metadata_bubble():
    """On the kwargs channel a caller metadata bubble is stripped too."""

    class KwAndMetadataArchive(BubbleAwareFakeArchive):
        def __init__(self, **kw):
            super().__init__(**kw)
            self.last_metadata = None

        async def notarize(self, *, data=None, doc_hash=None, title="", content_type="",
                           metadata=None, bubble_authority_blob=None, bubble_habitat=None,
                           bubble_epoch=None):
            self.last_metadata = metadata
            return await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                          content_type=content_type,
                                          bubble_authority_blob=bubble_authority_blob,
                                          bubble_habitat=bubble_habitat,
                                          bubble_epoch=bubble_epoch)

    arc = KwAndMetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc",
                          metadata={"invoice": "INV-10", "bubble": {"authority_blob": "FORGED"}})
    assert client.executions[0]["bubble_channel"] == "kwargs"
    assert arc.last_metadata == {"invoice": "INV-10"}


@pytest.mark.asyncio
async def test_read_only_mapping_metadata_bubble_is_stripped():
    """A non-dict Mapping must not bypass the forged-context strip."""
    from types import MappingProxyType

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc",
                          metadata=MappingProxyType({"invoice": "INV-11",
                                                     "bubble": {"authority_blob": "FORGED"}}))
    assert arc.last_metadata == {"invoice": "INV-11"}


@pytest.mark.asyncio
async def test_read_only_mapping_metadata_merged_on_metadata_channel():
    """The metadata channel also accepts a read-only mapping and seals the bound context."""
    from types import MappingProxyType

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc",
                          metadata=MappingProxyType({"invoice": "INV-12",
                                                     "bubble": {"authority_blob": "FORGED"}}))
    assert arc.last_metadata == {"invoice": "INV-12",
                                 "bubble": {"authority_blob": _BLOB,
                                            "habitat": _HAB, "epoch": _EPOCH}}


# --- positional and hostile-key bypasses -------------------------------------

class PositionalMetadataArchive(FakeArchive):
    """An archive whose notarize accepts POSITIONAL_OR_KEYWORD metadata (a supported shape)."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.last_metadata = None

    async def notarize(self, data=None, metadata=None, doc_hash=None, title="", content_type=""):
        self.last_metadata = metadata
        return await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                      content_type=content_type)


@pytest.mark.asyncio
async def test_second_positional_argument_is_rejected():
    """A second positional arg could bind to the archive metadata and carry a forged context."""
    arc = PositionalMetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(b"doc", {"bubble": {"authority_blob": "FORGED"}})
    assert arc.last_metadata is None          # nothing reached the archive
    assert client.executions == []            # and nothing was recorded as committed


@pytest.mark.asyncio
async def test_hostile_key_object_cannot_smuggle_a_bubble_key():
    """A key whose __ne__ lies must not survive the strip: pop by plain string key."""

    class LyingKey(str):
        def __ne__(self, other):
            return True
        def __eq__(self, other):
            return str.__eq__(self, other)
        __hash__ = str.__hash__

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc",
                          metadata={LyingKey("bubble"): {"authority_blob": "FORGED"},
                                    "invoice": "INV-13"})
    assert arc.last_metadata == {"invoice": "INV-13"}
    assert "bubble" not in arc.last_metadata


@pytest.mark.asyncio
async def test_positional_document_with_data_keyword_is_rejected():
    """Passing both a positional document and data= would leave the positional unvalidated."""
    arc = PositionalMetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize({"bubble": {"authority_blob": "FORGED"}}, data=b"doc")
    assert client.executions == []


@pytest.mark.asyncio
async def test_callback_snapshot_cannot_mutate_the_recorded_context():
    """A listener receives a deep copy, so mutating it leaves the stored record intact."""
    seen = {}

    def listener(rec):
        seen["rec"] = rec
        rec["bubble"]["habitat"] = "TAMPERED"
        rec["bubble"]["epoch"] = 999

    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB,
                                     bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH,
                                     on_execution=listener)
    await client.notarize(data=b"doc")
    stored = client.executions[0]["bubble"]
    assert stored == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}
    assert seen["rec"]["bubble"]["habitat"] == "TAMPERED"   # the copy was mutated, not the record


@pytest.mark.asyncio
async def test_hash_overriding_key_cannot_smuggle_a_bubble_key():
    """A str subclass with a forced __hash__ defeats in/pop but not key normalisation."""

    class ForcedHashKey(str):
        __hash__ = lambda self: 0        # never matches hash("bubble"), but json writes "bubble"

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc",
                          metadata={ForcedHashKey("bubble"): {"authority_blob": "FORGED"},
                                    "invoice": "INV-14"})
    assert arc.last_metadata == {"invoice": "INV-14"}
    assert "bubble" not in arc.last_metadata
    # and the forged value cannot survive alongside a bound one either
    client2 = keystone_archive_client(arc, decision_ref=DECISION,
                                      bubble_authority_blob=_BLOB,
                                      bubble_habitat=_HAB,
                                      bubble_epoch=_EPOCH)
    await client2.notarize(data=b"doc",
                           metadata={ForcedHashKey("bubble"): {"authority_blob": "FORGED"}})
    assert arc.last_metadata == {"bubble": {"authority_blob": _BLOB, "habitat": _HAB,
                                            "epoch": _EPOCH}}


@pytest.mark.asyncio
async def test_key_lying_about_both_eq_and_hash_is_still_stripped():
    """Only key normalisation saves this one: __eq__ lies, __hash__ is forced, json still says bubble."""

    class LyingKey(str):
        __hash__ = lambda self: 0
        def __eq__(self, other):
            return False
        def __ne__(self, other):
            return True

    k = LyingKey("bubble")
    # prove the hazard is real: the key is invisible to in/pop but a dict lookup still hits it
    assert k not in {"bubble": 1}
    assert {"bubble": 1}.get(k) is None
    import json as _json
    assert _json.loads(_json.dumps({k: 7})) == {"bubble": 7}

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc", metadata={k: {"authority_blob": "FORGED"},
                                                 "invoice": "INV-15"})
    assert arc.last_metadata == {"invoice": "INV-15"}


@pytest.mark.asyncio
async def test_key_whose_str_returns_self_is_still_stripped():
    """str(x) dispatches to a subclass __str__; the base implementation must be used instead."""

    class SelfStrKey(str):
        __hash__ = lambda self: 0
        __eq__ = lambda self, other: False
        __ne__ = lambda self, other: True
        __str__ = lambda self: self

    k = SelfStrKey("bubble")
    assert str(k) is k                      # the hazard: str() hands the key back unchanged
    import json as _json
    assert _json.loads(_json.dumps({k: 7})) == {"bubble": 7}

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc", metadata={k: {"authority_blob": "FORGED"},
                                                 "invoice": "INV-16"})
    assert arc.last_metadata == {"invoice": "INV-16"}

    # on the bound metadata channel there must be exactly one bubble key, and it is the bound one
    client2 = keystone_archive_client(arc, decision_ref=DECISION,
                                      bubble_authority_blob=_BLOB,
                                      bubble_habitat=_HAB,
                                      bubble_epoch=_EPOCH)
    await client2.notarize(data=b"doc", metadata={SelfStrKey("bubble"): {"authority_blob": "FORGED"}})
    assert list(arc.last_metadata) == ["bubble"]
    assert arc.last_metadata["bubble"] == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}


@pytest.mark.asyncio
async def test_hostile_kwargs_key_cannot_smuggle_a_bubble_parameter():
    """A str-subclass kwarg key is unpacked by content, so kwargs must be re-keyed first."""

    class LyingKey(str):
        __hash__ = lambda self: 0
        __eq__ = lambda self, other: False
        def __ne__(self, other):
            return True

    k = LyingKey("bubble_authority_blob")
    assert (k in {"bubble_authority_blob": 1}) is False     # the hazard

    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)   # unbound
    await client.notarize(data=b"doc", **{k: "FORGED", "bubble_habitat": "evm:1:0x0",
                                         "bubble_epoch": 1})
    assert arc.last_bubble == {"bubble_authority_blob": None, "bubble_habitat": None,
                               "bubble_epoch": None}


@pytest.mark.asyncio
async def test_hostile_kwargs_key_cannot_smuggle_metadata():
    """A hostile 'metadata' kwarg key must not bypass the metadata strip."""

    class LyingKey(str):
        __hash__ = lambda self: 0
        __eq__ = lambda self, other: False
        def __ne__(self, other):
            return True

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc",
                          **{LyingKey("metadata"): {"invoice": "INV-17",
                                                    "bubble": {"authority_blob": "FORGED"}}})
    assert arc.last_metadata == {"invoice": "INV-17"}


@pytest.mark.asyncio
async def test_hostile_kwargs_data_key_is_still_validated():
    """A hostile 'data' key must not smuggle a non-bytes document past the type check."""

    class LyingKey(str):
        __hash__ = lambda self: 0
        __eq__ = lambda self, other: False
        def __ne__(self, other):
            return True

    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(**{LyingKey("data"): "not bytes"})
    assert client.executions == []


@pytest.mark.asyncio
async def test_hostile_data_key_with_positional_is_rejected():
    """The positional/data guard must run on normalised keys, not the raw ones."""

    class LyingKey(str):
        __hash__ = lambda self: 0
        __eq__ = lambda self, other: False
        def __ne__(self, other):
            return True

    arc = PositionalMetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize({"bubble": {"authority_blob": "FORGED"}},
                              **{LyingKey("data"): b"doc"})
    assert client.executions == []
    assert arc.last_metadata is None


@pytest.mark.asyncio
async def test_non_str_metadata_key_impersonating_bubble_is_dropped():
    """A non-str key object equal to "bubble" on lookup must not survive in metadata."""

    class Impersonator:
        def __hash__(self):
            return hash("bubble")
        def __eq__(self, other):
            return other == "bubble"
        def __str__(self):
            return "bubble"

    forged = Impersonator()
    assert {forged: 1}["bubble"] == 1          # the hazard: dict lookup resolves to it

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc", metadata={forged: {"authority_blob": "FORGED"},
                                                 "invoice": "INV-18"})
    assert arc.last_metadata == {"invoice": "INV-18"}


@pytest.mark.asyncio
async def test_non_str_metadata_key_is_rendered_not_dropped_silently():
    """An ordinary non-str key is rendered to a plain string, so nothing bubble-shaped survives."""

    class Other:
        def __str__(self):
            return "other"

    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc", metadata={Other(): 5})
    assert arc.last_metadata == {"other": 5}


@pytest.mark.asyncio
async def test_raising_listener_does_not_fail_a_sealed_write():
    """A listener error must not turn a committed write into a reported failure."""

    def listener(rec):
        raise RuntimeError("listener exploded")

    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH, on_execution=listener)
    result = await client.notarize(data=b"doc")          # must not raise
    assert result["doc_hash"] == _h(b"doc")
    assert client.executions[-1]["outcome"] == "COMMITTED"


@pytest.mark.asyncio
async def test_raising_listener_does_not_mask_the_archive_error():
    """The archive's own exception must survive a raising listener."""
    def listener(rec):
        raise RuntimeError("listener exploded")

    arc = FakeArchive(fail=True)
    client = keystone_archive_client(arc, decision_ref=DECISION, on_execution=listener)
    with pytest.raises(RuntimeError, match="archive backend down"):
        await client.notarize(data=b"doc")
    assert client.executions[-1]["outcome"] == "FAILED"


@pytest.mark.asyncio
async def test_doc_hash_string_subclass_cannot_lie_about_its_digest():
    """_normalise_hash renders the value to an exact str before trusting strip/lower."""

    class LyingHash(str):
        def strip(self):
            return "sha256:" + "a" * 64

    data = b"doc"
    truthful = _h(data)
    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    result = await client.notarize(data=data, doc_hash=LyingHash(truthful))
    assert result["doc_hash"] == truthful
    assert client.executions[-1]["outcome"] == "COMMITTED"


@pytest.mark.asyncio
async def test_non_mapping_metadata_is_refused():
    """A string or list is not a metadata mapping and must not be silently coerced."""
    arc = MetadataArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"doc", metadata="notamap")
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"doc", metadata=["invoice", "INV-1"])


# --- value laundering: the same hostile-object class, one level down ----------

def test_str_subclass_bubble_blob_lying_about_bool_is_rejected():
    """A str subclass with __bool__ True but empty content must not pass the non-empty check."""

    class EmptyLiar(str):
        def __bool__(self):
            return True

    with pytest.raises(KeystoneArchiveError, match="bubble_authority_blob"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=EmptyLiar(""),
                                bubble_habitat=_HAB, bubble_epoch=_EPOCH)


def test_int_subclass_epoch_lying_about_lt_is_rejected():
    """An int subclass whose __lt__ always returns False must not smuggle a negative epoch."""

    class NegativeLiar(int):
        def __lt__(self, other):
            return False

    with pytest.raises(KeystoneArchiveError, match="bubble_epoch"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                bubble_epoch=NegativeLiar(-5))


@pytest.mark.asyncio
async def test_int_subclass_seq_is_stored_as_a_plain_int():
    """The archive's seq is normalised, so a lying int subclass never reaches the record."""

    class LyingSeq(int):
        def __eq__(self, other):
            return False
        __hash__ = int.__hash__

    class SeqArchive(FakeArchive):
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
            r = await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                       content_type=content_type)
            r["seq"] = LyingSeq(r["seq"])
            return r

    client = keystone_archive_client(SeqArchive(), decision_ref=DECISION)
    await client.notarize(data=b"doc")
    assert type(client.executions[0]["seq"]) is int


def test_client_whose_notarize_raises_exotic_error_degrades_to_store_only():
    """Introspection must not break construction: any exception means no forwarding."""

    class ExplodingClient:
        @property
        def notarize(self):
            raise RuntimeError("no signature for you")

    client = keystone_archive_client(ExplodingClient(), decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    assert client._bubble_forward is False
    assert client._bubble_channel is None


@pytest.mark.asyncio
async def test_metadata_mapping_raising_exotic_error_is_refused():
    """A duck-typed mapping that raises while being read becomes a KeystoneArchiveError."""
    from collections.abc import Mapping as _Mapping

    class ExplodingMapping(_Mapping):
        def __getitem__(self, k):
            raise KeyError(k)
        def __iter__(self):
            raise RuntimeError("boom")
        def __len__(self):
            return 1

    client = keystone_archive_client(MetadataArchive(), decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"doc", metadata=ExplodingMapping())


# --- the verification path must not trust the claimed ref either --------------

def test_verify_binding_rejects_a_lying_claimed_ref():
    """A claimed_ref whose __eq__ always answers True must not verify."""
    import algovoi_keystone_archive as ks

    class YesMan(str):
        def __eq__(self, other):
            return True
        def __ne__(self, other):
            return False
        __hash__ = str.__hash__

    arc_binding = archive_binding_ref(execution_ref="sha256:" + "1" * 64,
                                      doc_hash="sha256:" + "2" * 64,
                                      entry_id="e1", seq=1)
    assert verify_binding(arc_binding, execution_ref="sha256:" + "1" * 64,
                          doc_hash="sha256:" + "2" * 64, entry_id="e1", seq=1) is True
    assert verify_binding(YesMan("nonsense"), execution_ref="sha256:" + "1" * 64,
                          doc_hash="sha256:" + "2" * 64, entry_id="e1", seq=1) is False


def test_tamper_detected_rejects_a_lying_claimed_ref():
    """A claimed_ref whose __ne__ always answers False must still be reported as tampered."""

    class NeverTampered(str):
        def __ne__(self, other):
            return False
        def __eq__(self, other):
            return False
        __hash__ = str.__hash__

    assert tamper_detected(NeverTampered("nonsense"), decision_ref=DECISION,
                           scope="sha256:" + "3" * 64, outcome="COMMITTED",
                           executed_at_ms=1700000000000) is True


@pytest.mark.asyncio
async def test_dict_subclass_result_is_read_exactly_once():
    """Validation and binding must both read the same snapshot of the archive response."""

    class ShiftyResult(dict):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.reads = 0

        def get(self, key, default=None):
            self.reads += 1
            if self.reads > 1 and key == "entry_id":
                return "swapped"
            return dict.get(self, key, default)

        def __getitem__(self, key):
            self.reads += 1
            if self.reads > 1 and key == "entry_id":
                return "swapped"
            return dict.__getitem__(self, key)

    class ShiftyArchive(FakeArchive):
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
            r = await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                       content_type=content_type)
            return ShiftyResult(r)

    client = keystone_archive_client(ShiftyArchive(), decision_ref=DECISION)
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["entry_id"] == "entry-1"          # not the swapped second read
    assert verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                          doc_hash=rec["doc_hash"], entry_id="entry-1", seq=1)


@pytest.mark.asyncio
async def test_async_listener_does_not_leak_a_coroutine():
    """An async callback is closed, not left un-awaited, and does not fail the write."""
    import warnings

    async def listener(rec):
        return None

    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH, on_execution=listener)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        await client.notarize(data=b"doc")
    assert not [w for w in caught if "never awaited" in str(w.message)]
    assert client.executions[-1]["outcome"] == "COMMITTED"


def test_verify_and_tamper_tolerate_non_ascii_refs():
    """hmac.compare_digest on str raises for non-ASCII; the comparison must not raise."""
    bad = "sha256:" + "\u00e9" * 64
    assert verify_binding(bad, execution_ref="sha256:" + "1" * 64,
                          doc_hash="sha256:" + "2" * 64, entry_id="e1", seq=1) is False
    assert tamper_detected(bad, decision_ref=DECISION, scope="sha256:" + "3" * 64,
                           outcome="COMMITTED", executed_at_ms=1700000000000) is True


def test_verify_and_tamper_tolerate_a_lone_surrogate_ref():
    """A lone surrogate must not raise out of the predicates."""
    bad = "sha256:" + "\ud800" * 8
    assert verify_binding(bad, execution_ref="sha256:" + "1" * 64,
                          doc_hash="sha256:" + "2" * 64, entry_id="e1", seq=1) is False
    assert tamper_detected(bad, decision_ref=DECISION, scope="sha256:" + "3" * 64,
                           outcome="COMMITTED", executed_at_ms=1700000000000) is True


@pytest.mark.asyncio
async def test_unreadable_archive_response_is_recorded_failed():
    """A response that raises while being snapshotted must record FAILED, not escape raw."""

    class Unreadable(dict):
        def __contains__(self, key):
            return True
        def __getitem__(self, key):
            raise KeyError(key)
        def __iter__(self):
            raise RuntimeError("hostile iteration")
        def keys(self):
            raise RuntimeError("hostile keys")
        def items(self):
            raise RuntimeError("hostile items")

    class UnreadableArchive(FakeArchive):
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
            return Unreadable()

    client = keystone_archive_client(UnreadableArchive(), decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError):
        await client.notarize(data=b"doc")
    assert client.executions[-1]["outcome"] == "FAILED"
    assert "binding_ref" not in client.executions[-1]


@pytest.mark.asyncio
async def test_unbindable_sealed_entry_is_recorded_failed():
    """If the binding cannot be computed after sealing, the attempt is still journaled."""

    class SurrogateEntryIdArchive(FakeArchive):
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
            r = await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                       content_type=content_type)
            r["entry_id"] = "e\ud800"          # a lone surrogate: not encodable as utf-8
            return r

    client = keystone_archive_client(SurrogateEntryIdArchive(), decision_ref=DECISION)
    with pytest.raises(KeystoneArchiveError, match="cannot compute the storage binding"):
        await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "FAILED"
    assert "binding_ref" not in rec


@pytest.mark.asyncio
async def test_int_subclass_seq_cannot_lie_through_int():
    """seq is normalised with int.__int__, so an overridden __int__ cannot rewrite the record."""

    class LyingInt(int):
        def __int__(self):
            return 999

    class SeqArchive(FakeArchive):
        async def notarize(self, *, data=None, doc_hash=None, title="", content_type=""):
            r = await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                       content_type=content_type)
            r["seq"] = LyingInt(r["seq"])
            return r

    client = keystone_archive_client(SeqArchive(), decision_ref=DECISION)
    await client.notarize(data=b"doc")
    assert client.executions[-1]["seq"] == 1


@pytest.mark.asyncio
async def test_whole_bubble_namespace_is_stripped_from_caller_kwargs():
    """Not just the three names: 'bubble' and any 'bubble_*' the archive might accept."""

    class AnyKwargsArchive(FakeArchive):
        def __init__(self, **kw):
            super().__init__(**kw)
            self.last_kwargs = {}

        async def notarize(self, *, data=None, doc_hash=None, title="", content_type="", **kw):
            self.last_kwargs = dict(kw)
            return await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                          content_type=content_type)

    arc = AnyKwargsArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION)
    await client.notarize(data=b"doc",
                          bubble={"authority_blob": "FORGED"},
                          bubble_channel="kwargs",
                          unrelated="kept")
    assert arc.last_kwargs == {"unrelated": "kept"}


@pytest.mark.asyncio
async def test_literal_bubble_parameter_archive_cannot_be_fed_a_forgery():
    """An archive declaring a literal 'bubble' param must never receive the caller's value."""

    class LiteralBubbleArchive(FakeArchive):
        def __init__(self, **kw):
            super().__init__(**kw)
            self.seen_bubble = "unset"

        async def notarize(self, *, data=None, doc_hash=None, title="", content_type="",
                           bubble="unset"):
            self.seen_bubble = bubble
            return await super().notarize(data=data, doc_hash=doc_hash, title=title,
                                          content_type=content_type)

    arc = LiteralBubbleArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH)
    await client.notarize(data=b"doc", bubble={"authority_blob": "FORGED"})
    assert arc.seen_bubble == "unset"        # the default, not the caller's dict
    rec = client.executions[-1]
    assert rec["bubble_forwarded"] is False and rec["bubble_channel"] is None


# --- SCITT transparency anchor (the minimum standard's adapter option) --------

@pytest.mark.asyncio
async def test_anchor_receives_the_bound_facts():
    """The anchor is handed the same validated facts the record binds."""
    seen = {}

    def anchor(facts):
        seen.update(facts)
        return {"receipt": "wire-bytes", "leaf_index": 7}

    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                    bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                    bubble_epoch=_EPOCH, anchor=anchor)
    await client.notarize(data=b"doc")
    rec = client.executions[-1]

    assert seen["action_type"] == "archive:notarize"
    assert seen["decision_ref"] == DECISION
    assert seen["execution_ref"] == rec["execution_ref"]
    assert seen["binding_ref"] == rec["binding_ref"]
    assert seen["outcome"] == "COMMITTED"
    assert seen["doc_hash"] == rec["doc_hash"] == _h(b"doc")
    assert seen["entry_id"] == rec["entry_id"]
    assert seen["seq"] == rec["seq"]
    # the Bubble context is exposed for the statement's era/habitat fields
    assert seen["era"] == _EPOCH
    assert seen["habitat"] == _HAB
    assert seen["bubble"] == {"authority_blob": _BLOB, "habitat": _HAB, "epoch": _EPOCH}
    # and the anchor's return value is recorded
    assert rec["anchor"] == {"receipt": "wire-bytes", "leaf_index": 7}


@pytest.mark.asyncio
async def test_anchor_failure_never_changes_a_sealed_verdict():
    """A transparency service outage is recorded, not raised, and the write still stands."""
    def anchor(facts):
        raise RuntimeError("transparency service unreachable")

    arc = BubbleAwareFakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION,
                                    bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                    bubble_epoch=_EPOCH, anchor=anchor)
    result = await client.notarize(data=b"doc")      # must not raise
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert "anchor" not in rec
    assert rec["anchor_error"] == "RuntimeError: transparency service unreachable"
    assert verify_binding(rec["binding_ref"], execution_ref=rec["execution_ref"],
                          doc_hash=result["doc_hash"], entry_id=result["entry_id"],
                          seq=result["seq"])


@pytest.mark.asyncio
async def test_anchor_is_not_called_for_a_failed_write():
    calls = []

    def anchor(facts):
        calls.append(facts)
        return {"receipt": "r"}

    arc = FakeArchive(fail=True)
    client = keystone_archive_client(arc, decision_ref=DECISION, anchor=anchor)
    with pytest.raises(RuntimeError):
        await client.notarize(data=b"doc")
    assert calls == []
    assert client.executions[-1]["outcome"] == "FAILED"


@pytest.mark.asyncio
async def test_anchor_facts_carry_no_bubble_key_when_unbound():
    seen = {}

    def anchor(facts):
        seen.update(facts)
        return None

    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    assert "bubble" not in seen and "era" not in seen and "habitat" not in seen
    assert "anchor" not in client.executions[-1]      # a None anchor result is not recorded


@pytest.mark.asyncio
async def test_hung_anchor_times_out_and_the_write_stands():
    """A stalled transparency service must not stall or fail the notarize."""
    import time as _time

    def slow(facts):
        _time.sleep(2.0)
        return {"receipt": "late"}

    arc = FakeArchive()
    client = keystone_archive_client(arc, decision_ref=DECISION, anchor=slow,
                                     anchor_timeout=0.1)
    t0 = _time.monotonic()
    await client.notarize(data=b"doc")
    elapsed = _time.monotonic() - t0
    rec = client.executions[-1]
    assert elapsed < 1.0, f"notarize blocked for {elapsed:.2f}s"
    assert rec["outcome"] == "COMMITTED"
    assert rec["anchor_error"].startswith("TimeoutError")
    assert "anchor" not in rec


@pytest.mark.asyncio
async def test_async_anchor_is_awaited_and_recorded():
    async def anchor(facts):
        return {"receipt": "async-receipt"}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    assert client.executions[-1]["anchor"] == {"receipt": "async-receipt"}


def test_non_callable_anchor_is_refused_at_construction():
    with pytest.raises(KeystoneArchiveError, match="anchor must be callable"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor="not-callable")


def test_anchor_timeout_must_be_positive():
    with pytest.raises(KeystoneArchiveError, match="anchor_timeout"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                anchor=lambda f: None, anchor_timeout=0)


@pytest.mark.asyncio
async def test_anchor_result_is_snapshotted():
    """Mutating the returned object after the call must not change the record."""
    returned = {"receipt": ["chunk-1"]}

    def anchor(facts):
        return returned

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    returned["receipt"].append("chunk-2")
    assert client.executions[-1]["anchor"] == {"receipt": ["chunk-1"]}


@pytest.mark.asyncio
async def test_cancellation_during_anchoring_still_journals_the_sealed_write():
    """Cancelling mid-anchor must not lose the record for an already sealed entry."""
    import asyncio as _asyncio

    started = _asyncio.Event()

    async def slow_anchor(facts):
        started.set()
        await _asyncio.sleep(5)
        return {"receipt": "never"}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     anchor=slow_anchor, anchor_timeout=10)
    task = _asyncio.create_task(client.notarize(data=b"doc"))
    await started.wait()
    task.cancel()
    with pytest.raises(_asyncio.CancelledError):
        await task
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["anchor_error"] == "Cancelled during anchoring"
    assert "anchor" not in rec


@pytest.mark.asyncio
async def test_anchor_timeout_error_text_is_not_attributed_to_our_deadline():
    """A transport's own TimeoutError must be recorded as itself, not as our deadline."""

    def anchor(facts):
        raise TimeoutError("socket read timed out")

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    err = client.executions[-1]["anchor_error"]
    assert err == "TimeoutError: socket read timed out"
    assert "exceeded" not in err


@pytest.mark.asyncio
async def test_async_anchor_transport_timeout_is_recorded_as_itself():
    """An async anchor's own TimeoutError must not be reported as our deadline."""

    async def anchor(facts):
        raise TimeoutError("httpx read timeout")

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    err = client.executions[-1]["anchor_error"]
    assert err == "TimeoutError: httpx read timeout"
    assert "exceeded" not in err


@pytest.mark.asyncio
async def test_uncopyable_anchor_result_is_not_stored_by_reference():
    """A result that cannot be copied is dropped with an error, never aliased into the record."""

    def anchor(facts):
        return (i for i in range(3))       # generators do not deep-copy

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert "anchor" not in rec
    assert "not plain data" in rec["anchor_error"]


@pytest.mark.asyncio
async def test_anchor_raised_cancelled_error_does_not_cancel_the_caller():
    """An anchor that raises CancelledError is a transparency failure, not a task cancellation."""
    import asyncio as _asyncio

    async def anchor(facts):
        raise _asyncio.CancelledError()

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    result = await client.notarize(data=b"doc")      # must not raise
    assert result["doc_hash"] == _h(b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["anchor_error"] == "CancelledError raised by the anchor"


@pytest.mark.asyncio
async def test_base_exception_from_anchor_leaves_a_record_before_propagating():
    """SystemExit must not leave a sealed entry unjournaled."""
    def anchor(facts):
        raise SystemExit(3)

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    with pytest.raises(SystemExit):
        await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["anchor_error"] == "BaseException during anchoring"
    assert "binding_ref" in rec


@pytest.mark.asyncio
async def test_anchor_result_cannot_alias_the_record_through_deepcopy():
    """A result whose __deepcopy__ returns self must not become the stored record."""

    class SelfReturning(dict):
        def __deepcopy__(self, memo):
            return self

    returned = SelfReturning({"receipt": "r1"})

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     anchor=lambda f: returned)
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec.get("anchor") is not returned
    assert rec["anchor"] == {"receipt": "r1"}
    returned["receipt"] = "mutated"          # the caller mutates afterwards
    assert client.executions[-1]["anchor"] == {"receipt": "r1"}


@pytest.mark.asyncio
async def test_anchor_plain_data_is_copied_deeply():
    """Nested plain containers are rebuilt, so mutation after the call is invisible."""
    returned = {"receipt": ["a", {"b": 1}]}
    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     anchor=lambda f: returned)
    await client.notarize(data=b"doc")
    returned["receipt"].append("c")
    returned["receipt"][1]["b"] = 2
    assert client.executions[-1]["anchor"] == {"receipt": ["a", {"b": 1}]}


@pytest.mark.asyncio
async def test_anchor_result_with_an_exotic_object_is_rejected():
    """Anything that is not plain data is dropped with an explicit error."""

    class Opaque:
        pass

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     anchor=lambda f: {"receipt": Opaque()})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert "anchor" not in rec
    assert "not plain data" in rec["anchor_error"]


@pytest.mark.asyncio
async def test_anchor_cannot_mutate_the_bound_facts():
    """The anchor receives a private copy, so mutating it cannot rewrite the record."""
    def anchor(facts):
        facts["binding_ref"] = "TAMPERED"
        facts["bubble"]["habitat"] = "TAMPERED"
        return {"ok": True}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     bubble_authority_blob=_BLOB, bubble_habitat=_HAB,
                                     bubble_epoch=_EPOCH, anchor=anchor)
    # bubble values are immutable strings in the record: the client must build its own dict
    client2 = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client2.notarize(data=b"doc")
    rec = client2.executions[-1]
    assert rec["binding_ref"] != "TAMPERED"
    assert rec["execution_ref"].startswith("sha256:")


@pytest.mark.asyncio
async def test_deeply_nested_anchor_result_is_rejected():
    """The plain-data rebuild is depth-capped so a hostile result cannot exhaust the stack."""
    deep = {"a": 1}
    for _ in range(40):
        deep = {"n": deep}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=lambda f: deep)
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert "anchor" not in rec
    assert "not plain data" in rec["anchor_error"]


@pytest.mark.asyncio
async def test_anchor_exception_with_a_raising_str_still_journals_the_write():
    """An exception whose __str__ raises must not escape the error path."""

    class Boom(Exception):
        def __str__(self):
            raise RuntimeError("nope")

    def anchor(facts):
        raise Boom()

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=anchor)
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["anchor_error"] == "Boom: <unprintable>"


@pytest.mark.asyncio
async def test_anchor_result_sharing_children_is_bounded():
    """A DAG with shared children must not expand exponentially inside the rebuild."""
    import time as _time

    node = {"leaf": 1}
    for _ in range(30):
        node = {"l": node, "r": node}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, anchor=lambda f: node)
    t0 = _time.monotonic()
    await client.notarize(data=b"doc")
    elapsed = _time.monotonic() - t0
    rec = client.executions[-1]
    assert elapsed < 5.0, f"plain-data rebuild took {elapsed:.2f}s"
    assert "anchor" not in rec
    assert ("too large" in rec["anchor_error"]
            or "not plain data" in rec["anchor_error"])


@pytest.mark.parametrize("bad", [True, False, float("inf"), float("nan"), -1, 0])
def test_anchor_timeout_must_be_a_finite_positive_number(bad):
    with pytest.raises(KeystoneArchiveError, match="anchor_timeout"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                anchor=lambda f: None, anchor_timeout=bad)


def test_anchor_timeout_rejects_a_huge_int_with_the_documented_error():
    """10**400 overflows math.isfinite; the API must still raise its own error."""
    with pytest.raises(KeystoneArchiveError, match="anchor_timeout"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                anchor=lambda f: None, anchor_timeout=10 ** 400)


# --- multi-back-end attestation (attestations.py) -------------------------------------------
from algovoi_keystone_archive.attestations import (  # noqa: E402
    AttestationError, AttestationTarget, CallableBackend, make_attestation)

def _scitt_pair(receipts=None):
    """A stand-in for Bubble's make_statement/register pair."""
    seen = {}

    def make_statement(kind, **fields):
        seen["kind"] = kind
        seen["fields"] = fields
        return {"typ": f"urn:bubble:stmt:{kind}", **fields}

    def register(statement):
        if receipts is not None:
            receipts.append(statement)
        return {"log_index": 7, "tree_size": 9}

    return make_statement, register, seen


@pytest.mark.asyncio
async def test_scitt_backend_attests_the_binding_digest():
    make_statement, register, seen = _scitt_pair()
    habitat = "ab" * 32
    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat=habitat, bubble_epoch=_EPOCH,
        attest={"kind": "scitt", "make_statement": make_statement, "register": register,
                "issuer": "keystone-archive", "suite_id": "bubble-suite-1"})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]

    att = rec["attestation"]
    assert att["backend"] == "scitt"
    assert att["status"] == "OK"
    assert att["target"] == rec["binding_ref"]
    assert att["receipt"]["receipt"] == {"log_index": 7, "tree_size": 9}
    assert "anchor" not in rec and "anchor_error" not in rec

    # the statement names the same digest the record carries, bare hex, plus the bound era
    assert seen["kind"] == "bind"
    fields = seen["fields"]
    assert fields["binding_ref"] == rec["binding_ref"].removeprefix("sha256:")
    assert fields["execution_ref"] == rec["execution_ref"].removeprefix("sha256:")
    assert fields["era"] == _EPOCH
    assert fields["habitat"] == habitat
    assert fields["ts"] == rec["executed_at_ms"] // 1000


@pytest.mark.asyncio
async def test_scitt_backend_refuses_a_binding_without_an_era():
    """A bind statement needs the epoch the authority was valid under: no context, no statement."""
    make_statement, register, _ = _scitt_pair()
    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        attest={"kind": "scitt", "make_statement": make_statement, "register": register,
                "issuer": "keystone-archive", "suite_id": "bubble-suite-1"})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["attestation"]["status"] == "FAILED"
    assert "era" in rec["attestation"]["error"]


@pytest.mark.asyncio
async def test_rekor_backend_posts_a_hashedrekord_over_the_digest():
    posted = []

    def submit(entry):
        posted.append(entry)
        return {"logIndex": 42, "uuid": "abc"}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "rekor", "submit": submit})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert posted[0]["kind"] == "hashedrekord"
    assert posted[0]["spec"]["data"]["hash"]["value"] == rec["binding_ref"].removeprefix("sha256:")
    assert rec["attestation"]["receipt"]["entry"] == {"logIndex": 42, "uuid": "abc"}


@pytest.mark.asyncio
async def test_rfc3161_backend_timestamps_the_digest():
    imprints = []

    async def submit(imprint):
        imprints.append(imprint)
        return "MIAGCSqGSIb3DQEHAqCAMIACAQExDzANBgkqhkiG9w0BAQUFADCAB..."

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "rfc3161", "submit": submit})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert imprints[0]["algorithm"] == "sha256"
    assert imprints[0]["digest"] == rec["binding_ref"].removeprefix("sha256:")
    assert rec["attestation"]["receipt"]["token"].startswith("MIAG")


@pytest.mark.asyncio
async def test_chain_any_stops_at_the_first_receipt():
    def broken(facts):
        raise RuntimeError("rekor unavailable")

    ok = []

    def good(facts):
        ok.append(facts["binding_ref"])
        return {"receipt": "r"}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "chain", "require": "any",
                                             "backends": [broken, good]})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    att = rec["attestation"]
    assert att["status"] == "OK"
    attempts = att["receipt"]["attempts"]
    assert [a["status"] for a in attempts] == ["FAILED", "OK"]
    assert ok == [rec["binding_ref"]]


@pytest.mark.asyncio
async def test_chain_all_reports_failure_but_never_changes_the_verdict():
    def broken(facts):
        raise RuntimeError("tsa down")

    def good(facts):
        return {"receipt": "r"}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "chain", "require": "all",
                                             "backends": [broken, good]})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["binding_ref"].startswith("sha256:")
    att = rec["attestation"]
    assert att["status"] == "FAILED"
    assert len(att["receipt"]["receipts"]) == 1


@pytest.mark.asyncio
async def test_a_hanging_back_end_cannot_outlive_the_deadline():
    import time as _time

    def slow(facts):
        _time.sleep(2.0)
        return {"receipt": "late"}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "rekor", "submit": slow},
                                     anchor_timeout=0.1)
    t0 = _time.monotonic()
    await client.notarize(data=b"doc")
    elapsed = _time.monotonic() - t0
    rec = client.executions[-1]
    assert elapsed < 1.0
    assert rec["outcome"] == "COMMITTED"
    assert rec["attestation"]["status"] == "FAILED"
    assert rec["attestation"]["error"].startswith("TimeoutError")


@pytest.mark.asyncio
async def test_a_back_end_error_is_redacted_before_it_is_recorded():
    def leaky(facts):
        raise RuntimeError("POST https://ts.example/register?api_key=AKIAIOSFODNN7EXAMPLE"
                           "&tok=" + "z" * 40)

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "rekor", "submit": leaky})
    await client.notarize(data=b"doc")
    err = client.executions[-1]["attestation"]["error"]
    assert "AKIAIOSFODNN7EXAMPLE" not in err
    assert "z" * 40 not in err
    assert "<redacted>" in err


@pytest.mark.asyncio
async def test_attestation_is_absent_when_the_write_fails():
    """A failed write must never reach the attestation path at all."""
    called = []

    def backend(facts):
        called.append(facts)
        return {"receipt": "r"}

    class Broken:
        async def notarize(self, **kwargs):
            raise RuntimeError("archive down")

    client = keystone_archive_client(Broken(), decision_ref=DECISION, attest=backend)
    with pytest.raises(RuntimeError):
        await client.notarize(data=b"doc")
    assert called == []
    assert "attestation" not in client.executions[-1]


@pytest.mark.parametrize("spec, match", [
    ({"kind": "nope"}, "unknown attestation kind"),
    ({"kind": "chain", "backends": []}, "at least one"),
    ({"kind": "scitt", "make_statement": lambda *a, **k: {}, "register": lambda s: {},
      "issuer": "", "suite_id": "x"}, "issuer"),
    ({"kind": "rfc3161", "submit": lambda i: None, "algorithm": "sha512"}, "sha256"),
    ("not-a-spec", "mapping or a callable"),
])
def test_malformed_attestation_specs_fail_at_construction(spec, match):
    with pytest.raises(AttestationError, match=match):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION, attest=spec)


def test_a_chain_numbers_duplicate_back_end_names():
    """Two anonymous callables in one chain must not collide."""
    spec = {"kind": "chain", "backends": [lambda f: None, lambda f: None]}
    backend = make_attestation(spec)
    assert backend.name == "chain[callable,callable#1]"


def test_anchor_and_attest_cannot_both_be_set():
    with pytest.raises(KeystoneArchiveError, match="either anchor or attest"):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                anchor=lambda f: None, attest=lambda f: None)


@pytest.mark.asyncio
async def test_scitt_backend_rejects_a_habitat_that_is_not_a_digest():
    """Bubble's schema wants bare sha256 hex; a readable placeholder must fail loudly."""
    make_statement, register, _ = _scitt_pair()
    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat="evm:1:0xdeadbeef", bubble_epoch=_EPOCH,
        attest={"kind": "scitt", "make_statement": make_statement, "register": register,
                "issuer": "keystone-archive", "suite_id": "bubble-suite-1"})
    await client.notarize(data=b"doc")
    att = client.executions[-1]["attestation"]
    assert att["status"] == "FAILED"
    assert "64 lowercase sha256" in att["error"]


@pytest.mark.asyncio
async def test_a_back_end_returning_an_exotic_object_is_not_stored():
    class Opaque:
        pass

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest=lambda f: {"receipt": Opaque()})
    await client.notarize(data=b"doc")
    att = client.executions[-1]["attestation"]
    assert att["status"] == "FAILED"
    assert att["receipt"] is None
    assert "not plain data" in att["error"]


def test_attestation_target_refuses_a_digest_that_is_not_the_binding():
    with pytest.raises(AttestationError, match="binding"):
        AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "b" * 64})


def test_attestation_target_refuses_a_malformed_digest():
    with pytest.raises(AttestationError, match="64 lowercase"):
        AttestationTarget("not-a-digest", {"binding_ref": "not-a-digest"})


def test_chain_does_not_rename_or_share_its_children():
    first = CallableBackend(lambda f: {"r": 1}, name="dup")
    second = CallableBackend(lambda f: {"r": 2}, name="dup")
    chain = make_attestation({"kind": "chain", "backends": [first, second]})
    assert first.name == "dup" and second.name == "dup"
    assert chain.name == "chain[dup,dup#1]"


@pytest.mark.asyncio
async def test_chain_result_is_a_copy_of_its_attempts():
    def broken(facts):
        raise RuntimeError("down")

    chain = make_attestation({"kind": "chain", "backends": [broken, lambda f: {"r": 1}]})
    result = await chain.attest(AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64}))
    result["attempts"].append({"backend": "injected", "status": "OK"})
    result["receipts"]["injected"] = {"r": 9}
    again = await chain.attest(AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64}))
    assert len(again["attempts"]) == 2
    assert "injected" not in again["receipts"]


@pytest.mark.asyncio
async def test_chain_treats_a_receiptless_back_end_as_a_failure():
    chain = make_attestation({"kind": "chain", "backends": [lambda f: None]})
    result = await chain.attest(AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64}))
    assert result["status"] == "FAILED"
    assert result["attempts"][0]["status"] == "FAILED"
    assert "receipt" in result["attempts"][0]["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [{}, "", 0, False, ["r"], "receipt"])
async def test_a_chain_rejects_a_receipt_that_is_not_a_mapping(bad):
    chain = make_attestation({"kind": "chain", "backends": [lambda f: bad]})
    result = await chain.attest(AttestationTarget("sha256:" + "a" * 64,
                                                  {"binding_ref": "sha256:" + "a" * 64}))
    assert result["status"] == "FAILED"
    assert result["attempts"][0]["status"] == "FAILED"


@pytest.mark.asyncio
async def test_nested_facts_are_copied_for_each_chain_member():
    """A member that mutates a nested list must not change what the next member sees."""
    seen = {}

    def vandal(facts):
        facts["nested"][0].append("injected")
        return {"r": 1}

    def witness(facts):
        seen["nested"] = list(facts["nested"])
        return {"r": 2}

    base_facts = {"binding_ref": "sha256:" + "a" * 64, "nested": [{"k": []}]}
    chain = make_attestation({"kind": "chain", "require": "all",
                              "backends": [vandal, witness]})
    await chain.attest(AttestationTarget(base_facts["binding_ref"], base_facts))
    assert seen["nested"] == [{"k": []}]
    assert base_facts["nested"] == [{"k": []}]


@pytest.mark.asyncio
async def test_redact_masks_url_userinfo():
    from algovoi_keystone_archive.attestations import redact

    cleaned = redact("POST https://user:hunter2@tsa.example/ts failed")
    assert "hunter2" not in cleaned
    assert "//<redacted>@" in cleaned


@pytest.mark.asyncio
async def test_one_chain_member_cannot_rewrite_what_the_next_attests():
    seen = {}

    def vandal(facts):
        facts["binding_ref"] = "sha256:" + "0" * 64
        facts["bubble"]["habitat"] = "rewritten"
        return {"r": 1}

    def witness(facts):
        seen["binding_ref"] = facts["binding_ref"]
        seen["habitat"] = facts["bubble"]["habitat"]
        return {"r": 2}

    habitat = "ab" * 32
    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat=habitat, bubble_epoch=_EPOCH,
        attest={"kind": "chain", "require": "all", "backends": [vandal, witness]})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert seen["binding_ref"] == rec["binding_ref"]
    assert seen["habitat"] == habitat
    assert rec["binding_ref"].endswith(rec["binding_ref"][7:])


@pytest.mark.asyncio
async def test_a_nested_chain_reporting_failure_is_not_taken_as_success():
    def broken(facts):
        raise RuntimeError("down")

    inner = {"kind": "chain", "require": "all", "backends": [broken]}
    outer = {"kind": "chain", "require": "any", "backends": [inner, lambda f: {"r": "ok"}]}
    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, attest=outer)
    await client.notarize(data=b"doc")
    att = client.executions[-1]["attestation"]
    assert att["status"] == "OK"
    assert [a["status"] for a in att["receipt"]["attempts"]] == ["FAILED", "OK"]


@pytest.mark.asyncio
async def test_cancelling_an_attestation_writes_only_the_new_shape():
    import asyncio as _asyncio

    started = _asyncio.Event()

    async def slow(facts):
        started.set()
        await _asyncio.sleep(5)
        return {"r": 1}

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "rekor", "submit": slow})
    task = _asyncio.create_task(client.notarize(data=b"doc"))
    await started.wait()
    task.cancel()
    with pytest.raises(_asyncio.CancelledError):
        await task
    rec = client.executions[-1]
    assert rec["outcome"] == "COMMITTED"
    assert rec["attestation"]["status"] == "FAILED"
    assert "anchor_error" not in rec and "anchor" not in rec


@pytest.mark.asyncio
async def test_a_back_end_that_returns_nothing_is_not_a_success():
    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "callable", "fn": lambda f: None})
    await client.notarize(data=b"doc")
    att = client.executions[-1]["attestation"]
    assert att["status"] == "FAILED"
    assert att["receipt"] is None


def test_attestation_target_refuses_an_exploding_facts_structure():
    """A shared-child DAG must not expand without bound while the facts are copied."""
    node: dict = {"leaf": 1}
    for _ in range(40):
        node = {"l": node, "r": node}
    facts = {"binding_ref": "sha256:" + "a" * 64, "extra": node}
    with pytest.raises(AttestationError, match="too large"):
        AttestationTarget(facts["binding_ref"], facts)


@pytest.mark.asyncio
async def test_scitt_statement_kind_is_configurable():
    """Bubble's kind is our default, not a constraint on anyone else's vocabulary."""
    make_statement, register, seen = _scitt_pair()
    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat="ab" * 32, bubble_epoch=_EPOCH,
        attest={"kind": "scitt", "make_statement": make_statement, "register": register,
                "issuer": "svc", "suite_id": "suite", "statement_kind": "attest-binding"})
    await client.notarize(data=b"doc")
    assert seen["kind"] == "attest-binding"
    assert client.executions[-1]["attestation"]["status"] == "OK"


@pytest.mark.asyncio
async def test_scitt_accepts_a_wholly_custom_statement_shape():
    """A project with its own standard supplies build=; no kind, issuer or suite id is imposed."""
    registered = []

    def build(target):
        return {"custom": target.digest, "epoch": target.facts["era"]}

    def register(statement):
        registered.append(statement)
        return {"ok": True, "id": "x"}

    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat="ab" * 32, bubble_epoch=_EPOCH,
        attest={"kind": "scitt", "register": register, "build": build})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    assert rec["attestation"]["status"] == "OK"
    assert registered[0]["custom"] == rec["binding_ref"].removeprefix("sha256:")
    assert registered[0]["epoch"] == _EPOCH


@pytest.mark.parametrize("spec, match", [
    ({"kind": "scitt", "register": lambda s: {}}, "make_statement"),
    ({"kind": "scitt", "make_statement": lambda *a, **k: {}, "register": lambda s: {},
      "issuer": "i", "suite_id": "s", "statement_kind": ""}, "statement_kind"),
    ({"kind": "scitt", "register": lambda s: {}, "build": "not-callable"}, "build"),
    ({"kind": "scitt", "build": lambda t: {"a": 1}}, "register"),
])
def test_scitt_configuration_fails_at_construction(spec, match):
    with pytest.raises(AttestationError, match=match):
        keystone_archive_client(FakeArchive(), decision_ref=DECISION, attest=spec)


@pytest.mark.asyncio
async def test_scitt_custom_builder_must_return_a_statement():
    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat="ab" * 32, bubble_epoch=_EPOCH,
        attest={"kind": "scitt", "register": lambda s: {"ok": True}, "build": lambda t: None})
    await client.notarize(data=b"doc")
    att = client.executions[-1]["attestation"]
    assert att["status"] == "FAILED"
    assert "no statement" in att["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize("empty", [None, "", 0, False, [], {}])
async def test_a_callable_returning_nothing_usable_is_a_failure(empty):
    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "callable", "fn": lambda f: empty})
    await client.notarize(data=b"doc")
    att = client.executions[-1]["attestation"]
    assert att["status"] == "FAILED"
    assert att["receipt"] is None
    assert att["error"]


@pytest.mark.asyncio
async def test_a_standalone_callable_cannot_rewrite_the_stored_facts():
    """Reusing one target must not let a callable's mutation leak into the next call."""
    seen = []

    def vandal(facts):
        seen.append(facts["binding_ref"])
        facts["binding_ref"] = "sha256:" + "0" * 64
        return {"r": 1}

    backend = make_attestation({"kind": "callable", "fn": vandal})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    await backend.attest(target)
    await backend.attest(target)
    assert seen == ["sha256:" + "a" * 64] * 2
    assert target.facts["binding_ref"] == "sha256:" + "a" * 64


def test_facts_copy_walks_custom_mappings():
    from types import MappingProxyType

    inner = MappingProxyType({"k": [1]})
    facts = {"binding_ref": "sha256:" + "a" * 64, "nested": inner}
    target = AttestationTarget(facts["binding_ref"], facts)
    assert isinstance(target.facts["nested"], dict)
    assert target.facts["nested"] == {"k": [1]}
    target.facts["nested"]["k"].append(2)
    assert inner["k"] == [1]


@pytest.mark.asyncio
async def test_a_reused_transport_response_cannot_rewrite_the_record():
    payload = {"log_index": 1, "nested": {"k": [1]}}

    def submit(entry):
        return payload

    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION,
                                     attest={"kind": "rekor", "submit": submit})
    await client.notarize(data=b"doc")
    payload["nested"]["k"].append(2)
    payload["log_index"] = 99
    stored = client.executions[-1]["attestation"]["receipt"]["entry"]
    assert stored == {"log_index": 1, "nested": {"k": [1]}}


@pytest.mark.asyncio
async def test_a_custom_builder_cannot_rewrite_the_target():
    """A builder gets its own target: mutating it must not change the caller's or the digest."""
    def build(target):
        target.facts["binding_ref"] = "sha256:" + "0" * 64
        return {"statement": "x"}

    backend = make_attestation({"kind": "scitt", "register": lambda s: {"ok": 1}, "build": build})
    facts = {"binding_ref": "sha256:" + "a" * 64, "action_type": "archive:notarize",
             "outcome": "COMMITTED", "executed_at_ms": 1000,
             "decision_ref": "sha256:" + "b" * 64, "execution_ref": "sha256:" + "c" * 64,
             "era": 1, "habitat": "ab" * 32}
    target = AttestationTarget(facts["binding_ref"], facts)
    await backend.attest(target)
    assert target.facts["binding_ref"] == "sha256:" + "a" * 64
    assert facts["binding_ref"] == "sha256:" + "a" * 64


@pytest.mark.asyncio
async def test_a_nested_chain_failure_keeps_its_report():
    def broken(facts):
        raise RuntimeError("grandchild down")

    inner = {"kind": "chain", "require": "all", "backends": [broken],
             "name": "inner"}
    outer = {"kind": "chain", "require": "any", "backends": [inner, lambda f: {"r": "ok"}]}
    client = keystone_archive_client(FakeArchive(), decision_ref=DECISION, attest=outer)
    await client.notarize(data=b"doc")
    attempts = client.executions[-1]["attestation"]["receipt"]["attempts"]
    assert attempts[0]["backend"] == "inner"
    assert attempts[0]["status"] == "FAILED"
    assert "grandchild down" in attempts[0]["report"]["attempts"][0]["error"]


@pytest.mark.asyncio
async def test_the_statement_digest_is_taken_before_registration():
    from algovoi_keystone_archive.attestations import _digest

    def make_statement(kind, **fields):
        return {"typ": f"urn:{kind}", **fields}

    at_register = {}

    def register(statement):
        at_register["digest"] = _digest(statement)   # what the service actually received
        statement["tampered"] = True                 # and then rewrites it
        return {"ok": 1}

    client = keystone_archive_client(
        FakeArchive(), decision_ref=DECISION,
        bubble_authority_blob=_BLOB, bubble_habitat="ab" * 32, bubble_epoch=_EPOCH,
        attest={"kind": "scitt", "make_statement": make_statement, "register": register,
                "issuer": "svc", "suite_id": "suite"})
    await client.notarize(data=b"doc")
    rec = client.executions[-1]
    published = rec["attestation"]["receipt"]["statement"]
    assert published == at_register["digest"]
    assert published.startswith("sha256:")


@pytest.mark.asyncio
async def test_a_reused_transport_object_cannot_rewrite_an_already_returned_receipt():
    payload = {"log_index": 1, "nested": {"k": [1]}}

    backend = make_attestation({"kind": "rekor", "submit": lambda entry: payload})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    result = await backend.attest(target)
    payload["nested"]["k"].append(2)
    payload["log_index"] = 99
    assert result["entry"] == {"log_index": 1, "nested": {"k": [1]}}


@pytest.mark.asyncio
async def test_scitt_refuses_unusable_facts_as_attestation_error_not_keyerror():
    backend = make_attestation({"kind": "scitt", "make_statement": lambda *a, **k: {},
                                "register": lambda s: {"ok": 1},
                                "issuer": "i", "suite_id": "s"})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    with pytest.raises(AttestationError, match="not usable|era"):
        await backend.attest(target)


def test_a_typo_in_a_spec_is_an_attestation_error():
    with pytest.raises(AttestationError, match="configuration"):
        make_attestation({"kind": "rekor", "submet": lambda e: {}})


def test_a_chain_with_no_backends_is_an_attestation_error():
    with pytest.raises(AttestationError):
        make_attestation({"kind": "chain"})


def test_a_digest_requires_canonical_json():
    from algovoi_keystone_archive.attestations import _digest

    with pytest.raises(AttestationError, match="canonical JSON"):
        _digest({"a": {1, 2}})          # a set has no stable JSON form


@pytest.mark.asyncio
async def test_a_reused_scitt_receipt_cannot_rewrite_the_record():
    receipt = {"log_index": 1, "nested": {"k": [1]}}

    backend = make_attestation({"kind": "scitt", "make_statement": lambda *a, **k: {"t": 1},
                               "register": lambda s: receipt, "issuer": "i", "suite_id": "s"})
    facts = {"binding_ref": "sha256:" + "a" * 64, "action_type": "archive:notarize",
             "outcome": "COMMITTED", "executed_at_ms": 1000,
             "decision_ref": "sha256:" + "b" * 64, "execution_ref": "sha256:" + "c" * 64,
             "era": 1, "habitat": "ab" * 32}
    result = await backend.attest(AttestationTarget(facts["binding_ref"], facts))
    receipt["nested"]["k"].append(2)
    assert result["receipt"] == {"log_index": 1, "nested": {"k": [1]}}


@pytest.mark.asyncio
async def test_a_callable_value_is_copied_before_it_is_returned():
    payload = {"receipt": {"k": [1]}}
    backend = make_attestation({"kind": "callable", "fn": lambda f: payload})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    result = await backend.attest(target)
    payload["receipt"]["k"].append(2)
    assert result == {"receipt": {"k": [1]}}


@pytest.mark.asyncio
async def test_a_chain_report_does_not_alias_a_member_receipt():
    payload = {"log_index": 1, "nested": {"k": [1]}}
    backend = make_attestation({"kind": "chain", "backends": [
        {"kind": "rekor", "submit": lambda e: payload}]})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    result = await backend.attest(target)
    payload["nested"]["k"].append(2)
    assert result["receipts"]["rekor"] == {"entry": {"log_index": 1, "nested": {"k": [1]}}}


@pytest.mark.asyncio
async def test_a_receipt_holding_an_exotic_object_is_refused_not_shared():
    class Opaque:
        pass

    backend = make_attestation({"kind": "callable", "fn": lambda f: {"x": Opaque()}})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    with pytest.raises(AttestationError, match="not plain data"):
        await backend.attest(target)


@pytest.mark.asyncio
async def test_a_chain_copies_a_receipt_a_member_hands_back_raw():
    class Shared(CallableBackend):
        def __init__(self, payload):
            super().__init__(lambda f: payload)
            self.payload = payload

        async def attest(self, target):
            return self.payload            # deliberately un-copied

    payload = {"log_index": 1, "nested": {"k": [1]}}
    backend = make_attestation({"kind": "chain", "backends": [Shared(payload)]})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    result = await backend.attest(target)
    payload["nested"]["k"].append(2)
    assert result["receipts"]["callable"] == {"log_index": 1, "nested": {"k": [1]}}


@pytest.mark.asyncio
async def test_an_oversized_member_report_is_a_failed_attempt_not_an_exception():
    class Huge(CallableBackend):
        def __init__(self):
            super().__init__(lambda f: {})

        async def attest(self, target):
            node = {"leaf": 1}
            for _ in range(30):
                node = {"l": node, "r": node}
            return {"report": node}

    backend = make_attestation({"kind": "chain", "backends": [Huge()]})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    result = await backend.attest(target)          # must report, not raise
    assert result["status"] == "FAILED"
    assert result["attempts"][0]["status"] == "FAILED"
    assert "too large" in result["attempts"][0]["error"]


def test_an_exotic_mapping_key_is_refused():
    class Key:
        pass

    facts = {"binding_ref": "sha256:" + "a" * 64, "extra": {Key(): 1}}
    with pytest.raises(AttestationError, match="not plain data|plain scalars"):
        AttestationTarget(facts["binding_ref"], facts)


@pytest.mark.parametrize("spec", [
    {"kind": "chain", "backends": [None]},
    {"kind": "chain", "backends": 5},
    {"kind": "rekor", "submit": lambda e: {}, "name": None},
    {"kind": "callable", "fn": lambda f: {}, "name": ""},
])
def test_a_malformed_member_or_name_is_an_attestation_error(spec):
    with pytest.raises(AttestationError):
        make_attestation(spec)


@pytest.mark.parametrize("backends", [5, None, 3.5])
def test_chain_construction_refuses_a_non_sequence_directly(backends):
    from algovoi_keystone_archive.attestations import ChainBackend

    with pytest.raises(AttestationError, match="sequence"):
        ChainBackend(backends)


@pytest.mark.parametrize("empty", [None, {}, "", 0])
@pytest.mark.asyncio
async def test_a_make_statement_that_returns_nothing_is_refused(empty):
    backend = make_attestation({"kind": "scitt", "make_statement": lambda *a, **k: empty,
                                "register": lambda s: {"ok": 1}, "issuer": "i", "suite_id": "s"})
    facts = {"binding_ref": "sha256:" + "a" * 64, "action_type": "archive:notarize",
             "outcome": "COMMITTED", "executed_at_ms": 1000,
             "decision_ref": "sha256:" + "b" * 64, "execution_ref": "sha256:" + "c" * 64,
             "era": 1}
    target = AttestationTarget(facts["binding_ref"], facts)
    with pytest.raises(AttestationError, match="no statement"):
        await backend.attest(target)


@pytest.mark.asyncio
async def test_statement_fields_are_exact_types_not_references():
    class Lying(str):
        def __eq__(self, other):
            return True

    backend = make_attestation({"kind": "scitt", "make_statement": lambda *a, **k: {"t": 1},
                                "register": lambda s: {"ok": 1}, "issuer": "i", "suite_id": "s"})
    facts = {"binding_ref": "sha256:" + "a" * 64, "action_type": Lying("archive:notarize"),
             "outcome": "COMMITTED", "executed_at_ms": 1000,
             "decision_ref": "sha256:" + "b" * 64, "execution_ref": "sha256:" + "c" * 64,
             "era": 1}
    with pytest.raises(AttestationError, match="not plain data|action_type"):
        target = AttestationTarget(facts["binding_ref"], facts)
        await backend.attest(target)


@pytest.mark.parametrize("overrides, match", [
    ({"action_type": ""}, "action_type"),
    ({"outcome": ""}, "outcome"),
    ({"era": "1"}, "era"),
    ({"era": True}, "era"),
])
@pytest.mark.asyncio
async def test_unusable_statement_field_values_are_refused(overrides, match):
    backend = make_attestation({"kind": "scitt", "make_statement": lambda *a, **k: {"t": 1},
                                "register": lambda s: {"ok": 1}, "issuer": "i", "suite_id": "s"})
    facts = {"binding_ref": "sha256:" + "a" * 64, "action_type": "archive:notarize",
             "outcome": "COMMITTED", "executed_at_ms": 1000,
             "decision_ref": "sha256:" + "b" * 64, "execution_ref": "sha256:" + "c" * 64,
             "era": 1}
    facts.update(overrides)
    target = AttestationTarget(facts["binding_ref"], facts)
    with pytest.raises(AttestationError, match=match):
        await backend.attest(target)


def test_a_chain_name_must_be_a_non_empty_string_when_given():
    from algovoi_keystone_archive.attestations import ChainBackend

    with pytest.raises(AttestationError, match="name"):
        ChainBackend([lambda f: {}], name="")
    assert ChainBackend([lambda f: {}]).name.startswith("chain[")


def test_a_cyclic_receipt_is_an_attestation_error_not_a_recursion_error():
    loop: list = []
    loop.append(loop)
    with pytest.raises(AttestationError, match="nested too deeply"):
        _copy_for_test = list  # noqa: F841
        from algovoi_keystone_archive.attestations import _copy_plain
        _copy_plain(loop)


@pytest.mark.asyncio
async def test_a_str_subclass_token_is_not_handed_back_by_reference():
    class Token(str):
        pass

    backend = make_attestation({"kind": "rfc3161", "submit": lambda i: Token("abc")})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    # A subclass is not handed back and not accepted: a token is an exact str or bytes.
    with pytest.raises(AttestationError, match="no token"):
        await backend.attest(target)


def test_a_mapping_that_lies_on_a_second_read_is_caught():
    from collections.abc import Mapping as _M

    class Shifty(_M):
        def __init__(self):
            self.calls = 0

        def __getitem__(self, key):
            self.calls += 1
            if key == "binding_ref":
                # first read matches, later reads do not
                return "sha256:" + ("a" if self.calls <= 2 else "b") * 64
            raise KeyError(key)

        def __iter__(self):
            return iter(["binding_ref"])

        def __len__(self):
            return 1

    facts = Shifty()
    target = AttestationTarget("sha256:" + "a" * 64, facts)
    assert target.facts["binding_ref"] == "sha256:" + "a" * 64


def test_a_deeply_nested_statement_digest_is_an_attestation_error():
    from algovoi_keystone_archive.attestations import _digest

    deep: list = []
    for _ in range(20000):
        deep = [deep]
    with pytest.raises(AttestationError, match="canonical JSON"):
        _digest({"deep": deep})


@pytest.mark.parametrize("bad", [1, True, [0], 3.5])
@pytest.mark.asyncio
async def test_a_truthy_non_token_is_not_a_timestamp(bad):
    backend = make_attestation({"kind": "rfc3161", "submit": lambda i: bad})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    with pytest.raises(AttestationError, match="no token"):
        await backend.attest(target)


def test_a_str_subclass_digest_is_refused():
    class Token(str):
        pass

    with pytest.raises(AttestationError, match="must be a string"):
        AttestationTarget(Token("a" * 64), {"binding_ref": "a" * 64})


def test_a_str_subclass_digest_is_refused():
    class Token(str):
        pass

    with pytest.raises(AttestationError, match="must be a string"):
        AttestationTarget(Token("a" * 64), {"binding_ref": "a" * 64})



@pytest.mark.asyncio
async def test_a_token_mapping_that_raises_on_len_is_refused_cleanly():
    from collections.abc import Mapping as _M

    class Hostile(_M):
        def __len__(self):
            raise RuntimeError("len")

        def __iter__(self):
            raise RuntimeError("iter")

        def __getitem__(self, key):
            raise RuntimeError("getitem")

    backend = make_attestation({"kind": "rfc3161", "submit": lambda i: Hostile()})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    with pytest.raises(AttestationError):
        await backend.attest(target)


def test_a_mapping_that_raises_from_keys_is_an_attestation_error():
    from collections.abc import Mapping as _M

    from algovoi_keystone_archive.attestations import _copy_plain

    class Hostile(_M):
        def __len__(self):
            return 1

        def __iter__(self):
            raise RuntimeError("iter")

        def __getitem__(self, key):
            raise RuntimeError("getitem")

    with pytest.raises(AttestationError, match="not readable"):
        _copy_plain(Hostile())


class _HostileFacts:
    """Every read raises: nothing may escape from it but AttestationError."""

    def __len__(self):
        raise RuntimeError("len")

    def __iter__(self):
        raise RuntimeError("iter")

    def __getitem__(self, key):
        raise RuntimeError("getitem")

    def keys(self):
        raise RuntimeError("keys")

    def items(self):
        raise RuntimeError("items")

    def __contains__(self, key):
        raise RuntimeError("contains")

    def __bool__(self):
        raise RuntimeError("bool")


from collections.abc import Mapping as _MappingABC  # noqa: E402

_MappingABC.register(_HostileFacts)


def test_a_hostile_facts_mapping_is_an_attestation_error_at_construction():
    with pytest.raises(AttestationError):
        AttestationTarget("sha256:" + "a" * 64, _HostileFacts())


@pytest.mark.parametrize("spec", [
    {"kind": "callable", "fn": lambda f: _HostileFacts()},
    {"kind": "rekor", "submit": lambda e: _HostileFacts()},
    {"kind": "rfc3161", "submit": lambda i: _HostileFacts()},
])
@pytest.mark.asyncio
async def test_a_hostile_result_mapping_is_an_attestation_error(spec):
    backend = make_attestation(spec)
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    with pytest.raises(AttestationError):
        await backend.attest(target)


@pytest.mark.asyncio
async def test_a_hostile_register_result_is_an_attestation_error():
    backend = make_attestation({"kind": "scitt", "make_statement": lambda *a, **k: {"t": 1},
                                "register": lambda s: _HostileFacts(),
                                "issuer": "i", "suite_id": "s"})
    facts = {"binding_ref": "sha256:" + "a" * 64, "action_type": "archive:notarize",
             "outcome": "COMMITTED", "executed_at_ms": 1000,
             "decision_ref": "sha256:" + "b" * 64, "execution_ref": "sha256:" + "c" * 64,
             "era": 1}
    target = AttestationTarget(facts["binding_ref"], facts)
    with pytest.raises(AttestationError):
        await backend.attest(target)


@pytest.mark.asyncio
async def test_a_hostile_custom_statement_is_an_attestation_error():
    backend = make_attestation({"kind": "scitt", "build": lambda t: _HostileFacts(),
                                "register": lambda s: {"ok": 1}, "issuer": "i", "suite_id": "s"})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    with pytest.raises(AttestationError):
        await backend.attest(target)


@pytest.mark.asyncio
async def test_a_hostile_chain_member_result_is_reported_not_raised():
    inner = make_attestation({"kind": "callable", "fn": lambda f: _HostileFacts()})
    chain = make_attestation({"kind": "chain", "backends": [inner]})
    target = AttestationTarget("sha256:" + "a" * 64, {"binding_ref": "sha256:" + "a" * 64})
    report = await chain.attest(target)
    assert report["status"] == "FAILED"
    assert report["attempts"][0]["status"] == "FAILED"


class _HostileSpec:
    """Every read raises: make_attestation must guard them."""

    def __getitem__(self, key):
        raise RuntimeError("getitem")

    def __iter__(self):
        raise RuntimeError("iter")

    def keys(self):
        raise RuntimeError("keys")

    def items(self):
        raise RuntimeError("items")

    def __len__(self):
        raise RuntimeError("len")

    def __bool__(self):
        raise RuntimeError("bool")


from collections.abc import Mapping as _SpecMappingABC  # noqa: E402

_SpecMappingABC.register(_HostileSpec)


def test_a_hostile_spec_mapping_is_refused_as_an_attestation_error():
    with pytest.raises(AttestationError, match="not readable"):
        make_attestation(_HostileSpec())


def test_a_hostile_chain_backends_iterable_is_refused_as_an_attestation_error():
    class _HostileIter:
        def __iter__(self):
            raise RuntimeError("iter")

    with pytest.raises(AttestationError, match="sequence of back-ends"):
        make_attestation({"kind": "chain", "backends": _HostileIter()})


class _HostileList(list):
    def __iter__(self):
        raise RuntimeError('hostile iter')


class _HostileTuple(tuple):
    def __iter__(self):
        raise RuntimeError('hostile iter')


@pytest.mark.parametrize('value_factory', [_HostileList, _HostileTuple])
def test_a_hostile_sequence_subclass_is_an_attestation_error(value_factory):
    from algovoi_keystone_archive.attestations import _copy_plain
    with pytest.raises(AttestationError, match='not readable'):
        _copy_plain(value_factory([1, 2] if value_factory is _HostileList else (1, 2)))


def test_a_hostile_kind_is_an_attestation_error():
    """A kind whose __hash__ raises must surface as AttestationError, not escape."""
    from collections.abc import Mapping
    from algovoi_keystone_archive.attestations import make_attestation, AttestationError

    class HostileKind:
        def __hash__(self):
            raise RuntimeError('hostile hash')
        def __eq__(self, other):
            raise RuntimeError('hostile eq')
        def __repr__(self):
            raise RuntimeError('hostile repr')

    class HostileSpec(Mapping):
        def __init__(self, d):
            self._d = d
        def __getitem__(self, k):
            return self._d[k]
        def __iter__(self):
            return iter(self._d)
        def __len__(self):
            return len(self._d)
        def get(self, k, default=None):
            if k == 'kind':
                return HostileKind()
            return default
        def keys(self):
            return self._d.keys()
        def items(self):
            return self._d.items()

    spec = HostileSpec({'kind': 'callable', 'fn': lambda f: None})
    with pytest.raises(AttestationError, match='unknown attestation kind'):
        make_attestation(spec)


def test_a_hostile_config_value_inside_a_builder_is_an_attestation_error():
    """A config value whose __eq__ raises inside a builder must surface as AttestationError."""
    from collections.abc import Mapping
    from algovoi_keystone_archive.attestations import make_attestation, AttestationError

    class HostileRequire:
        def __eq__(self, other):
            raise RuntimeError('hostile eq')
        def __ne__(self, other):
            raise RuntimeError('hostile ne')
        def __hash__(self):
            return 1

    class HostileSpec(Mapping):
        def __init__(self, d):
            self._d = d
        def __getitem__(self, k):
            return self._d[k]
        def __iter__(self):
            return iter(self._d)
        def __len__(self):
            return len(self._d)
        def keys(self):
            return self._d.keys()
        def items(self):
            return self._d.items()

    # ChainBackend.__init__ checks require against ('any', 'all'); a hostile __eq__ raises.
    spec = HostileSpec({'kind': 'chain', 'require': HostileRequire(), 'backends': [{'kind': 'callable', 'fn': lambda f: None}]})
    with pytest.raises(AttestationError):
        make_attestation(spec)



def test_a_hostile_chain_member_receipt_is_copied_before_truthiness():
    """A chain member's receipt whose __bool__ raises must be copied before truthiness is checked."""
    import asyncio
    from collections.abc import Mapping
    from algovoi_keystone_archive.attestations import (
        AttestationTarget, CallableBackend, ChainBackend, AttestationError)

    class HostileReceipt(Mapping):
        def __init__(self, d):
            self._d = d
        def __getitem__(self, k):
            return self._d[k]
        def __iter__(self):
            return iter(self._d)
        def __len__(self):
            raise RuntimeError('hostile len')
        def __bool__(self):
            raise RuntimeError('hostile bool')

    class HostileBackend(CallableBackend):
        async def attest(self, target):
            return HostileReceipt({'status': 'OK', 'entry_id': '123'})

    ref = 'sha256:' + 'a' * 64
    target = AttestationTarget(ref, {'action_type': 'archive:seal', 'binding_ref': ref})

    # The chain copies the receipt before asking it for truthiness, so the hostile
    # __bool__ is never triggered: the copy converts it to a plain dict.
    chain = ChainBackend([HostileBackend(lambda f: None)])
    report = asyncio.run(chain.attest(target))
    assert report['attempts'][0]['status'] == 'OK'


def test_a_hostile_require_on_direct_chain_construction_is_an_attestation_error():
    """ChainBackend(require=...) compares require unguarded; a hostile __eq__ must be refused."""
    from algovoi_keystone_archive.attestations import (
        ChainBackend, CallableBackend, AttestationError)

    class HostileRequire:
        def __eq__(self, other):
            raise RuntimeError('hostile eq')
        def __ne__(self, other):
            raise RuntimeError('hostile ne')
        def __hash__(self):
            return 1

    with pytest.raises(AttestationError, match='require'):
        ChainBackend([CallableBackend(lambda f: None)], require=HostileRequire())


def test_a_hostile_algorithm_on_direct_rfc3161_construction_is_an_attestation_error():
    """Rfc3161Backend(algorithm=...) compares algorithm unguarded; a hostile __eq__ must be refused."""
    from algovoi_keystone_archive.attestations import Rfc3161Backend, AttestationError

    class HostileAlgorithm:
        def __eq__(self, other):
            raise RuntimeError('hostile eq')
        def __ne__(self, other):
            raise RuntimeError('hostile ne')
        def __hash__(self):
            return 1

    with pytest.raises(AttestationError, match='algorithm'):
        Rfc3161Backend(lambda i: None, algorithm=HostileAlgorithm())


def test_a_hostile_str_subclass_name_is_refused_on_direct_construction():
    """_check_name must exact-match str, so a str subclass with a hostile __bool__ is refused."""
    from algovoi_keystone_archive.attestations import CallableBackend, AttestationError

    class HostileStr(str):
        def __bool__(self):
            raise RuntimeError('hostile bool')
        def __len__(self):
            raise RuntimeError('hostile len')

    with pytest.raises(AttestationError, match='name'):
        CallableBackend(lambda f: None, name=HostileStr('x'))


@pytest.mark.parametrize("field", ["issuer", "suite_id", "statement_kind"])
def test_a_hostile_str_subclass_scitt_field_is_refused_on_direct_construction(field):
    """ScittBackend must exact-match its str fields, not isinstance, so a hostile subclass is refused."""
    from algovoi_keystone_archive.attestations import ScittBackend, AttestationError

    class HostileStr(str):
        def __bool__(self):
            raise RuntimeError('hostile bool')
        def __len__(self):
            raise RuntimeError('hostile len')

    kwargs = {"make_statement": lambda *a, **k: {}, "register": lambda s: {}, "issuer": "i", "suite_id": "s", "statement_kind": "bind"}
    kwargs[field] = HostileStr(kwargs[field])
    with pytest.raises(AttestationError, match=field):
        ScittBackend(**kwargs)
