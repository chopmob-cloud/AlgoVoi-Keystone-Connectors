"""algovoi-keystone-archive -- bind post-quantum archive writes to the AlgoVoi keystone.

Keystone-only edition (open, Apache-2.0). The keystone journal binds a commerce *decision* to an
*execution*; this connector carries that binding onward into durable, post-quantum-signed storage.
Wrap any archive client exposing an async ``notarize`` (the reference implementation is
``algovoi_doc_archive.Archive``) and every sealed document produces two content-addressed refs:

    execution_ref  = "sha256:" + SHA-256(JCS({ decision_ref, action_type, scope, outcome,
                                              executed_at_ms }))
    binding_ref    = "sha256:" + SHA-256(JCS({ action_type: "archive:bind", execution_ref,
                                              doc_hash, entry_id, seq }))

``action_type`` is ``archive:notarize`` and ``scope`` is the content address of the notarized bytes
(``sha256:<hex>``), so the execution is bound to the exact document, not merely to a call. The
adapter snapshots the bytes it hashes and forwards that snapshot, and it refuses to bind unless the
archive attests a ``doc_hash`` equal to ``scope`` -- a substituted or missing document address is
recorded ``FAILED`` with no binding. The ``binding_ref`` ties that execution to the archive entry
(``doc_hash``, ``entry_id``, ``seq``), joining the commerce level to the storage level. Both refs
recompute offline with a stock RFC 8785 implementation and SHA-256; ``verify_binding`` /
``tamper_detected`` recompute and compare. Full verification of a record is ``tamper_detected`` on
the execution preimage AND ``verify_binding`` on the storage identity AND ``outcome == COMMITTED``.
The refs are content addresses, not signatures: authenticity of the sealed entry comes from the
archive's own post-quantum signature, which the binding points at. Reads (``retrieve``,
``verify_chain``) pass through unbound. A notarize that raises or is cancelled is recorded ``FAILED``
with no storage binding, and the error re-raised. No archive dependency -- the client is duck-typed.

Bubble context passthrough
--------------------------
An optional Bubble PQC authority context (``bubble_authority_blob``, ``bubble_habitat``,
``bubble_epoch``) can be supplied at construction time. When set, it is stored in every ``COMMITTED`` execution record under the
key ``"bubble"`` and forwarded to the archive's ``notarize`` call. Two channels exist, chosen from
the archive signature at construction time: dedicated ``bubble_*`` keyword arguments when it
declares all three (or ``**kwargs``), otherwise the free-form ``metadata`` mapping under the
``"bubble"`` key, which the reference ``algovoi-doc-archive`` folds into its Falcon-1024-signed,
hash-chained receipt so the context is sealed evidence rather than a bare note. The record carries
``bubble_forwarded`` and ``bubble_channel`` stating what actually happened. The three fields are all-or-nothing: supplying any subset raises
``KeystoneArchiveError`` at construction time. This connector carries the context opaquely; it does
not verify the authority seal -- that is the caller's responsibility. Failed or unbound records never
receive a ``"bubble"`` key.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import hashlib
import hmac
import inspect
import math
import time
from collections.abc import Mapping
from typing import Any, Callable

from algovoi_execution_ref import EXECUTION_OUTCOMES, execution_ref
from algovoi_keystone_connect import keystone_ref

from .attestations import AttestationTarget, make_attestation, redact

__all__ = [
    "KeystoneArchiveError",
    "EXECUTION_OUTCOMES",
    "archive_execution_ref",
    "archive_binding_ref",
    "verify_binding",
    "KeystoneArchiveClient",
    "keystone_archive_client",
    "tamper_detected",
]

ACTION_TYPE = "archive:notarize"
BIND_ACTION_TYPE = "archive:bind"
_HEX = "0123456789abcdef"


def _safe_exc_text(exc: BaseException) -> str:
    # Type and message for a record, without trusting the exception's own __str__
    # (a hostile exception can raise from __str__ and escape the error path).
    try:
        tail = str(exc)[:400]
    except BaseException:
        tail = "<unprintable>"
    return f"{type(exc).__name__}: {tail}"


def _plain_value(v: Any, _depth: int = 0, _budget: list | None = None) -> Any:
    """Rebuild an anchor result as plain data, or raise TypeError.

    deepcopy delegates to the object's own __deepcopy__/__reduce_ex__, so a returned
    object can hand itself back and keep mutating the stored record. Only exact
    containers and scalars are accepted, and they are rebuilt rather than trusted.
    """
    if _budget is None:
        _budget = [10000]
    _budget[0] -= 1
    if _budget[0] < 0:
        raise TypeError("anchor result too large")
    if _depth > 32:
        raise TypeError("anchor result nested too deeply")
    if v is None or type(v) in (bool, int, float, str, bytes):
        return v
    if isinstance(v, dict):
        # dict(v) copies the concrete table, so a subclass cannot hand back live state
        out = {}
        for k, item in dict(v).items():
            kk = _plain_key(k)
            if kk is None:
                raise TypeError("anchor result has a non-string key")
            out[kk] = _plain_value(item, _depth + 1, _budget)
        return out
    if isinstance(v, (list, tuple)):
        return [_plain_value(item, _depth + 1, _budget) for item in v]
    raise TypeError(f"{type(v).__name__} is not plain data")

def _plain_key(k: Any) -> str | None:
    """Return an ordinary ``str`` for a mapping key, or ``None`` if it cannot be made one.

    Never trusts the key object: a ``str`` subclass may override ``__str__`` to return
    itself and ``__eq__``/``__hash__`` to lie, so the base implementation is used, and
    anything still not an exact ``str`` is round-tripped through utf-8.
    """
    try:
        s = str.__str__(k) if isinstance(k, str) else str(k)
    except Exception:
        return None
    if type(s) is not str:
        try:
            s = s.encode("utf-8", "surrogatepass").decode("utf-8", "surrogatepass")
        except Exception:
            return None
    return s if type(s) is str else None

class KeystoneArchiveError(ValueError):
    """Raised on invalid binding inputs or an archive response that cannot be bound."""


def _content_hash(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _normalise_hash(h: Any) -> str:
    """Canonical ``sha256:<64 hex>``; reject anything that is not a SHA-256 digest.

    A ``str`` subclass can override ``strip``/``lower``/``startswith`` and report one
    digest while carrying another, so the value is rendered to an exact ``str`` first.
    """
    if not isinstance(h, str):
        raise KeystoneArchiveError("doc_hash must be a string")
    h = _plain_key(h)
    if h is None:
        raise KeystoneArchiveError("doc_hash must be a string")
    low = h.strip().lower()
    hexpart = low[7:] if low.startswith("sha256:") else low
    if len(hexpart) != 64 or any(c not in _HEX for c in hexpart):
        raise KeystoneArchiveError("doc_hash must be a sha256 hex digest (64 hex characters)")
    return "sha256:" + hexpart


def archive_execution_ref(*, decision_ref: str, scope: str, outcome: str,
                          executed_at_ms: int) -> str:
    """Bind one archive notarize to a keystone decision and return its execution_ref."""
    if not (isinstance(decision_ref, str) and decision_ref):
        raise KeystoneArchiveError("decision_ref must be a non-empty string")
    if not (isinstance(scope, str) and scope):
        raise KeystoneArchiveError("scope must be a non-empty string")
    if outcome not in EXECUTION_OUTCOMES:
        raise KeystoneArchiveError(f"outcome must be one of {EXECUTION_OUTCOMES}")
    if not isinstance(executed_at_ms, int) or isinstance(executed_at_ms, bool):
        raise KeystoneArchiveError("executed_at_ms must be an epoch-millisecond integer")
    return execution_ref(decision_ref, ACTION_TYPE, scope, outcome, executed_at_ms)


def archive_binding_ref(*, execution_ref: str, doc_hash: str, entry_id: str, seq: int) -> str:
    """Tie an execution to its sealed archive entry; content-addressed and offline-recomputable."""
    if not (isinstance(execution_ref, str) and execution_ref):
        raise KeystoneArchiveError("execution_ref must be a non-empty string")
    if not (isinstance(doc_hash, str) and doc_hash):
        raise KeystoneArchiveError("doc_hash must be a non-empty string")
    if not (isinstance(entry_id, str) and entry_id):
        raise KeystoneArchiveError("entry_id must be a non-empty string")
    if not isinstance(seq, int) or isinstance(seq, bool):
        raise KeystoneArchiveError("seq must be an int")
    return keystone_ref({"action_type": BIND_ACTION_TYPE, "execution_ref": execution_ref,
                         "doc_hash": doc_hash, "entry_id": entry_id, "seq": seq})


def verify_binding(claimed_ref: str, *, execution_ref: str, doc_hash: str,
                   entry_id: str, seq: int) -> bool:
    """True when the claimed binding_ref recomputes from the given storage identity.

    This verifies the storage half only; pair it with ``tamper_detected`` on the execution
    preimage and an ``outcome == COMMITTED`` check to verify a whole record.
    """
    try:
        computed = archive_binding_ref(execution_ref=execution_ref, doc_hash=doc_hash,
                                      entry_id=entry_id, seq=seq)
    except Exception:
        return False
    # A str subclass can answer __eq__ for itself; compare plain strings in constant time.
    claimed = _plain_key(claimed_ref) if isinstance(claimed_ref, str) else None
    if claimed is None:
        return False
    try:
        return hmac.compare_digest(computed.encode("utf-8", "surrogatepass"),
                                  claimed.encode("utf-8", "surrogatepass"))
    except Exception:
        return False


def tamper_detected(claimed_ref: str, *, decision_ref: str, scope: str, outcome: str,
                    executed_at_ms: int) -> bool:
    """True when the claimed execution_ref does NOT recompute from the public preimage."""
    try:
        computed = archive_execution_ref(decision_ref=decision_ref, scope=scope,
                                      outcome=outcome, executed_at_ms=executed_at_ms)
    except Exception:
        return True
    # A str subclass can answer __ne__ for itself; compare plain strings.
    claimed = _plain_key(claimed_ref) if isinstance(claimed_ref, str) else None
    if claimed is None:
        return True
    try:
        return not hmac.compare_digest(computed.encode("utf-8", "surrogatepass"),
                                      claimed.encode("utf-8", "surrogatepass"))
    except Exception:
        return True


class KeystoneArchiveClient:
    """Wrap an async archive client so each ``notarize`` emits an execution_ref + binding_ref.

    Attribute access falls through to the wrapped client, so it is a drop-in. ``execution_ref``
    holds the last execution binding; ``executions`` the full list of records. Each successful
    record carries the descriptive storage identity (``doc_hash``, ``entry_id``, ``seq``) and a
    ``binding_ref``; a failed, cancelled or unbindable notarize is recorded ``FAILED`` with no
    binding and re-raises.

    Optional Bubble context
    -----------------------
    Supply ``bubble_authority_blob``, ``bubble_habitat`` and ``bubble_epoch`` together (all three
    or none) to attach a Bubble PQC authority context to this decision. When set, every
    ``COMMITTED`` record gains a ``"bubble"`` key carrying all three fields. The context is
    forwarded to the archive's ``notarize`` on one of two channels, chosen from that method's
    signature: dedicated ``bubble_*`` keyword arguments when it declares all three (or
    ``**kwargs``), otherwise the free-form ``metadata`` mapping under ``"bubble"`` -- which the
    reference ``algovoi-doc-archive`` signs and hash-chains. ``bubble_forwarded`` and
    ``bubble_channel`` in the record state which happened. Failed records never carry a ``"bubble"`` key.
    """

    def __init__(self, client: Any, *, decision_ref: str,
                 bubble_authority_blob: str | None = None,
                 bubble_habitat: str | None = None,
                 bubble_epoch: int | None = None,
                 clock_ms: Callable[[], int] | None = None,
                 on_execution: Callable[[dict], None] | None = None,
                 anchor: Callable[[dict], Any] | None = None,
                 anchor_timeout: float = 10.0,
                 attest: Any = None) -> None:
        if isinstance(decision_ref, str):
            decision_ref = _plain_key(decision_ref)
        if not (isinstance(decision_ref, str) and decision_ref):
            raise KeystoneArchiveError("decision_ref must be a non-empty string")
        # Bubble context: all-or-nothing — supplying any subset is refused.
        _none = sum(x is None for x in (bubble_authority_blob, bubble_habitat, bubble_epoch))
        if _none not in (0, 3):
            raise KeystoneArchiveError(
                "bubble context requires all three fields: "
                "bubble_authority_blob, bubble_habitat, bubble_epoch")
        if _none == 0:
            # Same laundering as every other input: a str subclass can lie about
            # __bool__/__str__, and an int subclass about __lt__, so the values are
            # rendered to exact types before the checks and before they are stored.
            if isinstance(bubble_authority_blob, str):
                bubble_authority_blob = _plain_key(bubble_authority_blob)
            if isinstance(bubble_habitat, str):
                bubble_habitat = _plain_key(bubble_habitat)
            if not (isinstance(bubble_authority_blob, str) and bubble_authority_blob):
                raise KeystoneArchiveError(
                    "bubble_authority_blob must be a non-empty string")
            if not (isinstance(bubble_habitat, str) and bubble_habitat):
                raise KeystoneArchiveError("bubble_habitat must be a non-empty string")
            if type(bubble_epoch) is not int or bubble_epoch < 0:
                raise KeystoneArchiveError("bubble_epoch must be a non-negative int")
            self._bubble: dict | None = {
                "authority_blob": bubble_authority_blob,
                "habitat": bubble_habitat,
                "epoch": bubble_epoch,
            }
            # Check whether the archive's notarize accepts bubble kwargs.  Only forward
            # if the archive declares them (or **kwargs); otherwise store-only.
            _BUBBLE_KW = frozenset({"bubble_authority_blob", "bubble_habitat", "bubble_epoch"})
            try:
                sig = inspect.signature(client.notarize)
                _has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD
                    for p in sig.parameters.values()
                )
                _kw_params = {n for n, p in sig.parameters.items()
                    if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                  inspect.Parameter.KEYWORD_ONLY)}
                if _has_var_kw or _BUBBLE_KW.issubset(_kw_params):
                    self._bubble_channel = "kwargs"
                elif "metadata" in _kw_params:
                    # The reference archive exposes no bubble_* params but does take a free-form
                    # metadata mapping, which it folds into the signed, hash-chained receipt.
                    self._bubble_channel = "metadata"
                else:
                    self._bubble_channel = None
            except Exception:      # an exotic client must degrade to store-only, not break construction
                self._bubble_channel = None
            self._bubble_forward = self._bubble_channel is not None
        else:
            self._bubble = None
            self._bubble_channel = None
            self._bubble_forward = False
        self._c = client
        self._decision_ref = decision_ref
        self._clock = clock_ms or (lambda: int(time.time() * 1000))
        self._on = on_execution
        if anchor is not None and not callable(anchor):
            raise KeystoneArchiveError("anchor must be callable")
        if isinstance(anchor_timeout, bool) or not isinstance(anchor_timeout, (int, float)):
            raise KeystoneArchiveError("anchor_timeout must be a positive number")
        try:
            # isfinite raises OverflowError for an int too large for a float
            _timeout_ok = anchor_timeout > 0 and math.isfinite(anchor_timeout)
        except (OverflowError, ValueError):
            _timeout_ok = False
        if not _timeout_ok:
            raise KeystoneArchiveError("anchor_timeout must be a positive number")
        if anchor is not None and attest is not None:
            raise KeystoneArchiveError("pass either anchor or attest, not both")
        # anchor= is the shorthand for the callable back-end; attest= selects from the
        # registry in attestations.py (scitt, rekor, rfc3161, callable, chain).
        self._anchor = anchor
        # The old anchor/anchor_error keys belong to the anchor= argument, not to every
        # callable back-end: attest={"kind": "callable"} writes the new shape only.
        self._legacy_keys = anchor is not None
        self._attest = (make_attestation({"kind": "callable", "fn": anchor})
                        if anchor is not None else make_attestation(attest))
        self._anchor_timeout = float(anchor_timeout)
        self.executions: list[dict] = []
        self.execution_ref: str | None = None

    async def notarize(self, *args: Any, **kwargs: Any) -> Any:
        # Rebuild kwargs with ordinary string keys BEFORE any test that reads them. A str
        # subclass may be unpacked through **, and if it lies about __eq__/__hash__ then `in`,
        # `get` and `pop` miss it here while the archive still binds it by its true content --
        # so a forged "data", "metadata" or "bubble_*" key would sail past every guard below.
        _kw_clean: dict[str, Any] = {}
        for _k, _v in kwargs.items():
            _nk = _plain_key(_k)
            if _nk is None:
                continue
            _kw_clean[_nk] = _v
        kwargs = _kw_clean
        if len(args) > 1:
            # A second positional argument could bind to the archive's own metadata or
            # bubble_* parameter, carrying a caller-supplied authority context past the strips.
            raise KeystoneArchiveError(
                "notarize accepts at most one positional argument (the document data); "
                "pass title, content_type and metadata by keyword")
        if args and "data" in kwargs:
            # Supplying both leaves the positional forwarded verbatim: it would never be
            # type-checked, scoped or snapshotted, so it could carry a forged context.
            raise KeystoneArchiveError(
                "pass the document either positionally or as data=, not both")
        data = kwargs.get("data")
        if data is None and args:
            data = args[0]
        doc_hash = kwargs.get("doc_hash")
        if data is None and doc_hash is None:
            raise KeystoneArchiveError("notarize requires data or doc_hash")

        if data is not None:
            if not isinstance(data, (bytes, bytearray)):
                raise KeystoneArchiveError("data must be bytes")
            payload = bytes(data)  # snapshot: a live bytearray cannot change what is sealed
            scope = _content_hash(payload)
            if doc_hash is not None and _normalise_hash(doc_hash) != scope:
                self._record(scope, "FAILED", int(self._clock()), None)
                raise KeystoneArchiveError("supplied doc_hash does not match the data")
            # forward the snapshot, never the caller's live buffer
            if "data" in kwargs:
                kwargs = {**kwargs, "data": payload}
            elif args:
                args = (payload,) + tuple(args[1:])
        else:
            scope = _normalise_hash(doc_hash)

        ts = int(self._clock())
        # Validate the complete evidence preimage before any side effect.
        commit_ref = archive_execution_ref(decision_ref=self._decision_ref, scope=scope,
                                       outcome="COMMITTED", executed_at_ms=ts)

        # Forward bubble context to the archive as keyword arguments.  The archive may store
        # these alongside the sealed evidence or ignore them — this connector only carries them.
        # Strip any caller-supplied bubble_* kwargs: the bound context is the only valid
        # source, and an unbound client must not silently pass caller-supplied bubble data.
        # Strip the whole reserved namespace, not just the three names: on the kwargs
        # channel an archive may accept any keyword, and a caller-supplied "bubble" or
        # "bubble_<anything>" would otherwise be sealed beside the bound context.
        for _bk in [k for k in kwargs
                    if k == "bubble" or k.startswith("bubble_")]:
            kwargs.pop(_bk, None)
        # A caller-supplied metadata["bubble"] is stripped on every path, not just the metadata
        # channel: the reference archive signs whatever metadata it is given, so a forged
        # authority context left in place would be sealed and chained as if the connector bound it.
        _md_in = kwargs.get("metadata")
        if _md_in is not None and not isinstance(_md_in, Mapping):
            raise KeystoneArchiveError("metadata must be a mapping")
        if _md_in is not None:
            # Rebuild the mapping with ordinary string keys. Matching on the key object's own
            # __eq__/__hash__ is not enough: a str subclass can carry a lying __ne__ or a forced
            # __hash__, so in/pop miss it while json.dumps still writes the plain string
            # "bubble" into the signed receipt. Normalising each key closes both holes.
            try:
                _items = list(dict(_md_in).items())
            except Exception as exc:
                raise KeystoneArchiveError("metadata must be a mapping") from exc
            _md_clean = {}
            for _k, _v in _items:
                _norm = _plain_key(_k)
                if _norm is None or _norm == "bubble":
                    # A non-str key object can compare equal to "bubble" on lookup, so every
                    # key is rendered to a plain string first; unmappable keys are dropped.
                    continue
                _md_clean[_norm] = _v
            kwargs["metadata"] = _md_clean
        if self._bubble is not None and self._bubble_forward:
            if self._bubble_channel == "kwargs":
                kwargs["bubble_authority_blob"] = self._bubble["authority_blob"]
                kwargs["bubble_habitat"] = self._bubble["habitat"]
                kwargs["bubble_epoch"] = self._bubble["epoch"]
            else:
                # metadata channel: the bound context is merged into the (already sanitised)
                # caller metadata, so the bound authority is the only bubble that can be sealed.
                _md = dict(kwargs.get("metadata") or {})
                _md["bubble"] = dict(self._bubble)
                kwargs["metadata"] = _md

        fn = getattr(self._c, "notarize")
        try:
            result = await fn(*args, **kwargs)
        except asyncio.CancelledError:
            self._record(scope, "FAILED", ts, None)
            raise
        except Exception:
            self._record(scope, "FAILED", ts, None)
            raise

        # The archive must attest the EXACT document we scoped, with a usable entry identity.
        # Snapshot exactly once and BEFORE any test: a dict subclass can answer
        # __contains__, __getitem__ and iteration differently on each read, or raise.
        try:
            snapshot = dict(result) if isinstance(result, dict) else None
        except Exception:
            snapshot = None
        if snapshot is None or "doc_hash" not in snapshot:
            self._record(scope, "FAILED", ts, None)
            raise KeystoneArchiveError("archive response carried no doc_hash; cannot bind the document")
        result = snapshot
        try:
            attested = _normalise_hash(result["doc_hash"])
        except KeystoneArchiveError:
            self._record(scope, "FAILED", ts, result)
            raise
        if attested != scope:
            self._record(scope, "FAILED", ts, result)
            raise KeystoneArchiveError(
                "archive doc_hash does not match the scoped document; refusing to bind")
        entry_id, seq = result.get("entry_id"), result.get("seq")
        if isinstance(entry_id, str):
            entry_id = _plain_key(entry_id)
        if not (isinstance(entry_id, str) and entry_id
                and isinstance(seq, int) and not isinstance(seq, bool)):
            self._record(scope, "FAILED", ts, result)
            raise KeystoneArchiveError("archive response carried no valid entry_id/seq; cannot bind")
        seq = int.__int__(seq)          # base implementation: no __int__ override
        # Compute the storage binding BEFORE journaling. The entry is already sealed, so
        # a failure here must still leave a FAILED record rather than escape unjournaled.
        try:
            binding = archive_binding_ref(execution_ref=commit_ref, doc_hash=scope,
                                          entry_id=entry_id, seq=seq)
        except Exception:
            self._record(scope, "FAILED", ts, None)
            raise KeystoneArchiveError(
                "cannot compute the storage binding for the sealed entry")

        # Attestation: the caller supplies the back-end (SCITT, Rekor, an RFC 3161 TSA, a plain
        # callable, or a chain of them) and the connector hands it the validated facts and their
        # binding digest. An attestation is never a gate: a failure is recorded beside the
        # binding and the sealed write keeps the verdict it already earned.
        attestation = None
        anchor_value = None
        anchor_error = None
        _legacy = self._legacy_keys
        _noun = "anchor" if _legacy else "attestation"
        _gerund = "anchoring" if _legacy else "attestation"
        if self._attest is not None:
            facts = {
                "action_type": ACTION_TYPE,
                "decision_ref": self._decision_ref,
                "execution_ref": commit_ref,
                "binding_ref": binding,
                "outcome": "COMMITTED",
                "scope": scope,
                "executed_at_ms": ts,
                "doc_hash": scope,
                "entry_id": entry_id,
                "seq": seq,
            }
            if self._bubble is not None:
                facts["bubble"] = dict(self._bubble)
                facts["era"] = self._bubble["epoch"]
                facts["habitat"] = self._bubble["habitat"]
            def _attestation_record(value, error):
                _status = "FAILED" if (error is not None or value is None) else "OK"
                # Only a chain reports a status of its own (require="all" can fail after a
                # receipt); a single back-end's receipt must not declare itself OK.
                if (self._attest.kind == "chain" and isinstance(value, Mapping)
                        and value.get("status") in ("OK", "FAILED")):
                    _status = value["status"]
                return {"backend": self._attest.name, "status": _status, "target": binding,
                        "receipt": value, "error": error}

            async def _acall():
                # Every path goes through here, so anything escaping wait_for is our own
                # deadline rather than a TimeoutError raised inside a transport.
                try:
                    # Building the target validates the digest against the binding, so a
                    # mismatch is recorded like any other attestation failure instead of
                    # escaping after the entry was sealed.
                    _target = AttestationTarget(binding, facts)
                except Exception as exc:
                    return None, redact(_safe_exc_text(exc))
                try:
                    _v = await self._attest.attest(_target)
                except Exception as exc:
                    # _safe_exc_text first: a hostile exception can raise from its own __str__,
                    # and an f-string here would replace the real failure with that one.
                    return None, redact(_safe_exc_text(exc))
                if _v is None:
                    return None, None
                try:
                    # Off the loop and inside the deadline. Rebuilt as plain data rather
                    # than deep-copied, because deepcopy trusts the returned object.
                    return await asyncio.to_thread(_plain_value, _v), None
                except Exception as exc:
                    return None, f"{_noun} result not plain data: {type(exc).__name__}"

            try:
                anchor_value, anchor_error = await asyncio.wait_for(_acall(), self._anchor_timeout)
            except asyncio.CancelledError:
                # The entry is already sealed, so it is journaled before anything escapes.
                # A back-end that raises CancelledError itself is an attestation failure, not a
                # cancelled task: the write stands and the caller is not told otherwise.
                _task = asyncio.current_task()
                _probe = getattr(_task, "cancelling", None)
                # Task.cancelling() is 3.11+; on 3.10 the safe default is a real cancellation.
                _real_cancel = True if not callable(_probe) else _probe() > 0
                if _real_cancel:
                    try:
                        with contextlib.suppress(Exception):
                            self._record(scope, "COMMITTED", ts, result,
                                         identity=(entry_id, seq, binding), anchor=None,
                                         anchor_error=(f"Cancelled during {_gerund}"
                                                       if _legacy else None),
                                         attestation=_attestation_record(
                                             None, f"Cancelled during {_gerund}"))
                    finally:
                        raise
                anchor_value, anchor_error = None, (
                    f"CancelledError raised by the {_noun}")
            except (asyncio.TimeoutError, TimeoutError):
                anchor_value, anchor_error = None, (
                    f"TimeoutError: {_noun} exceeded {self._anchor_timeout}s")
            except Exception as exc:
                anchor_value, anchor_error = None, redact(_safe_exc_text(exc))
            except BaseException:
                # SystemExit and friends must not leave a sealed entry unjournaled.
                try:
                    with contextlib.suppress(Exception):
                        self._record(scope, "COMMITTED", ts, result,
                                     identity=(entry_id, seq, binding), anchor=None,
                                     anchor_error=(f"BaseException during {_gerund}"
                                                   if _legacy else None),
                                     attestation=_attestation_record(
                                         None, f"BaseException during {_gerund}"))
                finally:
                    raise
            attestation = _attestation_record(anchor_value, anchor_error)

        self._record(scope, "COMMITTED", ts, result, identity=(entry_id, seq, binding),
                     anchor=anchor_value if _legacy else None,
                     anchor_error=anchor_error if _legacy else None,
                     attestation=attestation)
        return result

    def _record(self, scope: str, outcome: str, ts: int, result: Any,
                identity: tuple[str, int, str] | None = None,
                anchor: Any = None, anchor_error: str | None = None,
                attestation: dict | None = None) -> None:
        ref = archive_execution_ref(decision_ref=self._decision_ref, scope=scope,
                                    outcome=outcome, executed_at_ms=ts)
        rec = {"decision_ref": self._decision_ref, "scope": scope, "action_type": ACTION_TYPE,
               "outcome": outcome, "executed_at_ms": ts, "execution_ref": ref}
        if outcome == "COMMITTED" and isinstance(result, dict) and identity is not None:
            # identity holds the values already validated by notarize, not a fresh read.
            _eid, _seq, _binding = identity
            rec["doc_hash"] = scope
            rec["entry_id"] = _eid
            rec["seq"] = _seq
            rec["binding_ref"] = _binding
            if attestation is not None:
                rec["attestation"] = attestation
            if anchor_error is not None:
                rec["anchor_error"] = anchor_error
            elif anchor is not None:
                rec["anchor"] = anchor
            if self._bubble is not None:
                rec["bubble"] = dict(self._bubble)  # snapshot — not a reference
                rec["bubble_forwarded"] = self._bubble_forward
                rec["bubble_channel"] = self._bubble_channel
        self.execution_ref = ref
        self.executions.append(rec)
        if self._on:
            # A listener gets a deep copy and cannot change the outcome: a raising callback
            # would otherwise replace the archive error, or report failure for a sealed write.
            with contextlib.suppress(Exception):
                _ret = self._on(copy.deepcopy(rec))
                if inspect.isawaitable(_ret):
                    # on_execution is synchronous; close a coroutine instead of leaking it
                    _close = getattr(_ret, "close", None)
                    if _close is not None:
                        _close()

    def __getattr__(self, name: str) -> Any:
        client = self.__dict__.get("_c")
        if client is None:
            raise AttributeError(name)
        return getattr(client, name)


def keystone_archive_client(client: Any, *, decision_ref: str,
                            bubble_authority_blob: str | None = None,
                            bubble_habitat: str | None = None,
                            bubble_epoch: int | None = None,
                            clock_ms: Callable[[], int] | None = None,
                            on_execution: Callable[[dict], None] | None = None,
                            anchor: Callable[[dict], Any] | None = None,
                            anchor_timeout: float = 10.0,
                            attest: Any = None) -> KeystoneArchiveClient:
    """Factory: wrap an async archive client, binding every notarize to ``decision_ref``.

    Optional Bubble context: supply ``bubble_authority_blob``, ``bubble_habitat`` and
    ``bubble_epoch`` together (all three or none) to attach a Bubble PQC authority context.
    Supply ``anchor`` with a callable taking the bound facts and returning a SCITT
    receipt to record beside the binding; a raising anchor is recorded as
    ``anchor_error`` and never changes the outcome.
    """
    return KeystoneArchiveClient(client, decision_ref=decision_ref,
                                 bubble_authority_blob=bubble_authority_blob,
                                 bubble_habitat=bubble_habitat,
                                 bubble_epoch=bubble_epoch,
                                 clock_ms=clock_ms, on_execution=on_execution, anchor=anchor,
                                 anchor_timeout=anchor_timeout, attest=attest)
