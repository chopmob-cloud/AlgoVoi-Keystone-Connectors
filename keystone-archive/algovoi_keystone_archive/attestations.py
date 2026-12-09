"""Attestation back-ends for algovoi-keystone-archive.

Keystone binds a commerce decision to an execution, and the archive binds that execution to a
sealed storage entry. An attestation adds a third, optional link: proof that the binding was
registered somewhere the caller trusts. Several standards do that job -- a SCITT Transparency
Service, a Rekor transparency log, an RFC 3161 timestamp authority -- and none of them should be
baked into the connector. This module keeps the choice at configuration time.

Design rules, all of which the tests pin:

* **A back-end is injected, never imported.** A back-end is a mapping describing one of the kinds
  below; the network machinery arrives as a caller-supplied callable. The connector therefore
  carries no SCITT, Rekor or TSA dependency, and no credential ever passes through it.
* **An attestation is an attestation, not a gate.** A failure, timeout or cancellation is
  recorded beside the binding; the sealed write keeps the verdict it already earned.
* **Errors are typed; transport failures are recorded.** A bad spec, or a mapping/sequence
  that raises while being read, surfaces as :class:`AttestationError` so a caller can validate
  with one ``except`` clause. A transport callable that raises is not an input error: the caller
  records its original type and text (``anchor_error`` / the attestation's ``error`` field) and
  never sees it raised.
* **The target is the binding, not a copy of it.** Every back-end receives the same validated
  facts and the same digest the record carries in ``binding_ref``, so a verifier compares one
  value rather than trusting a narrative.
* **Several options, one deadline.** A chain tries its back-ends in order and records each
  attempt, and the caller still bounds the whole thing with a single timeout.
"""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import Callable, Mapping
from typing import Any

__all__ = [
    "AttestationError",
    "AttestationTarget",
    "CallableBackend",
    "ChainBackend",
    "RekorBackend",
    "Rfc3161Backend",
    "ScittBackend",
    "make_attestation",
    "redact",
]


class AttestationError(Exception):
    """A back-end spec was malformed, or a back-end refused the target."""


# Runs of 32+ token-ish characters, and URL query strings, are the two places a credential
# usually leaks into an error message. Both are masked before anything is recorded.
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_\-]{32,}")
_QUERY = re.compile(r"\?[^\s\"']*")
_USERINFO = re.compile(r"//[^/@\s]+@")


def _copy_plain(value: Any, _budget: list | None = None, _depth: int = 0) -> Any:
    """Copy plain containers, at any depth, under a node budget.

    Facts are built by the adapter from strings, ints and at most one nested mapping, and a
    receipt is whatever a transport returned. Both are rebuilt here so no caller- or
    transport-owned object is handed back by reference, and the budget stops a shared-child
    structure expanding exponentially. Anything that is not a plain container is refused rather
    than shared.
    """
    if _budget is None:
        _budget = [20000]
    if _depth > 64:
        # The node budget alone would let the interpreter hit its recursion limit first, which
        # escapes as RecursionError rather than the documented type.
        raise AttestationError("attestation value nested too deeply")
    _budget[0] -= 1
    if _budget[0] < 0:
        raise AttestationError("attestation value too large")
    if value is None or type(value) in (bool, int, float, str, bytes):
        return value
    if isinstance(value, Mapping):
        out = {}
        try:
            # A Mapping controls __iter__, keys() and __getitem__; any of them may raise, and a
            # raw KeyError or RuntimeError escaping here would break the module's error contract.
            items = dict(value).items()
        except Exception as exc:
            raise AttestationError(
                f"attestation value is not readable: {type(exc).__name__}") from exc
        for key, item in items:
            # Keys are copied too: an exotic or mutable key would otherwise be shared, and a
            # non-scalar one is not a usable mapping key once rebuilt.
            plain_key = _copy_plain(key, _budget, _depth + 1)
            if not isinstance(plain_key, (str, int, float, bool, bytes, type(None))):
                raise AttestationError("mapping keys must be plain scalars")
            out[plain_key] = _copy_plain(item, _budget, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        try:
            items = list(value)
        except Exception as exc:
            raise AttestationError(
                f"attestation value is not readable: {type(exc).__name__}") from exc
        return [_copy_plain(item, _budget, _depth + 1) for item in items]
    raise AttestationError(f"{type(value).__name__} is not plain data")


def _exc_text(exc: BaseException) -> str:
    """Type and message, without trusting the exception's own __str__."""
    try:
        return f"{type(exc).__name__}: {exc}"
    except BaseException:
        return f"{type(exc).__name__}: <unprintable>"


def redact(text: str, limit: int = 400) -> str:
    """Mask token-like runs and URL queries, then truncate. Never raises."""
    try:
        cleaned = _USERINFO.sub("//<redacted>@", str(text))
        cleaned = _QUERY.sub("?<redacted>", cleaned)
        cleaned = _TOKEN_RUN.sub("<redacted>", cleaned)
        return cleaned[:limit]
    except BaseException:                      # a hostile __str__ must not escape
        return "<unprintable>"


async def _invoke(fn, *args, **kwargs):
    """Call an injected callable off the event loop; await it if it returns an awaitable."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args, **kwargs)
    value = await asyncio.to_thread(fn, *args, **kwargs)
    if inspect.isawaitable(value):
        value = await value
    return value


def _check_name(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise AttestationError("a back-end name must be a non-empty string")
    return name


class AttestationTarget:
    """What a back-end is asked to attest: the validated facts and the binding digest."""

    __slots__ = ("digest", "facts")

    def __init__(self, digest: str, facts: Mapping[str, Any]) -> None:
        if not isinstance(facts, Mapping):
            raise AttestationError("attestation facts must be a mapping")
        self.digest = _bare(digest)
        # Copied first, then validated on the copy: a Mapping that answers differently on each
        # read must not show one binding_ref here and another to a back-end.
        copied = _copy_plain(facts)
        if "binding_ref" not in copied:
            raise AttestationError("attestation facts must carry binding_ref")
        if _bare(copied["binding_ref"]) != self.digest:
            raise AttestationError("attestation target must equal facts['binding_ref']")
        # Every back-end gets its own copy of the whole thing, at every depth: a chain member
        # must not rewrite what the next one attests, and a worker thread that outlives a
        # timeout must not rewrite anything either.
        self.facts = copied

    def copy(self) -> "AttestationTarget":
        """A private target for one back-end: a chain member must not rewrite what the
        next member attests, and a worker thread that outlives a timeout must not either."""
        return AttestationTarget(self.digest, self.facts)

    def __repr__(self) -> str:                 # no facts in the repr: logs leak
        return f"AttestationTarget(digest={self.digest!r})"


class CallableBackend:
    """The escape hatch: any callable that takes the facts and returns a receipt.

    Sync callables run in a worker thread; async ones are awaited. This is the only back-end
    that does not require a transport, which is why it is the one adapters reach for first.
    """

    kind = "callable"

    def __init__(self, fn: Callable[[Mapping[str, Any]], Any], name: str | None = None) -> None:
        if not callable(fn):
            raise AttestationError("callable back-end needs a callable")
        self._fn = fn
        self.name = _check_name("callable" if name is None else name)

    async def attest(self, target: AttestationTarget) -> Mapping[str, Any] | None:
        # Off the loop: a transparency client that blocks on a socket must never hold the event
        # loop, or the caller's timeout could not fire. It gets its own copy of the facts, so a
        # worker thread that outlives a timeout cannot rewrite what is stored or what a later
        # call sees.
        raw = await _invoke(self._fn, target.copy().facts)
        value = _copy_plain(raw)
        if not value:
            # Every sibling back-end rejects an empty result; a callable that silently no-ops
            # must not be journalled as an attestation.
            raise AttestationError("callable returned no receipt")
        return value


class ScittBackend:
    """A SCITT Transparency Service: build a statement, ask the service to register it.

    Two shapes, and the difference matters. By default this uses AlgoVoi's internal model -- the
    ``bind`` statement kind with the fields Bubble's schema expects -- which says nothing about
    the standard the operator's own SCITT module uses: Bubble keeps its own vocabulary and its
    own schema, and nothing here imports it. A project whose statement shape differs supplies
    ``build``, a callable receiving the target and returning its own statement, and then this
    back-end is standard-neutral rather than AlgoVoi-shaped.

    ``make_statement`` and ``register`` are injected either way, so the package carries no SCITT
    dependency and no credential.
    """

    kind = "scitt"

    def __init__(self, make_statement: Callable[..., Any] | None = None,
                 register: Callable[..., Any] | None = None, *, issuer: str | None = None,
                 suite_id: str | None = None, statement_kind: str = "bind",
                 build: Callable[[AttestationTarget], Any] | None = None,
                 name: str = "scitt") -> None:
        if not callable(register):
            raise AttestationError("scitt back-end needs a callable register")
        if build is not None:
            # A custom statement shape replaces the internal model entirely: no kind, issuer or
            # suite id is imposed on it.
            if not callable(build):
                raise AttestationError("scitt back-end build must be callable")
        else:
            if not callable(make_statement):
                raise AttestationError("scitt back-end needs a callable make_statement")
            if not isinstance(issuer, str) or not issuer:
                raise AttestationError("scitt back-end needs a non-empty issuer")
            if not isinstance(suite_id, str) or not suite_id:
                raise AttestationError("scitt back-end needs a non-empty suite_id")
            if not isinstance(statement_kind, str) or not statement_kind:
                raise AttestationError("scitt back-end needs a non-empty statement_kind")
        self._make_statement = make_statement
        self._register = register
        self._issuer = issuer
        self._suite_id = suite_id
        self._kind = statement_kind
        self._build = build
        self.name = _check_name(name)

    def _fields(self, facts: Mapping[str, Any], digest: str) -> dict[str, Any]:
        """AlgoVoi's internal statement fields, or AttestationError if the facts cannot carry them."""
        try:
            fields: dict[str, Any] = {
                "iss": self._issuer,
                "suite_id": self._suite_id,
                # Exact types: a str subclass can lie about equality, and a reference into the
                # facts would let a builder rewrite what a later call attests.
                "action_type": _plain_str(facts["action_type"], "action_type"),
                "outcome": _plain_str(facts["outcome"], "outcome"),
                "decision_ref": _bare(facts["decision_ref"]),
                "execution_ref": _bare(facts["execution_ref"]),
                "binding_ref": _bare(digest),
                "ts": int(facts["executed_at_ms"]) // 1000,
            }
            # era/habitat exist only when a Bubble authority context was bound: a statement must
            # carry the epoch the authority was valid under, and nothing invents one.
            if "era" in facts:
                era = facts["era"]
                if type(era) is not int:
                    raise AttestationError("era must be an exact int")
                fields["era"] = era
            if "habitat" in facts:
                fields["habitat"] = _bare(facts["habitat"])
        except AttestationError:
            raise
        except Exception as exc:
            # A back-end refusal the connector can record, not a KeyError out of the middle of it.
            raise AttestationError(
                f"binding facts are not usable for a statement: {type(exc).__name__}") from exc
        if "era" not in fields:
            raise AttestationError(
                "a bind statement needs the Bubble era; bind an authority context first")
        return fields

    async def attest(self, target: AttestationTarget) -> Mapping[str, Any] | None:
        if self._build is not None:
            statement = await _invoke(self._build, target.copy())
            if not isinstance(statement, Mapping):
                raise AttestationError("custom statement builder returned no statement")
            # Copied before anything asks it for truthiness: a Mapping controls its own __len__.
            statement = _copy_plain(statement)
            if not statement:
                raise AttestationError("custom statement builder returned no statement")
        else:
            fields = self._fields(target.facts, target.digest)
            statement = await _invoke(self._make_statement, self._kind, **fields)
            if not isinstance(statement, Mapping):
                raise AttestationError("make_statement returned no statement")
            statement = _copy_plain(statement)
            if not statement:
                raise AttestationError("make_statement returned no statement")
        # Digest before registering: a service that rewrites the statement in place would
        # otherwise leave a digest describing something it never saw.
        statement_digest = _digest(statement)
        receipt = await _invoke(self._register, statement)
        if isinstance(receipt, Mapping):
            receipt = _copy_plain(receipt)
        if not isinstance(receipt, Mapping) or not receipt:
            raise AttestationError("scitt register returned no receipt")
        return {"statement": statement_digest, "receipt": receipt}



class RekorBackend:
    """A sigstore Rekor transparency entry over the binding digest.

    ``submit(entry)`` performs the HTTP exchange and returns the log response. The entry is a
    hashedrekord-style claim: the digest, and nothing else about the document.
    """

    kind = "rekor"

    def __init__(self, submit: Callable[[Mapping[str, Any]], Any], *, name: str = "rekor") -> None:
        if not callable(submit):
            raise AttestationError("rekor back-end needs a callable submit")
        self._submit = submit
        self.name = _check_name(name)

    async def attest(self, target: AttestationTarget) -> Mapping[str, Any] | None:
        entry = {
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": _bare(target.digest)}}},
        }
        response = await _invoke(self._submit, entry)
        if isinstance(response, Mapping):
            response = _copy_plain(response)
        if not isinstance(response, Mapping) or not response:
            raise AttestationError("rekor submit returned no log entry")
        return {"entry": response}


class Rfc3161Backend:
    """An RFC 3161 timestamp over the binding digest.

    ``submit(imprint)`` performs the TSA exchange and returns the timestamp token. Only the
    digest leaves the process: the timestamp commits to the binding, not the document.
    """

    kind = "rfc3161"

    def __init__(self, submit: Callable[[Mapping[str, Any]], Any], *, algorithm: str = "sha256",
                 name: str = "rfc3161") -> None:
        if not callable(submit):
            raise AttestationError("rfc3161 back-end needs a callable submit")
        algorithm = _plain_str(algorithm, "rfc3161 algorithm")
        if algorithm != "sha256":
            raise AttestationError("only sha256 imprints are supported")
        self._submit = submit
        self.name = _check_name(name)

    async def attest(self, target: AttestationTarget) -> Mapping[str, Any] | None:
        imprint = {"algorithm": "sha256", "digest": _bare(target.digest)}
        token = await _invoke(self._submit, imprint)
        if type(token) in (str, bytes):
            if not token:
                # An empty token is a non-attestation, not an empty success.
                raise AttestationError("rfc3161 submit returned no token")
            return {"token": token}
        # Anything else must be a statement-like mapping: a timestamp token is a string, and a
        # truthy scalar or list is not an attestation. Copied first, so a hostile Mapping gives
        # AttestationError rather than whatever it raises.
        if not isinstance(token, Mapping):
            raise AttestationError("rfc3161 submit returned no token")
        return {"token": _digest(_copy_plain(token))}


class ChainBackend:
    """Try several back-ends in order. Every attempt is reported, successes and failures.

    ``require="any"`` (default) stops at the first receipt; ``require="all"`` asks every back-end
    and reports FAILED if any of them failed. Nothing here raises for a back-end failure: the
    report comes back as data so the caller can record it, and the sealed write still stands.
    """

    kind = "chain"

    def __init__(self, backends, *, require: str = "any", name: str | None = None) -> None:
        try:
            specs = list(backends)
        except Exception as exc:
            raise AttestationError(f"chain back-end needs a sequence of back-ends: {type(exc).__name__}") from exc
        prepared = []
        for spec in specs:
            member = make_attestation(spec)
            if member is None:
                # None means "no attestation" at the top level; inside a chain it is a hole.
                raise AttestationError("a chain member cannot be None")
            prepared.append(member)
        if not prepared:
            raise AttestationError("chain back-end needs at least one back-end")
        require = _plain_str(require, "chain require")
        if require not in ("any", "all"):
            raise AttestationError("chain require must be 'any' or 'all'")
        # Labels are local: renaming a caller's instance would retroactively rename it inside
        # another chain's report.
        labels: list[str] = []
        seen: dict[str, int] = {}
        for backend in prepared:
            count = seen.get(backend.name, 0)
            seen[backend.name] = count + 1
            label = backend.name if not count else f"{backend.name}#{count}"
            while label in labels:                 # an explicit "x#1" may already be taken
                label += "'"
            labels.append(label)
        self._backends = prepared
        self._labels = labels
        self._require = require
        self.name = ("chain[" + ",".join(labels) + "]" if name is None
                     else _check_name(name))

    async def attest(self, target: AttestationTarget) -> Mapping[str, Any] | None:
        attempts: list[dict[str, Any]] = []
        receipts: dict[str, Any] = {}
        failures = 0
        for label, backend in zip(self._labels, self._backends):
            try:
                receipt = await backend.attest(target.copy())
                if isinstance(receipt, Mapping):
                    # Copied inside the try: a report too large to rebuild, or one that raises
                    # from __len__, is a failure of this member rather than an exception
                    # escaping the chain's promise that it reports.
                    receipt = _copy_plain(receipt)
                if not isinstance(receipt, Mapping) or not receipt:
                    # A back-end that returns nothing usable has not attested anything; saying
                    # OK here would dress a silent non-attestation up as evidence.
                    raise AttestationError("back-end returned no usable receipt")
                if receipt.get("status") == "FAILED":
                    # A nested chain reports its failures as data. Treating that as a receipt
                    # would report an attestation that never happened, but discarding the report
                    # would hide which part of the chain failed and why.
                    failures += 1
                    attempts.append({"backend": label, "status": "FAILED",
                                     "error": "back-end reported failure", "report": receipt})
                    continue
            except Exception as exc:
                failures += 1
                attempts.append({"backend": label, "status": "FAILED",
                                 "error": redact(_exc_text(exc))})
                continue
            attempts.append({"backend": label, "status": "OK"})
            receipts[label] = receipt          # already a private copy
            if self._require == "any":
                break
        # Attempts and receipts are built fresh on every call and nothing stores them, so
        # they are handed back as they are rather than copied for no reason.
        return {"attempts": attempts,
                "receipts": receipts,
                "status": "FAILED" if failures and (self._require == "all" or not receipts)
                else "OK"}


def _plain_str(value: Any, field: str) -> str:
    """An exact str, or AttestationError: a subclass can lie about equality downstream."""
    if type(value) is not str or not value:
        raise AttestationError(f"{field} must be a non-empty string")
    return value


def _bare(digest: Any) -> str:
    """A published ``sha256:<hex>`` ref reduced to bare lowercase hex."""
    if type(digest) is not str:
        # Exact str only: a subclass can answer startswith and __getitem__ for itself.
        raise AttestationError("a digest must be a string")
    value = digest[7:] if digest.startswith("sha256:") else digest
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise AttestationError("a digest must be 64 lowercase sha256 hex characters")
    return value


def _digest(value: Any) -> str:
    """Content address of a statement, for records that cannot carry the statement itself."""
    import hashlib
    import json

    try:
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        # No default=str: a set or an object would digest by its repr, which is not stable
        # across processes, so the recorded digest could never be reproduced.
        raise AttestationError(
            f"statement is not canonical JSON: {type(exc).__name__}") from exc
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def make_attestation(spec: Any):
    """Build a back-end from a configuration mapping, or from a bare callable.

    ``None`` means no attestation. A callable is shorthand for ``{"kind": "callable"}``, which
    keeps the older ``anchor=`` wiring working. Anything unrecognised fails here, at
    construction time, rather than on the first sealed write.
    """
    if spec is None:
        return None
    if isinstance(spec, (CallableBackend, ScittBackend, RekorBackend, Rfc3161Backend,
                         ChainBackend)):
        return spec
    if callable(spec):
        return CallableBackend(spec)
    if not isinstance(spec, Mapping):
        raise AttestationError("an attestation spec must be a mapping or a callable")
    # Guard the reads: a hostile Mapping controls __getitem__, keys(), items() and __iter__,
    # any of which may raise. Config values (callables, URLs) are passed through by reference;
    # only the act of reading them is guarded.
    try:
        kind = spec.get("kind")
        body = {k: v for k, v in spec.items() if k != "kind"}
    except Exception as exc:
        raise AttestationError(f"attestation spec is not readable: {type(exc).__name__}") from exc
    builders = {"callable": CallableBackend, "scitt": ScittBackend, "rekor": RekorBackend,
                "rfc3161": Rfc3161Backend, "chain": ChainBackend}
    try:
        builder = builders[kind]
    except Exception:
        # Covers KeyError (unknown kind), TypeError (unhashable), and hostile
        # __hash__/__eq__ that raise. All are configuration errors, not crashes.
        raise AttestationError(f"unknown attestation kind {type(kind).__name__}") from None
    try:
        return builder(**body)
    except AttestationError:
        raise
    except TypeError as exc:
        # A typo'd key or a missing argument is a configuration error like any other; it must
        # arrive as the documented type so callers can validate with one except clause.
        raise AttestationError(
            f"{type(kind).__name__} back-end rejected its configuration: {exc}") from exc
    except Exception as exc:
        # Hostile __eq__/__hash__/__repr__ on config values can raise anything; convert
        # so the caller's single except clause still works.
        raise AttestationError(
            f"{type(kind).__name__} back-end construction failed: {type(exc).__name__}") from exc
