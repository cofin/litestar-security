"""Runtime execution ports shared by the security components.

These are service ports rather than configuration: a worker budget, a metrics
sink, and the bridge that runs an application's blocking implementation off the
event loop. They live below `config` so that the account services and the token
providers can depend on them without depending on configuration, which in turn
lets configuration reach the account services without a cycle.

`litestar_security.config` re-exports every name here, which is the documented
import path.
"""

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from functools import partial
from math import isfinite
from time import perf_counter
from typing import Generic, Protocol, TypeVar, runtime_checkable
from weakref import WeakKeyDictionary

from litestar.exceptions import ImproperlyConfiguredException

from litestar_security._internal import FrozenDict
from litestar_security._typing import Self

__all__ = (
    "BlockingCallRunner",
    "BlockingIntegration",
    "NoOpSecurityMetrics",
    "SecurityMetrics",
    "WorkerLimiter",
    "WorkerLimits",
    "run_in_worker",
    "run_shielded",
    "run_with_timeout",
)

SyncT = TypeVar("SyncT")
ResultT = TypeVar("ResultT")
_EMPTY_METRIC_ATTRIBUTES: Mapping[str, str] = FrozenDict({})
_MAXIMUM_WORKER_TOKENS = 1_024


@dataclass(slots=True)
class _LoopLimiterState:
    semaphore: asyncio.Semaphore
    borrowed: int = 0

    def release(self) -> None:
        if self.borrowed <= 0:
            msg = "Cannot release an unacquired worker limiter token"
            raise RuntimeError(msg)
        self.borrowed -= 1
        self.semaphore.release()


@dataclass(frozen=True, slots=True)
class WorkerLimiter:
    """Bounded loop-safe asyncio concurrency limiter for off-loop blocking calls."""

    total_tokens: int
    _loops: WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopLimiterState] = field(
        default_factory=WeakKeyDictionary, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        """Validate finite positive token capacity."""
        if self.total_tokens.__class__ is not int or not 1 <= self.total_tokens <= _MAXIMUM_WORKER_TOKENS:
            msg = "Security worker limiter must have finite bounded capacity"
            raise ImproperlyConfiguredException(detail=msg)

    @property
    def borrowed_tokens(self) -> int:
        """Return the number of worker slots currently acquired on the active loop or worker threads."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return sum(state.borrowed for owner_loop, state in list(self._loops.items()) if not owner_loop.is_closed())
        state = self._loops.get(loop)
        return 0 if state is None else state.borrowed

    async def acquire(self) -> None:
        """Acquire one worker slot on the active event loop."""
        await self._acquire_state()

    def release(self) -> None:
        """Release one acquired worker slot on the active event loop."""
        self._loop_state().release()

    async def __aenter__(self) -> Self:
        """Acquire one worker slot on context entry."""
        await self.acquire()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Release the acquired worker slot on context exit."""
        self.release()

    def _loop_state(self) -> _LoopLimiterState:
        loop = asyncio.get_running_loop()
        state = self._loops.get(loop)
        if state is None:
            state = _LoopLimiterState(asyncio.Semaphore(self.total_tokens))
            self._loops[loop] = state
        return state

    async def _acquire_state(self) -> _LoopLimiterState:
        state = self._loop_state()
        await state.semaphore.acquire()
        state.borrowed += 1
        return state


async def run_with_timeout(awaitable: Awaitable[ResultT], timeout: float) -> ResultT:
    """Await ``awaitable`` within ``timeout`` seconds, raising builtin ``TimeoutError``."""
    try:
        return await asyncio.wait_for(awaitable, timeout=timeout)
    except asyncio.TimeoutError as exc:
        raise TimeoutError from exc


async def run_shielded(awaitable: Awaitable[ResultT]) -> ResultT:
    """Await ``awaitable`` to completion before propagating task cancellation."""
    task = asyncio.ensure_future(awaitable)
    cancelled = False
    while True:
        try:
            result = await asyncio.shield(task)
        except asyncio.CancelledError:  # noqa: PERF203
            cancelled = True
        else:
            if cancelled:
                raise asyncio.CancelledError
            return result


async def run_in_worker(
    function: Callable[..., ResultT],
    /,
    *args: object,
    limiter: WorkerLimiter,
    timeout: float | None = None,
    abandon_on_cancel: bool = False,
    **kwargs: object,
) -> ResultT:
    """Run one blocking callable off the event loop under ``limiter``."""
    call = partial(function, *args, **kwargs)
    deadline = perf_counter() + timeout if timeout is not None else None
    if timeout is not None:
        state = await run_with_timeout(limiter._acquire_state(), timeout)  # noqa: SLF001
    else:
        state = await limiter._acquire_state()  # noqa: SLF001
    if not abandon_on_cancel:
        try:
            return await run_shielded(asyncio.to_thread(call))
        finally:
            state.release()
    thread_task: asyncio.Task[ResultT] = asyncio.create_task(asyncio.to_thread(call))

    def _finish_abandoned(done: asyncio.Task[ResultT]) -> None:
        state.release()
        if not done.cancelled():
            with suppress(Exception):
                done.exception()

    thread_task.add_done_callback(_finish_abandoned)
    if deadline is not None:
        remaining = max(0.0, deadline - perf_counter())
        return await run_with_timeout(asyncio.shield(thread_task), remaining)
    return await asyncio.shield(thread_task)


@dataclass(frozen=True, slots=True)
class BlockingIntegration(Generic[SyncT]):
    """Mark one explicitly synchronous application integration for startup normalization.

    Args:
        implementation: The complete synchronous feature protocol.
    """

    implementation: SyncT = field(repr=False)


@dataclass(slots=True)
class BlockingCallRunner:
    """Submit explicit blocking feature operations through one finite worker budget."""

    limiter: WorkerLimiter = field(default_factory=lambda: WorkerLimiter(8), repr=False)

    async def run(self, function: Callable[..., ResultT], /, *args: object, **kwargs: object) -> ResultT:
        """Run one complete blocking operation without abandoning an in-flight mutation.

        Args:
            function: The synchronous atomic operation.
            *args: Positional arguments forwarded to the operation.
            **kwargs: Keyword arguments forwarded to the operation.

        Returns:
            The operation result after its worker job completes.
        """
        return await run_in_worker(partial(function, *args, **kwargs), limiter=self.limiter, abandon_on_cancel=False)


@runtime_checkable
class SecurityMetrics(Protocol):
    """Vendor-neutral synchronous metric sink that must not block."""

    def increment(self, name: str, *, attributes: Mapping[str, str] = _EMPTY_METRIC_ATTRIBUTES) -> None:
        """Increment one security counter.

        Args:
            name: The counter name.
            attributes: Dimensions to record with the increment.
        """
        ...  # pragma: no cover

    def observe(self, name: str, value: float, *, attributes: Mapping[str, str] = _EMPTY_METRIC_ATTRIBUTES) -> None:
        """Observe one security duration or size.

        Args:
            name: The measurement name.
            value: The observed value.
            attributes: Dimensions to record with the observation.
        """
        ...  # pragma: no cover


@dataclass(frozen=True, slots=True)
class NoOpSecurityMetrics:
    """Default metric sink with zero vendor or runtime overhead."""

    def increment(self, name: str, *, attributes: Mapping[str, str] = _EMPTY_METRIC_ATTRIBUTES) -> None:
        """Ignore a counter.

        Args:
            name: The counter name.
            attributes: Dimensions to record with the increment.
        """

    def observe(self, name: str, value: float, *, attributes: Mapping[str, str] = _EMPTY_METRIC_ATTRIBUTES) -> None:
        """Ignore an observation.

        Args:
            name: The measurement name.
            value: The observed value.
            attributes: Dimensions to record with the observation.
        """


@dataclass(frozen=True, slots=True)
class WorkerLimits:
    """Paired dedicated limiters that components may share as one worker budget."""

    network_tokens: int = 8
    crypto_tokens: int = 32
    timeout: float = 10.0
    network_limiter: WorkerLimiter = field(init=False, repr=False, compare=False)
    crypto_limiter: WorkerLimiter = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Build dedicated limiters once after validating finite bounds."""
        for value in (self.network_tokens, self.crypto_tokens):
            if value.__class__ is not int or not 1 <= value <= _MAXIMUM_WORKER_TOKENS:
                msg = "Security worker limits must be positive bounded integers"
                raise ImproperlyConfiguredException(detail=msg)
        if self.timeout.__class__ not in {int, float} or not isfinite(self.timeout) or self.timeout <= 0:
            msg = "Security worker timeout must be finite and positive"
            raise ImproperlyConfiguredException(detail=msg)
        object.__setattr__(self, "timeout", float(self.timeout))
        object.__setattr__(self, "network_limiter", WorkerLimiter(self.network_tokens))
        object.__setattr__(self, "crypto_limiter", WorkerLimiter(self.crypto_tokens))
