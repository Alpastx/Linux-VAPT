from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from linvapt.config import ScanConfig
    from linvapt.finding import Finding
    from linvapt.utils.remote import Executor


class BaseScanner(ABC):
    """
    Abstract base class for all scanner modules.

    Subclasses implement `run()` and return a list of Finding objects.
    If a required tool is missing, `run()` should return [] after logging a warning.

    The `executor` attribute abstracts local vs. remote command execution and
    file reading. Set it to a RemoteExecutor to scan a remote host over SSH.
    """

    #: Human-readable name used in logs and reports
    name: str = "UnnamedScanner"

    #: Category tag applied to all findings produced by this scanner
    category: str = "General"

    def __init__(self, config: "ScanConfig", executor: "Executor | None" = None) -> None:
        self.config = config
        if executor is None:
            from linvapt.utils.remote import LocalExecutor
            executor = LocalExecutor()
        self.executor = executor

    @abstractmethod
    def run(self) -> list["Finding"]:
        """Execute the scan and return findings. Must not raise."""
        ...

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name!r} target={self.executor.target_host!r}>"
