from enum import IntEnum


class Severity(IntEnum):
    """Vulnerability severity levels — higher value = more severe."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def label(self) -> str:
        return self.name

    def color(self) -> str:
        """Rich markup color for console output."""
        return {
            Severity.LOW: "bright_blue",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
            Severity.CRITICAL: "bold red",
        }[self]

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        mapping = {
            "low": cls.LOW,
            "medium": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL,
        }
        try:
            return mapping[value.lower()]
        except KeyError:
            raise ValueError(f"Unknown severity: {value!r}. Choose from: {list(mapping)}")
