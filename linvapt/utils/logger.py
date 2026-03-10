import logging
import sys

from rich.logging import RichHandler


def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Return a logger with Rich console formatting."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = RichHandler(
            rich_tracebacks=True,
            markup=True,
            show_path=False,
        )
        handler.setLevel(level)
        logger.addHandler(handler)
        logger.setLevel(level)
    return logger


def set_global_level(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.getLogger("linvapt").setLevel(level)
    for handler in logging.getLogger("linvapt").handlers:
        handler.setLevel(level)
