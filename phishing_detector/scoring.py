"""Turn fired signals into one score and a verdict."""

from __future__ import annotations

from dataclasses import dataclass

from .signals import Signal, analyse

LEVELS = (
    (50, "likely phishing"),
    (20, "suspicious"),
    (0, "low risk"),
)


@dataclass
class Verdict:
    url: str
    score: int
    level: str
    signals: list[Signal]

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "score": self.score,
            "level": self.level,
            "signals": [signal.as_dict() for signal in self.signals],
        }

    def explain(self) -> str:
        lines = [f"{self.url}", f"  score {self.score}/100 - {self.level}"]
        if not self.signals:
            lines.append("  no heuristic fired")
        for signal in sorted(self.signals, key=lambda s: -s.weight):
            lines.append(f"  [+{signal.weight:2d}] {signal.name}: {signal.detail}")
        return "\n".join(lines)


def score(url: str, signals: list[Signal] | None = None) -> Verdict:
    """Add up the weights, cap at 100 and pick a level."""
    signals = analyse(url) if signals is None else signals
    total = min(100, sum(signal.weight for signal in signals))
    level = next(name for threshold, name in LEVELS if total >= threshold)
    return Verdict(url=url, score=total, level=level, signals=signals)
