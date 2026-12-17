"""Finding record shared by every check and by the report renderer."""

from dataclasses import asdict, dataclass, field

# Order used to sort findings in the report, most urgent first.
PRIORITIES = ("high", "medium", "low", "info", "ok", "not-checked")


@dataclass
class Finding:
    """One observation about the domain, with a plain-English fix.

    area:     "email" or "web".
    priority: one of PRIORITIES. "ok" means the check passed;
              "not-checked" means the check could not run or was skipped.
    seen:     what was observed, stated factually.
    why:      why it matters, without overstating the risk.
    fix:      what the firm (or its IT provider) should do; empty if none.
    """

    check: str
    area: str
    priority: str
    title: str
    seen: str
    why: str = ""
    fix: str = ""
    evidence: list = field(default_factory=list)

    def __post_init__(self):
        if self.priority not in PRIORITIES:
            raise ValueError(f"unknown priority {self.priority!r}")

    def to_dict(self):
        """Return a JSON-serialisable dict of this finding."""
        return asdict(self)


def sort_findings(findings):
    """Return findings ordered by priority, then area, then check id."""
    return sorted(findings, key=lambda f: (PRIORITIES.index(f.priority), f.area, f.check))
