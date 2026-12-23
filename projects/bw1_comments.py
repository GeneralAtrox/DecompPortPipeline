"""The comments that bw1-decomp itself writes, by their whole form.

A comment that only starts like one of them is refused: `// BW1W120 dummy var forces ebx` says why a
line was twisted, which belongs into the ledger and not into the source.
"""
from __future__ import annotations

_BUILD = r"BW1(?:W(?:\d{3}|CI)|M(?:\d{3}|CI119))"
_PLACE = r"(?:0x[0-9a-fA-F]{1,8}|[0-9a-fA-F]{8}|null|inlined|purecall)"
_MAC_FRAGMENT = r"(?: \((?:LHCombined Release|HMRuntimeMSL Release|Black & White Support)\))?"
_VERSION = r"!?\s*VERSION_BW1W(?:\d{3}|CI)"
_NAME = r"~?[A-Za-z_]\w*(?:<[\w:*&, ]+>)?\*?"
_ITEM = (
    rf"(?:(?:struct|class|enum|union) )?(?:operator (?:new|delete)(?:\[\])?|{_NAME}(?:::{_NAME})*)"
    r"(?:\([\w:*&,<> ]*\))?"
)
# One plain word could be a name or a reason. These are only ever reasons.
_REASON = (
    r"(?i:match\w*|codegen\w*|quirks?|forc\w+|dummy|regalloc|registers?|schedul\w+|compilers?|optimi\w+"
    r"|e[abcd]x|e[sd]i|e[bs]p|padding|unused|hack\w*|fake\w*|stack|spill\w*)"
)
COMMENTS = (
    # // BW1W120 0083a140 BW1M119 0111ca90 (LHCombined Release)
    rf"//\s*{_BUILD}(?::?\s+{_PLACE}{_MAC_FRAGMENT}(?:\s+{_BUILD}:?\s+{_PLACE}{_MAC_FRAGMENT})*)?",
    # The other end of a version guard.
    rf"//\s*{_VERSION}(?:\s*(?:\|\||&&)\s*{_VERSION})*",
    r"//\s*Inliner IL size: (?:<= )?\d+",
    r"//\s*(?:Forward Declares|Constructors?|Destructors?|Static (?:methods|data|members)"
    r"|Override methods|(?:Non-)?[Vv]irtual methods|Methods|Members)",
    # Why a header is included: /* For LHFileLength, struct LHPoint */
    rf"/\*\s*For (?!.*\b{_REASON}\b)(?:0x[0-9a-fA-F]{{1,8}}|{_ITEM}(?:, {_ITEM})*)\s*\*/",
    r"/\*\s*BW1_DECOMP_[A-Z0-9_]+\s*\*/",
)
