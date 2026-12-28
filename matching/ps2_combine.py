"""Compose EE source transformations while retaining full-body verification."""
import re

from matching.ps2_index_steps import address_variants
from matching.ps2_initializers import aggregate_initializers


def returned_flag(text):
    """An integer temporary assigned only zero and one may carry a bool result."""
    tail = re.search(r"^  return (t\d+);\n}\s*\Z", text, re.M)
    if not tail or not re.search(r"^int me_X\(", text, re.M):
        return
    name = tail[1]
    decl = f"  int {name};"
    stores = re.findall(rf"^  {name} = ([01]);$", text, re.M)
    if (set(stores) != {"0", "1"} or decl not in text
            or len(re.findall(rf"\b{name}\b", text)) != 2 + len(stores)):
        return
    if any(x not in ("0", "1", name) for x in re.findall(r"^  return (.*);$", text, re.M)):
        return
    yield text.replace(decl, f"  bool {name};").replace("int me_X(", "bool me_X(")


def staged_addresses(text):
    """Materialize the indexed base after computing the separate byte scale."""
    if "goto " in text or "eeBase" in text:
        return
    pattern = re.compile(
        r"^(  int eeScale(\d+) = \([at]\d+ \* \d+\);\n)"
        r"(  t\d+ = \(struct S_\w+ \*\)\()"
        r"(\(int\)&(?:D\d*_[0-9a-f]+|[at]\d+->m[0-9a-f]+)\[[at]\d+\])"
        r" \+ eeScale\2\);$", re.M)
    result, n = pattern.subn(
        r"\1  int eeBase\2 = \4;\n\3eeBase\2 + eeScale\2);", text)
    if n:
        yield result


def composed_candidates(text):
    for base in [text, *aggregate_initializers(text)]:
        for t in returned_flag(base):
            yield "returned_flag", t
        if " * " in base and "(int)&" in base:
            for name, scaled in address_variants(base):
                for t in staged_addresses(scaled):
                    yield name + "_base", t
