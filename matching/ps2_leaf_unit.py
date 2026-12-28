"""CodeWarrior EE candidates for calls whose leaf bodies are visible to the optimizer."""
import re


def static_leaf(text, key):
    """Extract one previously verified integer leaf from a generated unit."""
    if not re.fullmatch(r"0_[0-9a-f]+", key):
        raise ValueError("expected main image key")
    marker = f"namespace N{key} {{"
    if marker in text:
        if text.count(marker) != 1:
            raise ValueError("ambiguous namespace")
        text, end, _ = text.split(marker)[1].partition("\n}\n}")
        if not end:
            raise ValueError("incomplete namespace")
        text += "\n}\n"
    text = text.removeprefix("typedef int u128 __attribute__((mode(TI)));\n")
    if text.count("me_") != 1 or re.search(r"\bfn\w*_", text):
        raise ValueError("not an isolated leaf")
    label = key[2:]
    text = re.sub(r"\bS_", "S" + label + "_", text)
    text, count = re.subn(rf"^int me_(?:X|{key})\(int a0\) \{{",
                          f"static int fn_{label}(int a0) {{", text, flags=re.M)
    if count != 1:
        raise ValueError("unsupported signature")
    return text.strip() + "\n"


def attach_leaf(caller, leaf):
    """Join the caller and a static definition. Reverify each emitted function."""
    match = re.search(r"^static int (fn_[0-9a-f]+)\(int a0\)", leaf, re.M)
    if not match:
        raise ValueError("missing definition")
    name = match[1]
    caller, n = re.subn(rf"^(?:int|void \*) {name}\(int\);\n", "", caller, flags=re.M)
    if n != 1 or not re.search(rf"\b{name}\(", caller):
        raise ValueError("missing direct call")
    for line in leaf.splitlines():
        if not line.startswith("extern "):
            continue
        caller = caller.replace(line + "\n", "")
        placeholder = re.fullmatch(r"extern struct \{\s+char tail\[64\]; \} (D_\w+);", line)
        if placeholder and f"extern int {placeholder[1]}[];" in caller:
            array = f"extern int {placeholder[1]}[];"
            caller = caller.replace(array + "\n", "")
            leaf = leaf.replace(line, array)
    return leaf + caller


def signed_half_inputs(decoded):
    """Recognize a 16-bit signed extension before any write to the argument."""
    live = set(range(4, 12))
    shifted = {}
    for a in decoded:
        if a[0] == "dsra32" and a[2] in shifted and a[3] == 16:
            yield shifted[a[2]]
        if a[0] in ("sd", "sq", "sw", "swc1", "nop"):
            continue
        if a[0] not in ("addiu", "daddu", "addu", "lui", "ori", "andi", "dsll32",
                        "dsra32", "lw", "lbu", "lh", "sll", "sra", "or"):
            break
        shifted.pop(a[1], None)
        if a[0] == "dsll32" and a[1] and a[2] in live and a[3] == 16:
            shifted[a[1]] = a[2]-4
        live.discard(a[1])


def short_prototypes(text, lookup):
    """Try signed half parameters at direct calls with matching callee evidence."""
    pat = r"^[\w *]+? (fn[0-9]?_[0-9a-f]+)\(([^();\n]+)\);$"
    changes = []
    for decl in re.finditer(pat, text, re.M):
        args = decl[2].split(", ")
        if "..." in args or "int" not in args:
            continue
        for i in signed_half_inputs(lookup(decl[1])):
            if i < len(args) and args[i] == "int":
                args[i] = "short"
        new = ", ".join(args)
        if new != decl[2]:
            changes.append((*decl.span(2), new))
            yield text[:decl.start(2)] + new + text[decl.end(2):]
    if len(changes) > 1:
        for a, b, new in reversed(changes):
            text = text[:a] + new + text[b:]
        yield text


def shared_lookup(text):
    """Keep the selected table slot live across a test and its store."""
    pat = (r"^  if \(\*\(int \*\)(\(\(int\)&D_\w+ \+ t\d+\)) (== 0|>= 0)\) "
           r"(\{ \} else \{|\{)\n  \*\(int \*\)\1 = ")
    return re.sub(pat, r"  int *slot = (int *)\1;\n  if (*slot \2) \3\n  *slot = ", text, flags=re.M)


def lookup_exits(text):
    """Generate an explicit return after the second successful lookup."""
    pattern = (r"(  if \((t\d+) != 0\) \{\n  \2->m\w+ = [^;]+;\n)"
               r"  \}\n  \}\n  return \(int\)\2;\n\}\s*\Z")
    changed = re.sub(pattern, r"\1  return (int)\2;\n  }\n  }\n  return (int)\2;\n}\n", text)
    if changed != text:
        yield changed
        mask = r"\(\(unsigned long long\)\(\(long long\)(t\d+->m\w+) << 40\) >> 40\)"
        masked = re.sub(mask, r"(\1 & 0xffffff)", changed)
        if masked != changed:
            yield masked


def lookup_failure(text):
    """Try a common error path after a missing table or an unsuccessful lookup."""
    pattern = (r"(  if \((t\d+) != 0\) \{\n  \2->m\w+ = [^;]+;\n)"
               r"  \}\n  \} else \{\n(  fn_\w+\(&D_\w+\);\n)  \}\n  \}\n\}\s*\Z")
    return re.sub(pattern, r"\1  return;\n  }\n  }\n\3  }\n}\n", text)
