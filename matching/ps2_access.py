"""Recover typed call results and indexed fields in CodeWarrior EE source candidates."""
import re


def _receiver(text, var):
    match = re.search(rf"struct (S_\w+) \*{var}\b", text)
    if match:
        return re.search(rf"^struct {match[1]} \{{ ([^\n]*) \}};", text, re.M)


def paired_indices(text):
    """Two identical index calls may be arguments to a single outer call."""
    pattern = re.compile(
        r"^  (t\d+) = \(struct (S_\w+) \*\)&([at]\d+)->m0\[(fn\d*_[a-f0-9]+\(\3\))\];\n"
        r"  (t\d+) = \4;\n  (fn\d*_[a-f0-9]+)\(\1->(m[0-9a-f]+), \5\);$", re.M)
    edits = []
    for m in pattern.finditer(text):
        ptr, typ, obj, index, arg, fn, field = m.groups()
        owner = _receiver(text, obj)
        if not owner or not re.search(rf"\bint {field}\[\d+\];", owner[1]):
            continue
        array = re.search(r"struct (S_\w+) m0\[\d+\];", owner[1])
        if not array or f"struct {array[1]} {{ char pad0[4]; }};" not in text:
            continue
        if not re.search(rf"^void {fn}\(void \*, int\);$", text, re.M):
            continue
        if any(len(re.findall(rf"\b{v}\b", text)) != 3 for v in (ptr, arg)):
            continue
        edits.append((m, f"  {fn}((void *){obj}->{field}[{index}], {index});",
                      (f"  struct {typ} *{ptr};\n", f"  int {arg};\n")))
    if edits:
        for m, call, _ in reversed(edits):
            text = text[:m.start()] + call + text[m.end():]
        for _, _, decls in edits:
            for decl in decls:
                text = text.replace(decl, "", 1)
        yield text


def pointer_comparisons(text):
    """Infer pointer result types from comparisons with a pointer parameter."""
    pattern = re.compile(r"\b(fn\d*_[a-f0-9]+)(\((?:[^();\n]|\([^();\n]*\))*\)) ([!=]=) \(int\)([at]\d+)\b")
    for m in pattern.finditer(text):
        fn, args, op, var = m.groups()
        if (not re.search(rf"struct S_\w+ \*{var}\b", text) or text.count(fn+"(") != 2
                or f"int {fn}(" not in text):
            continue
        src = text[:m.start()] + f"{fn}{args} {op} {var}" + text[m.end():]
        yield src.replace(f"int {fn}(", f"void * {fn}(", 1)


def contiguous_words(text):
    """Regroup a placeholder and adjacent aligned integer fields at a scaled access."""
    pattern = re.compile(r"\*\(int \*\)\(\(\(([at]\d+->m[0-9a-f]+) \* 4\) \+ \(int\)([at]\d+)\) \+ (\d+)\)")
    for m in pattern.finditer(text):
        index, obj, off = m.groups()
        owner = _receiver(text, obj)
        start = int(off)
        field = f"m{start:x}"
        head = "struct { unsigned char e; char p[3]; } " + field + "[1];"
        if not owner or start % 4 or head not in owner[1]:
            continue
        pos = owner.start(1) + owner[1].index(head)
        end = pos + len(head)
        names = []
        while True:
            name = f"m{start+4*(len(names)+1):x}"
            decl = f" int {name};"
            if not text.startswith(decl, end):
                break
            names.append(name)
            end += len(decl)
        if not names or index in [f"{obj}->{n}" for n in names]:
            continue
        src = text[:pos] + f"int {field}[{1+len(names)}];" + text[end:]
        src = src.replace(m[0], f"{obj}->{field}[{index}]")
        for j, name in enumerate(names, 1):
            src = re.sub(rf"\b{obj}->{name}\b", f"{obj}->{field}[{j}]", src)
        yield src


def byte_offsets(text, decoded):
    """Try a byte pointer plus a running offset, including Boolean loop results."""
    pattern = re.compile(r"\((fn\d*_[a-f0-9]+\([at]\d+\)) \+ (t\d+)\)")
    for m in pattern.finditer(text):
        if not re.search(rf"^  {m[2]} = {m[2]} \+ \d+;", text, re.M):
            continue
        src = text.replace(m[0], f"((char *){m[1]} + {m[2]})")
        yield src
        if not any(i[0] == "daddiu" and i[2:] == (0, 1) for i in decoded):
            continue
        for var in re.findall(r"^  return (t\d+);$", src, re.M):
            if set(re.findall(rf"^  {var} = (.*);$", src, re.M)) == {"0", "1"}:
                for typ in ("int", "bool"):
                    yield src.replace(f"  int {var};", f"  bool {var};").replace("int me_X(", typ+" me_X(")


def typed_accesses(text, decoded):
    seen = {text}
    for label, stream in (("paired", paired_indices(text)), ("compare", pointer_comparisons(text)),
                          ("words", contiguous_words(text)), ("bytes", byte_offsets(text, decoded))):
        for src in stream:
            if src not in seen:
                seen.add(src)
                yield label, src


def saved_parameters(text, decoded):
    """Separate incoming arguments tested early from copies surviving later calls."""
    sig = re.search(r"\bme_X\(([^()\n]*)\) \{\n", text)
    if not sig or "savedArg" in text:
        return
    args = {}
    for decl in sig[1].split(", "):
        m = re.fullmatch(r"((?:unsigned )?(?:int|short|char|long long) |struct S_\w+ \*)(a\d+)", decl)
        if m:
            args[m[2]] = m[1]
    copies = []
    for i in decoded[:20]:
        if i[0] in ("jal", "jalr", "jr"):
            break
        if i[0] == "daddu" and 16 <= i[1] <= 23 and 4 <= i[2] <= 11 and not i[3]:
            var = f"a{i[2]-4}"
            if var in args and var not in copies:
                copies.append(var)
    if not copies:
        return
    body = text[sig.end():]
    guards = [0]
    pair = re.match(r"  if \((a\d+) != 0\) \{\n  if \((a\d+) != 0\) \{\n"
                    r"  goto L(\d+);\n  }\n  }\n  return;\n  L\3: ;\n", body)
    if pair:
        guards.append(pair.end())
    first = re.search(r"^  if \([^;\n]*\) \{.*?\n", body, re.M)
    if first and first.start() < 500:
        guards.append(first.end())
    for start in guards:
        tail = body[start:]
        active = [v for v in copies if re.search(rf"\b{v}\b", tail)
                  and not re.search(rf"(?:&{v}\b(?!->)|\b{v} = )", body)]
        if not active:
            continue
        for order in dict.fromkeys((tuple(active), tuple(reversed(active)))):
            decls = "".join(f"  {args[v]}savedArg{v[1:]} = {v};\n" for v in order)
            rest = tail
            for v in order:
                rest = re.sub(rf"\b{v}\b", "savedArg"+v[1:], rest)
            prefix = text[:sig.end()] + decls
            yield prefix + body[:start] + rest
            if pair and start == pair.end() and not re.search(rf"\bL{pair[3]}\b", rest):
                yield prefix + f"  if (!{pair[1]} || !{pair[2]}) return;\n" + rest


def copy_profiles(text, decoded, flags):
    """Pair explicit argument lifetimes with the EE propagation setting."""
    seen = set()
    for label, src in [("propagation", text), *(("saved", t) for t in saved_parameters(text, decoded))]:
        if src not in seen:
            seen.add(src)
            yield label, ("-O3,p", *flags[1:], "-pragma", "opt_propagation off"), src
