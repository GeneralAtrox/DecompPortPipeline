"""Candidate recovery for CodeWarrior EE unoptimized stack frames."""
import re


def trailing_homes(text, expected, emitted):
    """Unused parameters can reserve 16-byte slots without a store at -O0."""
    if not 0 < emitted < expected or expected % 16 or emitted % 16:
        return
    sig = re.search(r"\bme_X\(([^()\n]*)\) \{", text)
    if not sig or "..." in sig[1] or sig[1] == "void":
        return
    args = sig[1].split(", ") if sig[1] else []
    missing = (expected - emitted) // 16
    if len(args) + missing <= 8:
        yield text[:sig.start(1)] + ", ".join(args + ["int"] * missing) + text[sig.end(1):]


def direct_byte_test(text):
    """Avoid a second zero extension of the promoted result in a zero test."""
    return re.sub(r"if \((\(unsigned char\)fn\d?_[0-9a-f]+\([^()]*\)) == 0\)",
                  r"if (!\1)", text)


def scalar_home_boundary(text, decoded):
    """Trim a scalar's trailing padding when it extends into parameter homes."""
    if not decoded or decoded[0][:3] != ("addiu", 29, 29):
        return
    size = -decoded[0][3]
    for op in decoded[1:]:
        if op[0] not in ("sq", "sd", "sw", "swc1"):
            break
        if op[0] != "sw" or op[2] != 29 or not 4 <= op[1] < 12:
            continue
        boundary = op[3] - (op[1] - 4) * 16
        if not 4 <= boundary < size or boundary % 16:
            continue
        key = format(boundary - 4, "x")
        if re.search(rf"&l{key}\b", text):
            continue
        pad = size - boundary
        new = re.sub(rf"^(struct S_L{key} \{{ (?:float|int) m0;) char pad4\[{pad}\]; \}};",
                     r"\1 };", text, flags=re.M)
        if new != text:
            yield new
            return


def return_switch(text):
    """Recover a switch from descending comparisons with a common default."""
    for assign in re.finditer(r"^  (t\d+) = (\(unsigned char\)a\d+->m[0-9a-f]+);\n", text, re.M):
        var, expr = assign.groups()
        decl = f"  int {var};\n"
        if text[:assign.start()].count(decl) != 1:
            continue
        tail = text[assign.end():]
        if tail.startswith(f"  switch ({var}) {{"):
            tail = tail.replace(f"switch ({var})", f"switch ({expr})", 1)
        else:
            cases = []
            while match := re.match(rf"  if \({var} (==|!=) (\d+)\) ({{ }} else {{|{{)\n", tail):
                if (match[1] == "==") != (match[3] == "{ } else {"):
                    break
                cases.append(int(match[2]))
                tail = tail[match.end():]
            jump = re.match(r"  goto (L\d+);\n", tail)
            if not jump or cases != list(reversed(range(len(cases)))) or not cases:
                continue
            label = jump[1]
            if len(re.findall(rf"\b{label}\b", text)) != 2:
                continue
            tail = tail[jump.end():]
            body = f"  switch ({expr}) {{\n"
            for i in range(len(cases)):
                result = re.match(r"  }\n(  return [^;\n]+;\n)", tail)
                if not result:
                    break
                body += f"  case {i}:\n" + result[1]
                tail = tail[result.end():]
            else:
                marker = f"  {label}: ;\n"
                if tail.startswith(marker):
                    tail = body + "  }\n" + tail[len(marker):]
        new = text[:assign.start()].replace(decl, "") + tail
        if not re.search(rf"\b{var}\b", new):
            yield new


def retry_counter(text, decoded):
    """Recover two exits and a post-decrement loop from the original branches."""
    pattern = (r"  return -1;\n  }\n  if \((D\w*_[0-9a-f]+\.m0) == 0\) \{\n"
               r"  (t\d+) = (\d+);\n  (?:while \((t\d+) != 0\)|do) \{\n"
               r"  (t\d+) = \2;\n  \2 = \5 - 1;\n  }(?: while \(\5 != 0\);)?\n"
               r"  }\n  }\n  return (t\d+);\n}\s*\Z")
    m = re.search(pattern, text)
    if not m or (m[4] and m[4] != m[5]) or "  for (;;) {" not in text[:m.start()]:
        return
    if not any(a[0] == "daddu" and a[3] == 0 and b == ("addiu", a[2], a[1], -1)
               and any(c[:3] == ("bne", a[1], 0) for c in decoded[i+2:i+7])
               for i, (a, b) in enumerate(zip(decoded, decoded[1:]))):
        return
    prefix = text[:m.start()].replace(f"  int {m[5]};\n", "")
    if not re.search(rf"\b{m[5]}\b", prefix):
        yield (prefix + f"  {m[6]} = -1;\n  break;\n  }}\n  if ({m[1]} != 0) break;\n"
               f"  {m[2]} = {m[3]};\n  while ({m[2]}--) {{ }}\n  }}\n  return {m[6]};\n}}\n")

def parameter_layout(text, decoded):
    """Infer argument order from a complete run of EE parameter home stores."""
    if not decoded or decoded[0][:3] != ("addiu", 29, 29):
        return
    size = -decoded[0][3]
    sig = re.search(r"\bme_X\(([^()\n]+)\) \{", text)
    if not sig or size <= 0 or size % 16:
        return
    args = sig[1].split(", ")
    params = {}
    for arg in args:
        name = re.search(r"\b([af][0-7])$", arg)
        if not name or name[1] in params or arg.startswith("float ") != name[1].startswith("f"):
            return
        params[name[1]] = arg
    start = size - len(args) * 16
    if start < 0:
        return
    order = []
    for ins in decoded[1:]:
        if ins[0] not in ("swc1", "sq", "sd", "sw", "sh", "sb") or ins[2] != 29:
            break
        op, reg, _, offset = ins
        if offset < start and not order:
            continue
        if offset != start + 16 * len(order):
            return
        if op == "swc1" and 44 <= reg < 52:
            name = f"f{reg - 44}"
        elif op != "swc1" and 4 <= reg < 12:
            name = f"a{reg - 4}"
        else:
            return
        if name not in params or name in order:
            return
        order.append(name)
        if len(order) == len(args):
            break
    if len(order) != len(args):
        return
    for prefix in ("a", "f"):
        group = [x for x in order if x.startswith(prefix)]
        if group != [f"{prefix}{i}" for i in range(len(group))]:
            return
    candidate = text[:sig.start(1)] + ", ".join(params[n] for n in order) + text[sig.end(1):]
    if start >= 4:
        key = format(start - 4, "x")
        if not re.search(rf"&l{key}\b", text):
            candidate = re.sub(
                rf"^(struct S_L{key} \{{ (?:float|int) m0;) char pad4\[{size-start}\]; \}};",
                r"\1 };", candidate, flags=re.M)
    if candidate != text:
        yield candidate


def split_conversion(text):
    """Keep a converted integer in its destination before incrementing."""
    return re.sub(r"^  (t\d+) = (\(int\)l[0-9a-f]+\.m0) \+ 1;$",
                  r"  \1 = \2;\n  ++\1;", text, flags=re.M)


def _inline_float_pair(text):
    """Expose the saved floating result in a sum of two calls."""
    call = re.compile(r"^  (t\d+) = (fn\d*_[a-f0-9]+\([^();\n]*\));\n"
                      r"(  l[0-9a-f]+\.m0 = __sqrt\(\(\()\1( \+ fn\d*_[a-f0-9]+\()", re.M)
    for m in call.finditer(text):
        decl = f"  float {m[1]};\n"
        if decl in text[:m.start()] and len(re.findall(rf"\b{m[1]}\b", text)) == 3:
            yield text[:m.start()].replace(decl, "") + m[3] + m[2] + m[4] + text[m.end():]


def _byte_guard(text):
    """Fold a nested rejection into the positive guard of the final block."""
    field = r"\(unsigned char\)D\d*_[0-9a-f]+\[a\d+\]\.m[0-9a-f]+"
    guard = re.compile(r"^  if \(!([at]\d+)\) \{\n  if \((" + field +
                       r") != 0\) \{\n  return 0;\n  }\n  }\n"
                       r"((?:  [^\n]*\n)*?  return 1;\n)  return 0;\n}\s*\Z", re.M)
    m = guard.search(text)
    if m and m[3].count("{") == m[3].count("}") and "goto " not in m[3]:
        yield (text[:m.start()] + f"  if ({m[1]} || ({m[2]} == 0)) {{\n"
               + m[3] + "  }\n  return 0;\n}\n")

    cases = re.compile(
        r"^  (t\d+) = (" + field + r");\n  if \(\1 != (\d+)\) \{\n"
        r"  if \(\(\1 != (\d+)\) && \(\1 != (\d+)\)\) \{\n  } else \{\n"
        r"  (a\d+) = 1;\n  }\n  }\n  }\n"
        r"  if \(\(\6 == 0\) && \(\2 != (\d+)\)\) \{ } else \{", re.M)
    for m in cases.finditer(text):
        decl = f"  int {m[1]};\n"
        if (decl not in text[:m.start()] or len(set(m.group(3, 4, 5))) != 3
                or len(re.findall(rf"\b{m[1]}\b", text)) != 5):
            continue
        yield (text[:m.start()].replace(decl, "") + f"  switch ({m[2]}) {{\n"
               f"  case {m[5]}: case {m[4]}: {m[6]} = 1; break;\n"
               f"  case {m[3]}: break;\n  }}\n  }}\n"
               f"  if ({m[6]} || ({m[2]} == {m[7]})) {{" + text[m.end():])


def layout_candidates(text, decoded):
    """Generate unoptimized source hypotheses for independent strict comparison."""
    from matching.ps2_locals import byte_tests

    for p in parameter_layout(text, decoded):
        changed = split_conversion(p)
        for y in dict.fromkeys([p, changed, byte_tests(p), byte_tests(changed)]):
            yield y
            yield from _inline_float_pair(y)
            yield from _byte_guard(y)
