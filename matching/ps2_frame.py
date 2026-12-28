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
