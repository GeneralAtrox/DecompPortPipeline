"""Recover CodeWarrior EE stack initializers and narrow count checks."""
import re


def aggregate_initializers(text):
    """Fold complete sequences of aligned loads and stores into local copies."""
    declarations = re.findall(r"^  struct S_L([0-9a-f]+) l\1;$", text, re.M)
    if not declarations:
        return
    for suffix in declarations:
        typ, name = "S_L" + suffix, "l" + suffix
        layout = re.search(rf"^struct {typ} {{ ((?:u128 m[0-9a-f]+; )+)}};", text, re.M)
        if not layout:
            return
        count = layout[1].count(";")
        if layout[1] != "".join(f"u128 m{16*j:x}; " for j in range(count)):
            return
        first = re.search(rf"^  {name}\.m0 = (D\d*_[0-9a-f]+\.|t\d+->)m0;$", text, re.M)
        if not first:
            return
        base = first[1]
        loads, stores, temps = [], [first[0]], []
        for j in range(1, count):
            field = f"m{16*j:x}"
            store = re.search(rf"^  {name}\.{field} = (t\d+);$", text, re.M)
            if not store:
                return
            var = store[1]
            loads.append(f"  {var} = {base}{field};")
            stores.append(store[0])
            temps.append((var, f"  u128 {var};"))
        if base.endswith("->"):
            ptr = base[:-2]
            alias = re.search(rf"^  {ptr} = \(struct (S_\w+) \*\)&(D\d*_[0-9a-f]+);$", text, re.M)
            if not alias:
                return
            symbol = alias[2]
            loads.insert(0, alias[0])
            temps.append((ptr, f"  struct {alias[1]} *{ptr};"))
        else:
            symbol = base[:-1]
        block = "\n".join(loads + stores)
        external = re.search(rf"^extern struct {{ [^\n]* }} {symbol};$", text, re.M)
        if not external or text.count(block) != 1:
            return
        text = text.replace(block, f"  struct {typ} {name} = {symbol};")
        if len(re.findall(rf"\b{symbol}\b", text)) != 2 or f"{name}." in text:
            return
        for var, decl in temps:
            if text.count(decl) != 1 or len(re.findall(rf"\b{var}\b", text)) != 1:
                return
            text = text.replace(decl + "\n", "")
        text = text.replace(f"  struct {typ} {name};\n", "")
        text = text.replace(external[0], f"extern struct {typ} {symbol};")
        text = text.replace(layout[0], f"struct {typ} {{ u128 items[{count}]; }};")
        text = re.sub(rf"\(void \*\)\(\((t\d+) \* 16\) \+ \(int\)&{name}\)",
                      rf"&{name}.items[\1]", text)
    yield text


def count_check(text, ops):
    """Infer two initialized locals, a narrowed limit and a signed return."""
    if not 35 <= len(ops) <= 50 or sum(i[0] == "jal" for i in ops) != 1:
        return
    if list(ops[7:9]) != [("daddu", 19, 0, 0), ("daddu", 18, 0, 0)]:
        return
    if ("slt", 2, 0, 16) not in ops or ("slt", 1, 16, 2) not in ops:
        return
    call = re.search(r"^  t\d+ = (fn\d*_[0-9a-f]+\(a\d+, &(l[0-9a-f]+|a\d+->m[0-9a-f]+), (\d+)\));$", text, re.M)
    if not call or "  int t1;\n" not in text or "int me_X(" not in text:
        return
    prefix = text.split("  int t1;\n")[0]
    field, size = call[2], int(call[3])
    for mask, width, ty in [(255, 1, "unsigned char"), (65535, 2, "unsigned short")]:
        if ("andi", 17, 2, mask) not in ops or ("andi", 2, 17, mask) not in ops:
            continue
        if field.startswith("l"):
            if not width < size <= 65536:
                return
            pattern = rf"(struct S_L{field[1:]} {{ [\w ]+ m0; char pad{width})\[\d+\];"
            prefix, n = re.subn(pattern, rf"\1[{size-width}];", prefix)
            if n != 1:
                return
            field += ".m0"
        yield prefix + f"""  int first = 0;
  int second = 0;
  {ty} limit;
  int n = {call[1]};
  if (0 >= n) return n;
  limit = ({ty}){field};
  if (limit <= n) return limit;
  return 0;
}}
"""

def shared_float_zero(text, ops):
    """One zero register can feed consecutive float stores in a chained assignment."""
    if not any(a[0] == b[0] == "swc1" and a[1] == b[1]
               for a, b in zip(ops, ops[1:])):
        return
    line = (r"  (?:[at]\d+->m[0-9a-f]+|l[0-9a-f]+\.m[0-9a-f]+|"
            r"\*\(float \*\)(?:&l[0-9a-f]+|\(\(char \*\)&l[0-9a-f]+ \+ \d+\))) = 0\.0f;\n")

    def combine(m):
        fields = [s.strip().split(" = ")[0] for s in m[0].splitlines()]
        if len(set(fields)) != len(fields):
            return m[0]
        return "  " + " = ".join(reversed(fields)) + " = 0.0f;\n"

    changed = re.sub(rf"^(?:{line}){{2,}}", combine, text, flags=re.M)
    if changed != text:
        yield changed
