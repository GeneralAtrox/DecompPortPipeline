"""VC71 candidate for guarded, repeated field registration."""
from dataclasses import dataclass

GLOBALS = {"_ready": (0,), "_cursor": (0,)}
_HELPERS = ("?get@Self@@QAEPAUMeta@@XZ", "?init@Meta@@QAEXI@Z", "_begin",
            "_current", "?tag@Meta@@QAEXI@Z", "?base@Self@@QAEXH@Z",
            "?read@Name@@QAEIXZ", "_end")


@dataclass(frozen=True)
class Field:
    offset: int
    lookup: int
    arguments: tuple
    create: int
    apply: int


def registration_source(ready, cursor, init, tag, groups, helpers, parent=None, singleton=None):
    """Generate a candidate with separate method bindings for distinct helpers."""
    fields = [f for _, group in groups for f in group]
    if not groups or len(helpers) != len(_HELPERS) or ready == cursor:
        raise ValueError("invalid registration")
    addresses = [ready, cursor, *(n for n, _ in groups), *helpers[:5], *helpers[6:]]
    addresses.extend(x for x in (helpers[5], parent) if x is not None)
    if not all(isinstance(x, int) and 0 < x <= 0xffffffff for x in addresses):
        raise ValueError("invalid address")
    bindings = dict(zip(_HELPERS, helpers), _ready=ready, _cursor=cursor)
    if helpers[5] is None:
        del bindings[_HELPERS[5]]
    if parent is not None:
        bindings["_parent"] = parent
    declarations, setup = [], []
    if singleton is not None:
        slot, size, allocate, construct = singleton
        if (parent is not None or not 4 <= size <= 65536 or size % 4
                or not all(0 < x <= 0xffffffff for x in (slot, allocate, construct))):
            raise ValueError("invalid singleton")
        bindings.update({"_instance": slot, "??2@YAPAXI@Z": allocate, "??0Owner@@QAE@XZ": construct})
        declarations = [f"struct Owner: Meta {{ char storage[{size}]; Owner(); }};",
                        'extern "C" Owner *instance;']
        setup = ["  if (!instance) instance=new Owner;", f"  instance->init({init:#x}u);"]
    makers, actions = {}, {}
    body = []
    for index, (name, group) in enumerate(groups):
        prefix = f"U name{index}=" if group else ""
        body.append(f"  {prefix}((Name*){name:#x}u)->read();")
        for f in group:
            if (not 0 <= f.offset <= 0x100000 or len(f.arguments) != 6
                    or not all(0 < x <= 0xffffffff for x in (f.create, f.apply, f.lookup))):
                raise ValueError("invalid field")
            make = makers.setdefault(f.create, f"field{len(makers)}")
            apply = actions.setdefault(f.apply, f"apply{len(actions)}")
            bindings[f"_{make}@36"] = f.create
            bindings[f"?{apply}@Item@@QAEXXZ"] = f.apply
            a, b, c, d, e, g = f.arguments
            body.append(f"  {make}({a}, {b:#x}u, name{index}, storage+{f.offset}, {c}, {d}, {e}, "
                        f"((Name*){f.lookup:#x}u)->read(), {g})->{apply}();")
        body.append("  cursor[-1]=1;")
    lines = [
        "typedef unsigned U;",
        "struct Meta { void init(U); void tag(U); };",
        *declarations,
        "struct Item {",
        *(f"  void {a}();" for a in actions.values()),
        "};",
        "struct Name { U read(); };",
        "struct Self {",
        f"  char storage[{max((f.offset for f in fields), default=0)+1}];",
        "  Meta *get(); void base(int); void run(bool);",
        "};",
        'extern "C" char ready;',
        'extern "C" U *cursor;',
        'extern "C" void begin(Meta*,Self*);',
        'extern "C" Meta *current();',
        'extern "C" void end(Meta*);',
        *(f'extern "C" Item * __stdcall {m}(U,U,U,void*,U,U,U,U,U);' for m in makers.values()),
        *(['extern "C" Meta *parent();'] if parent is not None else []),
        "void Self::run(bool first) {",
        "  Meta *m=get();",
        f"  m->init({init:#x}u);",
        "  if (first) {",
        "    if (ready) return;",
        "    ready=1;",
        "    begin(m,this);",
        "    Meta *r=current();",
        f"    r->tag({tag:#x}u);",
        "  }",
        *(["  Meta *p=parent();", f"  p->init({init:#x}u);"] if parent is not None else []),
        *setup,
        *(["  base(0);"] if helpers[5] is not None else []),
        *body,
        "  if (first) end(m);",
        "}",
    ]
    if len(lines) > 400:
        raise ValueError("too many fields")
    return "\n".join(lines)+"\n", bindings


def _immediates(window):
    return [i.operands[0].imm & 0xffffffff for i in window
            if i.mnemonic == "push" and i.operands[0].type == 2]


def _lookup(window):
    values = [i.operands[1].imm for i in window if i.mnemonic == "mov"
              and i.op_str.startswith("ecx, 0x") and i.operands[1].type == 2]
    if len(values) != 1:
        raise ValueError("missing lookup")
    return values[0]


def registration_candidate(seq):
    """Split the two guarded phases at direct calls and recover each push group."""
    if (len(seq) < 45 or seq[-1].mnemonic != "ret" or seq[-1].op_str != "4"
            or seq[12].mnemonic != "cmp" or not seq[12].op_str.startswith("byte ptr [0x")):
        return None
    windows, calls = [], []
    start = 0
    for j, i in enumerate(seq):
        if i.mnemonic == "call":
            if i.operands[0].type != 2:
                return None
            windows.append(seq[start:j])
            calls.append(i.operands[0].imm)
            start = j+1
    if len(calls) < 8:
        return None
    init, tag = _immediates(windows[1]), _immediates(windows[4])
    cursors = [i.operands[1].mem.disp for i in seq if i.mnemonic == "mov"
               and i.op_str.endswith("]") and ", dword ptr [0x" in i.op_str]
    if len(init) != 1 or len(tag) != 1 or not cursors:
        return None
    j = 5
    parent = base = singleton = None
    if (len(calls) >= 11 and calls[j+2] == calls[1] and _immediates(windows[j+2]) == init
            and len(_immediates(windows[j])) == 1 and len(cursors) > 1):
        singleton = (cursors.pop(0), _immediates(windows[j])[0], calls[j], calls[j+1])
        j += 3
    elif calls[j+1] == calls[1] and _immediates(windows[j+1]) == init:
        parent = calls[j]
        j += 2
    if len(set(cursors)) != 1:
        return None
    if _immediates(windows[j]) == [0]:
        base = calls[j]
        j += 1
    if j >= len(calls)-1:
        return None
    read = calls[j]
    groups = []
    while j < len(calls)-1:
        if calls[j] != read:
            return None
        if not _immediates(windows[j]):
            groups.append((_lookup(windows[j]), []))
            j += 1
            continue
        if not groups or j+3 >= len(calls):
            return None
        pre, group = windows[j:j+2]
        args = _immediates(pre) + _immediates(group)
        offsets = []
        for i in group:
            if i.mnemonic == "lea" and ", [esi + " in i.op_str and not i.operands[1].mem.index:
                offsets.append(i.operands[1].mem.disp)
            elif i.mnemonic == "add" and i.op_str.startswith("esi, ") and i.operands[1].type == 2:
                offsets.append(i.operands[1].imm)
        if len(args) != 6 or len(offsets) != 1:
            return None
        groups[-1][1].append(Field(offsets[0], _lookup(pre), tuple(reversed(args)), *calls[j+1:j+3]))
        j += 3
    if len(groups) != len(cursors) or j != len(calls)-1:
        return None
    return registration_source(seq[12].operands[0].mem.disp, cursors[0], init[0], tag[0],
                               groups, calls[:5]+[base, read, calls[-1]], parent, singleton)
