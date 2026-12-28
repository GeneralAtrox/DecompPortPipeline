"""VC71 by-value names and nested service lookups. Require full COFF comparison."""
from dataclasses import dataclass

from matching.win32_dispatch import _field


_NAME = """struct Name {
    void *p;
    Name(const char *);
    Name(const Name &);
    ~Name();
};
"""
_KEY = 'extern "C" char key[];\n'
_CTOR = "??0Name@@QAE@PBD@Z"
_METHOD = "?call@Target@@QAE_NUName@@H@Z"
_APPLY = "?apply@Service@@QAEHHHH@Z"


@dataclass(frozen=True)
class NamedCall:
    kind: str
    offset: int = 0
    value: int | None = None
    argument: int = 0

    def source(self):
        if any(x < 0 or x > 65536 or x % 4 for x in (self.offset, self.argument)):
            raise ValueError("invalid displacement")
        if self.kind == "dynamic":
            return _NAME + """extern "C" int action(Name);
extern "C" int run(const char *s) { return action(Name(s)); }
"""
        if self.kind == "fixed" and self.value is not None:
            return _NAME + _KEY + f"""extern "C" int action(int,int,Name);
extern "C" int run(int x) {{ return action(x,{self.value},Name(key)); }}
"""
        if self.kind == "guard" and self.offset:
            return _NAME + _KEY + f"""struct Target {{ bool call(Name,int); }};
struct Self {{ char pad[{self.offset}]; Target *p; bool run(int); }};
bool Self::run(int x) {{
    bool result=false;
    if (p) result=p->call(Name(key),x);
    return result;
}}
"""
        if self.kind != "lookup":
            raise ValueError("invalid call")
        fields = f"char pad[{self.offset}]; int data[2];" if self.offset else ""
        init = f"data[1]={self.value};" if self.value is not None else ""
        arg = "int x" if not self.argument else "Input *x"
        first = "id" if self.argument else "x"
        if self.argument:
            init = "int id=x->id;"
        last = "(int)data" if self.offset else "y"
        decl = f"struct Input {{ char pad[{self.argument}]; int id; }};\n" if self.argument else ""
        return _KEY + decl + f"""extern "C" int lookup(char*);
struct Service {{ int apply(int,int,int); }};
extern "C" Service svc;
struct Self {{ {fields} int run({arg}, int y); }};
int Self::run({arg}, int y) {{
    {init}
    return svc.apply({first},lookup(key),{last});
}}
"""


def identify(s):
    if not 8 <= len(s) <= 15 or s[-1].mnemonic != "ret":
        return
    calls = [j for j, i in enumerate(s) if i.mnemonic == "call"]
    if len(calls) != 2 or calls[0] < 2 or any(s[j].operands[0].type != 2 for j in calls):
        return
    a, b = calls
    first, second = (s[j].operands[0].imm for j in calls)
    if s[a-2].op_str == "ecx, esp":
        targets = {_CTOR: first, "_action": second}
        if s[a-1].op_str == "eax" and len(s) == 8 and not s[-1].op_str:
            return NamedCall("dynamic"), targets
        if s[a-1].mnemonic != "push" or s[a-1].operands[0].type != 2:
            return
        targets["_key"] = s[a-1].operands[0].imm
        if (a, b) == (3, 7) and s[5].mnemonic == "push" and s[5].operands[0].type == 2:
            return NamedCall("fixed", value=s[5].operands[0].imm), targets
        if (a, b) == (10, 12) and s[3].mnemonic == "cmp":
            off = _field(s[3], 0, "esi")
            if off and s[11].mnemonic == "mov" and off == _field(s[11], 1, "esi"):
                targets[_METHOD] = targets.pop("_action")
                return NamedCall("guard", off), targets
        return
    if (s[-1].op_str != "8" or a < 3 or s[a-1].mnemonic != "push"
            or s[a-1].operands[0].type != 2 or s[b-1].mnemonic != "mov"
            or not s[b-1].op_str.startswith("ecx, 0x")):
        return
    targets = {"_lookup": first, _APPLY: second, "_key": s[a-1].operands[0].imm,
               "_svc": s[b-1].operands[1].imm}
    if a == 3 and s[a-2].op_str == "eax":
        return NamedCall("lookup"), targets
    if s[a-3].mnemonic != "add" or not s[a-3].op_str.startswith("ecx, 0x"):
        return
    off = s[a-3].operands[1].imm
    if a == 3:
        return NamedCall("lookup", off), targets
    if (a == 4 and s[0].mnemonic == "mov" and _field(s[0], 0, "ecx") == off+4
            and s[0].operands[1].type == 2):
        return NamedCall("lookup", off, s[0].operands[1].imm), targets
    if a == 6 and s[2].mnemonic == "mov":
        arg = _field(s[2], 1, "eax")
        if arg:
            return NamedCall("lookup", off, argument=arg), targets
