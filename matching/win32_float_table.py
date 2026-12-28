"""VC71 tokenized float-table loaders. Static matching only."""
from dataclasses import dataclass

from formats.coff_object import parse_coff_object


@dataclass(frozen=True)
class FloatTable:
    label: int
    length: int
    table: int
    end: int
    stride: int
    mode: int
    delimiter: int
    calls: tuple[int, ...]

    def source(self, literal):
        """Preserve the observed token loop, including the missing column bound."""
        if (not 1 < self.length <= 256 or len(literal) != self.length or literal[-1:] != b"\0"
                or not all(32 <= b < 127 for b in literal[:-1])):
            raise ValueError("invalid table label")
        span = self.end - self.table
        if (self.table % 4 or self.stride <= 0 or self.stride % 4
                or span <= 0 or span % self.stride or self.end > 0x7fffffff):
            raise ValueError("inconsistent table extent")
        if not all(0 < n <= 0xffffffff for n in (self.table, self.label, self.mode,
                                                  self.delimiter, *self.calls)):
            raise ValueError("invalid binding")
        if len(self.calls) != 11:
            raise ValueError("incomplete reader")
        check, op, line, token, again, first, split, more, number, last, close = self.calls
        if not (line == again == first == last and token == split == more):
            raise ValueError("different line or token helpers")
        label = "".join(f"\\{b:03o}" for b in literal[:-1])
        return f"""extern "C" {{
struct Sep {{ char bytes[5]; }};
extern Sep delim;
extern char mode[];
extern float table[];
void *openfile(char*,char*);
char *line(char*,int,void*);
char *token(char*,char*);
double number(char*);
int closefile(void*);
int strcmp(const char*,const char*);
}}
extern "C" bool run(char *path) {{
  Sep d=delim;
  char buffer[4096];
  void *f=openfile(path,mode);
  if (!f) return false;
  while (line(buffer,4096,f)) {{
    char *p=token(buffer,d.bytes);
    if (p && !strcmp("{label}",p)) break;
  }}
  int i=0;
  while (line(buffer,4096,f) && i<{span//self.stride}) {{
    char *p=token(buffer,d.bytes);
    if (p && *p!='/') {{
      float *cell=&table[i*{self.stride//4}];
      while (p) {{
        p=token(0,d.bytes);
        if (p) *cell++=(float)number(p);
      }}
    }}
    ++i;
  }}
  closefile(f);
  return true;
}}
""", {"__chkstk": check, "_openfile": op, "_line": line, "_token": token,
      "_number": number, "_closefile": close, "_delim": self.delimiter,
      "_mode": self.mode, "_table": self.table}

    def bindings(self, obj, literal):
        """Require the COFF literal to agree with the label read from the image."""
        _, targets = self.source(literal)
        unit = parse_coff_object(obj)
        names = [s.name for s in unit.symbols if s.name.startswith("??_C@_0")]
        if len(names) != 1:
            raise ValueError("expected one string literal")
        name = names[0]
        targets[name] = self.label
        offsets = {"_delim": (0, 4), "_mode": (0,), "_table": (0, self.end-self.table), name: (0,)}
        return targets, offsets, {name: literal}


def float_table(seq):
    """Extract layout and helper identities. Require subsequent full code comparison."""
    if (len(seq) != 107 or seq[0].op_str != "eax, 0x1008"
            or seq[42].mnemonic != "repe cmpsb" or seq[-1].mnemonic != "ret"):
        return None
    calls = [i for i in seq if i.mnemonic == "call"]
    if any(i.operands[0].type != 2 for i in calls):
        return None
    for k, op, reg in [(39, "mov", "esi"), (40, "mov", "ecx"), (60, "mov", "edi"),
                       (63, "cmp", "edi"), (93, "add", "edi")]:
        i = seq[k]
        if i.mnemonic != op or not i.op_str.startswith(reg+", ") or i.operands[1].type != 2:
            return None
    if seq[6].mnemonic != "push" or seq[6].operands[0].type != 2:
        return None
    for i in seq[3:5]:
        if i.mnemonic != "mov" or i.operands[1].type != 3:
            return None
        m = i.operands[1].mem
        if m.base or m.index or m.segment:
            return None
    delim = seq[3].operands[1].mem.disp
    if seq[4].operands[1].mem.disp != delim+4:
        return None
    return FloatTable(*(seq[k].operands[1].imm for k in (39, 40, 60, 63, 93)),
                      seq[6].operands[0].imm, delim, tuple(i.operands[0].imm for i in calls))
