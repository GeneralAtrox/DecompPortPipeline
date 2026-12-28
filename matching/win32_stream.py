"""VC71 linked-list stream loops, subject to full linked-body comparison."""
from dataclasses import dataclass


@dataclass(frozen=True)
class StreamLoop:
    reading: bool
    link_offset: int
    service: int
    descriptor: int

    def source(self):
        if self.link_offset % 4 or not 0 <= self.link_offset <= 0x100000:
            raise ValueError("invalid next pointer offset")
        if not all(0 < addr <= 0xffffffff for addr in (self.service, self.descriptor)):
            raise ValueError("invalid helper address")
        gap = f"char gap[{self.link_offset}]; " if self.link_offset else ""
        lines = [
            "typedef unsigned U;",
            f"struct Node {{ {gap}Node *next; }};",
            "struct IO {",
            "  virtual void a(); virtual void b(); virtual void c();",
            "  virtual void d(); virtual void e();",
            "  virtual void write(char *, U, U);",
            "  virtual void read(char *, U, U);",
            "};",
            "struct Service {",
            "  virtual void a();",
            "  virtual void read(U, Node**, IO*);",
            "  virtual void write(U, Node**, IO*);",
            "};",
            'extern "C" Service *get();',
            'extern "C" U make();',
        ]
        if self.reading:
            lines.extend([
                "struct List { Node *head; U count; };",
                "struct Self { void run(U, List*, IO*); };",
                "void Self::run(U, List *list, IO *io) {",
                "  char active;",
                "  U count=0;",
                "  Node **tail=&list->head;",
                "  *tail=0;",
                "  char more;",
                "  do {",
                "    io->read(&active,1,0);",
                "    more=active;",
                "    if (more) {",
                "      Service *s=get();",
                "      s->read(make(),tail,io);",
                "      tail=&(*tail)->next;",
                "      ++count;",
                "    }",
                "  } while (more);",
                "  list->count=count;",
                "}",
            ])
        else:
            lines.extend([
                "union Slot { Node **head; Node *node; };",
                "struct Self { void run(U, Slot, IO*); };",
                "void Self::run(U, Slot item, IO *io) {",
                "  get();",
                "  Node *first=*item.head;",
                "  char active=1;",
                "  item.node=first;",
                "  while (item.node) {",
                "    io->write(&active,1,0);",
                "    Service *s=get();",
                "    s->write(make(),&item.node,io);",
                "    item.node=item.node->next;",
                "  }",
                "  active=0;",
                "  io->write(&active,1,0);",
                "}",
            ])
        return "\n".join(lines)+"\n", {"_get": self.service, "_make": self.descriptor}


def stream_loop(seq):
    """Recover the two helper calls, link displacement and virtual slot order."""
    if (not seq or seq[-1].mnemonic != "ret" or seq[-1].op_str != "0xc"
            or any(a.address + a.size != b.address for a, b in zip(seq, seq[1:]))):
        return None
    calls, slots, order, links = [], [], [], []
    back = []
    starts = {x.address for x in seq}
    for i in seq:
        if i.mnemonic == "call":
            op = i.operands[0]
            if op.type == 2:
                calls.append(op.imm)
                order.append("D")
            elif op.type == 3 and op.mem.base and not op.mem.index and not op.mem.segment:
                slots.append(op.mem.disp)
                order.append("V")
            else:
                return None
        elif i.mnemonic.startswith("j"):
            if i.operands[0].type != 2:
                return None
            dest = i.operands[0].imm
            if dest not in starts:
                return None
            if dest < i.address:
                back.append((i.mnemonic, dest))
    if len(back) != 1:
        return None
    if "".join(order) == "DVDDVV" and slots == [20, 8, 20]:
        if calls[0] != calls[1] or back[0][0] != "jne":
            return None
        reading = False
        for i in seq:
            if (i.mnemonic == "mov" and i.op_str.startswith("eax, dword ptr [edx")
                    and not i.operands[1].mem.index):
                links.append(i.operands[1].mem.disp)
    elif "".join(order) == "VDDV" and slots == [24, 4]:
        if back[0][0] != "jmp":
            return None
        reading = True
        for i in seq:
            if i.mnemonic == "add" and i.op_str.startswith("edi, ") and i.operands[1].type == 2:
                links.append(i.operands[1].imm)
    else:
        return None
    if len(links) != 1:
        return None
    return StreamLoop(reading, links[0], calls[-2], calls[-1])
