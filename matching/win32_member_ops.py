"""Recover VC71 intrusive list insertion and embedded virtual dispatch candidates."""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _method, _pad, _table


@dataclass(frozen=True)
class MemberOperation:
    kind: str
    offset: int
    member: int

    def source(self):
        if any(n < 0 or n > 65536 or n % 4 for n in (self.offset, self.member)):
            raise ValueError("invalid member displacement")
        if self.kind == "dispatch" and self.offset and self.member <= 1024:
            return _table({self.member // 4: "void invoke()"}) + _method(
                _pad(self.offset) + "Target target;", "target.invoke();", "void")
        if self.kind == "insert":
            # The second head load is observable in the target. Volatile is
            # a code generation hypothesis, not evidence of synchronization.
            return (f"struct Node {{ {_pad(self.member)}Node *next; }};\n"
                    f"struct Self {{ {_pad(self.offset)}Node *volatile head; "
                    "unsigned count; void run(Node *); };\n"
                    "void Self::run(Node *x) {\n"
                    "    Node *p = head;\n"
                    "    while (p && p != x) p = p->next;\n"
                    "    if (!p) {\n"
                    "        x->next = head;\n"
                    "        ++count;\n"
                    "        head = x;\n"
                    "    }\n"
                    "}\n")
        raise ValueError("unsupported member operation")


def identify(s):
    """Check every branch and repeated displacement before requesting a build."""
    if len(s) == 3 and [i.mnemonic for i in s] == ["mov", "add", "jmp"]:
        if not s[0].op_str.startswith("eax, ") or not s[1].op_str.startswith("ecx, "):
            return
        offset = _field(s[0], 1, "ecx")
        slot = _field(s[2], 0, "eax")
        arg = s[1].operands[1]
        if offset and arg.type == 2 and arg.imm == offset and slot is not None and slot <= 1024:
            return MemberOperation("dispatch", offset, slot)
    if len(s) != 18 or len(s[0].operands) != 2 or len(s[7].operands) != 2:
        return
    head = _field(s[0], 1, "ecx")
    link = _field(s[7], 1, "eax")
    if head is None or link is None:
        return
    h, n, c = (x.to_bytes(4, "little") for x in (head, link, head + 4))
    pattern = (b"\x8b\x81" + h + bytes.fromhex("85c0 8b542404 7416 8bff 3bc2 740c 8b80")
               + n + bytes.fromhex("85c0 75f2 eb04 85c0 7519 8b81") + h
               + b"\x89\x82" + n + b"\x83\x81" + c + b"\x01\x89\x91" + h + b"\xc2\x04\x00")
    if b"".join(i.bytes for i in s) == pattern:
        return MemberOperation("insert", head, link)
