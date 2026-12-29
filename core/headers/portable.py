"""Console and plain-C layout probes for builds without C++ CodeView type records."""
from __future__ import annotations

import re

from core.headers.compile import HeaderCompiler
from core.headers.lean_proof import Layout, Questions, field_expressions, include_lines, table_source
from core.headers.lean_select import LeanContext
from core.headers.sources import HeaderSources
from core.headers.type_facts import Fact, TypeFacts
from matching.multi_ver import CompileError


def _c_probe_source(context: LeanContext, asked: Questions, sources: HeaderSources) -> str:
    """ISO C89/C99 layout probe without extern \"C\", C++ inheritance, or <stddef.h>."""
    kinds = {kept.name: kept.decl.key for kept in context.classes}
    helpers: list[str] = []
    expr_map: dict[str, str] = {}
    for kept in context.classes:
        tag = f"{kept.decl.key} {kept.name}"
        helper = f"dp_align_{kept.name}"
        helpers.append(f"struct {helper} {{ char first; {tag} it; }};")
        expr_map[f"sizeof({kept.name})"] = f"sizeof({tag})"
        for old_align in (
            f"offsetof({helper}, it)",
            f"sizeof({helper}) - sizeof({kept.name})",
        ):
            expr_map[old_align] = f"offsetof(struct {helper}, it)"
        for field_name in kept.fields:
            off_key, sz_key = field_expressions(kept.name, field_name)
            expr_map[off_key] = f"offsetof({tag}, {field_name})"
            expr_map[sz_key] = f"sizeof((({tag} *)0)->{field_name})"

    def translate(expr: str) -> str:
        if expr in expr_map:
            return expr_map[expr]
        text = expr
        for name, kind in kinds.items():
            text = re.sub(rf"\b(?<!{kind} ){re.escape(name)}\b", f"{kind} {name}", text)
        return text

    items = ",\n".join(f"    (unsigned int)({translate(expr)})" for expr in asked.expressions)
    macro = "#ifndef offsetof\n#define offsetof(T, F) ((unsigned int)((char *)&(((T *)0)->F) - (char *)0))\n#endif\n"
    body = "\n".join(helpers) + ("\n" if helpers else "")
    table = f"const unsigned int dp_layout[] = {{\n{items}\n}};\n"
    return include_lines(context, sources) + macro + body + table


def probe_layout(compiler: HeaderCompiler, context: LeanContext, asked: Questions,
                 sources: HeaderSources) -> Layout:
    """Read compiler constants from the target object, never execute the probe."""
    # Only public fields enter TypeFacts. Hidden members and slots can never
    # be edit anchors. Every base and dependent still contributes its size.
    expressions = asked.expressions
    if not expressions:
        raise CompileError("no layout expressions")
    if compiler.c_mode:
        source = _c_probe_source(context, asked, sources)
    else:
        table = table_source(expressions).replace('extern "C" extern const', 'extern "C" const')
        table = table.replace("<stddef.h>", '"stddef.h"')
        source = include_lines(context, sources) + asked.helpers + table
    unit = compiler.with_type_records().compile(source)
    symbol = next((s for s in unit.symbols if s.name.lstrip("_") == "dp_layout"), None)
    section = next((s for s in unit.sections if symbol and s.index == symbol.section_index), None)
    if section is None:
        raise CompileError("no layout table in console object")
    data = section.data[symbol.offset:symbol.offset + 4 * len(expressions)]
    if len(data) != 4 * len(expressions):
        raise CompileError("incomplete layout table")
    values = {text: int.from_bytes(data[i*4:i*4+4], unit.endianness)
              for i, text in enumerate(expressions)}
    classes = {}
    for kept in context.classes:
        classes[kept.name] = {
            name: Fact("field", values[field_expressions(kept.name, name)[0]])
            for name in kept.fields
        }
    return Layout(values, types=TypeFacts({name: name for name in classes}, classes))


def require_public_edit(tree, edit):
    """Never infer a gap across hidden data, or use a slot we cannot measure."""
    from core.headers.declaration import ChangeRefused
    from core.headers.lean_select import project_classes

    if edit.function:
        raise ChangeRefused("no virtual slot proof")
    if edit.fields:
        context = project_classes(tree, [edit.target])
        owner = next((c for c in context.classes if c.name == edit.target), None)
        if not owner or (edit.removed and edit.removed not in owner.fields):
            raise ChangeRefused("unproven field replacement")
        if not edit.removed and owner.unproven:
            raise ChangeRefused("cannot infer padding across hidden fields")
