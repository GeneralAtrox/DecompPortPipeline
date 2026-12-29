"""Console layout probes for builds without CodeView type records."""
from core.headers.compile import HeaderCompiler
from core.headers.lean_proof import Layout, Questions, field_expressions, include_lines, table_source
from core.headers.lean_select import LeanContext
from core.headers.sources import HeaderSources
from core.headers.type_facts import Fact, TypeFacts
from matching.multi_ver import CompileError


def probe_layout(compiler: HeaderCompiler, context: LeanContext, asked: Questions,
                 sources: HeaderSources) -> Layout:
    """Read compiler constants from the target object, never execute the probe."""
    # Only public fields enter TypeFacts. Hidden members and slots can never
    # be edit anchors. Every base and dependent still contributes its size.
    expressions = asked.expressions
    if not expressions:
        raise CompileError("no layout expressions")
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
