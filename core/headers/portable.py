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
    if asked.slot_names or asked.tables or any(c.unproven for c in context.classes):
        raise CompileError("sizeof/offsetof cannot prove hidden members or virtual slots")
    expressions = asked.expressions
    if not expressions:
        raise CompileError("no layout expressions")
    table = table_source(expressions).replace('extern "C" extern const', 'extern "C" const')
    source = include_lines(context, sources) + asked.helpers + table
    unit = compiler.with_type_records().compile(source)
    symbol = next((s for s in unit.symbols if s.name.lstrip("_") == "dp_layout"), None)
    section = next((s for s in unit.sections if symbol and s.index == symbol.section_index), None)
    if section is None:
        raise CompileError("no layout table in console object")
    data = section.read(symbol.offset, 4 * len(expressions))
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
