"""Render SH-4 call expressions against recovered or inferred C prototypes."""


def _validate(target, actuals, signature):
    if len(signature) != len(actuals) or any(
        (arg.kind == "float") != (expected == "float")
        for arg, expected in zip(actuals, signature)
    ):
        raise ValueError(f"inconsistent call signature for {target}")


def _argument(out, arg, expected):
    if "*" not in expected:
        return out.expr(arg, integer=True)
    text = out.expr(arg)
    source = out.ctype(arg)
    if "*" not in source:
        return f"({expected})(uintptr_t){out.unsigned(arg, text)}"
    return text if source == expected else f"({expected}){text}"


def emit_call(out, value):
    callee, *actuals = value.args
    result = {"float": "float", "void": "void"}.get(value.kind, "int32_t")
    inferred = tuple("float" if x.kind == "float" else "int32_t" for x in actuals)
    proto = ", ".join(inferred) or "void"
    signature = inferred
    pointer_result = False
    if callee.op == "const":
        addr = callee.args[0]
        target = out.callees.get(addr, f"sub_{addr:X}")
        supplied = out.callee_sigs.get(addr)
        if supplied is not None:
            _validate(target, actuals, supplied)
            signature = supplied
        if addr == out.fn.va:
            # The definition itself declares the recursive call, even when renamed.
            target = out.function_name
            regs = out.fn.param_regs
            _validate(target, actuals, tuple("float" if k.startswith("fr") else "int" for k in regs))
            signature = tuple(out.types[k] for k in regs)
            if out.uses[value]:
                if out.return_type == "void" or (out.return_type == "float") != (value.kind == "float"):
                    raise ValueError(f"inconsistent recursive result for {target}")
                pointer_result = "*" in out.return_type
        elif supplied is None:
            decl = f"extern {result} {target}({proto});"
            if out.prototypes.setdefault(target, decl) != decl:
                raise ValueError(f"inconsistent call signature for {target}")
            if decl not in out.decls:
                out.decls.append(decl)
    else:
        a = out.expr(callee, integer=True)
        target = f"(({result} (*)({proto}))(uintptr_t)(uint32_t){a})"
    args = ", ".join(_argument(out, arg, typ) for arg, typ in zip(actuals, signature))
    cast = "(int32_t)(uintptr_t)" if pointer_result else ""
    return f"{cast}{target}({args})"
