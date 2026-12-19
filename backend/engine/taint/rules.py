"""Step 5.1: sources, sinks and sanitisers for the taint engine.

Only data and small matching helpers live here. Tracking variables is step 5.2.
Names are matched as dotted names, e.g. request.args.get -> "request.args.get".
Limits: aliased imports (from shlex import quote) are not resolved.
"""
import ast

# --- Sources: where untrusted data enters the program ---------------------

SOURCE_CALLS = {"input": "input()", "raw_input": "input()"}

SOURCE_PREFIXES = {
    "request.args": "Flask request.args",
    "request.form": "Flask request.form",
    "request.values": "Flask request.values",
    "request.json": "Flask request.json",
    "request.get_json": "Flask request.get_json()",
    "request.cookies": "Flask request.cookies",
    "request.headers": "Flask request.headers",
    "request.data": "Flask request.data",
    "request.files": "Flask request.files",
    "request.GET": "Django request.GET",
    "request.POST": "Django request.POST",
    "request.COOKIES": "Django request.COOKIES",
    "request.body": "Django request.body",
    "sys.argv": "command-line argument",
}

# --- Sinks: dangerous places, grouped by the vulnerability they cause ----

SQL_SINK_METHODS = {"execute", "executemany", "executescript"}
COMMAND_SINK_FUNCS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
SHELL_SUBPROCESS_FUNCS = {
    "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen",
}  # dangerous only with shell=True
CODE_SINK_FUNCS = {"eval", "exec"}

SINK_KINDS = ("sql", "command", "code")

# --- Sanitisers: calls that make a value safe for a given sink kind ------

SANITISERS = {
    "sql": {"int", "float", "bool"},
    "command": {"shlex.quote", "int", "float", "bool"},
    "code": {"int", "float", "bool", "ast.literal_eval"},
}


def dotted_name(node) -> str | None:
    """request.args.get('x') -> 'request.args.get'; None if not a plain name chain."""
    if isinstance(node, ast.Call):
        return dotted_name(node.func)
    if isinstance(node, ast.Subscript):
        return dotted_name(node.value)
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def source_label(node) -> str | None:
    """Return a description if the expression reads untrusted input, else None."""
    name = dotted_name(node)
    if not name:
        return None
    if isinstance(node, ast.Call) and name in SOURCE_CALLS:
        return SOURCE_CALLS[name]
    for prefix, label in SOURCE_PREFIXES.items():
        if name == prefix or name.startswith(prefix + "."):
            return label
    return None


def sink_kind(call: ast.Call) -> str | None:
    """Return 'sql', 'command' or 'code' if this call is a dangerous sink."""
    name = dotted_name(call.func)
    if isinstance(call.func, ast.Attribute) and call.func.attr in SQL_SINK_METHODS:
        return "sql"
    if name in COMMAND_SINK_FUNCS:
        return "command"
    if name in SHELL_SUBPROCESS_FUNCS and any(
        k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
        for k in call.keywords
    ):
        return "command"
    if name in CODE_SINK_FUNCS:
        return "code"
    return None


def is_sanitiser(node, kind: str) -> bool:
    """True if the expression is a call that sanitises data for this sink kind."""
    return isinstance(node, ast.Call) and dotted_name(node.func) in SANITISERS.get(kind, set())