"""Static checks of the repository's engineering rules (no code is executed)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "patch_ledger")


def _python_files(base: str) -> list[str]:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name != "__pycache__"]
        found.extend(os.path.join(directory, name) for name in files if name.endswith(".py"))
    return sorted(found)


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
ADAPTER_FILES = {os.path.join(PACKAGE, "bn_adapter.py"), os.path.join(PACKAGE, "plugin.py")}


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list[tuple[int, str, list[str]]]:
    """(level, module, imported names) for every import statement."""
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                result.append((0, alias.name, []))
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_file_lists_are_complete():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {
        "__init__.py",
        "patch_ledger/__init__.py",
        "patch_ledger/bn_adapter.py",
        "patch_ledger/plugin.py",
        "patch_ledger/core/models.py",
        "patch_ledger/core/differ.py",
        "patch_ledger/core/address.py",
        "patch_ledger/core/formats.py",
        "patch_ledger/core/manager.py",
    } <= names
    assert CORE_FILES and TEST_FILES


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports non-stdlib {module}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "patch_ledger", f"{_rel(path)} uses an absolute import of the package"
        if top == "binaryninja":
            assert path in ADAPTER_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_matches_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1
    assert first.module == "patch_ledger.plugin" and [(a.name, a.asname) for a in first.names] == [("register", "_r")]
    (except_handler,) = handler.handlers
    assert [type(except_handler.type).__name__, except_handler.type.id] == ["Name", "ImportError"]
    # Only ImportErrors caused by a missing binaryninja are swallowed; the rest re-raise.
    assert except_handler.name == "_exc"
    (condition,) = except_handler.body
    assert isinstance(condition, ast.If) and not condition.orelse
    (reraise,) = condition.body
    assert isinstance(reraise, ast.Raise) and reraise.exc is None
    assert "binaryninja" in ast.unparse(condition.test) and "__package__" in ast.unparse(condition.test)


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "asyncio",
    "subprocess",
    "socket",
    "ssl",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "telnetlib",
    "requests",
    "pickle",
    "marshal",
    "shelve",
    "ctypes",
    "multiprocessing",
    "webbrowser",
}
DANGEROUS_OS = {"system", "popen", "startfile", "fork", "remove", "unlink"}
DANGEROUS_OS_PREFIXES = ("spawn", "exec")


def _dangerous_os_name(name: str) -> bool:
    return name in DANGEROUS_OS or name.startswith(DANGEROUS_OS_PREFIXES)


def test_dangerous_os_names_are_recognised():
    for name in ("system", "popen", "spawnl", "spawnvpe", "execv", "execlp", "startfile", "fork", "remove", "unlink"):
        assert _dangerous_os_name(name), name
    for name in ("path", "fspath", "getcwd", "environ"):
        assert not _dangerous_os_name(name), name


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    tree = _tree(path)
    for level, module, names in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
        if not level and module == "os":
            assert not [name for name in names if _dangerous_os_name(name)], f"{_rel(path)} imports {names} from os"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
                assert not _dangerous_os_name(func.attr), f"{_rel(path)}:{node.lineno} calls os.{func.attr}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


NEWER_NAMES = {
    ("typing", "Self"),
    ("typing", "override"),
    ("typing", "Never"),
    ("typing", "LiteralString"),
    ("typing", "assert_never"),
    ("typing", "reveal_type"),
    ("typing", "TypeVarTuple"),
    ("typing", "Unpack"),
    ("datetime", "UTC"),
    ("itertools", "batched"),
    ("enum", "StrEnum"),
    ("contextlib", "chdir"),
    ("hashlib", "file_digest"),
    ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for level, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno} uses {node.value.id}.{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_modules_with_code_use_postponed_annotations(path):
    tree = _tree(path)
    has_code = any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body)
    if not has_code:
        return
    future = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
    ]
    assert future, f"{_rel(path)} lacks 'from __future__ import annotations'"


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))


_CLOCKS = {"monotonic", "perf_counter", "process_time", "time", "monotonic_ns", "perf_counter_ns", "process_time_ns"}
_PERF_ENV = "PATCH_LEDGER_PERF"


def _walk_eager(node: ast.AST):
    """``ast.walk`` without the bodies of lambdas (a callback that reads the clock,
    such as a checkpoint recording poll times, does not make its caller's result a
    clock reading)."""
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, ast.Lambda):
            yield from _walk_eager(child)


def _reads_clock(node: ast.AST, timed: set[str]) -> bool:
    for child in _walk_eager(node):
        if (
            isinstance(child, ast.Call)
            and isinstance(child.func, ast.Attribute)
            and isinstance(child.func.value, ast.Name)
            and child.func.value.id == "time"
            and child.func.attr in _CLOCKS
        ):
            return True
        if isinstance(child, ast.Name) and child.id in timed:
            return True
    return False


def _ungated_timing_asserts(tree: ast.Module) -> list[int]:
    """Lines of asserts that compare a clock reading (directly, or through a name
    assigned from one) outside an ``if`` or ``skipif`` that mentions PATCH_LEDGER_PERF."""
    found: list[int] = []

    def visit(node: ast.AST, gated: bool, timed: set[str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            gated = gated or any(_PERF_ENV in ast.unparse(item) for item in node.decorator_list)
            timed = set()
        if isinstance(node, ast.If) and _PERF_ENV in ast.unparse(node.test):
            for child in node.body:
                visit(child, True, timed)
            for child in node.orelse:
                visit(child, gated, timed)
            return
        if isinstance(node, ast.Assign) and _reads_clock(node.value, timed):
            timed.update(target.id for target in node.targets if isinstance(target, ast.Name))
        if isinstance(node, ast.Assert) and not gated:
            comparisons = [child for child in ast.walk(node.test) if isinstance(child, ast.Compare)]
            if any(_reads_clock(comparison, timed) for comparison in comparisons):
                found.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, gated, timed)

    visit(tree, False, set())
    return found


def test_the_timing_rule_checker_recognises_gated_and_ungated_asserts():
    source = (
        "import os, time\n"
        "def test_a():\n"
        "    began = time.perf_counter()\n"
        "    assert time.perf_counter() - began < 30\n"
        "def test_b():\n"
        "    began = time.process_time()\n"
        "    elapsed = time.process_time() - began\n"
        "    assert elapsed < 30\n"
        "def test_c():\n"
        "    began = time.monotonic()\n"
        f"    if os.environ.get('{_PERF_ENV}'):\n"
        "        assert time.monotonic() - began < 30\n"
        "    assert began == began or True\n"
    )
    assert _ungated_timing_asserts(ast.parse(source)) == [4, 8, 13]


@pytest.mark.parametrize("path", TEST_FILES, ids=_rel)
def test_no_elapsed_time_assertion_runs_by_default(path):
    """Shared CI runners are several times slower than a dev box, so every clock
    comparison in a test must be opt-in through PATCH_LEDGER_PERF."""
    assert _ungated_timing_asserts(_tree(path)) == [], f"{_rel(path)}: gate these asserts behind {_PERF_ENV}"
