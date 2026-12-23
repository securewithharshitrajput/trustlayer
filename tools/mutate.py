"""AST-based mutation tester using only the Python standard library.

    .venv/bin/python tools/mutate.py
    .venv/bin/python tools/mutate.py --file trustlayer/mbd.py --file trustlayer/authority.py --limit 60

Generates single-change mutants in memory and runs the unittest suite in isolated
temporary copies of the project (never modifying the real files).
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULT_FILES = [
    "trustlayer/mbd.py",
    "trustlayer/receiver.py",
    "trustlayer/authority.py",
    "trustlayer/module.py",
    "trustlayer/fleet.py",
]

CMP_FLIP: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
}
CMP_SYMBOL = {
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
    ast.Eq: "==",
    ast.NotEq: "!=",
}
BOOL_FLIP: dict[type[ast.boolop], type[ast.boolop]] = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}
BOOL_SYMBOL = {ast.And: "and", ast.Or: "or"}
BIN_FLIP: dict[type[ast.operator], type[ast.operator]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
}
BIN_SYMBOL = {ast.Add: "+", ast.Sub: "-"}


@dataclass(frozen=True)
class MutantSpec:
    rel_path: str
    lineno: int
    col_offset: int
    node_idx: int
    kind: str
    sub_idx: int
    new_value: object
    desc: str


@dataclass
class MutantResult:
    spec: MutantSpec
    killed: bool
    timed_out: bool
    duration: float


def preorder_nodes(node: ast.AST):
    yield node
    for child in ast.iter_child_nodes(node):
        yield from preorder_nodes(child)


def _numeric_variants(val: int | float) -> list[tuple[int | float, str]]:
    if val == 0:
        return []
    out: list[tuple[int | float, str]] = []
    for factor, pct in ((1.1, "+10%"), (0.9, "-10%")):
        if isinstance(val, int):
            nv = int(round(val * factor))
            if nv != val:
                out.append((nv, f"{val} -> {nv} ({pct})"))
        else:
            nv = round(val * factor, 10)
            if nv != val:
                out.append((nv, f"{val} -> {nv:g} ({pct})"))
    return out


def discover_mutants(rel_path: str, src: str) -> list[MutantSpec]:
    tree = ast.parse(src)
    lines = src.splitlines()
    specs: list[MutantSpec] = []

    for idx, node in enumerate(preorder_nodes(tree)):
        lineno = getattr(node, "lineno", 0)
        col = getattr(node, "col_offset", 0)

        if isinstance(node, ast.Compare):
            for sub_idx, op in enumerate(node.ops):
                op_cls = type(op)
                if op_cls in CMP_FLIP:
                    new_cls = CMP_FLIP[op_cls]
                    specs.append(MutantSpec(
                        rel_path, lineno, col, idx, "cmp", sub_idx, None,
                        f"flip `{CMP_SYMBOL[op_cls]}` -> `{CMP_SYMBOL[new_cls]}`",
                    ))

        elif isinstance(node, ast.BoolOp) and type(node.op) in BOOL_FLIP:
            op_cls = type(node.op)
            new_cls = BOOL_FLIP[op_cls]
            specs.append(MutantSpec(
                rel_path, lineno, col, idx, "bool", 0, None,
                f"flip `{BOOL_SYMBOL[op_cls]}` -> `{BOOL_SYMBOL[new_cls]}`",
            ))

        elif isinstance(node, (ast.BinOp, ast.AugAssign)) and type(node.op) in BIN_FLIP:
            op_cls = type(node.op)
            new_cls = BIN_FLIP[op_cls]
            specs.append(MutantSpec(
                rel_path, lineno, col, idx, "binop", 0, None,
                f"flip `{BIN_SYMBOL[op_cls]}` -> `{BIN_SYMBOL[new_cls]}`",
            ))

        elif isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                nv = not node.value
                specs.append(MutantSpec(
                    rel_path, lineno, col, idx, "const", 0, nv,
                    f"flip `{node.value}` -> `{nv}`",
                ))
            elif isinstance(node.value, (int, float)):
                for sub_idx, (nv, desc) in enumerate(_numeric_variants(node.value)):
                    specs.append(MutantSpec(
                        rel_path, lineno, col, idx, "const", sub_idx, nv, desc,
                    ))

        elif (isinstance(node, ast.If) and not node.orelse
              and len(node.body) == 1 and isinstance(node.body[0], ast.Return)):
            snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else "if ...: return ..."
            specs.append(MutantSpec(
                rel_path, lineno, col, idx, "guard", 0, None,
                f"delete return guard (`{snippet}`)",
            ))

    specs.sort(key=lambda s: (s.lineno, s.col_offset, s.node_idx, s.sub_idx))
    return specs


def _replace_stmt(root: ast.AST, target: ast.stmt, replacement: ast.stmt) -> bool:
    for node in preorder_nodes(root):
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if isinstance(stmts, list):
                for i, stmt in enumerate(stmts):
                    if stmt is target:
                        stmts[i] = replacement
                        return True
    return False


def apply_mutation(src: str, spec: MutantSpec) -> str:
    tree = ast.parse(src)
    nodes = list(preorder_nodes(tree))
    target = nodes[spec.node_idx]

    if spec.kind == "cmp":
        assert isinstance(target, ast.Compare)
        op_cls = type(target.ops[spec.sub_idx])
        target.ops[spec.sub_idx] = CMP_FLIP[op_cls]()
    elif spec.kind == "bool":
        assert isinstance(target, ast.BoolOp)
        target.op = BOOL_FLIP[type(target.op)]()
    elif spec.kind == "binop":
        assert isinstance(target, (ast.BinOp, ast.AugAssign))
        target.op = BIN_FLIP[type(target.op)]()
    elif spec.kind == "const":
        assert isinstance(target, ast.Constant)
        target.value = spec.new_value
    elif spec.kind == "guard":
        assert isinstance(target, ast.If)
        if not _replace_stmt(tree, target, ast.copy_location(ast.Pass(), target)):
            raise RuntimeError(f"Could not replace guard at {spec.rel_path}:{spec.lineno}")
    else:
        raise ValueError(f"Unknown mutation kind: {spec.kind}")

    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


def _copy_project(dst: Path) -> None:
    shutil.copytree(
        ROOT,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".venv", ".git", "__pycache__", "*.pyc", ".mutate_tmp_*"),
    )


def _python_exe() -> str:
    venv_py = ROOT / ".venv" / "bin" / "python"
    if venv_py.exists():
        return str(venv_py)
    return sys.executable


def _run_suite(work_dir: Path, python_exe: str, timeout: int) -> tuple[bool, bool]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.run(
            [python_exe, "-m", "unittest", "-f"],
            cwd=str(work_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        return proc.returncode != 0, False
    except subprocess.TimeoutExpired:
        return True, True


def _worker(
    worker_id: int,
    specs: list[MutantSpec],
    sources: dict[str, str],
    python_exe: str,
    timeout: int,
) -> list[MutantResult]:
    results: list[MutantResult] = []
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=f".mutate_tmp_{worker_id}_") as tmp:
        work_dir = Path(tmp)
        _copy_project(work_dir)
        for spec in specs:
            orig_src = sources[spec.rel_path]
            mut_src = apply_mutation(orig_src, spec)
            target_file = work_dir / spec.rel_path
            target_file.write_text(mut_src, encoding="utf-8")
            t0 = time.monotonic()
            try:
                killed, timed_out = _run_suite(work_dir, python_exe, timeout)
            finally:
                target_file.write_text(orig_src, encoding="utf-8")
            results.append(MutantResult(spec, killed, timed_out, time.monotonic() - t0))
    return results


def run_mutations(
    files: list[str],
    limit: int | None,
    timeout: int,
    jobs: int,
) -> dict[str, list[MutantResult]]:
    sources: dict[str, str] = {}
    all_specs: list[MutantSpec] = []
    total_available: dict[str, int] = {}

    for rel_path in files:
        norm = os.path.relpath(ROOT / rel_path, ROOT)
        full = ROOT / norm
        src = full.read_text(encoding="utf-8")
        sources[norm] = src
        specs = discover_mutants(norm, src)
        total_available[norm] = len(specs)
        if limit is not None:
            specs = specs[:limit]
        all_specs.extend(specs)

    python_exe = _python_exe()
    jobs = max(1, min(jobs, len(all_specs) or 1))
    buckets: list[list[MutantSpec]] = [[] for _ in range(jobs)]
    for i, spec in enumerate(all_specs):
        buckets[i % jobs].append(spec)

    flat_results: list[MutantResult] = []
    if jobs == 1:
        flat_results = _worker(0, buckets[0], sources, python_exe, timeout)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futs = [
                pool.submit(_worker, wid, bucket, sources, python_exe, timeout)
                for wid, bucket in enumerate(buckets) if bucket
            ]
            for fut in concurrent.futures.as_completed(futs):
                flat_results.extend(fut.result())

    by_file: dict[str, list[MutantResult]] = {os.path.relpath(ROOT / f, ROOT): [] for f in files}
    for res in flat_results:
        by_file[res.spec.rel_path].append(res)
    for rel_path, res_list in by_file.items():
        res_list.sort(key=lambda r: (r.spec.lineno, r.spec.col_offset, r.spec.node_idx, r.spec.sub_idx))
    return by_file


def format_markdown(by_file: dict[str, list[MutantResult]]) -> str:
    lines = ["# Mutation Testing Results", ""]
    lines.append("| File | Tested | Killed | Survived | Kill Rate |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    total_tested = 0
    total_killed = 0
    for rel_path, results in by_file.items():
        tested = len(results)
        killed = sum(1 for r in results if r.killed)
        survived = tested - killed
        rate = (100.0 * killed / tested) if tested else 0.0
        total_tested += tested
        total_killed += killed
        lines.append(f"| `{rel_path}` | {tested} | {killed} | {survived} | {rate:.1f}% |")
    if len(by_file) > 1:
        total_survived = total_tested - total_killed
        total_rate = (100.0 * total_killed / total_tested) if total_tested else 0.0
        lines.append(f"| **Total** | **{total_tested}** | **{total_killed}** | **{total_survived}** | **{total_rate:.1f}%** |")
    lines.append("")
    lines.append("## Surviving Mutants")
    lines.append("")
    any_survived = False
    for rel_path, results in by_file.items():
        survivors = [r for r in results if not r.killed]
        if not survivors:
            lines.append(f"### `{rel_path}`")
            lines.append("")
            lines.append("No surviving mutants.")
            lines.append("")
            continue
        any_survived = True
        lines.append(f"### `{rel_path}` ({len(survivors)} surviving)")
        lines.append("")
        for r in survivors:
            lines.append(f"- `{r.spec.rel_path}:{r.spec.lineno}` — {r.spec.desc}")
        lines.append("")
    if not any_survived and not by_file:
        lines.append("None.")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", dest="files", action="append", help="Target file (repeatable). Defaults to all 5 core files.")
    ap.add_argument("--limit", type=int, default=None, help="Maximum mutants to test per file.")
    ap.add_argument("--timeout", type=int, default=120, help="Per-mutant test suite timeout in seconds (default: 120).")
    ap.add_argument("--jobs", type=int, default=4, help="Parallel worker copies (default: 4).")
    ap.add_argument("--out", type=str, default=None, help="Optional path to write markdown report.")
    args = ap.parse_args()

    files = args.files if args.files else DEFAULT_FILES
    t0 = time.monotonic()
    by_file = run_mutations(files, args.limit, args.timeout, args.jobs)
    elapsed = time.monotonic() - t0

    for rel_path, results in by_file.items():
        killed = sum(1 for r in results if r.killed)
        tested = len(results)
        rate = (100.0 * killed / tested) if tested else 0.0
        print(f"{rel_path}: {killed}/{tested} killed ({rate:.1f}%)")
        for r in results:
            if not r.killed:
                print(f"  SURVIVED {r.spec.rel_path}:{r.spec.lineno} {r.spec.desc}")

    print(f"Done in {elapsed:.1f}s.")
    if args.out:
        out_path = Path(args.out)
        if not out_path.is_absolute():
            out_path = ROOT / out_path
        out_path.write_text(format_markdown(by_file), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
