
"""AST-based Control Flow Graph (CFG) and Data Flow Graph (DFG) builders.

This module provides best-effort intraprocedural analysis for Python.
CFG and DFG are intentionally kept separate from the existing parser.
"""
from __future__ import annotations

import ast
from typing import Any


def _node_id(function_id: str, index: int) -> str:
    return f"{function_id}::n{index}"


def _source_segment(source: str, node: ast.AST) -> str:
    return (ast.get_source_segment(source, node) or type(node).__name__)[:200]


def _function_nodes(tree: ast.AST):
    """Yield all functions, including nested functions."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            yield node


def _statement_label(source: str, node: ast.AST) -> str:
    return _source_segment(source, node)


class _CFGBuilder:
    def __init__(self, source: str, function_id: str):
        self.source = source
        self.function_id = function_id
        self.nodes: list[dict[str, Any]] = []
        self.edges: list[dict[str, Any]] = []
        self.next_index = 0
        self.exit_id = self._add_node("exit", "EXIT", 0)
        self.entry_id = self._add_node("entry", "ENTRY", 0)

    def _add_node(self, kind: str, label: str, line: int) -> str:
        node_id = _node_id(self.function_id, self.next_index)
        self.next_index += 1
        self.nodes.append({
            "id": node_id,
            "kind": kind,
            "label": label,
            "line": line,
        })
        return node_id

    def _edge(self, source: str, target: str, kind: str = "normal"):
        self.edges.append({
            "from": source,
            "to": target,
            "kind": kind,
        })

    def _simple(self, stmt: ast.stmt, incoming: list[str]) -> list[str]:
        node_id = self._add_node(
            type(stmt).__name__.lower(),
            _statement_label(self.source, stmt),
            getattr(stmt, "lineno", 0),
        )

        for previous in incoming:
            self._edge(previous, node_id)

        if isinstance(stmt, (ast.Return, ast.Raise)):
            kind = "return" if isinstance(stmt, ast.Return) else "raise"
            self._edge(node_id, self.exit_id, kind)
            return []

        return [node_id]

    def _block(
        self,
        statements: list[ast.stmt],
        incoming: list[str],
        loop_context: tuple[str, str] | None = None,
    ) -> list[str]:
        current = incoming

        for stmt in statements:
            if isinstance(stmt, ast.If):
                branch = self._add_node(
                    "condition",
                    _statement_label(self.source, stmt.test),
                    stmt.lineno,
                )

                for previous in current:
                    self._edge(previous, branch)

                body_edge_start = len(self.edges)
                body = self._block(stmt.body, [branch], loop_context)

                for edge in self.edges[body_edge_start:]:
                    if edge["from"] == branch:
                        edge["kind"] = "true"

                if stmt.orelse:
                    else_edge_start = len(self.edges)
                    other = self._block(
                        stmt.orelse,
                        [branch],
                        loop_context,
                    )

                    for edge in self.edges[else_edge_start:]:
                        if edge["from"] == branch:
                            edge["kind"] = "false"
                else:
                    other = [branch]

                current = body + other

            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                condition = (
                    stmt.iter
                    if isinstance(stmt, (ast.For, ast.AsyncFor))
                    else stmt.test
                )

                branch = self._add_node(
                    "loop_condition",
                    _statement_label(self.source, condition),
                    stmt.lineno,
                )

                for previous in current:
                    self._edge(previous, branch)

                after_loop = self._add_node(
                    "loop_exit",
                    "LOOP_EXIT",
                    stmt.lineno,
                )

                body = self._block(
                    stmt.body,
                    [branch],
                    (branch, after_loop),
                )

                for tail in body:
                    self._edge(tail, branch, "loop_back")

                self._edge(branch, after_loop, "false")

                if stmt.orelse:
                    current = self._block(
                        stmt.orelse,
                        [after_loop],
                        loop_context,
                    )
                else:
                    current = [after_loop]

            elif isinstance(stmt, (ast.Break, ast.Continue)):
                node_id = self._add_node(
                    type(stmt).__name__.lower(),
                    _statement_label(self.source, stmt),
                    stmt.lineno,
                )

                for previous in current:
                    self._edge(previous, node_id)

                if loop_context:
                    if isinstance(stmt, ast.Break):
                        self._edge(node_id, loop_context[1], "break")
                    else:
                        self._edge(node_id, loop_context[0], "continue")

                current = []

            elif isinstance(
                stmt,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
            ):
                current = self._simple(stmt, current)

            elif isinstance(
                stmt,
                (ast.Try, ast.With, ast.AsyncWith, ast.Match),
            ):
                current = self._simple(stmt, current)

            else:
                current = self._simple(stmt, current)

        return current

    def build(self, function: ast.AST) -> dict:
        body = getattr(function, "body", [])
        tails = self._block(body, [self.entry_id])

        for tail in tails:
            self._edge(tail, self.exit_id)

        return {
            "function": self.function_id,
            "entry": self.entry_id,
            "exit": self.exit_id,
            "nodes": self.nodes,
            "edges": self.edges,
        }


class _DFGVisitor(ast.NodeVisitor):
    """Collect variable definitions, reads, and simple dependencies."""

    def __init__(
        self,
        source: str,
        function_id: str,
        root_function: ast.AST,
    ):
        self.source = source
        self.function_id = function_id
        self.root_function = root_function

        self.definitions: list[dict] = []
        self.usages: list[dict] = []
        self.edges: list[dict] = []
        self.latest: dict[str, str] = {}
        self.counter = 0

    def _id(self, prefix: str) -> str:
        self.counter += 1
        return f"{self.function_id}::{prefix}{self.counter}"

    def _read(self, name: str, node: ast.AST):
        usage_id = self._id("use")

        self.usages.append({
            "id": usage_id,
            "name": name,
            "line": getattr(node, "lineno", 0),
        })

        if name in self.latest:
            self.edges.append({
                "from": self.latest[name],
                "to": usage_id,
                "variable": name,
            })

    def _write(self, name: str, node: ast.AST):
        definition_id = self._id("def")

        self.definitions.append({
            "id": definition_id,
            "name": name,
            "line": getattr(node, "lineno", 0),
        })

        self.latest[name] = definition_id

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            self._read(node.id, node)
        elif isinstance(node.ctx, (ast.Store, ast.Param)):
            self._write(node.id, node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if node is not self.root_function:
            return

        self._visit_function_contents(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _visit_function_contents(self, node: ast.AST):
        args = node.args

        for arg in args.posonlyargs + args.args + args.kwonlyargs:
            self._write(arg.arg, arg)

        if args.vararg:
            self._write(args.vararg.arg, args.vararg)

        if args.kwarg:
            self._write(args.kwarg.arg, args.kwarg)

        for stmt in node.body:
            self.visit(stmt)

    def visit_Lambda(self, node: ast.Lambda):
        return

    def visit_Attribute(self, node: ast.Attribute):
        self.visit(node.value)

    def visit_Call(self, node: ast.Call):
        self.visit(node.func)

        for arg in node.args:
            self.visit(arg)

        for keyword in node.keywords:
            self.visit(keyword.value)

    def visit_Assign(self, node: ast.Assign):
        self.visit(node.value)

        for target in node.targets:
            self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value:
            self.visit(node.value)

        self.visit(node.target)

    def visit_AugAssign(self, node: ast.AugAssign):
        if isinstance(node.target, ast.Name):
            self._read(node.target.id, node.target)
        else:
            self.visit(node.target)

        self.visit(node.value)

        if isinstance(node.target, ast.Name):
            self._write(node.target.id, node.target)
        else:
            self.visit(node.target)

    def visit_For(self, node: ast.For):
        self.visit(node.iter)
        self.visit(node.target)

        for stmt in node.body + node.orelse:
            self.visit(stmt)

    visit_AsyncFor = visit_For

    def visit_comprehension(self, node: ast.comprehension):
        self.visit(node.iter)
        self.visit(node.target)

        for condition in node.ifs:
            self.visit(condition)

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.type:
            self.visit(node.type)

        if node.name:
            self._write(node.name, node)

        for stmt in node.body:
            self.visit(stmt)


def build_control_flow_graph(source: str, path: str) -> dict:
    """Build one best-effort CFG per Python function."""
    try:
        tree = ast.parse(source, filename=path)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return {
            "language": "python",
            "graphs": [],
            "errors": [str(exc)],
        }

    graphs = []

    for index, function in enumerate(_function_nodes(tree)):
        if isinstance(function, ast.Lambda):
            continue

        function_id = f"{path}::{function.name}#{index + 1}"

        try:
            graph = _CFGBuilder(source, function_id).build(function)
            graphs.append(graph)
        except (ValueError, RecursionError, MemoryError) as exc:
            graphs.append({
                "function": function_id,
                "nodes": [],
                "edges": [],
                "errors": [str(exc)],
            })

    return {
        "language": "python",
        "graphs": graphs,
        "errors": [],
    }


def build_data_flow_graph(source: str, path: str) -> dict:
    """Build best-effort intraprocedural variable data-flow graphs."""
    try:
        tree = ast.parse(source, filename=path)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return {
            "language": "python",
            "graphs": [],
            "errors": [str(exc)],
        }

    graphs = []

    for index, function in enumerate(_function_nodes(tree)):
        if isinstance(function, ast.Lambda):
            continue

        function_id = f"{path}::{function.name}#{index + 1}"

        try:
            visitor = _DFGVisitor(source, function_id, function)
            visitor.visit(function)

            graphs.append({
                "function": function_id,
                "definitions": visitor.definitions,
                "usages": visitor.usages,
                "edges": visitor.edges,
            })

        except (ValueError, RecursionError, MemoryError) as exc:
            graphs.append({
                "function": function_id,
                "definitions": [],
                "usages": [],
                "edges": [],
                "errors": [str(exc)],
            })

    return {
        "language": "python",
        "graphs": graphs,
        "errors": [],
    }
