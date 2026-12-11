import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


from parsers.flow_graph import (
    build_control_flow_graph,
    build_data_flow_graph,
)


def test_cfg_has_entry_exit_and_sequential_flow():
    source = """
def calculate(a, b):
    total = a + b
    result = total * 2
    return result
"""
    result = build_control_flow_graph(source, "sample.py")

    assert result["errors"] == []
    assert len(result["graphs"]) == 1

    graph = result["graphs"][0]
    kinds = [node["kind"] for node in graph["nodes"]]

    assert "entry" in kinds
    assert "exit" in kinds
    assert any(edge["kind"] == "return" for edge in graph["edges"])


def test_cfg_represents_if_else_branches():
    source = """
def check(value):
    if value > 10:
        result = True
    else:
        result = False
    return result
"""
    result = build_control_flow_graph(source, "branch.py")
    graph = result["graphs"][0]

    conditions = [node for node in graph["nodes"] if node["kind"] == "condition"]
    assert len(conditions) == 1

    branch_edges = [
        edge for edge in graph["edges"]
        if edge["from"] == conditions[0]["id"]
    ]
    assert len(branch_edges) == 2
    assert {edge["kind"] for edge in branch_edges} == {"true", "false"}


def test_cfg_represents_loop_and_loop_back_edge():
    source = """
def count_items(items):
    total = 0
    for item in items:
        total += item
    return total
"""
    result = build_control_flow_graph(source, "loop.py")
    graph = result["graphs"][0]

    assert any(node["kind"] == "loop_condition" for node in graph["nodes"])
    assert any(edge["kind"] == "loop_back" for edge in graph["edges"])
    assert any(edge["kind"] == "false" for edge in graph["edges"])


def test_cfg_handles_multiple_functions():
    source = """
def first():
    return 1

def second():
    return 2
"""
    result = build_control_flow_graph(source, "multi.py")

    assert len(result["graphs"]) == 2
    assert result["errors"] == []


def test_cfg_invalid_syntax_returns_error():
    result = build_control_flow_graph("def broken(:", "broken.py")

    assert result["graphs"] == []
    assert len(result["errors"]) == 1


def test_dfg_tracks_parameter_and_variable_dependencies():
    source = """
def calculate(value):
    doubled = value * 2
    result = doubled + 5
    return result
"""
    result = build_data_flow_graph(source, "data.py")
    graph = result["graphs"][0]

    defined_names = [item["name"] for item in graph["definitions"]]
    used_names = [item["name"] for item in graph["usages"]]

    assert "value" in defined_names
    assert "doubled" in defined_names
    assert "result" in defined_names
    assert "value" in used_names
    assert "doubled" in used_names

    assert any(edge["variable"] == "value" for edge in graph["edges"])
    assert any(edge["variable"] == "doubled" for edge in graph["edges"])


def test_dfg_tracks_reassignment():
    source = """
def update():
    value = 10
    value = value + 5
    return value
"""
    result = build_data_flow_graph(source, "reassign.py")
    graph = result["graphs"][0]

    value_definitions = [
        item for item in graph["definitions"]
        if item["name"] == "value"
    ]
    assert len(value_definitions) >= 2

    assert any(
        edge["variable"] == "value"
        for edge in graph["edges"]
    )


def test_dfg_invalid_syntax_returns_error():
    result = build_data_flow_graph("def broken(:", "broken.py")

    assert result["graphs"] == []
    assert len(result["errors"]) == 1
def test_dfg_keeps_nested_function_dependencies_separate():
    source = """
def outer(a):
    x = a + 1

    def inner(b):
        y = b * 2
        return y

    return x
"""
    result = build_data_flow_graph(source, "nested.py")

    assert len(result["graphs"]) == 2

    outer_graph = result["graphs"][0]
    inner_graph = result["graphs"][1]

    outer_definitions = [
        item["name"] for item in outer_graph["definitions"]
    ]
    inner_definitions = [
        item["name"] for item in inner_graph["definitions"]
    ]

    assert "x" in outer_definitions
    assert "a" in outer_definitions
    assert "y" not in outer_definitions
    assert "b" not in outer_definitions

    assert "y" in inner_definitions
    assert "b" in inner_definitions
    assert "x" not in inner_definitions
    assert "a" not in inner_definitions
def test_cfg_labels_branches_with_multiple_statements():
    source = """
def check(value):
    if value > 10:
        first = value + 1
        second = first * 2
    else:
        first = value - 1
        second = first * 3
    return second
"""
    result = build_control_flow_graph(source, "multi_branch.py")
    graph = result["graphs"][0]

    condition = next(
        node for node in graph["nodes"]
        if node["kind"] == "condition"
    )

    outgoing = [
        edge for edge in graph["edges"]
        if edge["from"] == condition["id"]
    ]

    assert {edge["kind"] for edge in outgoing} == {"true", "false"}
def test_dfg_tracks_augmented_assignment():
    source = """
def calculate():
    total = 10
    total += 5
    return total
"""
    result = build_data_flow_graph(source, "augmented.py")
    graph = result["graphs"][0]

    total_definitions = [
        item for item in graph["definitions"]
        if item["name"] == "total"
    ]

    total_usages = [
        item for item in graph["usages"]
        if item["name"] == "total"
    ]

    assert len(total_definitions) == 2
    assert len(total_usages) >= 2

    assert any(
        edge["variable"] == "total"
        for edge in graph["edges"]
    )