"""Site-level metrics and controlled ablations."""

import argparse
import ast
import json
from statistics import median
from time import perf_counter

from closeflow import Options, analyze
from .cases import CASES
from .differential import concrete_oracle, generated_cases


def syntax_baseline(source, candidate_lines):
    """Warn absent a same-name close, same-name return or direct with.

    The benchmark supplies site locations to isolate the ownership decision.
    """
    tree = ast.parse(source)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    leaks = set()
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno in candidate_lines):
        if any(isinstance(a, ast.Call) and a.lineno == call.lineno for a in ast.walk(call) if a is not call):
            continue
        parent = parents[call]
        if isinstance(parent, (ast.withitem, ast.Return)):
            continue
        target = None
        if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
            target = parent.targets[0]
        elif isinstance(parent, (ast.NamedExpr, ast.AnnAssign)):
            target = parent.target
        if not isinstance(target, ast.Name):
            leaks.add(call.lineno)
            continue
        scope = parent
        while not isinstance(scope, ast.FunctionDef):
            scope = parents[scope]
        for use in ast.walk(scope):
            is_close = (isinstance(use, ast.Call) and isinstance(use.func, ast.Attribute)
                        and use.func.attr == "close" and isinstance(use.func.value, ast.Name)
                        and use.func.value.id == target.id)
            is_return = (isinstance(use, ast.Return) and isinstance(use.value, ast.Name)
                         and use.value.id == target.id)
            if is_close or is_return:
                break
        else:
            leaks.add(call.lineno)
    return leaks


def measure(predictions):
    tp = fp = tn = fn = 0
    mismatches = []
    for name, sites, expected, actual in predictions:
        tp += len(expected & actual)
        fp += len(actual - expected)
        fn += len(expected - actual)
        tn += len(sites - (expected | actual))
        if expected != actual:
            mismatches.append({"case": name, "missed": sorted(expected - actual),
                               "extra": sorted(actual - expected)})
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=precision, recall=recall, f1=f1,
                mismatches=mismatches)


def manual_suite():
    configurations = {
        "full": Options(),
        "without_implicit_exceptions": Options(implicit_exceptions=False),
        "without_guard_correlation": Options(correlate_guards=False),
        "without_helper_summaries": Options(helper_summaries=False),
    }
    comparisons = {
        "syntax_baseline": measure(
            (c.name, set(c.labels), {i for i, label in c.labels.items() if label},
             syntax_baseline(c.source, set(c.labels))) for c in CASES)
    }
    for name, options in configurations.items():
        comparisons[name] = measure(
            (c.name, set(c.labels), {i for i, label in c.labels.items() if label},
             {f.acquisition.line for f in analyze(c.source, c.name, options).findings})
            for c in CASES)
    return {"programs": len(CASES), "sites": sum(len(c.labels) for c in CASES),
            "comparisons": comparisons}


def differential_suite():
    predictions = []
    executions = 0
    for name, source in generated_cases():
        expected, runs = concrete_oracle(source)
        executions += runs
        actual = {d.acquisition.line for d in analyze(source, name).findings}
        sites = {i for i, line in enumerate(source.splitlines(), 1) if "# site" in line}
        predictions.append((name, sites, expected, actual))
    return {"programs": len(predictions), "executions": executions, **measure(predictions)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timings", action="store_true", help="include wall-clock timings")
    args = parser.parse_args()
    evaluation = {"manual": manual_suite(), "differential": differential_suite()}
    if args.timings:
        timings = []
        for _ in range(7):
            start = perf_counter()
            for case in CASES:
                analyze(case.source)
            timings.append((perf_counter() - start) * 1000)
        evaluation["manual"]["median_full_analysis_ms"] = round(median(timings), 2)
    print(json.dumps(evaluation, indent=2))
    return int(bool(evaluation["manual"]["comparisons"]["full"]["mismatches"]
                    or evaluation["differential"]["mismatches"]))


if __name__ == "__main__":
    raise SystemExit(main())
