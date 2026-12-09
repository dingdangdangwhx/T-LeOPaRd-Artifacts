"""Summarize the artifact benchmarks using only the Python standard library."""
import csv
import json
import math
import statistics
import sys
from pathlib import Path

ALGORITHMS = ("Setup", "KeyGen", "PreProc",
              "Request", "BlindEval", "Finalize", "Eval")
PROFILES = {
    # Setting, mode, modulus bits, m, ell, correctness level, epoch limit.
    "qp200": ("Malicious", "Partial", 56, 34, 35, 23, 200),
    "qf200": ("Malicious", "Plain", 56, 34, 35, 23, 200),
    "partial200": ("Malicious", "Partial", 64, 39, 40, 30, 200),
    "plain1024": ("Malicious", "Plain", 64, 39, 40, 29, 1024),
    "semi_partial60": ("Semi-honest", "Partial", 60, 36, 38, 32, 1024),
    "semi_plain62": ("Semi-honest", "Plain", 62, 37, 39, 32, 1024),
}


def malicious_run(path):
    row = json.loads(path.read_text())
    if row["correctness"] != "PASS" or set(row["seconds"]) != set(ALGORITHMS) or set(row["bytes"]) != set(ALGORITHMS):
        raise ValueError(f"incomplete measurement: {path.name}")
    det = row["detail"]
    req = det["request"]
    if int(req["req_inner_batch_rounds"]) != 8 or int(req["req_inner_rejection_rounds"]) < 1:
        raise ValueError(f"unexpected rejection configuration: {path.name}")
    row["request_seconds"] = {key: float(req["req_" + key + "_sec"]) for key in (
        "protocol_transcript", "inner_instance", "inner_prepare", "inner_prove",
        "outer_witness", "outer_statement", "outer_prove", "serialize")}
    row["blind_seconds"] = {key: statistics.mean(det[key]) for key in ("verify_request", "nizk2_prove")}
    cr = int(req["req_cr_wire_bytes"])
    row["request_bytes"] = {"epoch ID": 8, "Cx": int(req["req_public_cx_bytes"]),
                            "commitment to R": cr, "other public": int(req["req_public_other_bytes"]) - cr,
                            "outer proof": int(req["req_proof_bytes"])}
    row["reply_bytes"] = {"public": det["reply_public"], "proof": det["reply_proofs"]}
    for key, algorithm in (("request_bytes", "Request"), ("reply_bytes", "BlindEval")):
        if sum(row[key].values()) != row["bytes"][algorithm]:
            raise ValueError(f"byte accounting mismatch: {path.name}, {algorithm}")
    return row


def semi_runs(path, expected):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    for row in rows:
        if (row["correctness"], row["quorums"], row["proofs_executed"], row["key_components"]) != (
                "PASS", 3, 0, "ternary"):
            raise ValueError(f"proof-free correctness failed: {path.name}")
        if (row["logq"], row["m"], row["ell"]) != expected[2:5] or row["epoch_limit"] != expected[6]:
            raise ValueError(f"unexpected profile: {path.name}")
        if row["epoch_uses_per_server"] != 2:
            raise ValueError(f"expected all quorum checks to reuse one epoch: {path.name}")
        if len(row["seconds"]) != len(ALGORITHMS) or len(row["bytes"]) != len(ALGORITHMS):
            raise ValueError("incomplete proof-free measurements")
        if any(not math.isfinite(x) or x < 0 for x in row["seconds"] + row["bytes"]):
            raise ValueError("invalid proof-free measurement")
    results = []
    for row in rows:
        message_bytes = dict(zip(ALGORITHMS, row["bytes"]))
        request_bytes = dict(zip(("Cx", "mask commitment", "metadata"), row["request_parts"]))
        if sum(request_bytes.values()) != message_bytes["Request"]:
            raise ValueError(f"proof-free request byte accounting mismatch: {path.name}")
        results.append({"correctness": "PASS", "seconds": dict(zip(ALGORITHMS, row["seconds"])),
                        "bytes": message_bytes,
                        "request_bytes": request_bytes,
                        "request_seconds": dict(zip(("fast core", "selector matrices", "load mask", "chain", "Cx"),
                                                     row["request_breakdown"]))})
    return results


def aggregate(rows):
    means = {}
    for group in ("seconds", "bytes", "request_seconds", "blind_seconds", "request_bytes", "reply_bytes"):
        if group in rows[0]:
            means[group] = {key: statistics.mean(row[group][key] for row in rows) for key in rows[0][group]}
    return means


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: python3 scripts/summarize.py RESULT_DIRECTORY RUNS")
    root, count = Path(sys.argv[1]), int(sys.argv[2])
    if count < 1:
        raise ValueError("RUNS must be positive")
    profiles = {}
    for name, info in PROFILES.items():
        if name.startswith("semi_"):
            rows = semi_runs(root / f"{name}.jsonl", info)
        else:
            rows = [malicious_run(root / f"{name}_run{i}.json") for i in range(1, count + 1)]
            malicious_run(root / f"{name}_check.json")
        if len(rows) != count:
            raise ValueError(f"wrong run count: {name}")
        profiles[name] = {"setting": info[0], "profile": info[1], "logq": info[2],
                          "m": info[3], "ell": info[4], "kappa": info[5], "K": info[6], "correctness": "PASS",
                          "mean": aggregate(rows), "runs": rows, "id": name}

    scope = ("BlindEval: per-server mean. Malicious BlindEval independently verifies the request "
             "and runs server proofs sequentially. Finalize verifies replies in parallel within the thread budget. "
             "Request: one message including the fresh commitment. PreProc: one server, one epoch, unamortized. "
             "Semi-honest timings include bit packing and decoding of online messages. "
             "Correctness checks reuse the epoch across all three quorums; online timings count one request. "
             "Malicious timings use fresh randomness and rejection batch size 8, including all attempts. "
             "KB: 1024 bytes; no transport framing.")
    summary = {"runs": count, "warmups": 1, "scope": scope, "profiles": profiles}
    (root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (root / "summary.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("id", "setting", "profile", "logq", "kappa", "K", "algorithm", "mean_seconds", "mean_bytes", "mean_KB", "correctness", "runs", "scope"))
        for value in profiles.values():
            for algorithm in ALGORITHMS:
                writer.writerow((value["id"], value["setting"], value["profile"], value["logq"], value["kappa"], value["K"], algorithm,
                                 value["mean"]["seconds"][algorithm], value["mean"]["bytes"][algorithm],
                                 value["mean"]["bytes"][algorithm] / 1024, "PASS", count,
                                 "in-process" if value["setting"] == "Semi-honest" else "fresh-epoch"))

    lines = ["# T-LeOPaRd Results", "", f"One warmup and {count} measured runs per configuration. Correctness: PASS.",
             "", scope, "", "Hardware and compiler: `system.txt`. Raw logs are retained.", ""]
    tables = []
    for value in profiles.values():
        mean = value["mean"]
        table = [f"## {value['setting']} / {value['profile']} (q{value['logq']}, kappa={value['kappa']}, K={value['K']}; `{value['id']}`)", "",
                 "| Algorithm | Time (ms) | Communication (KB) |", "|---|---:|---:|"]
        for algorithm in ALGORITHMS:
            table.append(f"| F.{algorithm} | {1000 * mean['seconds'][algorithm]:.3f} | {mean['bytes'][algorithm]/1024:.2f} |")
        tables.extend(table + [""])
        lines.extend(table)
        if value["setting"] == "Malicious":
            rounds = [int(r["detail"]["request"]["req_inner_rejection_rounds"]) for r in value["runs"]]
            lines += ["", f"First accepting candidates: {rounds}; batches: {[(r + 7)//8 for r in rounds]}."]
        for key, title, factor, unit in (("request_seconds", "Request timing", 1000, "ms"),
                                         ("blind_seconds", "BlindEval timing per server", 1000, "ms"),
                                         ("request_bytes", "Request communication", 1/1024, "KB"),
                                         ("reply_bytes", "Reply communication per server", 1/1024, "KB")):
            if key not in mean:
                continue
            lines += ["", f"### {title}", "", f"| Component | {unit} |", "|---|---:|"]
            for component, number in mean[key].items():
                lines.append(f"| {component} | {factor * number:.3f} |")
        lines.append("")
    lines += ["Nested preparation/proving timers are included in their parent timers, not additional costs.", ""]
    (root / "summary.md").write_text("\n".join(lines))
    print(f"Correctness: PASS. Mean of {count} measured runs per configuration.\n")
    print("\n".join(tables))


if __name__ == "__main__":
    main()
