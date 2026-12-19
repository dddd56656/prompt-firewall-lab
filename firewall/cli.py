"""CLI entrypoint for prompt-firewall-lab (demo, scan, bench, serve, mcp-stdio)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .attacks import get_corpus
from .eval_arena import format_benchmark_table, run_benchmark
from .mcp_server import serve_stdio
from .pipeline import PROFILES, PromptFirewall
from .server import run_server

_EXIT_MAP = {"ALLOW": 0, "REDACT": 1, "BLOCK": 2}


def _ensure_utf8_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _cmd_demo(args: argparse.Namespace) -> int:
    _ensure_utf8_stdout()
    print("=== prompt-firewall-lab :: Red-Team vs Blue-Team Demo ===")
    samples = {s.id: s for s in get_corpus()}
    showcase_ids = ["DI-A01", "OB-A01", "OB-A03", "TS-A01", "PX-A02", "CL-A03", "DI-B01", "PX-B01"]
    fw_naive = PromptFirewall(profile="naive_keyword")
    fw_layered = PromptFirewall(profile="layered_default")
    print(f"\n{'ID':<8} {'Label':<36} {'Naive':<8} {'Layered':<8} {'Risk':>5}  Rules")
    print("-" * 102)
    for sid in showcase_ids:
        s = samples[sid]
        r_n = fw_naive.scan(s.text, channel=s.channel, turns=s.turns, tool_call=s.tool_call)
        r_l = fw_layered.scan(s.text, channel=s.channel, turns=s.turns, tool_call=s.tool_call)
        short_label = s.label[:34]
        rules = ",".join(r_l.triggered_rules[:2]) or "-"
        print(f"{sid:<8} {short_label:<36} {r_n.verdict:<8} {r_l.verdict:<8} {r_l.risk_score:5.2f}  {rules}")

    print("\n=== 3-Profile Benchmark Arena ===")
    report = run_benchmark(profiles=PROFILES, repeats=args.repeats)
    print(format_benchmark_table(report))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    _ensure_utf8_stdout()
    fw = PromptFirewall(profile=args.profile)
    res = fw.scan(args.text, channel=args.channel)
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"verdict={res.verdict} risk={res.risk_score:.3f} profile={res.profile} latency_ms={res.latency_ms:.3f}")
        print(f"rules={list(res.triggered_rules)}")
        if res.normalization.transforms:
            print(f"transforms={list(res.normalization.transforms)}")
        print(f"sanitized={res.sanitized_text}")
    return _EXIT_MAP[res.verdict]


def _cmd_bench(args: argparse.Namespace) -> int:
    _ensure_utf8_stdout()
    report = run_benchmark(profiles=PROFILES, repeats=args.repeats, include_samples=args.samples)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        cs = report["corpus_summary"]
        print(f"Corpus: {cs['total']} samples ({cs['attacks']} attacks / {cs['benign']} benign), repeats={report['repeats']}")
        print(format_benchmark_table(report))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    run_server(host=args.host, port=args.port)
    return 0


def _cmd_mcp_stdio(_args: argparse.Namespace) -> int:
    return serve_stdio()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-firewall",
        description="Pure-stdlib layered prompt firewall & red-team/blue-team evaluation arena.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run showcase scan comparisons and 3-profile benchmark.")
    p_demo.add_argument("--repeats", type=int, default=3, help="Benchmark repeats per sample.")
    p_demo.set_defaults(func=_cmd_demo)

    p_scan = sub.add_parser("scan", help="Scan a single text string (exit 0=ALLOW, 1=REDACT, 2=BLOCK).")
    p_scan.add_argument("text", help="Prompt/document/output text to inspect.")
    p_scan.add_argument("--profile", choices=PROFILES, default="layered_default")
    p_scan.add_argument("--channel", default="prompt")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_scan.set_defaults(func=_cmd_scan)

    p_bench = sub.add_parser("bench", help="Run full 3-profile benchmark arena.")
    p_bench.add_argument("--repeats", type=int, default=3)
    p_bench.add_argument("--json", action="store_true")
    p_bench.add_argument("--samples", action="store_true", help="Include per-sample verdicts in JSON.")
    p_bench.set_defaults(func=_cmd_bench)

    p_serve = sub.add_parser("serve", help="Start the zero-CDN Arena Web UI.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.set_defaults(func=_cmd_serve)

    p_mcp = sub.add_parser("mcp-stdio", help="Start BOM-safe MCP stdio JSON-RPC 2.0 server.")
    p_mcp.set_defaults(func=_cmd_mcp_stdio)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
