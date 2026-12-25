"""CLI: python -m aadis serve|scan|verify|mutate|origin|lab|report|seed"""
import argparse, json, os, sys
from .api import App, serve
from .lab import run_lab
from .veritas import sbom

def _print(obj): print(json.dumps(obj, indent=2, default=str))

def main(argv=None):
    p = argparse.ArgumentParser(prog="aadis", description="AADIS v0.1.0")
    p.add_argument("--db", default=os.environ.get("AADIS_DB", "aadis.db"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve"); sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    sub.add_parser("scan")
    vf = sub.add_parser("verify"); vf.add_argument("--file"); vf.add_argument("--kind", default="detection-rule")
    vf.add_argument("--risk", default="medium"); vf.add_argument("--content", default="")
    mu = sub.add_parser("mutate"); mu.add_argument("--seed"); mu.add_argument("--promote", action="store_true")
    mu.add_argument("--rollback", action="store_true")
    og = sub.add_parser("origin"); og.add_argument("--discover"); og.add_argument("--gaps", action="store_true")
    sub.add_parser("lab"); sub.add_parser("report"); sub.add_parser("seed")
    args = p.parse_args(argv)
    if args.cmd == "serve":
        serve(args.host, args.port, args.db); return 0
    app = App(args.db); app.seed()
    if args.cmd == "seed":
        _print({"seeded": True, "status": app.core.status()})
    elif args.cmd == "scan":
        procs = app.innate.scan_processes()
        flagged = [{"pid": pr["pid"], "cmdline": pr["cmdline"][:160],
                    "findings": app.innate.evaluate(pr)} for pr in procs]
        _print({"processes_scanned": len(procs),
                "flagged": [f for f in flagged if f["findings"]]})
    elif args.cmd == "verify":
        content = open(args.file).read() if args.file else args.content
        _print(app.veritas.submit(args.kind, args.file or "cli", content,
                                  generator="cli", risk=args.risk))
    elif args.cmd == "mutate":
        if args.rollback:
            _print(app.genome.rollback())
        else:
            m = app.genome.mutate(seed=args.seed)
            if args.promote: m = app.genome.promote(m["id"])
            _print(m)
    elif args.cmd == "origin":
        if args.discover: _print(app.origin.discover_github(args.discover))
        elif args.gaps: _print(app.origin.gap_analysis())
        else: _print({"catalog": app.origin.catalog(),
                      "licenses": app.origin.license_matrix()})
    elif args.cmd == "lab":
        report = run_lab(); _print(report)
        return 0 if report["failed"] == 0 else 1
    elif args.cmd == "report":
        _print({"status": app.core.status(), "health": app.core.health.check(),
                "memory": app.memory.stats(), "sbom_components": len(sbom()["components"]),
                "origin_gaps": app.origin.gap_analysis(),
                "audit_chain_ok": app.core.store.audit_verify()[0],
                "lab": {k: run_lab()[k] for k in ("total", "passed", "failed")}})
    return 0

if __name__ == "__main__":
    sys.exit(main())
