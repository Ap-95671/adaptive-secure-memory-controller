import argparse
import json
from .experiments import attacks, generate, generate_extended


def main():
    parser = argparse.ArgumentParser(description="Adaptive Secure RAM architecture simulator")
    parser.add_argument("command", choices=("demo", "benchmark", "extended"))
    parser.add_argument("--output", default="results")
    args = parser.parse_args()
    if args.command == "demo":
        print(json.dumps(attacks(), indent=2))
    elif args.command == "benchmark":
        rows = generate(args.output)
        print(f"Wrote {len(rows)} comparison runs, 18 sensitivity runs and attack outcomes to {args.output}")
    else:
        rows, security = generate_extended(args.output)
        print(f"Wrote {len(rows)} extended workload runs and {len(security)} security traces to {args.output}")


if __name__ == "__main__":
    main()
