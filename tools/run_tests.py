"""Roda os testes de todas as regras.

Política do repositório (o CI falha se não for cumprida):
  * toda regra em rules/ tem um arquivo em tests/ com o mesmo nome;
  * cada arquivo tem pelo menos 1 evento que DEVE disparar e 1 que NÃO deve;
  * todos os eventos se comportam como esperado.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sigma_eval import load_rule, matches  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GREEN, RED, DIM, RESET = "\033[32m", "\033[31m", "\033[2m", "\033[0m"


def main() -> int:
    rules = sorted((ROOT / "rules").rglob("*.yml"))
    failures: list[str] = []
    checked_events = 0

    for rule_path in rules:
        test_path = ROOT / "tests" / f"{rule_path.stem}.yml"
        rel = rule_path.relative_to(ROOT)
        if not test_path.exists():
            failures.append(f"{rel}: sem arquivo de teste ({test_path.relative_to(ROOT)})")
            continue

        rule = load_rule(rule_path)
        spec = yaml.safe_load(test_path.read_text(encoding="utf-8"))
        positives = spec.get("should_match") or []
        negatives = spec.get("should_not_match") or []
        if not positives or not negatives:
            failures.append(f"{rel}: precisa de pelo menos 1 caso positivo e 1 negativo")

        rule_ok = True
        for expected, cases in ((True, positives), (False, negatives)):
            for case in cases:
                checked_events += 1
                got = matches(rule, case["event"])
                if got != expected:
                    rule_ok = False
                    verb = "deveria disparar" if expected else "não deveria disparar"
                    failures.append(f"{rel}: '{case['description']}' {verb}")

        mark = f"{GREEN}✔{RESET}" if rule_ok else f"{RED}✘{RESET}"
        print(f"{mark} {rule['title']} {DIM}({len(positives)}+ / {len(negatives)}-){RESET}")

    print(f"\n{len(rules)} regras, {checked_events} eventos de teste")
    if failures:
        print(f"\n{RED}{len(failures)} falha(s):{RESET}")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(f"{GREEN}Todas as regras se comportaram como esperado.{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
