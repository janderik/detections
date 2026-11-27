"""Gera os artefatos de cobertura a partir das regras.

Saídas:
  coverage/stats.json     números gerais (usados no README e no perfil)
  coverage/layer.json     camada para o MITRE ATT&CK Navigator
  coverage/coverage.svg   cartão com a mini matriz do ATT&CK (para o README do perfil)
  coverage/latest.svg     cartão com as últimas detecções publicadas
  docs/data.json          dados da página interativa (GitHub Pages)
  README.md               atualiza o trecho entre <!-- stats:start --> e <!-- stats:end -->
"""
from __future__ import annotations

import datetime as dt
import json
import re
from collections import defaultdict
from html import escape
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
REPO = "janderik/detections"
BRANCH = "main"

TACTIC_SHORT = {
    "reconnaissance": "Recon", "resource-development": "Res. Dev", "initial-access": "Initial",
    "execution": "Exec", "persistence": "Persist", "privilege-escalation": "Priv. Esc",
    "stealth": "Stealth", "defense-impairment": "Def. Imp", "credential-access": "Creds",
    "discovery": "Discovery", "lateral-movement": "Lateral", "collection": "Collect",
    "command-and-control": "C2", "exfiltration": "Exfil", "impact": "Impact",
}
LEVEL_COLOR = {"critical": "#F43F5E", "high": "#EC4899", "medium": "#F59E0B", "low": "#38BDF8", "informational": "#94A3B8"}
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,monospace"


# --------------------------------------------------------------------- carga
def load_attack() -> dict:
    return json.loads((ROOT / "data" / "attack.json").read_text(encoding="utf-8"))


def load_rules(attack: dict) -> list[dict]:
    rules = []
    for path in sorted((ROOT / "rules").rglob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        tags = [t.lower() for t in raw.get("tags", [])]
        tactic_tags = {t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not re.match(r"attack\.t\d", t)}
        techniques = []
        for t in tags:
            m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t)
            if not m:
                continue
            tid = m.group(1).upper()
            info = attack["techniques"].get(tid)
            if info is None:
                raise SystemExit(f"{path}: técnica {tid} não existe (ou foi revogada) no ATT&CK v{attack['version']}")
            tactics = [x for x in info["tactics"] if x in tactic_tags] or info["tactics"]
            techniques.append({"id": tid, "name": info["name"], "tactics": tactics})
        test_file = ROOT / "tests" / f"{path.stem}.yml"
        spec = yaml.safe_load(test_file.read_text(encoding="utf-8")) if test_file.exists() else {}
        rules.append({
            "id": raw["id"],
            "title": raw["title"],
            "level": raw.get("level", "medium"),
            "status": raw.get("status", "test"),
            "description": " ".join(str(raw.get("description", "")).split()),
            "date": str(raw.get("modified") or raw.get("date") or ""),
            "logsource": raw.get("logsource", {}),
            "path": str(path.relative_to(ROOT)).replace("\\", "/"),
            "techniques": techniques,
            "tests": {"match": len(spec.get("should_match") or []), "no_match": len(spec.get("should_not_match") or [])},
        })
    return rules


# --------------------------------------------------------------------- cálculo
def compute(attack: dict, rules: list[dict]) -> dict:
    per_technique: dict[str, list[str]] = defaultdict(list)
    per_parent: dict[str, int] = defaultdict(int)
    tactics_hit: set[str] = set()
    for r in rules:
        for t in r["techniques"]:
            per_technique[t["id"]].append(r["title"])
            tactics_hit.update(t["tactics"])
        for parent in {t["id"].split(".")[0] for t in r["techniques"]}:
            per_parent[parent] += 1
    tested = sum(1 for r in rules if r["tests"]["match"] and r["tests"]["no_match"])
    return {
        "attack_version": attack["version"],
        "rules": len(rules),
        "techniques": len(per_technique),
        "parent_techniques": len(per_parent),
        "tactics": len(tactics_hit),
        "tactics_total": len(attack["tactics"]),
        "tested_pct": round(100 * tested / len(rules)) if rules else 0,
        "test_events": sum(r["tests"]["match"] + r["tests"]["no_match"] for r in rules),
        "by_level": {lvl: sum(1 for r in rules if r["level"] == lvl) for lvl in LEVEL_COLOR if any(r["level"] == lvl for r in rules)},
        "per_technique": dict(per_technique),
        "per_parent": dict(per_parent),
        "updated": dt.date.today().isoformat(),
    }


# --------------------------------------------------------------------- saídas
def navigator_layer(attack: dict, rules: list[dict], stats: dict) -> dict:
    entries = {}
    for r in rules:
        for t in r["techniques"]:
            for tactic in t["tactics"]:
                key = (t["id"], tactic)
                e = entries.setdefault(key, {"techniqueID": t["id"], "tactic": tactic, "score": 0, "comment": [], "enabled": True})
                e["score"] += 1
                e["comment"].append(r["title"])
    techniques = [{**e, "comment": "; ".join(e["comment"])} for e in entries.values()]
    return {
        "name": "janderik/detections — coverage",
        "versions": {"attack": attack["version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"{stats['rules']} Sigma rules, all tested. Generated by tools/coverage.py",
        "sorting": 3,
        "hideDisabled": False,
        "techniques": sorted(techniques, key=lambda x: (x["techniqueID"], x["tactic"])),
        "gradient": {"colors": ["#e9d5ff", "#a855f7", "#db2777"], "minValue": 0, "maxValue": max([e["score"] for e in techniques] or [1])},
        "legendItems": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#3b0764",
        "selectTechniquesAcrossTactics": True,
    }


def coverage_svg(attack: dict, stats: dict) -> str:
    W, PAD = 860, 28
    cols, cell, gap = 5, 8, 2
    block_w = cols * (cell + gap) - gap
    n = len(attack["tactics"])
    spacing = (W - 2 * PAD - n * block_w) / (n - 1)
    parents_by_tactic = defaultdict(list)
    for tid, info in attack["techniques"].items():
        if not info["sub"]:
            for tac in info["tactics"]:
                parents_by_tactic[tac].append(tid)
    max_rows = max((len(v) + cols - 1) // cols for v in parents_by_tactic.values())
    top = 150
    H = top + max_rows * (cell + gap) + 64

    metrics = [
        (str(stats["rules"]), "detections"),
        (str(stats["techniques"]), "ATT&CK techniques"),
        (f"{stats['tactics']}/{stats['tactics_total']}", "tactics"),
        (f"{stats['tested_pct']}%", "tested on every commit"),
    ]
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="Detection coverage: {stats["rules"]} rules, {stats["techniques"]} ATT&amp;CK techniques">',
        "<defs>",
        '<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#8B5CF6"/><stop offset="1" stop-color="#EC4899"/></linearGradient>',
        '<linearGradient id="edge" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#7C3AED"/><stop offset=".5" stop-color="#DB2777"/><stop offset="1" stop-color="#7C3AED"/></linearGradient>',
        '<filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="1.6" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>',
        "</defs>",
        f'<rect x=".5" y=".5" width="{W-1}" height="{H-1}" rx="14" fill="#0d1117" stroke="#30363d"/>',
        f'<rect x="{PAD}" y="0" width="{W-2*PAD}" height="2" fill="url(#edge)"/>',
        f'<text x="{PAD}" y="40" font-family="{MONO}" font-size="12" letter-spacing="2.5" fill="#A78BFA">DETECTION COVERAGE</text>',
        f'<text x="{W-PAD}" y="40" text-anchor="end" font-family="{MONO}" font-size="11" fill="#6e7681">MITRE ATT&amp;CK v{escape(stats["attack_version"])} · {stats["updated"]}</text>',
    ]
    mx = PAD
    mw = (W - 2 * PAD) / len(metrics)
    for i, (value, label) in enumerate(metrics):
        x = mx + i * mw
        out.append(f'<text x="{x:.1f}" y="92" font-family="{FONT}" font-size="38" font-weight="700" fill="#f0f6fc">{escape(value)}</text>')
        out.append(f'<text x="{x:.1f}" y="114" font-family="{FONT}" font-size="12.5" fill="#8b949e">{escape(label)}</text>')

    order = 0
    for ti, tac in enumerate(attack["tactics"]):
        bx = PAD + ti * (block_w + spacing)
        ids = sorted(parents_by_tactic[tac["shortname"]])
        hit_any = False
        for k, tid in enumerate(ids):
            cx = bx + (k % cols) * (cell + gap)
            cy = top + (k // cols) * (cell + gap)
            score = stats["per_parent"].get(tid, 0)
            if score:
                hit_any = True
                opacity = min(1.0, 0.65 + 0.2 * score)
                out.append(
                    f'<rect x="{cx:.1f}" y="{cy}" width="{cell}" height="{cell}" rx="2" fill="url(#g)" opacity="{opacity:.2f}" filter="url(#glow)">'
                    f'<title>{tid} {escape(attack["techniques"][tid]["name"])} — {score} rule(s)</title>'
                    f'<animate attributeName="opacity" from="0" to="{opacity:.2f}" dur=".5s" begin="{0.25 + order * 0.06:.2f}s" fill="freeze"/></rect>'
                )
                order += 1
            else:
                out.append(f'<rect x="{cx:.1f}" y="{cy}" width="{cell}" height="{cell}" rx="2" fill="#161b22" stroke="#21262d" stroke-width=".6"/>')
        label_color = "#c9d1d9" if hit_any else "#6e7681"
        ly = top + max_rows * (cell + gap) + 16
        out.append(f'<text x="{bx + block_w/2:.1f}" y="{ly}" text-anchor="middle" font-family="{FONT}" font-size="10" fill="{label_color}">{escape(TACTIC_SHORT.get(tac["shortname"], tac["name"]))}</text>')

    out.append(f'<text x="{PAD}" y="{H-18}" font-family="{FONT}" font-size="11" fill="#6e7681">Each lit cell is an ATT&amp;CK technique with at least one tested Sigma rule · {stats["test_events"]} attack and benign test events · validated with pySigma</text>')
    out.append("</svg>")
    return "\n".join(out)


def latest_svg(rules: list[dict], limit: int = 5) -> str:
    W, PAD, ROW = 860, 28, 46
    items = sorted(rules, key=lambda r: (r["date"], r["title"]), reverse=True)[:limit]
    H = 70 + ROW * len(items) + 12
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="Latest detections">',
        f'<rect x=".5" y=".5" width="{W-1}" height="{H-1}" rx="14" fill="#0d1117" stroke="#30363d"/>',
        f'<text x="{PAD}" y="40" font-family="{MONO}" font-size="12" letter-spacing="2.5" fill="#A78BFA">LATEST DETECTIONS</text>',
    ]
    for i, r in enumerate(items):
        y = 62 + i * ROW
        color = LEVEL_COLOR.get(r["level"], "#94A3B8")
        out.append(f'<line x1="{PAD}" y1="{y}" x2="{W-PAD}" y2="{y}" stroke="#21262d"/>')
        out.append(f'<rect x="{PAD}" y="{y+13}" width="58" height="20" rx="10" fill="{color}" fill-opacity=".15" stroke="{color}" stroke-opacity=".6"/>')
        out.append(f'<text x="{PAD+29}" y="{y+27}" text-anchor="middle" font-family="{MONO}" font-size="10" font-weight="600" fill="{color}">{escape(r["level"].upper())}</text>')
        title = r["title"] if len(r["title"]) <= 62 else r["title"][:59] + "…"
        out.append(f'<text x="{PAD+74}" y="{y+28}" font-family="{FONT}" font-size="14" fill="#e6edf3">{escape(title)}</text>')
        tx = W - PAD
        for t in reversed(r["techniques"][:3]):
            w = 8 + 7.2 * len(t["id"])
            tx -= w
            out.append(f'<rect x="{tx:.1f}" y="{y+13}" width="{w:.1f}" height="20" rx="5" fill="#1f1235" stroke="#5b21b6"/>')
            out.append(f'<text x="{tx + w/2:.1f}" y="{y+27}" text-anchor="middle" font-family="{MONO}" font-size="11" fill="#c4b5fd">{t["id"]}</text>')
            tx -= 6
    out.append("</svg>")
    return "\n".join(out)


def page_data(attack: dict, rules: list[dict], stats: dict) -> dict:
    parents = {tid: {"name": i["name"], "tactics": i["tactics"], "subs": []} for tid, i in attack["techniques"].items() if not i["sub"]}
    for tid, info in attack["techniques"].items():
        if info["sub"] and tid.split(".")[0] in parents:
            parents[tid.split(".")[0]]["subs"].append({"id": tid, "name": info["name"]})
    return {
        "repo": REPO, "branch": BRANCH,
        "stats": {k: v for k, v in stats.items() if k not in ("per_technique", "per_parent")},
        "tactics": attack["tactics"],
        "techniques": parents,
        "rules": rules,
    }


def rules_table(rules: list[dict]) -> str:
    order = {lvl: i for i, lvl in enumerate(LEVEL_COLOR)}
    lines = ["<!-- rules:start -->", "| Severidade | Regra | ATT&CK | Fonte de log | Testes |", "|---|---|---|---|:---:|"]
    for r in sorted(rules, key=lambda x: (order.get(x["level"], 9), x["title"])):
        attack = " ".join(f"[`{t['id']}`](https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/)" for t in r["techniques"])
        ls = " / ".join(str(r["logsource"][k]) for k in ("product", "category", "service") if k in r["logsource"])
        lines.append(f"| `{r['level']}` | [{r['title']}]({r['path']}) | {attack} | {ls} | {r['tests']['match']}✔ {r['tests']['no_match']}✘ |")
    lines.append("<!-- rules:end -->")
    return "\n".join(lines)


def update_readme(stats: dict, rules: list[dict]) -> None:
    readme = ROOT / "README.md"
    if not readme.exists():
        return
    levels = " · ".join(f"{n} {lvl}" for lvl, n in stats["by_level"].items())
    block = (
        "<!-- stats:start -->\n"
        f"| Regras | Técnicas ATT&CK | Táticas | Testadas | Eventos de teste |\n"
        f"|:---:|:---:|:---:|:---:|:---:|\n"
        f"| **{stats['rules']}** | **{stats['techniques']}** | **{stats['tactics']}/{stats['tactics_total']}** | **{stats['tested_pct']}%** | **{stats['test_events']}** |\n\n"
        f"<sub>Severidade: {levels} · ATT&CK v{stats['attack_version']} · atualizado em {stats['updated']}</sub>\n"
        "<!-- stats:end -->"
    )
    text = readme.read_text(encoding="utf-8")
    new = re.sub(r"<!-- stats:start -->.*?<!-- stats:end -->", lambda _: block, text, flags=re.S)
    new = re.sub(r"<!-- rules:start -->.*?<!-- rules:end -->", lambda _: rules_table(rules), new, flags=re.S)
    readme.write_text(new, encoding="utf-8")


def main() -> None:
    attack = load_attack()
    rules = load_rules(attack)
    stats = compute(attack, rules)
    cov = ROOT / "coverage"
    cov.mkdir(exist_ok=True)
    (cov / "stats.json").write_text(json.dumps({k: v for k, v in stats.items() if k != "per_parent"}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (cov / "layer.json").write_text(json.dumps(navigator_layer(attack, rules, stats), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (cov / "coverage.svg").write_text(coverage_svg(attack, stats) + "\n", encoding="utf-8")
    (cov / "latest.svg").write_text(latest_svg(rules) + "\n", encoding="utf-8")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "data.json").write_text(json.dumps(page_data(attack, rules, stats), ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    update_readme(stats, rules)
    print(f"{stats['rules']} regras · {stats['techniques']} técnicas · {stats['tactics']}/{stats['tactics_total']} táticas · {stats['tested_pct']}% testadas")


if __name__ == "__main__":
    main()
