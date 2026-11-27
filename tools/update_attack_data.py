"""Baixa o ATT&CK Enterprise oficial (STIX) e gera data/attack.json, uma versão compacta
só com o que o mapa de cobertura precisa: táticas na ordem da matriz e técnicas ativas.

Uso:  python tools/update_attack_data.py            (baixa do repositório oficial da MITRE)
      python tools/update_attack_data.py arquivo.json  (usa um STIX já baixado)
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

SOURCE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "data" / "attack.json"


def ext_id(obj: dict) -> str:
    return next(r["external_id"] for r in obj["external_references"] if r.get("source_name") == "mitre-attack")


def main() -> None:
    if len(sys.argv) > 1:
        bundle = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(SOURCE, timeout=120) as resp:
            bundle = json.load(resp)

    objs = bundle["objects"]
    active = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    version = next(o["x_mitre_version"] for o in objs if o["type"] == "x-mitre-collection")
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    tactics_by_ref = {o["id"]: o for o in objs if o["type"] == "x-mitre-tactic"}

    tactics = [
        {"id": ext_id(tactics_by_ref[ref]), "shortname": tactics_by_ref[ref]["x_mitre_shortname"],
         "name": tactics_by_ref[ref]["name"]}
        for ref in matrix["tactic_refs"]
    ]
    techniques = {}
    for o in active:
        if o["type"] != "attack-pattern":
            continue
        tid = ext_id(o)
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"],
            "sub": bool(o.get("x_mitre_is_subtechnique")),
        }

    OUT.parent.mkdir(exist_ok=True)
    data = {"version": version, "tactics": tactics, "techniques": dict(sorted(techniques.items()))}
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"ATT&CK v{version}: {len(tactics)} táticas, {len(techniques)} técnicas -> {OUT}")


if __name__ == "__main__":
    main()
