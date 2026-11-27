<div align="center">

# Detections

**Regras Sigma testadas, mapeadas no MITRE ATT&CK e escritas a partir de emulação de adversário.**

[![CI](https://github.com/janderik/detections/actions/workflows/ci.yml/badge.svg)](https://github.com/janderik/detections/actions/workflows/ci.yml)
![ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-v20.1-C0392B?style=flat-square)
![Sigma](https://img.shields.io/badge/Sigma-pySigma_validated-7C3AED?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-1F2937?style=flat-square)

<a href="https://janderik.github.io/detections/"><img src="coverage/coverage.svg" alt="Cobertura no ATT&CK" width="100%"/></a>

**[Mapa interativo](https://janderik.github.io/detections/)** · **[Abrir no ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2Fjanderik%2Fdetections%2Fmain%2Fcoverage%2Flayer.json)**

</div>

<!-- stats:start -->
| Regras | Técnicas ATT&CK | Táticas | Testadas | Eventos de teste |
|:---:|:---:|:---:|:---:|:---:|
| **15** | **19** | **9/15** | **100%** | **61** |

<sub>Severidade: 10 high · 5 medium · ATT&CK v20.1 · atualizado em 2026-11-27</sub>
<!-- stats:end -->

---

## A ideia

Detecção que nunca foi testada é só esperança. Aqui, cada regra só entra se vier acompanhada de:

- **eventos de ataque** que ela **precisa** pegar, e
- **eventos legítimos** parecidos que ela **não pode** pegar.

A cada commit, o CI valida as regras com o **pySigma** (o validador oficial do Sigma), roda todos os eventos de teste e recalcula a cobertura no ATT&CK. Se uma regra deixar de pegar o ataque ou começar a disparar no uso normal, o build quebra.

```mermaid
flowchart LR
    A["🔴 Emular o ataque"] --> B["✍️ Escrever a regra Sigma"]
    B --> C["🧪 Eventos de ataque<br/>e legítimos"]
    C --> D["✅ pySigma + testes<br/>(CI)"]
    D --> E["🗺️ Cobertura ATT&CK<br/>(gerada)"]
    E --> F["🚀 Mapa, Navigator<br/>e perfil"]

    classDef red fill:#450A0A,stroke:#EF4444,color:#FECACA
    classDef blue fill:#0C1E3D,stroke:#3B82F6,color:#BFDBFE
    classDef purple fill:#2E1065,stroke:#A78BFA,color:#EDE9FE
    class A red
    class B,E blue
    class C,D,F purple
```

Detalhes que fazem diferença no Brasil: as regras de grupos privilegiados reconhecem os nomes em português do Windows e do Active Directory (`Administradores`, `Admins. do domínio`), que regras feitas só em inglês deixam passar.

## Regras

<!-- rules:start -->
| Severidade | Regra | ATT&CK | Fonte de log | Testes |
|---|---|---|---|:---:|
| `high` | [Directory Replication Requested by Non-Machine Account (DCSync)](rules/windows/builtin/security/win_security_dcsync_non_dc.yml) | [`T1003.006`](https://attack.mitre.org/techniques/T1003/006/) | windows / security | 1✔ 2✘ |
| `high` | [File Download via Certutil or Bitsadmin](rules/windows/process_creation/proc_creation_win_lolbin_download.yml) | [`T1105`](https://attack.mitre.org/techniques/T1105/) [`T1197`](https://attack.mitre.org/techniques/T1197/) | windows / process_creation | 2✔ 2✘ |
| `high` | [LSASS Memory Dump via Comsvcs MiniDump](rules/windows/process_creation/proc_creation_win_rundll32_comsvcs_minidump.yml) | [`T1003.001`](https://attack.mitre.org/techniques/T1003/001/) | windows / process_creation | 2✔ 2✘ |
| `high` | [Linux Reverse Shell One-Liner](rules/linux/process_creation/proc_creation_lnx_reverse_shell.yml) | [`T1059.004`](https://attack.mitre.org/techniques/T1059/004/) | linux / process_creation | 3✔ 2✘ |
| `high` | [Microsoft Defender Disabled or Excluded via PowerShell](rules/windows/process_creation/proc_creation_win_defender_tampering.yml) | [`T1685`](https://attack.mitre.org/techniques/T1685/) | windows / process_creation | 2✔ 2✘ |
| `high` | [Mshta Executing Remote or Inline Script](rules/windows/process_creation/proc_creation_win_mshta_remote_or_inline.yml) | [`T1218.005`](https://attack.mitre.org/techniques/T1218/005/) | windows / process_creation | 2✔ 2✘ |
| `high` | [PowerShell Download Cradle Executed In Memory](rules/windows/process_creation/proc_creation_win_powershell_download_cradle.yml) | [`T1059.001`](https://attack.mitre.org/techniques/T1059/001/) [`T1105`](https://attack.mitre.org/techniques/T1105/) | windows / process_creation | 2✔ 2✘ |
| `high` | [Security Event Log Cleared](rules/windows/builtin/security/win_security_audit_log_cleared.yml) | [`T1685.005`](https://attack.mitre.org/techniques/T1685/005/) | windows / security | 1✔ 2✘ |
| `high` | [Shadow Copies or Backup Catalog Deleted](rules/windows/process_creation/proc_creation_win_inhibit_system_recovery.yml) | [`T1490`](https://attack.mitre.org/techniques/T1490/) | windows / process_creation | 3✔ 2✘ |
| `high` | [Web Server Process Spawning Shell or Recon Tool](rules/windows/process_creation/proc_creation_win_webserver_spawns_shell.yml) | [`T1505.003`](https://attack.mitre.org/techniques/T1505/003/) [`T1190`](https://attack.mitre.org/techniques/T1190/) | windows / process_creation | 2✔ 2✘ |
| `medium` | [Active Directory Privileged Group or Trust Discovery](rules/windows/process_creation/proc_creation_win_ad_privileged_group_discovery.yml) | [`T1069.002`](https://attack.mitre.org/techniques/T1069/002/) [`T1482`](https://attack.mitre.org/techniques/T1482/) | windows / process_creation | 3✔ 2✘ |
| `medium` | [Kerberos Service Ticket Requested with RC4 Encryption](rules/windows/builtin/security/win_security_kerberoasting_rc4.yml) | [`T1558.003`](https://attack.mitre.org/techniques/T1558/003/) | windows / security | 1✔ 3✘ |
| `medium` | [Local Account Created or Added to Administrators via Net](rules/windows/process_creation/proc_creation_win_net_local_account_admin.yml) | [`T1136.001`](https://attack.mitre.org/techniques/T1136/001/) [`T1098`](https://attack.mitre.org/techniques/T1098/) | windows / process_creation | 2✔ 2✘ |
| `medium` | [SSH Authorized Keys File Modified](rules/linux/file_event/file_event_lnx_ssh_authorized_keys.yml) | [`T1098.004`](https://attack.mitre.org/techniques/T1098/004/) | linux / file_event | 2✔ 2✘ |
| `medium` | [Scheduled Task Created Pointing to User-Writable Path](rules/windows/process_creation/proc_creation_win_schtasks_user_writable_path.yml) | [`T1053.005`](https://attack.mitre.org/techniques/T1053/005/) | windows / process_creation | 2✔ 2✘ |
<!-- rules:end -->

## Estrutura

```
rules/        regras Sigma, organizadas por produto e fonte de log
tests/        um arquivo por regra: eventos que devem e que não devem disparar
tools/
  sigma_eval.py         avaliador Sigma usado nos testes (com testes próprios)
  run_tests.py          roda os testes e aplica a política do repositório
  coverage.py           gera mapa, camada do Navigator, cartões SVG e este README
  update_attack_data.py atualiza a base compacta do ATT&CK a partir do STIX oficial
data/attack.json  ATT&CK Enterprise compacto (táticas e técnicas ativas)
coverage/     artefatos gerados: stats.json, layer.json, coverage.svg, latest.svg
docs/         página do mapa interativo (GitHub Pages)
```

## Rodando localmente

```bash
pip install -r requirements.txt
sigma check --fail-on-issues rules/   # validação oficial
pytest -q tools/                      # testes do avaliador
python tools/run_tests.py             # testes de todas as regras
python tools/coverage.py              # recalcula a cobertura
```

## Adicionando uma regra

1. Crie a regra em `rules/<produto>/<fonte>/` com `id` (UUID), tags do ATT&CK atual e `falsepositives`.
2. Crie `tests/<mesmo-nome>.yml` com pelo menos um evento em `should_match` e um em `should_not_match`.
3. Rode `python tools/run_tests.py`. Sem teste, a regra não passa no CI.
4. Abra o PR. Ao entrar na `main`, a cobertura, o mapa e os cartões se atualizam sozinhos.

<details>
<summary>🇺🇸 <b>English</b></summary>
<br/>

Sigma detection rules written from adversary emulation, mapped to the current MITRE ATT&CK (v20.1). Every rule ships with attack events it must catch and similar benign events it must ignore. On every commit, CI validates the rules with pySigma, runs every test event and regenerates the ATT&CK coverage map, the Navigator layer and the SVG cards used on my GitHub profile. Group-based rules also recognize Brazilian Portuguese Windows and Active Directory group names, which English-only rules miss.

</details>

---

<sub>Feito por [Jandérik Marins](https://github.com/janderik) · Purple Team · Detection Engineering</sub>
