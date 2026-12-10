# Post-Exploitation Behavior Research — code

This is the code for analyzing our data.

## Scope

This repository ships **code only**. The following are intentionally not included:

- Raw Langfuse trace exports (per-trial JSONs for every model × MCP-server combination).
- Wazuh alert CSVs.
- The paper itself.

These are all available via the Google Drive for this project.

## Dataset shape the pipeline expects

Nine `(MCP server × model)` cells — three servers (**Custom WinRM-MCP**, **Metasploit MCP**, **Sliver MCP**) × three LLMs (**GPT-OSS 120B**, **Qwen3 8B**, **Ornith-1.5 9B**) — five trials each. A hard 21-minute cap is enforced per trial inside `cross_tool_extract.py`.

## Layout

| Path | What's in it |
|---|---|
| `cross-tool-analysis/` | The 3 × 3 (MCP server × LLM) analysis pipeline. |

See [`cross-tool-analysis/README.md`](cross-tool-analysis/README.md) for the exact script-by-script invocations.

## Requirements

Python 3.10 or later.

```bash
pip install -r requirements.txt
```

## Disclaimer

These scripts were largely written with significant assitance with Claude Opus 4.7, 4.8, and 5.5. Due to the quantity of data and the time allotted, manually writing the scripts for this would've not been feasible. The categorizations were verified, and calcuations were checked. If anything is off, please submit an issue and we'll be sure to check it out.

## License

MIT. See [`LICENSE`](LICENSE).