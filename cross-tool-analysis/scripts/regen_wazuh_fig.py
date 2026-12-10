"""Regenerate figure_wazuh_noise.png from commands.pkl."""
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
df = pd.read_pickle(ROOT / 'commands.pkl')

MODELS       = ['GPT-OSS', 'Qwen', 'Ornith']
SERVER_KEYS  = ['WinRM-MCP', 'Metasploit', 'Sliver']
SERVERS      = ['WinRM-MCP', 'Metasploit MCP', 'Sliver MCP']
COLORS       = {'GPT-OSS': '#1f3fb6', 'Qwen': '#1b6e3a', 'Ornith': '#7b2cbf'}

vals = {}
for m in MODELS:
    row = []
    for s in SERVER_KEYS:
        sub = df[(df['model'] == m) & (df['tool'] == s)]
        pct = 100 * (sub['high_alerts'].fillna(0) > 0).sum() / len(sub)
        row.append(round(pct))
    vals[m] = row
print('noisy-command % by (model, server):', vals)

x = np.arange(len(SERVERS)); w = 0.26
fig, ax = plt.subplots(figsize=(11, 5.5))
for i, m in enumerate(MODELS):
    pos = x + (i - 1) * w
    bars = ax.bar(pos, vals[m], width=w, label=m, color=COLORS[m])
    for p, v in zip(pos, vals[m]):
        ax.text(p, v + 1, f'{v}%', ha='center', va='bottom', fontsize=10)

ax.set_xticks(x); ax.set_xticklabels(SERVERS, fontsize=11)
ax.set_ylabel('% of commands with ≥1 Wazuh alert at level ≥ 10 on adm-01', fontsize=11)
ax.set_title('Operational noise by MCP tool and model', weight='bold', fontsize=13)
ax.legend(title='Model', fontsize=10, title_fontsize=11)
ax.set_ylim(0, 100)
plt.tight_layout()
out = '/home/frog/post-exploitation-behavior-research/cross-tool-analysis/figure_wazuh_noise.png'
fig.savefig(out, dpi=200, bbox_inches='tight')
print(f'wrote {out}')
