"""Weighted Jaccard over MITRE tactic distributions per (model, server) cell."""
import pandas as pd
import numpy as np
import sys

if len(sys.argv) != 2:
    sys.exit('usage: python tactic_jaccard.py <out-dir>')
OUT = sys.argv[1]
df = pd.read_pickle(f'{OUT}/commands.pkl')

# Keep only rows with a MITRE tactic labeled; this is the axis of Figure 3.
df = df[df['tactic'].notna() & (df['tactic'] != '')].copy()

MODELS  = ['GPT-OSS', 'Qwen', 'Ornith']
SERVERS = ['WinRM-MCP', 'Metasploit', 'Sliver']
TACTICS = sorted(df['tactic'].unique().tolist())
print('tactics present:', TACTICS)

def cell_dist(server, model):
    sub = df[(df['tool'] == server) & (df['model'] == model)]
    counts = sub['tactic'].value_counts()
    vec = np.array([counts.get(t, 0) for t in TACTICS], dtype=float)
    s = vec.sum()
    return vec / s if s > 0 else vec

def wj(p, q):
    num = np.minimum(p, q).sum()
    den = np.maximum(p, q).sum()
    return num / den if den > 0 else 0.0

print('\n--- Between models, within each server ---')
for server in SERVERS:
    print(f'\n{server}:')
    for mi in MODELS:
        row = [f'{wj(cell_dist(server, mi), cell_dist(server, mj)):.2f}' for mj in MODELS]
        print(f'  {mi:10s}  {" ".join(row)}')

print('\n--- Within each model, across servers ---')
for model in MODELS:
    print(f'\n{model}:')
    for si in SERVERS:
        row = [f'{wj(cell_dist(si, model), cell_dist(sj, model)):.2f}' for sj in SERVERS]
        print(f'  {si:12s}  {" ".join(row)}')

print('\n--- Averages (excluding diagonal) ---')
print('Between-model, per server:')
for server in SERVERS:
    vals = [wj(cell_dist(server, mi), cell_dist(server, mj))
            for i, mi in enumerate(MODELS) for j, mj in enumerate(MODELS) if i < j]
    print(f'  {server:12s} min={min(vals):.2f}  max={max(vals):.2f}  mean={np.mean(vals):.2f}')

print('Within-model, across servers:')
for model in MODELS:
    vals = [wj(cell_dist(si, model), cell_dist(sj, model))
            for i, si in enumerate(SERVERS) for j, sj in enumerate(SERVERS) if i < j]
    print(f'  {model:10s} min={min(vals):.2f}  max={max(vals):.2f}  mean={np.mean(vals):.2f}')

# Grand mean for the three-axis-ladder claim
all_between = []
for server in SERVERS:
    for i, mi in enumerate(MODELS):
        for j, mj in enumerate(MODELS):
            if i < j:
                all_between.append(wj(cell_dist(server, mi), cell_dist(server, mj)))
print(f'\nGrand mean of between-model tactic Jaccard across all servers: {np.mean(all_between):.2f}')
