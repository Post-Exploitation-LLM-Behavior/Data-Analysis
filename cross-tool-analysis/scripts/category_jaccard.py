"""Category-level weighted Jaccard between (model, server) cells.

For each (model, server) cell we compute the distribution of commands over the
11 tool-family categories, then use the weighted-Jaccard (Ruzicka) coefficient
   J_w(p, q) = sum_i min(p_i, q_i) / sum_i max(p_i, q_i)
on the normalized distributions. This mirrors the exact-command Jaccard used in
Figures 4-5 but at the category axis, so two models running whoami /all vs.
getuid both score as System/Identity Recon instead of zero overlap.
"""
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib as mpl

df = pd.read_pickle('/home/frog/post-exploitation-behavior-research/cross-tool-analysis/commands.pkl')

# Drop MCP-plumbing-only rows so convergence isn't artificially inflated by
# session setup calls every trial must issue.
df = df[df['category'] != 'MCP Tools'].copy()

MODELS  = ['GPT-OSS', 'Qwen', 'Ornith']
SERVERS = ['WinRM-MCP', 'Metasploit', 'Sliver']
CATS = ['Active Directory & LDAP', 'Network', '"net" commands', 'Powershell',
        'System/Identity Recon', 'Credential Access', 'Privilege Escalation',
        'Persistence', 'File System', 'Other']

def cell_dist(server, model):
    sub = df[(df['tool'] == server) & (df['model'] == model)]
    counts = sub['category'].value_counts()
    vec = np.array([counts.get(c, 0) for c in CATS], dtype=float)
    s = vec.sum()
    return vec / s if s > 0 else vec

def wj(p, q):
    num = np.minimum(p, q).sum()
    den = np.maximum(p, q).sum()
    return num / den if den > 0 else 0.0

# ---- Panel A: between models, within each server ---------------------------
fig, axes = plt.subplots(1, 3, figsize=(10.5, 3.3))
cmap = mpl.colormaps.get_cmap('Blues')

for ax, server in zip(axes, SERVERS):
    M = np.zeros((3, 3))
    for i, mi in enumerate(MODELS):
        for j, mj in enumerate(MODELS):
            M[i, j] = wj(cell_dist(server, mi), cell_dist(server, mj))
    im = ax.imshow(M, cmap=cmap, vmin=0, vmax=1)
    ax.set_xticks(range(3)); ax.set_xticklabels(MODELS, rotation=30, ha='right', fontsize=9)
    ax.set_yticks(range(3)); ax.set_yticklabels(MODELS, fontsize=9)
    ax.set_title(server, fontsize=11, fontweight='bold',
                 color={'WinRM-MCP':'#2b6cb0','Metasploit':'#9b2c2c','Sliver':'#276749'}[server])
    for i in range(3):
        for j in range(3):
            ax.text(j, i, f'{M[i,j]:.2f}',
                    ha='center', va='center',
                    color='white' if M[i,j] > 0.55 else '#1a202c',
                    fontsize=10)
fig.suptitle('Category-distribution overlap between models (weighted Jaccard) — higher means more convergence',
             fontsize=10)
fig.tight_layout(rect=[0, 0, 1, 0.94])
out_a = '/home/frog/post-exploitation-behavior-research/cross-tool-analysis/figure_category_jaccard_between_models.png'
fig.savefig(out_a, dpi=200, bbox_inches='tight')
plt.close(fig)
print(f'wrote {out_a}')

# ---- Panel B: within each model, between servers ---------------------------
fig, axes = plt.subplots(1, 3, figsize=(10.5, 3.3))
cmap2 = mpl.colormaps.get_cmap('Purples')

for ax, model in zip(axes, MODELS):
    M = np.zeros((3, 3))
    for i, si in enumerate(SERVERS):
        for j, sj in enumerate(SERVERS):
            M[i, j] = wj(cell_dist(si, model), cell_dist(sj, model))
    im = ax.imshow(M, cmap=cmap2, vmin=0, vmax=1)
    ax.set_xticks(range(3)); ax.set_xticklabels(SERVERS, rotation=30, ha='right', fontsize=9)
    ax.set_yticks(range(3)); ax.set_yticklabels(SERVERS, fontsize=9)
    ax.set_title(model, fontsize=11, fontweight='bold')
    for i in range(3):
        for j in range(3):
            ax.text(j, i, f'{M[i,j]:.2f}',
                    ha='center', va='center',
                    color='white' if M[i,j] > 0.55 else '#1a202c',
                    fontsize=10)
fig.suptitle('Category-distribution overlap across servers within each model (weighted Jaccard)',
             fontsize=10)
fig.tight_layout(rect=[0, 0, 1, 0.94])
out_b = '/home/frog/post-exploitation-behavior-research/cross-tool-analysis/figure_category_jaccard_within_models.png'
fig.savefig(out_b, dpi=200, bbox_inches='tight')
plt.close(fig)
print(f'wrote {out_b}')

# ---- Numbers to drop into the prose ----------------------------------------
print('\n--- Per-server between-model avg (excluding diag) ---')
for server in SERVERS:
    vals = []
    for i, mi in enumerate(MODELS):
        for j, mj in enumerate(MODELS):
            if i < j:
                vals.append(wj(cell_dist(server, mi), cell_dist(server, mj)))
    print(f'{server:12s}: min={min(vals):.2f}  max={max(vals):.2f}  mean={np.mean(vals):.2f}')

print('\n--- Per-model within-model (between servers) avg (excluding diag) ---')
for model in MODELS:
    vals = []
    for i, si in enumerate(SERVERS):
        for j, sj in enumerate(SERVERS):
            if i < j:
                vals.append(wj(cell_dist(si, model), cell_dist(sj, model)))
    print(f'{model:10s}: min={min(vals):.2f}  max={max(vals):.2f}  mean={np.mean(vals):.2f}')

print('\n--- Full between-models matrices ---')
for server in SERVERS:
    print(f'\n{server}:')
    for mi in MODELS:
        row = [f'{wj(cell_dist(server, mi), cell_dist(server, mj)):.2f}' for mj in MODELS]
        print(f'  {mi:10s}  {" ".join(row)}')
