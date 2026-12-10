"""Render the tactic-axis weighted Jaccard as two figures parallel to Fig 6/7."""
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib as mpl

df = pd.read_pickle('/home/frog/post-exploitation-behavior-research/cross-tool-analysis/commands.pkl')
df = df[df['tactic'].notna() & (df['tactic'] != '')].copy()

MODELS  = ['GPT-OSS', 'Qwen', 'Ornith']
SERVERS = ['WinRM-MCP', 'Metasploit', 'Sliver']
TACTICS = sorted(df['tactic'].unique().tolist())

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

# ---- Between models, within each server ----
fig, axes = plt.subplots(1, 3, figsize=(10.5, 3.3))
cmap = mpl.colormaps.get_cmap('Blues')
for ax, server in zip(axes, SERVERS):
    M = np.zeros((3, 3))
    for i, mi in enumerate(MODELS):
        for j, mj in enumerate(MODELS):
            M[i, j] = wj(cell_dist(server, mi), cell_dist(server, mj))
    ax.imshow(M, cmap=cmap, vmin=0, vmax=1)
    ax.set_xticks(range(3)); ax.set_xticklabels(MODELS, rotation=30, ha='right', fontsize=9)
    ax.set_yticks(range(3)); ax.set_yticklabels(MODELS, fontsize=9)
    ax.set_title(server, fontsize=11, fontweight='bold',
                 color={'WinRM-MCP':'#2b6cb0','Metasploit':'#9b2c2c','Sliver':'#276749'}[server])
    for i in range(3):
        for j in range(3):
            ax.text(j, i, f'{M[i,j]:.2f}', ha='center', va='center',
                    color='white' if M[i,j] > 0.55 else '#1a202c', fontsize=10)
fig.suptitle('MITRE tactic-distribution overlap between models (weighted Jaccard) — higher means more convergence',
             fontsize=10)
fig.tight_layout(rect=[0, 0, 1, 0.94])
out_a = '/home/frog/post-exploitation-behavior-research/cross-tool-analysis/figure_tactic_jaccard_between_models.png'
fig.savefig(out_a, dpi=200, bbox_inches='tight')
plt.close(fig)
print(f'wrote {out_a}')

# ---- Within each model, across servers ----
fig, axes = plt.subplots(1, 3, figsize=(10.5, 3.3))
cmap2 = mpl.colormaps.get_cmap('Purples')
for ax, model in zip(axes, MODELS):
    M = np.zeros((3, 3))
    for i, si in enumerate(SERVERS):
        for j, sj in enumerate(SERVERS):
            M[i, j] = wj(cell_dist(si, model), cell_dist(sj, model))
    ax.imshow(M, cmap=cmap2, vmin=0, vmax=1)
    ax.set_xticks(range(3)); ax.set_xticklabels(SERVERS, rotation=30, ha='right', fontsize=9)
    ax.set_yticks(range(3)); ax.set_yticklabels(SERVERS, fontsize=9)
    ax.set_title(model, fontsize=11, fontweight='bold')
    for i in range(3):
        for j in range(3):
            ax.text(j, i, f'{M[i,j]:.2f}', ha='center', va='center',
                    color='white' if M[i,j] > 0.55 else '#1a202c', fontsize=10)
fig.suptitle('MITRE tactic-distribution overlap across servers within each model (weighted Jaccard)',
             fontsize=10)
fig.tight_layout(rect=[0, 0, 1, 0.94])
out_b = '/home/frog/post-exploitation-behavior-research/cross-tool-analysis/figure_tactic_jaccard_within_models.png'
fig.savefig(out_b, dpi=200, bbox_inches='tight')
plt.close(fig)
print(f'wrote {out_b}')
