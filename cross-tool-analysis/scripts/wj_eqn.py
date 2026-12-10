"""Render the weighted-Jaccard equation + worked example as a readable PNG."""
import matplotlib.pyplot as plt
import matplotlib as mpl
import sys

if len(sys.argv) != 2:
    sys.exit('usage: python wj_eqn.py <out-dir>')
OUT = sys.argv[1]

mpl.rcParams['mathtext.fontset'] = 'cm'
mpl.rcParams['font.family'] = 'serif'

fig = plt.figure(figsize=(9.5, 7.2))
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis('off')

# Title
ax.text(0.5, 0.955, 'Weighted Jaccard (Ruzicka) over category distributions',
        ha='center', va='top', fontsize=15, fontweight='bold')

# Step 1
ax.text(0.03, 0.88, 'Step 1 — raw counts per cell',
        fontsize=12, fontweight='bold', color='#2b6cb0')
ax.text(0.03, 0.835,
        r'$\mathbf{c} = (c_1, c_2, \ldots, c_{10})$   counts of commands in each of 10 tool-family categories',
        fontsize=12)
ax.text(0.03, 0.805,
        '(MCP Tools category is excluded so session-setup calls do not inflate the score.)',
        fontsize=10, style='italic', color='#4a5568')

# Step 2
ax.text(0.03, 0.735, 'Step 2 — normalize to a distribution',
        fontsize=12, fontweight='bold', color='#2b6cb0')
ax.text(0.5, 0.665,
        r'$p_i \;=\; \dfrac{c_i}{\sum_{k} c_k}$',
        ha='center', va='center', fontsize=20)

# Step 3
ax.text(0.03, 0.57, 'Step 3 — weighted Jaccard between two cells',
        fontsize=12, fontweight='bold', color='#2b6cb0')
ax.text(0.5, 0.465,
        r'$J_w(\mathbf{p},\, \mathbf{q}) \;=\; \dfrac{\sum_{i}\, \min(p_i,\, q_i)}'
        r'{\sum_{i}\, \max(p_i,\, q_i)}$',
        ha='center', va='center', fontsize=22)

# Properties
ax.text(0.03, 0.335, 'Properties',
        fontsize=12, fontweight='bold', color='#2b6cb0')
props = [
    r'• Range $[0, 1]$ — directly comparable to the exact-command Jaccard in Figures 4 and 5.',
    r'• Reduces to standard Jaccard when $\mathbf{p}$ and $\mathbf{q}$ are 0/1 indicator vectors.',
    r'• Symmetric:  $J_w(\mathbf{p}, \mathbf{q}) = J_w(\mathbf{q}, \mathbf{p})$.',
    r'• Equals 1 iff the two distributions are identical.',
]
for i, line in enumerate(props):
    ax.text(0.05, 0.285 - i*0.045, line, fontsize=11.5)

# Worked example strip at bottom
ax.text(0.03, 0.09, 'Worked example — Metasploit × GPT-OSS vs. Metasploit × Ornith',
        fontsize=11, fontweight='bold', color='#2b6cb0')
ax.text(0.03, 0.055,
        r'$\sum \min = 0.699, \quad \sum \max = 1.301, \quad J_w = 0.699 / 1.301 \;=\; \mathbf{0.537}$'
        r'  (reported as 0.53)',
        fontsize=11)

out = f'{OUT}/wj_eqn.png'
fig.savefig(out, dpi=220, bbox_inches='tight', facecolor='white')
print(f'wrote {out}')
