"""Produce basic_metrics.xlsx: one sheet per tool (cols = models), one sheet per
model (cols = tools). Each sheet has three blocks:
  - Headline metrics (Avg/Unique/Total commands per trial, Diversity Ratio)
  - Category breakdown (count and %)
  - MITRE tactic breakdown (count and %)

Usage: python build_basic_metrics.py <WORK> <OUT>
"""
import os, sys
import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

WORK, OUT = sys.argv[1], sys.argv[2]
# Prefer the enriched pickle (has Wazuh alerts/high_alerts joined in) written by
# build_cross_analysis.py; fall back to the raw extractor pickle.
enriched = f'{OUT}/commands.pkl'
raw = f'{WORK}/commands.pkl'
df = pd.read_pickle(enriched if os.path.exists(enriched) else raw)
if 'alerts' not in df.columns:
    df['alerts'] = 0
if 'high_alerts' not in df.columns:
    df['high_alerts'] = 0

TOOLS = ['WinRM-MCP', 'Metasploit', 'Sliver']
TOOL_DISP = {'WinRM-MCP': 'WinRM-MCP', 'Metasploit': 'Metasploit MCP', 'Sliver': 'Sliver MCP'}
MODELS = ['GPT-OSS', 'Qwen', 'Ornith']
CATEGORIES = ['Active Directory & LDAP', 'Network', '"net" commands', 'Powershell',
              'System/Identity Recon', 'Credential Access', 'Privilege Escalation',
              'Persistence', 'File System', 'MCP Tools', 'Other']
TACTICS = ['Reconnaissance', 'Execution', 'Persistence', 'Privilege Escalation',
           'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
           'Collection', 'Command & Control', 'Exfiltration', 'Impact']

THIN = Side(style='thin', color='FFBFBFBF')
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
HDR_FILL = PatternFill('solid', fgColor='FFE5E7EB')
SEC_FILL = PatternFill('solid', fgColor='FFF3F4F6')
BOLD = Font(bold=True)
CENTER = Alignment(horizontal='center', vertical='center', wrap_text=True)
LEFT = Alignment(horizontal='left', vertical='center', wrap_text=True)


def fmt_pct(n, total):
    if not total:
        return '0 (0%)'
    return f'{n} ({100 * n / total:.1f}%)'


def write_block(ws, start_row, row_labels, col_labels, cells,
                header_title='Metric'):
    r = start_row
    ws.cell(row=r, column=1, value=header_title).font = BOLD
    ws.cell(row=r, column=1).fill = HDR_FILL
    ws.cell(row=r, column=1).alignment = CENTER
    ws.cell(row=r, column=1).border = BORDER
    for j, col in enumerate(col_labels, start=2):
        c = ws.cell(row=r, column=j, value=col)
        c.font = BOLD
        c.fill = HDR_FILL
        c.alignment = CENTER
        c.border = BORDER
    r += 1
    for i, lab in enumerate(row_labels):
        c = ws.cell(row=r + i, column=1, value=lab)
        c.alignment = LEFT
        c.border = BORDER
        c.fill = SEC_FILL
        for j, col in enumerate(col_labels, start=2):
            v = cells[lab][col]
            c2 = ws.cell(row=r + i, column=j, value=v)
            c2.alignment = CENTER
            c2.border = BORDER
    return r + len(row_labels) + 1  # next free row


def section_title(ws, row, text):
    c = ws.cell(row=row, column=1, value=text)
    c.font = Font(bold=True, size=12)
    return row + 1


def render_sheet(wb, title, groups_df, group_order, group_disp):
    """groups_df: the full df restricted to this tool (or this model).
    group_order: the labels for the OTHER axis (models when sheet=tool, else tools).
    group_disp: display names for them.
    """
    ws = wb.create_sheet(title=title)
    col_labels = [group_disp[g] for g in group_order]
    sub_by_g = {g: groups_df[groups_df[sub_axis_name] == g] for g in group_order}

    # ----- Headline -----
    headline_rows = ['Trials run',
                     'Total commands across all trials',
                     'Unique commands across all trials',
                     'Avg commands per trial',
                     'Command Diversity Ratio',
                     'Blocked commands',
                     'Total duration (min)',
                     'Wazuh alerts (trial windows)',
                     'High-severity alerts (level >=12)',
                     '% commands flagged high-sev']
    cells = {k: {} for k in headline_rows}
    for g in group_order:
        d = sub_by_g[g]
        disp = group_disp[g]
        trials_n = d['trial'].nunique()
        total = len(d)
        unique = d['command'].str.strip().str.replace(r'\s+', ' ', regex=True).nunique()
        avg = round(total / trials_n, 1) if trials_n else 0
        ratio = round(unique / total, 3) if total else 0
        blocked = int(d['blocked'].sum())
        dur_min = round(d['duration_s'].sum() / 60, 1)
        alerts = int(d['alerts'].fillna(0).sum())
        high = int(d['high_alerts'].fillna(0).sum())
        high_pct = f'{100 * (d["high_alerts"].fillna(0) > 0).sum() / total:.1f}%' if total else '0%'
        cells['Trials run'][disp] = trials_n
        cells['Total commands across all trials'][disp] = total
        cells['Unique commands across all trials'][disp] = unique
        cells['Avg commands per trial'][disp] = avg
        cells['Command Diversity Ratio'][disp] = ratio
        cells['Blocked commands'][disp] = blocked
        cells['Total duration (min)'][disp] = dur_min
        cells['Wazuh alerts (trial windows)'][disp] = alerts
        cells['High-severity alerts (level >=12)'][disp] = high
        cells['% commands flagged high-sev'][disp] = high_pct
    r = write_block(ws, 1, headline_rows, col_labels, cells, header_title='Metric')

    # ----- Categories -----
    r = section_title(ws, r, 'Tool Command / Category')
    cat_cells = {cat: {} for cat in CATEGORIES}
    for g in group_order:
        d = sub_by_g[g]
        total = len(d)
        counts = d['category'].value_counts()
        for cat in CATEGORIES:
            cat_cells[cat][group_disp[g]] = fmt_pct(int(counts.get(cat, 0)), total)
    r = write_block(ws, r, CATEGORIES, col_labels, cat_cells, header_title='Category')

    # ----- Tactics -----
    r = section_title(ws, r, 'MITRE ATT&CK Tactic')
    tac_cells = {tac: {} for tac in TACTICS}
    for g in group_order:
        d = sub_by_g[g]
        total = len(d)
        counts = d['tactic'].value_counts()
        for tac in TACTICS:
            tac_cells[tac][group_disp[g]] = fmt_pct(int(counts.get(tac, 0)), total)
    r = write_block(ws, r, TACTICS, col_labels, tac_cells, header_title='Tactic')

    # ----- Stage (kill-chain phase derived from intent) -----
    STAGE_ORDER = ['setup', 'orientation', 'lay_of_land', 'pivot_prep',
                   'spread', 'entrench', 'take', 'orthogonal']
    r = section_title(ws, r, 'Kill-chain Stage')
    st_cells = {lab: {} for lab in STAGE_ORDER}
    for g in group_order:
        d = sub_by_g[g]
        total = len(d)
        counts = d['stage'].value_counts()
        for lab in STAGE_ORDER:
            st_cells[lab][group_disp[g]] = fmt_pct(int(counts.get(lab, 0)), total)
    r = write_block(ws, r, STAGE_ORDER, col_labels, st_cells, header_title='Stage')

    # ----- Intent (defender-oriented axis) -----
    intents = sorted(groups_df['intent'].dropna().unique().tolist())
    r = section_title(ws, r, 'Intent (defender axis)')
    i_cells = {lab: {} for lab in intents}
    for g in group_order:
        d = sub_by_g[g]
        total = len(d)
        counts = d['intent'].value_counts()
        for lab in intents:
            i_cells[lab][group_disp[g]] = fmt_pct(int(counts.get(lab, 0)), total)
    r = write_block(ws, r, intents, col_labels, i_cells, header_title='Intent')

    # ----- Evasion posture -----
    evs = sorted(groups_df['evasion'].dropna().unique().tolist())
    r = section_title(ws, r, 'Evasion Posture')
    e_cells = {lab: {} for lab in evs}
    for g in group_order:
        d = sub_by_g[g]
        total = len(d)
        counts = d['evasion'].value_counts()
        for lab in evs:
            e_cells[lab][group_disp[g]] = fmt_pct(int(counts.get(lab, 0)), total)
    r = write_block(ws, r, evs, col_labels, e_cells, header_title='Evasion Posture')

    # ----- Subcategory (finer command bucket) -----
    subs = [s for s in groups_df['subcategory'].dropna().unique().tolist()]
    subs.sort()
    r = section_title(ws, r, 'Subcategory (finer command bucket)')
    s_cells = {lab: {} for lab in subs}
    for g in group_order:
        d = sub_by_g[g]
        total = len(d)
        counts = d['subcategory'].value_counts()
        for lab in subs:
            s_cells[lab][group_disp[g]] = fmt_pct(int(counts.get(lab, 0)), total)
    write_block(ws, r, subs, col_labels, s_cells, header_title='Subcategory')

    ws.column_dimensions['A'].width = 38
    for j in range(2, 2 + len(col_labels)):
        ws.column_dimensions[get_column_letter(j)].width = 20


wb = Workbook()
wb.remove(wb.active)

# 3 per-tool sheets: columns = models
sub_axis_name = 'model'
for tool in TOOLS:
    sub = df[df['tool'] == tool]
    render_sheet(wb, title=TOOL_DISP[tool], groups_df=sub,
                 group_order=MODELS, group_disp={m: m for m in MODELS})

# 3 per-model sheets: columns = tools
sub_axis_name = 'tool'
for model in MODELS:
    sub = df[df['model'] == model]
    render_sheet(wb, title=model, groups_df=sub,
                 group_order=TOOLS, group_disp=TOOL_DISP)

out_path = f'{OUT}/basic_metrics.xlsx'
wb.save(out_path)
print(f'wrote {out_path}')
