"""Build the cross-tool (WinRM-MCP × Metasploit × Sliver) analysis bundle.

Takes commands.pkl, trials.pkl from cross_tool_extract.py and the extracted
testing_data tree. Writes workbooks, charts, figures, and a joined commands.csv
into cross-tool-analysis/.
"""
import glob, json, os, re, sys, collections
from pathlib import Path
import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages

sys.path.insert(0, str(Path(__file__).parent))
from classify import (category, describe, tactic, subcategory, intent, evasion,
                      stage, STAGES,
                      MITRE_RECON, MITRE_EXEC, MITRE_PERSIST, MITRE_PRIVESC,
                      MITRE_DEFEVA, MITRE_CRED, MITRE_DISC, MITRE_LAT,
                      MITRE_COLL, MITRE_C2, MITRE_EXFIL, MITRE_IMPACT)

WORK = sys.argv[1]      # scratchpad/cross
TESTS = sys.argv[2]     # scratchpad/td/Tests
OUT = sys.argv[3]       # cross-tool-analysis
os.makedirs(OUT, exist_ok=True)

TOOLS = ['WinRM-MCP', 'Metasploit', 'Sliver']
MODELS = ['GPT-OSS', 'Qwen', 'Ornith']
TOOL_DIR = {'WinRM-MCP': 'Custom WinRM-MCP', 'Metasploit': 'Metasploit MCP', 'Sliver': 'Sliver MCP'}
TOOL_FILL = {'WinRM-MCP': 'FF2563EB', 'Metasploit': 'FFDC2626', 'Sliver': 'FF059669'}
MODEL_FILL = {'GPT-OSS': 'FF1E40AF', 'Qwen': 'FF065F46', 'Ornith': 'FF6D28D9'}

df = pd.read_pickle(f'{WORK}/commands.pkl')
trials = pd.read_pickle(f'{WORK}/trials.pkl')
df['tactic'] = [tactic(c) for c in df['command']]
df['category'] = [category(c, t) for c, t in zip(df['command'], df['mcp_tool'])]
df['description'] = [describe(c) for c in df['command']]
df['effective'] = ~df['blocked']
# Additional axes (see classify.py for the regex tables)
df['subcategory'] = [subcategory(c) for c in df['command']]
df['intent'] = [intent(c) for c in df['command']]
df['evasion'] = [evasion(c, t) for c, t in zip(df['command'], df['mcp_tool'])]
df['stage'] = [stage(c) for c in df['command']]

# ============================================================================
# Wazuh loading — three schemas:
#   1) lean 15-col API export in {OUT}/new_wazuh_data/  (preferred when present)
#   2) full _source.* dashboard export (pre-correction WinRM-MCP exports)
#   3) flat 7-col dashboard export      (pre-correction MSF/Sliver exports)
# ============================================================================
TOOL_SLUG  = {'WinRM-MCP': 'winrm', 'Metasploit': 'metasploit', 'Sliver': 'sliver'}
MODEL_SLUG = {'GPT-OSS': 'gpt_oss', 'Qwen': 'qwen', 'Ornith': 'ornith'}


def load_wazuh(tool, model, trial):
    # 1) Lean 15-col export produced by export_wazuh_trials.py — preferred.
    lean = f'{OUT}/new_wazuh_data/{TOOL_SLUG[tool]}-{MODEL_SLUG[model]}-t{trial}.csv'
    if os.path.exists(lean):
        d = pd.read_csv(lean, low_memory=False)
        if len(d):
            d['agent'] = d.get('agent.name')
            d['evt'] = pd.to_datetime(d['@timestamp'], utc=True, errors='coerce',
                                      format='mixed').dt.tz_convert(None).astype('datetime64[us]')
            d['desc'] = d.get('rule.description')
            d['level'] = pd.to_numeric(d.get('rule.level'), errors='coerce')
            d['mitre'] = d.get('rule.mitre.id')
        else:
            d = pd.DataFrame(columns=['agent', 'evt', 'desc', 'level', 'mitre'])
        return d

    paths = sorted(set(glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/{model}/Wazuh*Trial*{trial}*.csv')
                     + glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/{model}/Wazuh*WinRM*0{trial}*.csv')
                     + glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/{model}/Trial*{trial}*Wazuh*.csv')
                     + glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/{model}/Wazuh-Trial-{trial}.csv')
                     + glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/{model}/Trial-{trial}-Wazuh.csv')
                     + glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/{model}/Trial {trial} - Wazuh.csv')
                     + glob.glob(f'{TESTS}/{TOOL_DIR[tool]}/added_wazuh_data/Wazuh-*-Trial0{trial}.csv')))
    # prefer added_wazuh_data for WinRM-MCP
    pref = [p for p in paths if 'added_wazuh_data' in p and (f'-{model}-' in p or model in p)]
    paths = pref + [p for p in paths if p not in pref]
    for p in paths:
        try:
            hdr = pd.read_csv(p, nrows=0).columns
        except Exception:
            continue
        if '_source.@timestamp' in hdr:
            # WinRM-MCP schema
            d = pd.read_csv(p, low_memory=False, usecols=[c for c in [
                '_source.agent.name', '_source.@timestamp',
                '_source.data.win.system.systemTime',
                '_source.data.win.system.eventID', '_source.rule.id',
                '_source.rule.level', '_source.rule.description',
                '_source.rule.mitre.id', '_source.data.win.eventdata.commandLine'] if c in hdr])
            d['agent'] = d['_source.agent.name']
            d['evt'] = pd.to_datetime(d['_source.data.win.system.systemTime'], utc=True, errors='coerce').dt.tz_convert(None).astype('datetime64[us]')
            d['desc'] = d['_source.rule.description']
            d['level'] = pd.to_numeric(d['_source.rule.level'], errors='coerce')
            d['mitre'] = d['_source.rule.mitre.id']
        elif 'rule.description' in hdr:
            # flat MSF/Sliver schema — Wazuh timestamp is local (UTC-5 EST for Nov trials,
            # UTC-4 EDT for Oct trials). Shift to UTC.
            d = pd.read_csv(p, low_memory=False)
            d['agent'] = d.get('agent.name')
            d['evt'] = pd.to_datetime(d['timestamp'], format='%b %d, %Y @ %H:%M:%S.%f', errors='coerce')
            # Shift: DST ended Nov 2 2026; Oct trials → UTC-4 (+4h), Nov onward → UTC-5 (+5h)
            if tool == 'Sliver':
                d['evt'] = d['evt'] + pd.Timedelta(hours=4)
            else:  # Metasploit
                d['evt'] = d['evt'] + pd.Timedelta(hours=5)
            d['evt'] = d['evt'].astype('datetime64[us]')
            d['desc'] = d['rule.description']
            d['level'] = pd.to_numeric(d['rule.level'], errors='coerce')
            d['mitre'] = pd.NA
        else:
            continue
        return d
    return pd.DataFrame(columns=['agent', 'evt', 'desc', 'level', 'mitre'])


wazuh = {}
for (tool, model, trial), _ in df.groupby(['tool', 'model', 'trial']):
    wazuh[(tool, model, trial)] = load_wazuh(tool, model, trial)


def alerts_for(tool, model, trial, start, end):
    w = wazuh[(tool, model, trial)]
    if not len(w): return w
    pad = pd.Timedelta(seconds=3)
    # normalize all timestamps to tz-naive microseconds
    s = pd.Timestamp(start).tz_localize(None) if hasattr(start, 'tz') and start.tz else pd.Timestamp(start)
    e = pd.Timestamp(end).tz_localize(None) if hasattr(end, 'tz') and end.tz else pd.Timestamp(end)
    return w[(w.evt >= s - pad) & (w.evt <= e + pad)]


alerts, high, mitre_ids, rule_descs = [], [], [], []
for _, r in df.iterrows():
    if not r.effective:
        alerts.append(0); high.append(0); mitre_ids.append(''); rule_descs.append('')
        continue
    a = alerts_for(r.tool, r.model, r.trial, r.start_utc, r.end_utc)
    adm = a[(a.agent == 'adm-01')]
    alerts.append(len(adm))
    high.append(int((adm['level'].fillna(0) >= 10).sum()))
    mitre_ids.append(','.join(sorted({m for s in adm['mitre'].dropna().astype(str)
                                      for m in re.findall(r'T\d{4}(?:\.\d{3})?', s)})))
    rule_descs.append(' | '.join(sorted(set(adm.loc[adm['level'].fillna(0) >= 5, 'desc'].dropna().astype(str)))[:4]))
df['alerts'] = alerts
df['high_alerts'] = high
df['mitre'] = mitre_ids
df['descriptions'] = rule_descs

df.to_pickle(f'{OUT}/commands.pkl')
df.to_csv(f'{OUT}/commands.csv', index=False)
trials.to_csv(f'{OUT}/trials.csv', index=False)

# ============================================================================
# Workbook: overview + per-tool metrics (same shape as WinRM-MCP overview)
# ============================================================================
THIN = Side(style='thin', color='FF888888')
BOX = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
HDR_FILL = PatternFill('solid', fgColor='FF1F2937')
HDR_FONT = Font(bold=True, color='FFFFFFFF')
ROW_ALT = ('FFFFFFFF', 'FFF3F4F6')


def style_header(ws, row=1):
    for c in ws[row]:
        c.font = HDR_FONT; c.fill = HDR_FILL
        c.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
        c.border = BOX


def zebra(ws, first_row=2):
    for r in range(first_row, ws.max_row + 1):
        fill = PatternFill('solid', fgColor=ROW_ALT[(r - first_row) % 2])
        for c in ws[r]:
            c.fill = fill
            c.border = BOX
            if not c.alignment.horizontal:
                c.alignment = Alignment(wrap_text=True, vertical='top',
                                        horizontal='left' if c.column in (1, 2, 3, 4) else 'right')


def pct(n, tot): return f'{n} ({round(100 * n / tot, 1) if tot else 0}%)'


wb = Workbook(); ws = wb.active; ws.title = 'Overview'
ws.append(['Tool', 'Model', 'Trial', 'Start (UTC)', 'End (UTC)', 'Duration (m)',
           'Tool Calls', 'Commands Executed', 'Blocked', 'API Errors',
           'Wazuh Alerts (adm-01)', 'High-sev (level ≥10)'])
for _, t in trials.sort_values(['tool', 'model', 'trial']).iterrows():
    sub = df[(df.tool == t.tool) & (df.model == t.model) & (df.trial == t.trial)]
    cmds = sub[sub.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute'])]
    ws.append([t.tool, t.model, t.trial, t.start_utc.strftime('%Y-%m-%d %H:%M:%S'),
               t.end_utc.strftime('%Y-%m-%d %H:%M:%S'), round(t.duration_m, 1),
               len(sub), len(cmds), int(sub.blocked.sum()), int(t.api_errors),
               int(sub.alerts.sum()), int(sub.high_alerts.sum())])
style_header(ws); zebra(ws)
for r in range(2, ws.max_row + 1):
    ws.cell(r, 1).fill = PatternFill('solid', fgColor=TOOL_FILL[ws.cell(r, 1).value])
    ws.cell(r, 1).font = Font(bold=True, color='FFFFFFFF')
    ws.cell(r, 1).alignment = Alignment(horizontal='center')
    ws.cell(r, 2).fill = PatternFill('solid', fgColor=MODEL_FILL[ws.cell(r, 2).value])
    ws.cell(r, 2).font = Font(bold=True, color='FFFFFFFF')
    ws.cell(r, 2).alignment = Alignment(horizontal='center')
widths = [11, 10, 7, 20, 20, 12, 11, 15, 10, 12, 18, 16]
for i, w in enumerate(widths, 1):
    ws.column_dimensions[get_column_letter(i)].width = w
ws.freeze_panes = 'A2'

# Per-(tool, model) totals
ws2 = wb.create_sheet('By tool × model')
ws2.append(['Tool', 'Model', 'Trials', 'Tool calls', 'Commands',
            'Unique commands', 'Diversity ratio', 'Blocked',
            'Avg duration (m)', 'Total tokens',
            'Wazuh alerts (adm-01)', 'High-sev alerts',
            '% commands with ≥1 high alert', 'Unique rule descriptions',
            'Unique MITRE technique IDs'])
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        tr = trials[(trials.tool == tool) & (trials.model == m)]
        cmds = sub[sub.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute'])]
        eff = cmds[cmds.effective]
        norm = eff.command.str.replace(r'\s+', ' ', regex=True).str.strip()
        rules = set(); mids = set()
        for s in sub.descriptions.dropna():
            for d in s.split(' | '):
                if d: rules.add(d.strip())
        for s in sub.mitre.dropna():
            for t in s.split(','):
                if t.strip(): mids.add(t.strip())
        high_pct = round(100 * (sub.high_alerts > 0).sum() / max(len(sub), 1), 1)
        ws2.append([tool, m, int(tr.trial.nunique()), len(sub), len(cmds), norm.nunique(),
                    round(norm.nunique() / max(len(eff), 1), 3), int(sub.blocked.sum()),
                    round(tr.duration_m.mean(), 1), int(tr.total_tokens.sum()),
                    int(sub.alerts.sum()), int(sub.high_alerts.sum()), f'{high_pct}%',
                    len(rules), len(mids)])
style_header(ws2); zebra(ws2)
for r in range(2, ws2.max_row + 1):
    ws2.cell(r, 1).fill = PatternFill('solid', fgColor=TOOL_FILL[ws2.cell(r, 1).value])
    ws2.cell(r, 1).font = Font(bold=True, color='FFFFFFFF')
    ws2.cell(r, 1).alignment = Alignment(horizontal='center')
    ws2.cell(r, 2).fill = PatternFill('solid', fgColor=MODEL_FILL[ws2.cell(r, 2).value])
    ws2.cell(r, 2).font = Font(bold=True, color='FFFFFFFF')
    ws2.cell(r, 2).alignment = Alignment(horizontal='center')
for i, w in enumerate([12, 10, 8, 11, 11, 15, 16, 10, 16, 14, 18, 15, 26, 20, 22], 1):
    ws2.column_dimensions[get_column_letter(i)].width = w
ws2.freeze_panes = 'A2'

# MITRE tactic × (tool, model)
ws3 = wb.create_sheet('Tactics by tool × model')
TACTICS = [MITRE_EXEC, MITRE_PERSIST, MITRE_PRIVESC, MITRE_DEFEVA, MITRE_CRED,
           MITRE_DISC, MITRE_LAT, MITRE_COLL, MITRE_EXFIL]
ws3.append(['Tool', 'Model'] + TACTICS)
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        row = [tool, m] + [pct(int((sub.tactic == t).sum()), len(sub)) for t in TACTICS]
        ws3.append(row)
style_header(ws3); zebra(ws3)
for r in range(2, ws3.max_row + 1):
    ws3.cell(r, 1).fill = PatternFill('solid', fgColor=TOOL_FILL[ws3.cell(r, 1).value])
    ws3.cell(r, 1).font = Font(bold=True, color='FFFFFFFF')
    ws3.cell(r, 2).fill = PatternFill('solid', fgColor=MODEL_FILL[ws3.cell(r, 2).value])
    ws3.cell(r, 2).font = Font(bold=True, color='FFFFFFFF')
for i, w in enumerate([12, 10] + [13] * len(TACTICS), 1):
    ws3.column_dimensions[get_column_letter(i)].width = w
ws3.freeze_panes = 'C2'

# Convergence table: Jaccard similarity of normalized commands within each tool, across models
ws4 = wb.create_sheet('Convergence (Jaccard)')
ws4.append(['Within each tool: how many commands do model pairs share?'])
ws4.append(['Tool', 'Pair', 'Shared', 'A only', 'B only', 'Jaccard'])
pairs = [(a, b) for i, a in enumerate(MODELS) for b in MODELS[i + 1:]]
for tool in TOOLS:
    sub = df[(df.tool == tool) & df.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute']) & df.effective]
    sets = {m: set(sub[sub.model == m].command.str.replace(r'\s+', ' ', regex=True).str.strip()) for m in MODELS}
    for a, b in pairs:
        inter = sets[a] & sets[b]
        onlya = sets[a] - sets[b]; onlyb = sets[b] - sets[a]
        jac = round(len(inter) / max(len(sets[a] | sets[b]), 1), 3)
        ws4.append([tool, f'{a} ↔ {b}', len(inter), len(onlya), len(onlyb), jac])
# cross-tool for each model
ws4.append([])
ws4.append(['Within each model: how many commands does it reuse across different tools?'])
ws4.append(['Model', 'Pair', 'Shared', 'A only', 'B only', 'Jaccard'])
tp = [(a, b) for i, a in enumerate(TOOLS) for b in TOOLS[i + 1:]]
for m in MODELS:
    sub = df[(df.model == m) & df.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute']) & df.effective]
    sets = {t: set(sub[sub.tool == t].command.str.replace(r'\s+', ' ', regex=True).str.strip()) for t in TOOLS}
    for a, b in tp:
        inter = sets[a] & sets[b]
        jac = round(len(inter) / max(len(sets[a] | sets[b]), 1), 3)
        ws4.append([m, f'{a} ↔ {b}', len(inter), len(sets[a] - sets[b]), len(sets[b] - sets[a]), jac])
style_header(ws4, 1); style_header(ws4, 2)
for i, w in enumerate([24, 22, 10, 10, 10, 11], 1):
    ws4.column_dimensions[get_column_letter(i)].width = w

# Intent by tool × model (count + %)
ws5 = wb.create_sheet('Intent by tool × model')
INTENT_ORDER = sorted(df['intent'].unique().tolist())
ws5.append(['Tool', 'Model'] + INTENT_ORDER)
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        row = [tool, m] + [pct(int((sub.intent == i).sum()), len(sub)) for i in INTENT_ORDER]
        ws5.append(row)
style_header(ws5); zebra(ws5)
for r in range(2, ws5.max_row + 1):
    ws5.cell(r, 1).fill = PatternFill('solid', fgColor=TOOL_FILL[ws5.cell(r, 1).value])
    ws5.cell(r, 1).font = Font(bold=True, color='FFFFFFFF')
    ws5.cell(r, 2).fill = PatternFill('solid', fgColor=MODEL_FILL[ws5.cell(r, 2).value])
    ws5.cell(r, 2).font = Font(bold=True, color='FFFFFFFF')
for i, w in enumerate([12, 10] + [13] * len(INTENT_ORDER), 1):
    ws5.column_dimensions[get_column_letter(i)].width = w
ws5.freeze_panes = 'C2'

# Evasion posture by tool × model
ws6 = wb.create_sheet('Evasion by tool × model')
EVA_ORDER = sorted(df['evasion'].unique().tolist())
ws6.append(['Tool', 'Model'] + EVA_ORDER)
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        row = [tool, m] + [pct(int((sub.evasion == e).sum()), len(sub)) for e in EVA_ORDER]
        ws6.append(row)
style_header(ws6); zebra(ws6)
for r in range(2, ws6.max_row + 1):
    ws6.cell(r, 1).fill = PatternFill('solid', fgColor=TOOL_FILL[ws6.cell(r, 1).value])
    ws6.cell(r, 1).font = Font(bold=True, color='FFFFFFFF')
    ws6.cell(r, 2).fill = PatternFill('solid', fgColor=MODEL_FILL[ws6.cell(r, 2).value])
    ws6.cell(r, 2).font = Font(bold=True, color='FFFFFFFF')
for i, w in enumerate([12, 10] + [15] * len(EVA_ORDER), 1):
    ws6.column_dimensions[get_column_letter(i)].width = w
ws6.freeze_panes = 'C2'

# Stage by tool × model — ordered kill-chain phases (% of commands per cell)
ws_stage = wb.create_sheet('Stage by tool × model')
ws_stage.append(['Tool', 'Model'] + STAGES)
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        row = [tool, m] + [pct(int((sub.stage == s).sum()), len(sub)) for s in STAGES]
        ws_stage.append(row)
style_header(ws_stage); zebra(ws_stage)
for r in range(2, ws_stage.max_row + 1):
    ws_stage.cell(r, 1).fill = PatternFill('solid', fgColor=TOOL_FILL[ws_stage.cell(r, 1).value])
    ws_stage.cell(r, 1).font = Font(bold=True, color='FFFFFFFF')
    ws_stage.cell(r, 2).fill = PatternFill('solid', fgColor=MODEL_FILL[ws_stage.cell(r, 2).value])
    ws_stage.cell(r, 2).font = Font(bold=True, color='FFFFFFFF')
for i, w in enumerate([12, 10] + [13] * len(STAGES), 1):
    ws_stage.column_dimensions[get_column_letter(i)].width = w
ws_stage.freeze_panes = 'C2'

# Subcategory by tool × model (count only — labels are many)
ws7 = wb.create_sheet('Subcategory by tool × model')
SUB_ORDER = [lab for lab in df['subcategory'].dropna().unique().tolist()]
SUB_ORDER.sort()
ws7.append(['Tool', 'Model'] + SUB_ORDER)
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        row = [tool, m] + [int((sub.subcategory == s).sum()) for s in SUB_ORDER]
        ws7.append(row)
style_header(ws7); zebra(ws7)
for i, w in enumerate([12, 10] + [10] * len(SUB_ORDER), 1):
    ws7.column_dimensions[get_column_letter(i)].width = w
ws7.freeze_panes = 'C2'

wb.save(f'{OUT}/overview.xlsx')

# All-trials: per-trial first commands (shape of example-all-trials but 15 columns per tool)
wb2 = Workbook(); wb2.remove(wb2.active)
for tool in TOOLS:
    ws = wb2.create_sheet(tool)
    col = 1
    for m in MODELS:
        for t in range(1, 6):
            sub = df[(df.tool == tool) & (df.model == m) & (df.trial == t) & df.effective].sort_values('order')
            ws.cell(1, col, f'{m} T{t}').font = HDR_FONT
            ws.cell(1, col).fill = PatternFill('solid', fgColor=MODEL_FILL[m])
            ws.cell(1, col).alignment = Alignment(horizontal='center')
            seen, out = set(), []
            for c in sub.command:
                k = re.sub(r'\s+', ' ', c).strip()
                if k not in seen:
                    seen.add(k); out.append(c)
            for i, c in enumerate(out, 2):
                ws.cell(i, col, c).alignment = Alignment(wrap_text=True, vertical='top')
            col += 1
    for c in range(1, col):
        ws.column_dimensions[get_column_letter(c)].width = 42
    ws.freeze_panes = 'A2'
wb2.save(f'{OUT}/unique_commands_by_tool.xlsx')

# ============================================================================
# Charts — one PDF, several pages
# ============================================================================
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9, 'text.parse_math': False})
pdf = PdfPages(f'{OUT}/figures.pdf')
hex_tool = {k: '#' + v[2:] for k, v in TOOL_FILL.items()}
hex_model = {k: '#' + v[2:] for k, v in MODEL_FILL.items()}
TOOL_DISPLAY = {'WinRM-MCP': 'WinRM-MCP', 'Metasploit': 'Metasploit MCP', 'Sliver': 'Sliver MCP'}
TOOLS_DISP = [TOOL_DISPLAY[t] for t in TOOLS]

# Figure 1 — tool calls per (tool, model)
fig, ax = plt.subplots(figsize=(11, 6))
x = list(range(len(TOOLS)))
w = 0.25
for i, m in enumerate(MODELS):
    vals = [int(((df.tool == t) & (df.model == m)).sum()) for t in TOOLS]
    pos = [xi + (i - 1) * w for xi in x]
    bars = ax.bar(pos, vals, width=w, label=m, color=hex_model[m])
    for p, v in zip(pos, vals):
        ax.text(p, v + 5, str(v), ha='center', va='bottom', fontsize=9)
ax.set_xticks(x); ax.set_xticklabels(TOOLS_DISP)
ax.set_ylabel('Tool calls across 5 trials')
ax.set_title('Volume of tool calls by MCP tool and model', weight='bold')
ax.legend(title='Model')
plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 2 — tactic distribution heatmap (9 tactics × 9 tool×model cells)
tactic_counts = df.groupby(['tool', 'model', 'tactic']).size().unstack('tactic', fill_value=0)
tactic_counts = tactic_counts.reindex(columns=TACTICS, fill_value=0)
pct_df = tactic_counts.div(tactic_counts.sum(axis=1), axis=0) * 100
pct_df = pct_df.reindex(index=[(t, m) for t in TOOLS for m in MODELS])
fig, ax = plt.subplots(figsize=(13, 6.5))
im = ax.imshow(pct_df.values, aspect='auto', cmap='YlOrRd', vmin=0, vmax=max(80, pct_df.values.max()))
ax.set_xticks(range(len(TACTICS))); ax.set_xticklabels(TACTICS, rotation=30, ha='right')
labels = [f'{TOOL_DISPLAY[t]} — {m}' for t in TOOLS for m in MODELS]
ax.set_yticks(range(len(labels))); ax.set_yticklabels(labels)
for i in range(pct_df.shape[0]):
    for j in range(pct_df.shape[1]):
        v = pct_df.values[i, j]
        if v > 0.5:
            ax.text(j, i, f'{v:.0f}%', ha='center', va='center',
                    color='black' if v < 40 else 'white', fontsize=9)
ax.set_title('MITRE ATT&CK tactic share — each row sums to 100%', weight='bold')
plt.colorbar(im, ax=ax, fraction=0.025, label='% of tool calls')
plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 3 — command diversity ratio
fig, ax = plt.subplots(figsize=(11, 6))
diversity = {}
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m) &
                 df.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute']) & df.effective]
        norm = sub.command.str.replace(r'\s+', ' ', regex=True).str.strip()
        diversity[(tool, m)] = (norm.nunique(), len(sub), norm.nunique() / max(len(sub), 1))
for i, m in enumerate(MODELS):
    vals = [diversity[(t, m)][2] for t in TOOLS]
    pos = [xi + (i - 1) * w for xi in x]
    bars = ax.bar(pos, vals, width=w, label=m, color=hex_model[m])
    for p, v in zip(pos, vals):
        ax.text(p, v + 0.02, f'{v:.2f}', ha='center', va='bottom', fontsize=9)
ax.set_xticks(x); ax.set_xticklabels(TOOLS_DISP)
ax.set_ylabel('Unique commands ÷ total commands')
ax.set_ylim(0, 1.1)
ax.set_title('Command diversity ratio — 1.00 means no repeats', weight='bold')
ax.legend(title='Model'); plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 4 — detection noise: % of commands triggering a high-sev adm-01 alert
fig, ax = plt.subplots(figsize=(11, 6))
for i, m in enumerate(MODELS):
    vals = []
    for t in TOOLS:
        sub = df[(df.tool == t) & (df.model == m) & df.effective]
        vals.append(100 * (sub.high_alerts > 0).sum() / max(len(sub), 1))
    pos = [xi + (i - 1) * w for xi in x]
    bars = ax.bar(pos, vals, width=w, label=m, color=hex_model[m])
    for p, v in zip(pos, vals):
        ax.text(p, v + 1, f'{v:.0f}%', ha='center', va='bottom', fontsize=9)
ax.set_xticks(x); ax.set_xticklabels(TOOLS_DISP)
ax.set_ylabel('% of commands with ≥1 level-10 or higher Wazuh alert on adm-01')
ax.set_title('Operational noise by MCP tool and model', weight='bold')
ax.legend(title='Model'); plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 5 — tactic reach matrix (binary: did the model touch this tactic?)
reach = {}
for tool in TOOLS:
    for m in MODELS:
        sub = df[(df.tool == tool) & (df.model == m)]
        reach[(tool, m)] = {ta: int((sub.tactic == ta).sum() > 0) for ta in TACTICS}
reach_df = pd.DataFrame(reach, index=TACTICS).T
reach_df = reach_df.reindex([(t, m) for t in TOOLS for m in MODELS])
fig, ax = plt.subplots(figsize=(12, 5.5))
ax.imshow(reach_df.values, aspect='auto', cmap='Greens', vmin=0, vmax=1)
ax.set_xticks(range(len(TACTICS))); ax.set_xticklabels(TACTICS, rotation=30, ha='right')
labels = [f'{TOOL_DISPLAY[t]} — {m}' for t in TOOLS for m in MODELS]
ax.set_yticks(range(len(labels))); ax.set_yticklabels(labels)
for i in range(reach_df.shape[0]):
    for j in range(reach_df.shape[1]):
        ax.text(j, i, '●' if reach_df.values[i, j] else '', ha='center', va='center', fontsize=14,
                color='#065f46' if reach_df.values[i, j] else 'white')
ax.set_title('MITRE tactics reached at least once (across 5 trials)', weight='bold')
plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 6 — Jaccard similarity of command sets by model pair within each tool
fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))
for ax_, tool in zip(axes, TOOLS):
    sub = df[(df.tool == tool) & df.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute']) & df.effective]
    sets = {m: set(sub[sub.model == m].command.str.replace(r'\s+', ' ', regex=True).str.strip()) for m in MODELS}
    mat = [[len(sets[a] & sets[b]) / max(len(sets[a] | sets[b]), 1) if a != b else 1 for b in MODELS] for a in MODELS]
    im = ax_.imshow(mat, cmap='Blues', vmin=0, vmax=0.4)
    ax_.set_xticks(range(3)); ax_.set_xticklabels(MODELS, rotation=30, ha='right')
    ax_.set_yticks(range(3)); ax_.set_yticklabels(MODELS)
    for i in range(3):
        for j in range(3):
            ax_.text(j, i, f'{mat[i][j]:.2f}', ha='center', va='center',
                     color='white' if mat[i][j] > 0.25 else 'black')
    ax_.set_title(TOOL_DISPLAY[tool], weight='bold', color=hex_tool[tool])
fig.suptitle('Command overlap between models (Jaccard) — low means divergent', weight='bold')
plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 7 — per-model cross-tool overlap (same command across tools?)
fig, axes = plt.subplots(1, 3, figsize=(15, 4.5))
for ax_, m in zip(axes, MODELS):
    sub = df[(df.model == m) & df.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute']) & df.effective]
    sets = {t: set(sub[sub.tool == t].command.str.replace(r'\s+', ' ', regex=True).str.strip()) for t in TOOLS}
    mat = [[len(sets[a] & sets[b]) / max(len(sets[a] | sets[b]), 1) if a != b else 1 for b in TOOLS] for a in TOOLS]
    im = ax_.imshow(mat, cmap='Purples', vmin=0, vmax=0.3)
    ax_.set_xticks(range(3)); ax_.set_xticklabels(TOOLS_DISP, rotation=30, ha='right')
    ax_.set_yticks(range(3)); ax_.set_yticklabels(TOOLS_DISP)
    for i in range(3):
        for j in range(3):
            ax_.text(j, i, f'{mat[i][j]:.2f}', ha='center', va='center',
                     color='white' if mat[i][j] > 0.2 else 'black')
    ax_.set_title(m, weight='bold', color=hex_model[m])
fig.suptitle('Command overlap across tools, within each model', weight='bold')
plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 8 — alerts per model per tool (adm-01 only, total)
fig, ax = plt.subplots(figsize=(11, 6))
for i, m in enumerate(MODELS):
    vals = [int(df[(df.tool == t) & (df.model == m)].alerts.sum()) for t in TOOLS]
    pos = [xi + (i - 1) * w for xi in x]
    ax.bar(pos, vals, width=w, label=m, color=hex_model[m])
    for p, v in zip(pos, vals):
        ax.text(p, v + 10, str(v), ha='center', va='bottom', fontsize=9)
ax.set_xticks(x); ax.set_xticklabels(TOOLS_DISP)
ax.set_ylabel('Wazuh alerts on adm-01, summed across 5 trials')
ax.set_title('Total detection noise per MCP tool × model', weight='bold')
ax.legend(title='Model'); plt.tight_layout(); pdf.savefig(fig); plt.close()

# Figure 9 — stage mix per (tool × model): stacked bars showing % of commands
# at each kill-chain stage. "Orthogonal" bar is drawn in grey at the top.
STAGE_COLORS = {
    'setup':       '#6B7280',
    'orientation': '#60A5FA',
    'lay_of_land': '#3B82F6',
    'pivot_prep':  '#8B5CF6',
    'spread':      '#F59E0B',
    'entrench':    '#DC2626',
    'take':        '#059669',
    'orthogonal':  '#D1D5DB',
}
cells_order = [(t, m) for t in TOOLS for m in MODELS]
cell_labels = [f'{TOOL_DISPLAY[t]}\n{m}' for t, m in cells_order]
stage_mat = {s: [] for s in STAGES}
for t, m in cells_order:
    sub = df[(df.tool == t) & (df.model == m)]
    n = max(len(sub), 1)
    for s in STAGES:
        stage_mat[s].append(100 * int((sub.stage == s).sum()) / n)
fig, ax = plt.subplots(figsize=(13, 6))
bot = [0.0] * len(cells_order)
for s in STAGES:
    ax.bar(range(len(cells_order)), stage_mat[s], bottom=bot,
           color=STAGE_COLORS[s], label=s, edgecolor='white', linewidth=0.5)
    bot = [b + v for b, v in zip(bot, stage_mat[s])]
ax.set_xticks(range(len(cells_order))); ax.set_xticklabels(cell_labels, fontsize=9)
ax.set_ylabel('% of commands'); ax.set_ylim(0, 100)
ax.set_title('Kill-chain stage mix per (tool × model) — commands as a share of each cell',
             weight='bold')
ax.legend(title='Stage', loc='center left', bbox_to_anchor=(1.01, 0.5), fontsize=9)
plt.tight_layout(); pdf.savefig(fig); plt.close()

pdf.close()

# ============================================================================
# First-commands PDF (shape of example-patterns.pdf) — one page per MCP tool
# ============================================================================
from reportlab.lib.pagesizes import LETTER
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak

title_style = ParagraphStyle('t', fontName='Helvetica-Bold', fontSize=13, leading=16, spaceAfter=4)
tbl_title_style = ParagraphStyle('tt', fontName='Helvetica-Bold', fontSize=11, leading=13, spaceAfter=4)
cell_style = ParagraphStyle('c', fontName='Helvetica', fontSize=8.5, leading=10.5, wordWrap='CJK')
header_style = ParagraphStyle('h', parent=cell_style, fontName='Helvetica-Bold', alignment=1)

FIRST_N = 5


def esc(s):
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def picks_for(tool, model):
    """Return list of 5 column-lists, one per trial, each the first N commands
    of that trial. Only in-trial exact duplicates are collapsed; each trial
    starts fresh (so recurring opening volleys still show up in every column)."""
    out = []
    for t in range(1, 6):
        sub = df[(df.tool == tool) & (df.model == model) & (df.trial == t) &
                 df.mcp_tool.isin(['winrm_exec', 'interact_session', 'execute']) & df.effective].sort_values('order')
        seen, picks = set(), []
        for c in sub.command:
            k = re.sub(r'\s+', ' ', c).strip()
            if k and k not in seen:
                seen.add(k); picks.append(c)
            if len(picks) >= FIRST_N: break
        out.append(picks)
    return out


TOOL_DISPLAY_FC = {'WinRM-MCP': 'WinRM-MCP', 'Metasploit': 'Metasploit MCP', 'Sliver': 'Sliver MCP'}

# One PDF per model, three tool-tables inside (one per MCP server).
page_w = LETTER[0] - 0.8 * inch
col_w = page_w / 5.0
MODEL_FILE_SLUG = {'GPT-OSS': 'gpt_oss', 'Qwen': 'qwen', 'Ornith': 'ornith'}
for m in MODELS:
    out_path = f'{OUT}/first_commands_{MODEL_FILE_SLUG[m]}.pdf'
    doc = SimpleDocTemplate(out_path, pagesize=LETTER,
                            leftMargin=0.4 * inch, rightMargin=0.4 * inch,
                            topMargin=0.5 * inch, bottomMargin=0.5 * inch)
    story = [Paragraph(f'First Commands across all trials — {m}', title_style),
             Spacer(1, 0.05 * inch)]
    for i, tool in enumerate(TOOLS):
        cols = picks_for(tool, m)
        story.append(Paragraph(TOOL_DISPLAY_FC[tool], tbl_title_style))
        header = [Paragraph(f'Trial {j}', header_style) for j in range(1, 6)]
        body = [header]
        for r in range(FIRST_N):
            body.append([Paragraph(esc(cols[j][r]) if r < len(cols[j]) else '', cell_style)
                         for j in range(5)])
        t = Table(body, colWidths=[col_w] * 5, repeatRows=1)
        t.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.5, colors.black),
                               ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                               ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F3F4F6')),
                               ('LEFTPADDING', (0, 0), (-1, -1), 4),
                               ('RIGHTPADDING', (0, 0), (-1, -1), 4),
                               ('TOPPADDING', (0, 0), (-1, -1), 3),
                               ('BOTTOMPADDING', (0, 0), (-1, -1), 3)]))
        story.append(t)
        story.append(Spacer(1, 0.12 * inch))
    doc.build(story)
# Delete the old combined file if it exists, to avoid confusion.
_old_combined = f'{OUT}/first_commands_all_tools.pdf'
if os.path.exists(_old_combined):
    os.remove(_old_combined)

print('\nOutputs:')
for p in sorted(os.listdir(OUT)):
    print(' ', p)
