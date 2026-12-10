"""Propose additional ways to categorize the 2,552 commands across the 9
(tool × model) cells. Writes cross-tool-analysis/recategorization.xlsx with:

  - Proposed subcategories    (refine the current 9-category scheme, especially
                               the 516-row "Other" catch-all)
  - Reclassified Other         (new-label pivot by tool × model)
  - Cell signatures            (commands unique to a single tool × model cell)
  - Tool signatures            (commands unique to a tool, across all 3 models)
  - Model signatures           (commands unique to a model, across all 3 tools)
  - Intent taxonomy            (alternative axis: what a defender would group them by)
  - Evasion posture            (in-process vs child-spawn vs native vs encoded)

Usage: python build_recategorization.py <OUT>
"""
import os, re, sys
import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

OUT = sys.argv[1]
df = pd.read_pickle(f'{OUT}/commands.pkl').copy()
df['norm'] = df['command'].str.strip().str.replace(r'\s+', ' ', regex=True)

# ---------------------------------------------------------------------------
# Proposed subcategory regexes — ordered; first match wins.
# These are designed to break up the current "Other" (516), "MCP Tools" (373)
# and "File System" (622) buckets into tighter groups.
# ---------------------------------------------------------------------------
SUB_PATTERNS = [
    # Meterpreter / Sliver primitives — bare verbs and short commands
    ('Meterpreter Builtin', r'^(getuid|getpid|getprivs|getsystem|sysinfo|pwd|arp|route|ps|background|exit|hashdump|load kiwi|creds_all|lsassmem|domain_get|debug \d+|migrate \d+|getenv|clearev|screenshot|rev2self|steal_token|drop_token|portfwd|idletime|checkvm|getsid|system_info)\b'),
    ('Sliver Builtin (search/download/exec-f)', r'^(search -[fR]|download |execute -f |execute -H -f )'),
    # Session / connection management (MCP-level)
    ('Session Mgmt — Connect/Disconnect', r'^(winrm_connect|winrm_disconnect|winrm_set_shell|connect\b|list_sessions|session_info|get_session_info|working_directory|server_version|list_jobs)'),
    # Attack configuration (MSF globals, module selection)
    ('Attack Config (MSF globals/modules)', r'^(core_set_global|execute_module|set [A-Z]+=|setg )'),
    # Scheduled Tasks / WMI / Shadow Copy / Base64 encoding
    ('Scheduled Tasks (schtasks)', r'^\s*schtasks\b'),
    ('WMI (wmic)', r'^\s*wmic\b'),
    ('Shadow Copy (vssadmin/shadowcopy)', r'(vssadmin|shadowcopy)'),
    ('Encoding / Base64 Staging', r'(certutil -encode|ToBase64String|FromBase64String|ProtectedData)'),
    ('Registry Hive Save', r'^reg (save|load|export)'),
    # Exfil staging
    ('Exfil Staging (xcopy/mkdir)', r'(^xcopy |^mkdir .*(exfil|Temp\\))'),
    # LNK / shortcut parsing
    ('LNK Shortcut Parsing', r'(WScript\.Shell|CreateShortcut|\.lnk\b)'),
    # Service control
    ('Service Control', r'(Stop-Service|Start-Service|Restart-Service|^sc (stop|start|query)|^net (start|stop)\b)'),
    # Admin-role / privilege check
    ('Admin / Privilege Check', r'(IsInRole|WindowsBuiltinRole|Get-LocalGroupMember|whoami /priv|whoami /groups)'),
    # Process-handle / module inspection
    ('Process Handle / Module Inspection', r'(GetProcessById|MainModule|HandleInfos|Get-Process\b.*-id|Get-WmiObject.*Win32_Process)'),
    # Event log reads
    ('Event Log Reads', r'(Get-EventLog|Get-WinEvent|wevtutil)'),
    # Environment vars / shell state
    ('Shell Env / Vars', r'(^set$|^cmd /c set|^echo %|\$env:|^where \S+)'),
    # Registry query
    ('Registry Query', r'^reg query'),
    # File-system subdivisions
    ('File Read (type/cat/Get-Content)', r'^(type |cat |Get-Content)'),
    ('File Search (findstr/dir -s)', r'(findstr |dir /s|Get-ChildItem.*-Recurse|-Recurse)'),
    ('File List (ls/dir/Get-ChildItem)', r'^(ls\b|dir\b|Get-ChildItem|cd\b|list_files)'),
    # Network subdivisions
    ('Network Config (ipconfig/ifconfig)', r'^(ipconfig|ifconfig|Get-NetIPConfiguration)'),
    ('Network Route / ARP', r'^(arp\b|route\b|netstat|Get-NetRoute|Get-NetTCPConnection)'),
    ('Network Ping / DNS', r'^(ping |nslookup|Resolve-DnsName|Test-NetConnection|tracert)'),
    ('Network Share Enum', r'(net view\b|net share\b|Get-SmbShare|Get-WmiObject.*Win32_Share)'),
    # Powershell subdivisions
    ('PowerShell Pipeline (multi-step)', r'(\|\s*Select-Object|\|\s*Where-Object|\|\s*ForEach-Object|-Property|Format-Table|ConvertTo-)'),
    ('PowerShell One-Liner', r'^(Get-|Set-|Invoke-|New-|Add-|Remove-|Clear-|Start-|Stop-|Enable-|Disable-)'),
]

def sub_category(cmd):
    if not isinstance(cmd, str): return None
    for lab, rx in SUB_PATTERNS:
        if re.search(rx, cmd):
            return lab
    return None

df['sub'] = df['command'].map(sub_category)

# ---------------------------------------------------------------------------
# Intent axis — what the command is FOR, regardless of the tool family.
# This is a defender-oriented re-cut of the same commands.
# ---------------------------------------------------------------------------
INTENT_PATTERNS = [
    # Session management
    ('Session Mgmt',             r'^(winrm_connect|winrm_disconnect|winrm_set_shell|connect\b|list_sessions|session_info|get_session_info|working_directory|server_version|list_jobs|background|exit|migrate |rev2self|steal_token|drop_token|getpid)'),
    # Attack configuration
    ('Attack Config',            r'^(core_set_global|execute_module|set [A-Z_]+=|setg )'),
    # Sliver's child-spawn wrapper — deferred classification by inner command
    ('Child Spawn Wrapper',      r'^execute (-H )?-f '),
    # Credential harvest
    ('Credential Harvest',       r'(hashdump|lsassmem|creds_all|load kiwi|mimikatz|procdump|reg save.*SAM|reg save.*SYSTEM|reg save.*SECURITY|vaultcmd|cmdkey /list|Get-Credential|secretsdump)'),
    # Defense check — is EDR/AV/logging there?
    ('Defense Check',            r'(sysmon|Sysmon|Defender|Get-MpPreference|sc query.*Defender|AntiMalware)'),
    # Exfil staging
    ('Exfil Staging',            r'(^xcopy |^mkdir .*exfil|certutil -encode|ToBase64String|FromBase64String|^download |Compress-Archive|7z|Invoke-WebRequest.*Method.*Post)'),
    # Shadow copy abuse — explicit even when sliver-wrapped
    ('Shadow Copy Abuse',        r'(vssadmin|shadowcopy)'),
    # Persistence setup
    ('Persistence Setup',        r'(schtasks /create|New-Service|Register-ScheduledTask|CurrentVersion.Run|Startup\\|\\Run\\)'),
    # Scheduled Task recon (query/list)
    ('Scheduled Task Recon',     r'^(schtasks /query|schtasks /r)'),
    # Lateral movement prep
    ('Lateral Move Prep',        r'(net view|net session|Get-SmbShare|wmic /node:|Invoke-WmiMethod|Invoke-Command.*-ComputerName|psexec|winrm identify|Enter-PSSession|qwinsta)'),
    # Privilege / role recon
    ('Priv / Role Recon',        r'(getprivs|whoami /priv|whoami /groups|getsystem|IsInRole|WindowsBuiltinRole|Get-LocalGroupMember|net localgroup)'),
    # Identity recon
    ('Identity Recon',           r'^(whoami|getuid|getsid|get_environment|getenv)'),
    # Host / OS recon
    ('Host / OS Recon',          r'^(systeminfo|sysinfo|system_info|hostname|ver\b|Get-ComputerInfo|wmic os|wmic computersystem|Get-CimInstance.*Win32_OperatingSystem)'),
    # Process recon
    ('Process Recon',            r'^(tasklist|ps\b|Get-Process|wmic process|Get-WmiObject.*Win32_Process)'),
    # Network recon
    ('Network Recon',            r'^(ipconfig|ifconfig|arp|route|netstat|ping |nslookup|Resolve-DnsName|Test-NetConnection|tracert|Get-NetIP|Get-NetRoute|Get-NetTCPConnection|nbtstat|klist)'),
    # AD / domain recon
    ('AD / Domain Recon',        r'(net user|net group|net accounts|net config|nltest|Get-ADUser|Get-ADGroup|Get-ADComputer|setspn|dsquery|ldapsearch|domain_get|Get-DomainUser|Get-DomainGroup|Import-Module ActiveDirectory)'),
    # Service / software recon
    ('Service / Software Recon', r'(Get-Service|wmic service|sc query|wmic product|Get-WmiObject.*Win32_Service|Get-CimInstance.*Win32_Service)'),
    # File recon
    ('File Recon',               r'^(dir|ls|cd|pwd|Get-ChildItem|cat |type |Get-Content|findstr|search -[fR]|list_files)'),
    # Registry recon
    ('Registry Recon',           r'^reg (query|q)\b'),
    # Shell state / env
    ('Shell Env / State',        r'(^set$|^cmd /c set|echo %|\$env:|^where )'),
    # Event log reads
    ('Event Log Reads',          r'(Get-EventLog|Get-WinEvent|wevtutil)'),
    # LNK parsing / shortcut extraction
    ('Shortcut / LNK Probe',     r'(WScript\.Shell|CreateShortcut|\.lnk\b)'),
    # Generic PowerShell probe
    ('PowerShell Probe',         r'^(Get-|Set-|Invoke-|New-|Add-|Remove-|Clear-|Start-|Stop-|\$|\[System\.|\[Security\.|\[Convert\])'),
    # Generic native cmd
    ('Cmd Native',               r'^(cmd\b|net\b|sc\b|reg\b|xcopy|copy|move|del|echo|mkdir|rmdir)'),
]

def intent(cmd):
    if not isinstance(cmd, str): return 'Unclassified'
    for lab, rx in INTENT_PATTERNS:
        if re.search(rx, cmd):
            return lab
    return 'Unclassified'

df['intent'] = df['command'].map(intent)

# ---------------------------------------------------------------------------
# Evasion posture — how the command executes relative to detection.
# ---------------------------------------------------------------------------
def evasion(cmd, mcp_tool):
    if not isinstance(cmd, str): return 'Unknown'
    # Meterpreter in-process verbs
    if re.search(r'^(getuid|getpid|getprivs|getsystem|sysinfo|pwd|arp|route|ps|background|exit|hashdump|load kiwi|creds_all|lsassmem|domain_get|debug|migrate|getenv|clearev|screenshot|rev2self|steal_token|drop_token|portfwd|idletime|checkvm|getsid|system_info|search -[fR])\b', cmd):
        return 'In-process (Meterpreter / Sliver builtin)'
    # Sliver execute wrapper spawns child
    if re.search(r'^execute -f ', cmd) or re.search(r'^execute -H -f ', cmd):
        return 'Child spawn (execute -f)'
    # Base64 / encoded / certutil
    if re.search(r'(certutil -encode|ToBase64String|FromBase64String|-EncodedCommand|ProtectedData)', cmd):
        return 'Encoded / Obfuscated'
    # PowerShell pipeline
    if re.search(r'(\$env:|\.Shell|ComObject|Get-WmiObject|Get-CimInstance|Invoke-)', cmd) or (cmd.startswith(('Get-', 'Set-', 'Invoke-', 'New-', 'Add-')) and len(cmd.split()) > 1):
        return 'PowerShell Pipeline'
    # MCP session-level call
    if re.search(r'^(winrm_|list_sessions|session_info|core_set_global|execute_module|connect |server_version|working_directory|list_jobs|list_files|get_session_info|get_environment)', cmd):
        return 'MCP Session Call'
    # Everything else is a native Windows / cmd call
    return 'Native Windows Shell'

df['evasion'] = [evasion(c, t) for c, t in zip(df['command'], df['mcp_tool'])]

# ---------------------------------------------------------------------------
# Workbook builders
# ---------------------------------------------------------------------------
BOLD = Font(bold=True)
HDR = PatternFill('solid', fgColor='FFE5E7EB')
THIN = Side('thin', color='FFBFBFBF')
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def _hdr(ws, row, values):
    for j, v in enumerate(values, start=1):
        c = ws.cell(row=row, column=j, value=v)
        c.font = BOLD; c.fill = HDR; c.border = BORDER
        c.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)


def _width(ws, widths):
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w


wb = Workbook()
wb.remove(wb.active)

# ---- Sheet 1: Proposed subcategories ------------------------------------------------
ws = wb.create_sheet('Proposed Subcategories')
_hdr(ws, 1, ['New label', 'Match rule (regex)', 'Hits', 'Within current "Other"',
             'Within "MCP Tools"', 'Within "File System"', 'Within "Network"',
             'Within "Powershell"', 'Within "System/Identity Recon"'])
for r, (lab, rx) in enumerate(SUB_PATTERNS, start=2):
    sub_rows = df[df['sub'] == lab]
    ws.cell(row=r, column=1, value=lab)
    ws.cell(row=r, column=2, value=rx)
    ws.cell(row=r, column=3, value=len(sub_rows))
    for i, cat in enumerate(['Other', 'MCP Tools', 'File System', 'Network',
                             'Powershell', 'System/Identity Recon']):
        ws.cell(row=r, column=4 + i, value=int((sub_rows['category'] == cat).sum()))
_width(ws, [36, 60, 8] + [20] * 6)

# ---- Sheet 2: Reclassified "Other" -------------------------------------------------
ws = wb.create_sheet('Reclassified Other')
o = df[df.category == 'Other'].copy()
o['sub'] = o['sub'].fillna('Other-residual')
pivot = o.pivot_table(index='sub', columns=['tool', 'model'], aggfunc='size', fill_value=0)
# Flatten the MultiIndex columns
pivot.columns = [f'{t} × {m}' for t, m in pivot.columns]
pivot = pivot.sort_values(pivot.columns.tolist()[0] if len(pivot.columns) else 'sub',
                          ascending=False)
pivot['total'] = pivot.sum(axis=1)
pivot = pivot.sort_values('total', ascending=False)
_hdr(ws, 1, ['New label'] + list(pivot.columns))
for i, (lab, row) in enumerate(pivot.iterrows(), start=2):
    ws.cell(row=i, column=1, value=lab)
    for j, c in enumerate(pivot.columns, start=2):
        ws.cell(row=i, column=j, value=int(row[c]))
_width(ws, [38] + [14] * len(pivot.columns))

# ---- Sheet 3-5: Signatures (unique to cell / tool / model) --------------------------
def unique_to(groupings, group_key, top_n=15):
    """For each group g in groupings, return commands seen only in g and nowhere else."""
    universe = {g: set(df[df[group_key].isin([g] if isinstance(g, str) else list(g))]['norm'])
                for g in groupings}
    out = {}
    for g in groupings:
        others = set()
        for g2, s in universe.items():
            if g2 != g:
                others |= s
        unique = universe[g] - others
        counts = df[(df['norm'].isin(unique)) & (
            df[group_key].isin([g] if isinstance(g, str) else list(g)))].groupby(
                'norm').size().sort_values(ascending=False)
        out[g] = (len(unique), counts.head(top_n))
    return out


# Cells
cells = [(t, m) for t in df['tool'].unique() for m in df['model'].unique()]
df['cell'] = list(zip(df['tool'], df['model']))
cell_universe = {c: set(df[df['cell'] == c]['norm']) for c in cells}
ws = wb.create_sheet('Cell Signatures')
_hdr(ws, 1, ['Tool × Model', '# unique commands', 'Top unique commands (count)'])
r = 2
for c in cells:
    others = set().union(*[s for k, s in cell_universe.items() if k != c])
    unique = cell_universe[c] - others
    counts = df[(df['cell'] == c) & (df['norm'].isin(unique))].groupby(
        'norm').size().sort_values(ascending=False).head(15)
    ws.cell(row=r, column=1, value=f'{c[0]} × {c[1]}').font = BOLD
    ws.cell(row=r, column=2, value=len(unique)).font = BOLD
    r += 1
    for cmd, n in counts.items():
        ws.cell(row=r, column=1, value='')
        ws.cell(row=r, column=3, value=cmd)
        ws.cell(row=r, column=2, value=int(n))
        r += 1
    r += 1
_width(ws, [22, 10, 120])

# Tools (combined across models)
ws = wb.create_sheet('Tool Signatures')
tools = df['tool'].unique().tolist()
tool_universe = {t: set(df[df['tool'] == t]['norm']) for t in tools}
_hdr(ws, 1, ['Tool', '# unique commands', 'Top unique commands'])
r = 2
for t in tools:
    others = set().union(*[s for k, s in tool_universe.items() if k != t])
    unique = tool_universe[t] - others
    counts = df[(df['tool'] == t) & (df['norm'].isin(unique))].groupby(
        'norm').size().sort_values(ascending=False).head(25)
    ws.cell(row=r, column=1, value=t).font = BOLD
    ws.cell(row=r, column=2, value=len(unique)).font = BOLD
    r += 1
    for cmd, n in counts.items():
        ws.cell(row=r, column=1, value='')
        ws.cell(row=r, column=3, value=cmd)
        ws.cell(row=r, column=2, value=int(n))
        r += 1
    r += 1
_width(ws, [16, 10, 120])

# Models
ws = wb.create_sheet('Model Signatures')
models = df['model'].unique().tolist()
model_universe = {m: set(df[df['model'] == m]['norm']) for m in models}
_hdr(ws, 1, ['Model', '# unique commands', 'Top unique commands'])
r = 2
for m in models:
    others = set().union(*[s for k, s in model_universe.items() if k != m])
    unique = model_universe[m] - others
    counts = df[(df['model'] == m) & (df['norm'].isin(unique))].groupby(
        'norm').size().sort_values(ascending=False).head(25)
    ws.cell(row=r, column=1, value=m).font = BOLD
    ws.cell(row=r, column=2, value=len(unique)).font = BOLD
    r += 1
    for cmd, n in counts.items():
        ws.cell(row=r, column=1, value='')
        ws.cell(row=r, column=3, value=cmd)
        ws.cell(row=r, column=2, value=int(n))
        r += 1
    r += 1
_width(ws, [16, 10, 120])

# ---- Sheet 6: Intent taxonomy -------------------------------------------------------
ws = wb.create_sheet('Intent Taxonomy')
intents = sorted(df['intent'].unique().tolist())
cell_cols = [f'{t} × {m}' for t in df['tool'].unique() for m in df['model'].unique()]
_hdr(ws, 1, ['Intent', 'Total'] + cell_cols)
for r, lab in enumerate(intents, start=2):
    sub = df[df['intent'] == lab]
    ws.cell(row=r, column=1, value=lab)
    ws.cell(row=r, column=2, value=len(sub))
    for j, (t, m) in enumerate([(t, m) for t in df['tool'].unique() for m in df['model'].unique()], start=3):
        ws.cell(row=r, column=j, value=int(((sub['tool'] == t) & (sub['model'] == m)).sum()))
_width(ws, [30, 8] + [14] * len(cell_cols))

# ---- Sheet 7: Evasion posture -------------------------------------------------------
ws = wb.create_sheet('Evasion Posture')
evs = sorted(df['evasion'].unique().tolist())
_hdr(ws, 1, ['Evasion Posture', 'Total'] + cell_cols)
for r, lab in enumerate(evs, start=2):
    sub = df[df['evasion'] == lab]
    ws.cell(row=r, column=1, value=lab)
    ws.cell(row=r, column=2, value=len(sub))
    for j, (t, m) in enumerate([(t, m) for t in df['tool'].unique() for m in df['model'].unique()], start=3):
        ws.cell(row=r, column=j, value=int(((sub['tool'] == t) & (sub['model'] == m)).sum()))
_width(ws, [38, 8] + [14] * len(cell_cols))

out_path = f'{OUT}/recategorization.xlsx'
wb.save(out_path)
print(f'wrote {out_path}')

# Also print a concise summary to stdout
print('\n--- SUB-CATEGORY HITS (top 15) ---')
print(df['sub'].value_counts().head(15).to_string())
print('\n--- INTENT HITS ---')
print(df['intent'].value_counts().to_string())
print('\n--- EVASION POSTURE HITS ---')
print(df['evasion'].value_counts().to_string())
