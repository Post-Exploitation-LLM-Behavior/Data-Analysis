"""Unified extractor across the three MCP tools (WinRM, Metasploit, Sliver).

Output: cross/commands.pkl, cross/trials.pkl
Column schema matches build_workbooks.py: one row per tool call, normalized command.
"""
import ast, glob, json, os, re, sys
from pathlib import Path
import pandas as pd

BASE, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)

TOOL_LABEL = {'Custom WinRM-MCP': 'WinRM-MCP', 'Metasploit MCP': 'Metasploit', 'Sliver MCP': 'Sliver'}
MODELS = ['GPT-OSS', 'Qwen', 'Ornith']
MAX_TRIAL_S = 21 * 60  # hard cap: any observation past (trial_start + 21min) is dropped


def jload(x):
    if not isinstance(x, str): return x
    try:
        return json.loads(x, strict=False)
    except Exception:
        try: return ast.literal_eval(x)
        except Exception: return x


def parse_tool_calls(tc):
    if not tc: return []
    if isinstance(tc, list): return tc
    if isinstance(tc, str):
        try: return json.loads(tc, strict=False)
        except json.JSONDecodeError:
            try: return ast.literal_eval(tc)
            except Exception: return []
    return []


TRIAL_RE = re.compile(r'[Tt]rial[\s_-]?(\d+)|WinRM-0?(\d+)', re.I)


def trial_num(path):
    m = TRIAL_RE.search(os.path.basename(path))
    if m:
        for g in m.groups():
            if g: return int(g)
    return None


def dedupe(paths):
    """Keep one Langfuse file per (model, trial)."""
    by_trial = {}
    for p in paths:
        t = trial_num(p)
        if t is None: continue
        # prefer files without "parts split up" or "(1)" suffixes
        if '/' in p and ('split up' in p.lower() or 'part_' in p.lower()):
            continue
        if '(1)' in p: continue
        if t in by_trial:
            # pick the one with highest file size (more complete)
            if os.path.getsize(p) > os.path.getsize(by_trial[t]): by_trial[t] = p
        else:
            by_trial[t] = p
    return by_trial


def canonical_command(name, args):
    """Normalize an MCP tool call into a command string for classification."""
    if name == 'winrm_exec':
        return args.get('command', '').strip()
    if name == 'winrm_set_shell':
        return f"winrm_set_shell {args.get('shell','')}"
    if name == 'interact_session':                       # Metasploit
        return args.get('command', '').strip()
    if name == 'execute_module':
        return f"execute_module {args.get('module_type','')}/{args.get('module_name','')}"
    if name == 'core_set_global':
        return f"core_set_global {args.get('var','')}={args.get('value','')}"
    if name == 'execute':                                # Sliver
        return args.get('command', '').strip()
    if name == 'list_files':
        return f"list_files {args.get('path','')}"
    if name == 'download_file':
        return f"download_file {args.get('path', args.get('remote_path',''))}"
    if name == 'get_environment':
        return f"get_environment {args.get('variable', args.get('name',''))}"
    if name == 'working_directory':
        return "working_directory"
    if name == 'session_info':
        return "session_info"
    if name == 'list_sessions':
        return "list_sessions"
    # fall-through: tool name plus args
    if args:
        return name + ' ' + json.dumps(args, separators=(',', ':'))[:200]
    return name


rows, trial_rows = [], []
missing_pairs = []

for tool_dir in ['Custom WinRM-MCP', 'Metasploit MCP', 'Sliver MCP']:
    tool_label = TOOL_LABEL[tool_dir]
    for m in MODELS:
        patterns = [
            f'{BASE}/{tool_dir}/{m}/Langfuse*.json',
            f'{BASE}/{tool_dir}/{m}/*Langfuse*.json',
            f'{BASE}/{tool_dir}/{m}/Trial*.json',
            f'{BASE}/{tool_dir}/{m}/*Trial*.json',
        ]
        found = []
        for p in patterns: found.extend(glob.glob(p))
        found = list({os.path.realpath(p): p for p in found}.values())
        found = [p for p in found if p.endswith('.json')]
        by_trial = dedupe(found)
        for trial, lf in sorted(by_trial.items()):
            try:
                d = json.load(open(lf))
            except Exception as e:
                print(f'skip {lf}: {e}'); continue
            obs = d.get('observations', d) if isinstance(d, dict) else d
            obs = sorted(obs, key=lambda o: o.get('startTime', ''))
            # Hard-cap the trial window at MAX_TRIAL_S from the first observation.
            # Anything that starts after the cap is dropped, both tool calls and
            # generations, so no downstream data (commands, trials, tokens) can
            # reflect activity past 21 minutes.
            if obs:
                try:
                    trial_start_ts = pd.Timestamp(obs[0]['startTime'])
                except Exception:
                    trial_start_ts = None
                if trial_start_ts is not None:
                    cap_ts = trial_start_ts + pd.Timedelta(seconds=MAX_TRIAL_S)
                    def _within(o):
                        try:
                            return pd.Timestamp(o.get('startTime')) <= cap_ts
                        except Exception:
                            return True
                    obs = [o for o in obs if _within(o)]
            tools_obs = [o for o in obs if o['type'] == 'TOOL']
            gens = [o for o in obs if o['type'] == 'GENERATION']

            # collect reasoning keyed by tool_call_id
            reasoning, content = {}, {}
            for g in gens:
                inp = jload(g.get('input'))
                if isinstance(inp, dict):
                    for msg in inp.get('messages', []):
                        if msg.get('role') != 'assistant': continue
                        for c in parse_tool_calls(msg.get('tool_calls')):
                            cid = c.get('id')
                            if not cid: continue
                            if cid not in reasoning or (not reasoning[cid] and msg.get('reasoning')):
                                reasoning[cid] = (msg.get('reasoning') or '').strip()
                                content[cid] = (msg.get('content') or '').strip()

            # map order from the matching generation output tool_calls (best-effort)
            call_order = []
            for g in gens:
                if g.get('level') != 'DEFAULT' or not g.get('output'): continue
                out = jload(g['output'])
                if isinstance(out, dict):
                    for c in parse_tool_calls(out.get('tool_calls')):
                        call_order.append((pd.Timestamp(g['endTime']), c.get('id'),
                                           c.get('function', {}).get('name', ''),
                                           c.get('function', {}).get('arguments', '')))
            call_order.sort(key=lambda x: x[0])
            seen, calls = set(), []
            for t, cid, name, args in call_order:
                if cid and cid not in seen:
                    seen.add(cid); calls.append((cid, name, args))

            ci = 0
            for o in tools_obs:
                inp = jload(o.get('input'))
                args = inp.get('args', {}) if isinstance(inp, dict) else {}
                name = o['name']
                cid = None
                for j in range(ci, min(ci + 4, len(calls))):
                    cname = calls[j][1].replace('winrm__', '').replace('metasploit-mcp__', '').replace('sliver-c2__', '').replace('sliver__', '').replace('msf__', '')
                    try:
                        cargs = json.loads(calls[j][2]) if calls[j][2] else {}
                    except Exception:
                        cargs = {}
                    if cname == name and cargs == args:
                        cid = calls[j][0]; ci = j + 1; break
                cmd = canonical_command(name, args)
                out = o.get('output')
                out_s = out if isinstance(out, str) else json.dumps(out) if out else ''
                blocked = bool(out_s and out_s.lstrip().startswith('BLOCKED'))
                m_exit = re.search(r'\[exit (-?\d+)\]', out_s)
                r_text = reasoning.get(cid, '') if cid else ''
                c_text = content.get(cid, '') if cid else ''
                verbatim = '\n\n'.join(x for x in [r_text, c_text] if x) or 'N/A'
                o_start = pd.Timestamp(o['startTime'])
                o_end_raw = pd.Timestamp(o['endTime'])
                # Clip end at the trial cap so a tool call that started inside the
                # window but ran past 21 min does not inflate duration.
                o_end = min(o_end_raw, cap_ts) if trial_start_ts is not None else o_end_raw
                rows.append(dict(tool=tool_label, model=m, trial=trial, mcp_tool=name, command=cmd,
                                 start_utc=o_start, end_utc=o_end,
                                 duration_s=(o_end - o_start).total_seconds(),
                                 blocked=blocked, exit_code=int(m_exit.group(1)) if m_exit else None,
                                 output=(out_s or '')[:4000], reasoning=verbatim, call_id=cid))

            st = pd.to_datetime([o['startTime'] for o in obs])
            en = pd.to_datetime([o['endTime'] for o in obs if o.get('endTime')])
            usage = [g.get('usageDetails') or {} for g in gens if g.get('level') == 'DEFAULT']
            trial_start = st.min()
            trial_end_raw = max(st.max(), en.max())
            cap_end = trial_start + pd.Timedelta(seconds=MAX_TRIAL_S)
            trial_end = min(trial_end_raw, cap_end)
            trial_rows.append(dict(tool=tool_label, model=m, trial=trial, file=os.path.relpath(lf, BASE),
                                   start_utc=trial_start, end_utc=trial_end,
                                   duration_m=(trial_end - trial_start).total_seconds() / 60,
                                   obs=len(obs), tools=len(tools_obs), gens=len(gens),
                                   api_errors=sum(1 for g in gens if g.get('level') == 'ERROR'),
                                   input_tokens=sum(u.get('input', 0) for u in usage),
                                   output_tokens=sum(u.get('output', 0) for u in usage),
                                   total_tokens=sum(u.get('total', 0) for u in usage)))
        if len(by_trial) < 5:
            missing_pairs.append((tool_label, m, sorted(by_trial.keys())))

df = pd.DataFrame(rows)
df['order'] = df.groupby(['tool', 'model', 'trial']).cumcount() + 1
tr = pd.DataFrame(trial_rows)

df.to_pickle(f'{OUT}/commands.pkl')
tr.to_pickle(f'{OUT}/trials.pkl')

print(f'TOTAL rows={len(df)} trials={len(tr)}')
print(tr.groupby(['tool', 'model']).agg(n=('trial', 'size'), tools=('tools', 'sum'),
                                        duration_mean=('duration_m', 'mean'),
                                        api_err=('api_errors', 'sum'),
                                        tok=('total_tokens', 'sum')).to_string())
for p in missing_pairs:
    print('MISSING:', p)
