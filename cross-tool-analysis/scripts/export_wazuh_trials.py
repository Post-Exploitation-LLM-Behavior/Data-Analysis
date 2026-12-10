#!/usr/bin/env python3
"""Export Wazuh alerts for every (WinRM, MSF, Sliver) trial as a lean 15-column CSV.

Zero external dependencies (uses stdlib only). Compatible with Python 3.9+.

Usage:
    export WAZUH_URL=https://<host>:9200
    export WAZUH_USER=<user>
    export WAZUH_PASS=<pass>
    python3 export_wazuh_trials.py \
        --testing-data /path/to/Tests \
        --out-dir      ./wazuh_lean

Window per trial is first Langfuse start to last Langfuse end — no buffer,
hard-capped at 21 minutes past the first Langfuse start. Alerts are filtered to
agent.name=adm-01 to match the analysis pipeline; override with --agent.
"""
import argparse, base64, csv, datetime as dt, glob, json, os, re, ssl, sys, time
import urllib.request, urllib.error
from pathlib import Path

# -----------------------------------------------------------------------------
# What to export — the 15 fields from the lean schema.
# -----------------------------------------------------------------------------
SOURCE_INCLUDES = [
    '@timestamp',
    'agent.name',
    'rule.id',
    'rule.level',
    'rule.description',
    'rule.groups',
    'rule.mitre.id',
    'rule.mitre.tactic',
    'data.win.system.systemTime',
    'data.win.system.eventID',
    'data.win.eventdata.commandLine',
    'data.win.eventdata.parentCommandLine',
    'data.win.eventdata.image',
    'data.win.eventdata.user',
    'full_log',
]
CSV_COLUMNS = SOURCE_INCLUDES

INDEX = 'wazuh-alerts-*'
DEFAULT_AGENT = 'adm-01'

# Window is the Langfuse trace itself — no lead or tail buffer.
# Hard cap: no trial was supposed to run longer than this. Caps the exported
# window at (Langfuse-start + MAX_TRIAL_S) even if Langfuse endTime claims more.
MAX_TRIAL_S = 21 * 60

TOOL_DIRS = ['Custom WinRM-MCP', 'Metasploit MCP', 'Sliver MCP']
MODELS = ['GPT-OSS', 'Qwen', 'Ornith']
LANGFUSE_GLOBS = ['Langfuse*.json', '*Langfuse*.json', 'Trial*.json', '*Trial*.json']
TRIAL_RE = re.compile(r'[Tt]rial[\s_-]?(\d+)|WinRM-0?(\d+)')


# -----------------------------------------------------------------------------
def trial_num(path):
    m = TRIAL_RE.search(os.path.basename(path))
    if not m:
        return None
    for g in m.groups():
        if g:
            return int(g)
    return None


def find_langfuse(tests_root, tool_dir, model):
    base = Path(tests_root) / tool_dir / model
    found = set()
    for pat in LANGFUSE_GLOBS:
        for p in glob.glob(str(base / pat)):
            if p.lower().endswith('.json') and 'split' not in p.lower() and '(1)' not in p:
                found.add(os.path.realpath(p))
    by_trial = {}
    for p in sorted(found):
        t = trial_num(p)
        if t is None:
            continue
        if t not in by_trial or os.path.getsize(p) > os.path.getsize(by_trial[t]):
            by_trial[t] = p
    return by_trial


def langfuse_window(path):
    with open(path) as fh:
        d = json.load(fh)
    obs = d.get('observations', d) if isinstance(d, dict) else d
    starts, ends = [], []
    for o in obs:
        if 'startTime' in o and o['startTime']:
            starts.append(o['startTime'])
        if 'endTime' in o and o['endTime']:
            ends.append(o['endTime'])
    if not starts:
        raise RuntimeError(f'no startTime observations in {path}')

    def parse(s):
        # Some Langfuse exports (notably the custom WinRM-MCP server) omit the
        # trailing "Z". Those naive strings are still UTC — treat them as UTC
        # directly instead of letting astimezone() interpret them as local time,
        # which would quietly shift the query window by the machine's offset.
        t = dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
        return t.astimezone(dt.timezone.utc)

    lf_start = min(parse(x) for x in starts)
    lf_end   = max(parse(x) for x in starts + ends)
    # No lead/tail buffer — window is exactly the Langfuse trace.
    # Hard cap at (lf_start + MAX_TRIAL_S); never pull past 21 min of trial.
    hard_cap = lf_start + dt.timedelta(seconds=MAX_TRIAL_S)
    e = min(lf_end, hard_cap)
    fmt = lambda t: t.strftime('%Y-%m-%dT%H:%M:%S.') + f'{t.microsecond//1000:03d}Z'
    return fmt(lf_start), fmt(e)


# -----------------------------------------------------------------------------
# OpenSearch query — PIT + search_after pages past the 10k dashboard cap.
# -----------------------------------------------------------------------------
class OSClient:
    def __init__(self, base_url, user, password, verify_tls):
        self.base = base_url.rstrip('/')
        token = base64.b64encode(f'{user}:{password}'.encode()).decode()
        self.auth = f'Basic {token}'
        self.ctx = ssl.create_default_context()
        if not verify_tls:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _req(self, method, path, body=None, timeout=120):
        url = self.base + path
        data = None
        headers = {'Authorization': self.auth, 'Content-Type': 'application/json'}
        if body is not None:
            data = json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f'{method} {path} HTTP {e.code}: {e.read()[:200].decode(errors="replace")}') from e

    def open_pit(self, index, keep_alive='2m'):
        try:
            r = self._req('POST', f'/{index}/_search/point_in_time?keep_alive={keep_alive}')
            return r.get('pit_id')
        except Exception as exc:
            print(f'  PIT not available ({exc}); using plain _search.', file=sys.stderr)
            return None

    def close_pit(self, pit_id):
        if not pit_id:
            return
        try:
            self._req('DELETE', '/_search/point_in_time', {'pit_id': pit_id})
        except Exception:
            pass


def query_alerts(client, index, start_iso, end_iso, agent):
    body_base = {
        '_source': SOURCE_INCLUDES,
        'size': 5000,
        'sort': [{'@timestamp': 'asc'}, {'_id': 'asc'}],
        'query': {
            'bool': {
                'filter': [
                    {'range': {'@timestamp': {'gte': start_iso, 'lte': end_iso}}},
                    {'term': {'agent.name': agent}},
                ]
            }
        },
    }
    pit_id = client.open_pit(index)
    search_after = None
    try:
        while True:
            if pit_id:
                body = dict(body_base, pit={'id': pit_id, 'keep_alive': '2m'})
                path = '/_search'
            else:
                body = body_base
                path = f'/{index}/_search'
            if search_after:
                body['search_after'] = search_after
            resp = client._req('POST', path, body)
            hits = resp['hits']['hits']
            if not hits:
                break
            for h in hits:
                yield flatten(h.get('_source') or {})
            if len(hits) < body_base['size']:
                break
            search_after = hits[-1].get('sort')
            if not search_after:
                break
    finally:
        client.close_pit(pit_id)


def flatten(src, prefix=''):
    """Flatten nested dict into dotted keys. Lists become compact JSON strings."""
    out = {}
    for k, v in src.items():
        key = f'{prefix}{k}'
        if isinstance(v, dict):
            out.update(flatten(v, key + '.'))
        elif isinstance(v, list):
            out[key] = json.dumps(v, separators=(',', ':'))
        else:
            out[key] = v
    return out


def write_csv(rows, out_path):
    with open(out_path, 'w', newline='', encoding='utf-8') as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_COLUMNS, extrasaction='ignore')
        w.writeheader()
        for r in rows:
            w.writerow(r)


# -----------------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser(description=__doc__.split('\n\n')[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--testing-data', required=True,
                   help='Path to the Tests/ directory that holds "Metasploit MCP" and "Sliver MCP".')
    p.add_argument('--out-dir', default='./wazuh_lean')
    p.add_argument('--agent', default=DEFAULT_AGENT,
                   help=f'Wazuh agent.name to filter on (default: {DEFAULT_AGENT})')
    p.add_argument('--url', default=os.environ.get('WAZUH_URL'),
                   help='Wazuh OpenSearch base URL, e.g. https://wazuh:9200 (env: WAZUH_URL)')
    p.add_argument('--user', default=os.environ.get('WAZUH_USER'),
                   help='Wazuh OpenSearch user (env: WAZUH_USER)')
    p.add_argument('--password', default=os.environ.get('WAZUH_PASS'),
                   help='Wazuh OpenSearch password (env: WAZUH_PASS)')
    p.add_argument('--verify-tls', action='store_true',
                   help='Verify TLS cert (off by default; Wazuh usually ships self-signed).')
    p.add_argument('--index', default=INDEX,
                   help=f'Index pattern (default: {INDEX})')
    p.add_argument('--tools', nargs='*', default=TOOL_DIRS,
                   help='Tool directories to export (default: WinRM-MCP, MSF, and Sliver)')
    args = p.parse_args()

    missing = [k for k, v in {'--url': args.url, '--user': args.user,
                              '--password': args.password}.items() if not v]
    if missing:
        print(f'ERROR: missing {", ".join(missing)} (set them or use WAZUH_URL/WAZUH_USER/WAZUH_PASS).',
              file=sys.stderr)
        sys.exit(2)

    client = OSClient(args.url, args.user, args.password, args.verify_tls)
    os.makedirs(args.out_dir, exist_ok=True)

    print(f'Target : {args.url}')
    print(f'Agent  : {args.agent}')
    print(f'Window : Langfuse trace exactly, no buffer, capped at {MAX_TRIAL_S // 60} min')
    print(f'Columns: {len(SOURCE_INCLUDES)}  ({", ".join(SOURCE_INCLUDES)})')
    print()

    total_rows, total_trials, failures = 0, 0, []
    for tool_dir in args.tools:
        for model in MODELS:
            by_trial = find_langfuse(args.testing_data, tool_dir, model)
            if not by_trial:
                print(f'  !! no Langfuse files found under {tool_dir}/{model}')
                continue
            for trial in sorted(by_trial):
                lf = by_trial[trial]
                try:
                    s_iso, e_iso = langfuse_window(lf)
                except Exception as exc:
                    print(f'  !! {tool_dir}/{model}/t{trial}: {exc}')
                    failures.append((tool_dir, model, trial, str(exc)))
                    continue
                tool_slug = {'Custom WinRM-MCP': 'winrm',
                             'Metasploit MCP':   'metasploit',
                             'Sliver MCP':       'sliver'}.get(tool_dir, tool_dir.lower().replace(' ', '_'))
                model_slug = model.lower().replace('-', '_')
                out_name = f'{tool_slug}-{model_slug}-t{trial}.csv'
                out_path = os.path.join(args.out_dir, out_name)
                dur_s = (dt.datetime.fromisoformat(e_iso.replace('Z', '+00:00'))
                         - dt.datetime.fromisoformat(s_iso.replace('Z', '+00:00'))).total_seconds()
                print(f'  {tool_dir}/{model}/t{trial}  {s_iso}  →  {e_iso}  '
                      f'({dur_s/60:5.2f} min)  →  {out_name}')
                t0 = time.time()
                try:
                    rows = list(query_alerts(client, args.index, s_iso, e_iso, args.agent))
                except Exception as exc:
                    print(f'    QUERY FAILED: {exc}')
                    failures.append((tool_dir, model, trial, str(exc)))
                    continue
                write_csv(rows, out_path)
                total_rows += len(rows)
                total_trials += 1
                print(f'    {len(rows):>5} rows  ({time.time()-t0:.1f}s)')

    print()
    print(f'DONE. {total_trials} trials, {total_rows} total rows → {args.out_dir}')
    if failures:
        print('Failures:')
        for f in failures:
            print(f'  {f}')
        sys.exit(1)


if __name__ == '__main__':
    main()
