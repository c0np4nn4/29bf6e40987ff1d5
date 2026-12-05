import csv
import hashlib
import json
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1]).resolve()
summary = json.loads((out/'summary.json').read_text())
audit = json.loads((out/'audit.json').read_text())
manifest = json.loads((out/'manifest.json').read_text())
rust = json.loads((out/'rust/summary.json').read_text())
assert audit['status'] == manifest['status'] == 'pass'
trials = [json.loads(p.read_text()) for p in sorted((out/'trials').glob('*.json'))]
trials = [x for x in trials if not x['config']['warmup']]
by_label = {}
for x in trials:
    by_label.setdefault(x['config']['label'], []).append(x)

phase_export=[]
for label,x in sorted(summary.items()):
    for key,s in x['metrics'].items():
        if key.startswith('phase.') and key.endswith('.wall_ns'):
            phase_export.append(dict(label=label,phase=key.split('.')[1],mean_ms=s['mean']/1e6,
                                     median_ms=s['median']/1e6,p95_ms=s['p95']/1e6,
                                     ci95_low_ms=s['mean_ci95_bootstrap'][0]/1e6,
                                     ci95_high_ms=s['mean_ci95_bootstrap'][1]/1e6,n=s['n']))
with (out/'phase_summary_ms.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=list(phase_export[0]));w.writeheader();w.writerows(phase_export)

rate_rows=[]
for x in trials:
    c=x['config']
    phase=lambda name: sum(p['wall_ns'] for p in x['phases'] if p['phase']==name)/1e9
    row=dict(trial=c['trial'],label=c['label'],
             initial_issuances_per_model_second=c['N'][0]/phase('initial_issuance'),
             private_tokens_staged_per_model_second=x['counters']['private_tokens_staged']/phase('private_refresh_verify_stage'),
             returning_participants_per_sequential_model_second=c['offline']/(x['counters']['sequential_recovery_group_wall_ns']/1e9),
             committed_refreshes_per_model_lifecycle_second=3/(x['total_wall_ns']/1e9))
    rate_rows.append(row)
with (out/'derived_model_rates.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=list(rate_rows[0]));w.writeheader();w.writerows(rate_rows)

recovery_rows=[]
for label, xs in sorted(by_label.items()):
    events=[e for x in xs for e in x['events'] if e['kind']=='recovery_result']
    successes=[e for e in events if e['success']]
    recovery_rows.append(dict(label=label,successful_recoveries=len(successes),expected_unavailable=sum(not e['success'] for e in events),
                             aggregate=sum(e['phase']=='aggregate' for e in successes),
                             localization=sum(e['phase']=='localization' for e in successes),
                             min_reads=min(e['reads'] for e in successes),max_reads=max(e['reads'] for e in successes),
                             mean_reads=statistics.mean(e['reads'] for e in successes),
                             maximum_read_bound=max(e['bound'] for e in successes)))
with (out/'recovery_summary.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=list(recovery_rows[0]));w.writeheader();w.writerows(recovery_rows)

lines = [
    '# Model analysis', '',
    f"Audit status: {audit['status']}. {audit['conditions']} conditions, "
    f"{audit['trials']} measured lifecycles; {audit['warmups']} warmups excluded.", '',
    'These are functional model measurements and a separate Rust persistence/crash workload. '
    'They do not measure cryptographic, EVM or network performance.', '',
    '| Check | Count |', '|---|---:|',
    f"| Secret/blinding reconstructions | {audit['reconstructions']} |",
    f"| Exact share checks | {audit['exact_share_checks']} |",
    f"| Successful recoveries within the read bound | {audit['recovery_successes']} |",
    f"| Expected failures above the availability bound | {audit['expected_unavailability_failures']} |",
    f"| Measured Rust schedules | {audit['rust_measured_schedules']} |",
    f"| Verified SIGABRT events | {audit['verified_sigabrt']} |", '',
    'Counts describe different checks and must not be added as independent samples.', '',
    '## Evidence files', '',
    '| File | Contents |', '|---|---|',
    '| `audit.json` | Consistency and correctness checks |',
    '| `manifest.json`, `summary.json`, `trials.csv`, `trials/*.json` | Configuration, source hashes, statistics and raw events |',
    '| `phase_summary_ms.csv` | Per-phase mean, median, p95 and bootstrap confidence interval |',
    '| `derived_model_rates.csv` | Model issuance, token delivery and recovery throughput |',
    '| `recovery_summary.csv` | Successful/expected incomplete recoveries, localization and read counts |',
    '| `rust/summary.json` | Persistence and crash/restart measurements |', '',
    '## Interpretation', '',
    '- The two-missed-refresh workload reads 2*kD records for difference recovery or kD for the latest snapshot.',
    '- Overbound cases first exceed the availability limit, then retry after availability is restored. '
    'Canceling errors can pass aggregate verification without validating each record individually.',
    '- Model JSON lengths describe serialization in the model, not prototype wire encoding. '
    'The model retains oracle state, so its RSS is not minimal protocol storage.',
    '- Rust timings include file synchronization, toy-group operations, process startup and crash/replay. '
    'Final file bytes measure retained size, not cumulative writes.', '',
    '## Rust persistence', '',
    '| Configuration | Median s | p95 s | Median SIGABRT count | Median final bytes | Median file count |',
    '|---|---:|---:|---:|---:|---:|',
]
for label,s in rust.items():
    lines.append(f"| {label} | {s['wall_ns']['median']/1e9:.6f} | {s['wall_ns']['p95']/1e9:.6f} | {s['verified_sigabrt']['median']:.0f} | {s['final_file_bytes']['median']:.0f} | {s['final_file_count']['median']:.0f} |")
lines += ['', 'Environment and toolchains are recorded in `manifest.json`.']
if (out/'storage_environment.json').exists():
    lines.append('Storage details are recorded in `storage_environment.json`.')
(out/'DETAILED_RESULTS.md').write_text('\n'.join(lines)+'\n')
(out/'analysis_provenance.json').write_text(json.dumps({
    'report_script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    'input_manifest_sha256': hashlib.sha256((out/'manifest.json').read_bytes()).hexdigest(),
}, indent=2)+'\n')
print('Wrote model analysis and phase, recovery and throughput CSVs.')
