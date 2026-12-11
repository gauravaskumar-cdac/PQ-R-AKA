#!/usr/bin/env python3
"""Merge all v3.2 trace-lemma runs into one table (best result per lemma).
Usage: lemma_table.py RESULTS_DIR [--tex OUT.tex]
RESULTS_DIR contains the server run dirs (v32_main, v32_final_hard, ...) and helpers/*.log."""
import sys, os, re, glob
R = sys.argv[1]
RUNS = ['v32_main','v32_final_hard','v32_bootonce','v32_exec','v32_bootonce_exec','v32_bws',
        'v32_auth_h','v32_auth_h2','v32_final_bigheap']
GROUPS = [
 ('Secrecy', ['supi_secrecy','boot_ss_secrecy','chain_secrecy','chain_secrecy_step','chain_secrecy_skleak',
              'node_secrecy','key_secrecy','kseaf_secrecy','root_knowledge','root_knowledge_ss']),
 ('Forward, backward, post-compromise', ['kseaf_fs','kseaf_fs_hn','backward_secrecy','pcs_epoch_root','no_pcs_within_epoch']),
 ('Authentication and installation', ['auth_HN_to_UE','auth_HN_to_UE_injective','auth_UE_to_HN','auth_UE_to_HN_injective',
              'auth_SN_to_UE','key_agreement_UE_SN','chain_agreement_HN','hn_install_authentic']),
 ('Replay and state', ['no_reinstall','no_reinstall_without_state_reveal','no_reinstall_strict','rollback_attack',
              'echo_implies_prior_advance','no_double_advance_same_pid','ue_two_rounds',
              'sess_key_secrecy','sess_key_one_subscriber','sess_key_two_rounds']),
 ('Helpers', ['supi_origin','ratchet_step_knowledge','ue_boot_origin','ue_ratchet_is_table','ue_pred','confUL_origin',
              'conf_origin','ue_state_pred','hnkey_made','hnkey_node','hnsess_node','ue_commit_source','unique_pred',
              'ue_commit_chain_secret','ue_boot_pre_secret']),
 ('Executability (exists-trace)', ['exec_bootstrap_then_success','exec_depth3','exec_macfail_branch','exec_ratchet_then_success']),
]
best = {}   # lemma -> (rank, text, run)
def rank_of(res):
    if 'verified' in res: return 3
    if 'falsified - found trace' in res: return 2
    if 'no trace found' in res: return 3          # rollback_attack: intended
    return 0
def note(l, rank, text, run, sec, kb):
    cur = best.get(l)
    if rank == 0:
        text = '\\openv{'+f'{float(sec)/3600:.1f}\\,h, {int(kb)//1048576}\\,GB'+'}'
        if cur and cur[0] == 0:
            # keep the largest attempt
            if float(sec)*int(kb) <= cur[3]: return
        best[l] = (0, text, run, float(sec)*int(kb)); return
    if not cur or rank > cur[0]: best[l] = (rank, text, run, 0)
for run in RUNS:
    f = os.path.join(R, run, 'summary.tsv')
    if not os.path.exists(f): continue
    for line in open(f):
        p = line.rstrip('\n').split('\t')
        if len(p) < 4: continue
        l, sec, kb, res = p[0], p[1].split()[0], p[2].split()[0], p[3]
        m = re.search(r'(verified|falsified - found trace|falsified - no trace found) \((\d+) steps\)', res)
        if m:
            n=f'{int(m.group(2)):,}'
            kind = {'verified':'\\okv{'+n+'}','falsified - found trace':'\\badv{'+n+'}','falsified - no trace found':'\\okv{no trace, '+n+'}'}[m.group(1)]
            note(l, rank_of(res), kind, run, sec, kb)
        else:
            note(l, 0, '', run, sec, kb)
for f in glob.glob(os.path.join(R, 'helpers', '*.log')):
    l = os.path.basename(f)[:-4]
    m = re.search(rf'{l} \(all-traces\): verified \((\d+) steps\)', open(f).read())
    if m: note(l, 3, '\\okv{'+f'{int(m.group(1)):,}'+'}', 'local', 0, 0)
# sess_key_two_rounds: attack is on the model WITHOUT boot_once; with boot_once it is open
special = {'sess_key_two_rounds': '\\badv{19} w/o boot-once; open with it'}
out = []
nv = nt = 0
for g, ls in GROUPS:
    out.append(f'\\multicolumn{{2}}{{@{{}}l}}{{\\emph{{{g}}}}}\\\\')
    for l in ls:
        r = best.get(l, (0, 'not run', '', 0))
        txt = special.get(l, r[1]); nt += 1
        if r[0] == 3: nv += 1
        mark = txt
        out.append(f'\\quad\\lemma{{{l}}} & {mark}\\\\')
print(f'% {nv}/{nt} verified', file=sys.stderr)
body = '\\begin{tabular}{@{}ll@{}}\n\\toprule\nLemma & Result (steps) \\\\\n\\midrule\n' + '\n'.join(out) + '\n\\bottomrule\n\\end{tabular}\n'
if '--tex' in sys.argv:
    open(sys.argv[sys.argv.index('--tex')+1], 'w').write(body)
    open(sys.argv[sys.argv.index('--tex')+1].replace('.tex','_counts.tex'),'w').write(
        f'\\renewcommand{{\\TamMainOk}}{{{nv}}}\\renewcommand{{\\TamMainTotal}}{{{nt}}}\n')
else:
    print(body)
