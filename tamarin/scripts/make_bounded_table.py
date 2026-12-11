#!/usr/bin/env python3
"""Generate tables/bounded_rows.tex and tables/bounded_counts.tex for the bounded-verification section.
Usage: make_bounded_table.py [--final] [--out DIR]
Reads the bounded run summaries (b0 and b1). Without --final the count macros print a visible
placeholder so unfinished numbers cannot enter the paper by accident."""
import re, sys, os, glob
root='$HOME/PQAKA/paper2/artifacts/tamarin/results'
out=os.path.join('$HOME/PQAKA/paper2/asiaccs','tables')
final='--final' in sys.argv
if '--out' in sys.argv: out=sys.argv[sys.argv.index('--out')+1]
SRC={'b0':[root+'/bounded_20261209/bnd0_20261209/summary.tsv', root+'/server_v33/C_bnd0/summary.tsv'],
     'b1':[root+'/bounded_20261209/bnd1_20261209/summary.tsv', root+'/server_v33/C_bnd1/summary.tsv']}
OPEN=['auth_UE_to_HN','auth_UE_to_HN_injective','auth_HN_to_UE_injective','auth_SN_to_UE','key_agreement_UE_SN',
      'kseaf_fs','kseaf_fs_hn','backward_secrecy','sess_key_secrecy','sess_key_two_rounds',
      'no_double_advance_same_pid','ue_two_rounds','exec_ratchet_then_success','no_pcs_within_epoch']
NA={'exec_depth3'}
def load(files):
    res={}
    for f in files:
        if not os.path.exists(f): continue
        for l in open(f, errors='ignore'):
            c=l.rstrip('\n').split('\t')
            if len(c)<2: continue
            name=c[0]; text=' '.join(c[3:]) if len(c)>3 else ' '.join(c[1:])
            m=re.search(r'(verified|falsified)[^()]*\((\d+) steps\)',text)
            if m:
                v=(m.group(1),int(m.group(2)))
                if name not in res or (v[0]=='verified' and res[name][0]!='verified'): res[name]=v
    return res
R={k:load(v) for k,v in SRC.items()}
def cell(b,l):
    r=R[b].get(l)
    if not r: return 'no result'
    if r[0]=='verified': return '\\okv{%s}'%f'{r[1]:,}'.replace(',','{,}')
    return 'no trace (%s)'%f'{r[1]:,}'.replace(',','{,}')
rows=[]
ver=[l for l in OPEN if any(R[b].get(l,('',0))[0]=='verified' for b in R)]
rows.append(r'\multicolumn{3}{@{}l}{\emph{Verified within the bound}}\\')
for l in ver: rows.append(r'\quad\lemma{%s} & %s & %s \\'%(l,cell('b0',l),cell('b1',l)))
rows.append(r'\multicolumn{3}{@{}l}{\emph{Not applicable under the bound}}\\')
for l in sorted(NA): rows.append(r'\quad\lemma{%s} (needs three ratchet steps) & %s & %s \\'%(l,cell('b0',l),cell('b1',l)))
rest=[l for l in OPEN if l not in ver]
rows.append(r'\multicolumn{3}{@{}l}{\emph{No result at either bound (ended without a verdict)}}\\')
for l in rest: rows.append(r'\quad\lemma{%s} & %s & %s \\'%(l,cell('b0',l),cell('b1',l)))
os.makedirs(out,exist_ok=True)
open(os.path.join(out,'bounded_rows.tex'),'w').write('\n'.join(rows)+'\n')
open(os.path.join(out,'bounded_table.tex'),'w').write('\\begin{tabular}{@{}lll@{}}\n\\toprule\nLemma & \\textsc{b0} & \\textsc{b1} \\\\\n\\midrule\n'+'\n'.join(rows)+'\n\\bottomrule\n\\end{tabular}\n')
n0=sum(1 for l in OPEN if R['b0'].get(l,('',0))[0]=='verified')
n1=sum(1 for l in OPEN if R['b1'].get(l,('',0))[0]=='verified')
ph=r'\textbf{\textcolor{badred}{[pending]}}'
def m(name,val): return r'\newcommand{\%s}{%s}'%(name, str(val) if final else ph)
open(os.path.join(out,'bounded_counts.tex'),'w').write('\n'.join([m('BndZeroOk',n0),m('BndOneOk',n1),m('BndTotal',len(OPEN))])+'\n')
print('b0 verified',n0,'b1 verified',n1,'of',len(OPEN),'| final' if final else '| placeholder mode')
