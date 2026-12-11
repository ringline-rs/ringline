"""Cell medians of counters.txt per-request deltas. ctab.py analyze.tsv fetchdir"""
import sys, statistics as st
sys.path.insert(0, sys.path[0]); import counters
rows=[l.rstrip('\n').split('\t') for l in open(sys.argv[1]) if l.startswith('r') and len(l.split('\t'))>15 and len(l.split('\t')[1])==36]
agg={}
for r in rows:
    lab,exp,rps=r[0],r[1],float(r[4])
    c=counters.counters(f'{sys.argv[2]}/{exp}/counters.txt', rps, [0,2,4,6])
    cell=lab.split('-')[1]
    for k in ('thr_stime','thr_utime','thr_minflt','thr_majflt','thr_voluntary_ctxt_switches','thr_nonvoluntary_ctxt_switches','cpu_user_us','cpu_system_us','cpu_softirq_us','vm_pgalloc_normal','vm_pgfault'):
        agg.setdefault((cell,k),[]).append(c.get(k,0))
cells=sorted({k[0] for k in agg}); keys=sorted({k[1] for k in agg})
print('metric\t'+'\t'.join(f"{c}(n={len(agg[(c,'thr_stime')])})" for c in cells))
for k in keys:
    print(k+'\t'+'\t'.join(f"{st.median(agg[(c,k)]):.4g}" for c in cells))
