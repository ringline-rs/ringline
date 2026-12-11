import statistics as st, subprocess, sys, re
tsv, jpath, t73 = sys.argv[1:4]
rows=[l.rstrip('\n').split('\t') for l in open(tsv) if l.startswith('r') and len(l.split('\t'))>15 and len(l.split('\t')[1])==36]
hdr=open(tsv).readline().rstrip('\n').split('\t'); idx={h:i for i,h in enumerate(hdr)}
cells={}
for r in rows: cells.setdefault(r[0].split('-')[1].replace('rl75',''),[]).append(r)
cols=[('rps','req/s','{:,.0f}'),('w_Mcyc','worker Mcycles/req','{:.3f}'),('w_user_us','worker user µs/req','{:.1f}'),('w_system_us','worker system µs/req','{:.1f}'),('copied_runs','copied runs/req','{:.3f}'),('zc_runs','zero-copy runs/req','{:.2f}'),('get_p99','GET p99 ms','{:.1f}')]
order=['ring','ringb','awslc','ringP','awslcP','ringS','awslcS']
out=['| cell | n | '+' | '.join(c[1] for c in cols)+' |','|'+'---|'*(len(cols)+2)]
for c in order:
    rs=cells.get(c,[]);
    if not rs: continue
    parts=[]
    for col,_,fmt in cols:
        v=[float(r[idx[col]]) for r in rs]
        if col=='get_p99': v=[x/1000 for x in v]
        parts.append(f"{fmt.format(st.median(v))} [{fmt.format(min(v))}-{fmt.format(max(v))}]" if len(v)>1 else fmt.format(v[0]))
    out.append(f"| {c} | {len(rs)} | "+' | '.join(parts)+' |')
table='\n'.join(out)
fit=[]
for args,lab in (([t73,tsv],'both studies, unprofiled'),([tsv],'RINGLINE-75 only, unprofiled'),([t73],'RINGLINE-73 only')):
    o=subprocess.run(['python3',__import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)),'fit2.py')]+args,capture_output=True,text=True).stdout.strip().splitlines()
    fit.append(f"- {lab}: "+'; '.join(o))
s=open(jpath).read()
s=re.sub(r"(over cachecannon's window.*?sent with a copying `sendmsg`\)\.\n\n)(\| cell \|.*?)(\n\n)", lambda m: m.group(1)+table+m.group(3), s, flags=re.S) if 'TABLE75' not in s else s.replace('TABLE75', table)
s=re.sub(r"(\(`fit2\.py`\):\n\n)(.*?)(\n\nWith the copied runs)", lambda m: m.group(1)+'\n'.join(fit)+m.group(3), s, flags=re.S) if 'FIT\n' not in s else s.replace('\nFIT\n', '\n'+'\n'.join(fit)+'\n')
open(jpath,'w').write(s)
