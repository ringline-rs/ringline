import sys, re, glob, json
def leafname(st): return st.split(';')[-1]
def bucket(stack):
    fr=stack.split(';'); leaf=fr[-1].lower(); s=stack.lower()
    copyleaf=any(k in leaf for k in ('copy_user','copy_from_iter','memcpy','memmove','rep_movs','copyin'))
    if 'tcp_sendmsg' in s:
        if copyleaf: return 'kernel send copy (tcp_sendmsg)'
        if any(k in s for k in ('zerocopy','get_user_pages','pin_user_pages','iov_iter_extract','gup_','try_grab')): return 'zerocopy page pinning/skb setup'
        return 'other tcp_sendmsg'
    if any(k in s for k in ('io_notif','io_tx_ubuf','skb_zcopy','msg_zerocopy','__io_notif','net_zcopy')) : return 'zerocopy notification'
    if 'aes' in s or 'gcm' in s or 'gfmul' in s or 'ghash' in s: return 'AES-GCM'
    if 'clear_page' in leaf or 'clear_user' in leaf: return 'page zeroing'
    if leaf.startswith('[') and 'kernel' not in leaf or copyleaf: return 'user/other copies' if copyleaf else 'other'
    return 'other'
for d in sorted(glob.glob('p*-*')):
    tot=0; b={}
    for line in open(glob.glob(d+'/*/server/perf.folded')[0]):
        st,_,n=line.rstrip().rpartition(' '); n=int(n); tot+=n
        k=bucket(st); b[k]=b.get(k,0)+n
    print(d, tot, {k:f'{v/tot*100:.1f}%' for k,v in sorted(b.items(),key=lambda x:-x[1])})
print()
rps={}
for d in sorted(glob.glob('p*-*')):
    t=[int(x) for x in re.findall(r'"throughput":(\d+)',open(glob.glob(d+'/*/client/result.jsonl')[0]).read())]
    rps[d]=t[-1]
for d in sorted(glob.glob('p*-*')):
    tot=0; b={}
    for line in open(glob.glob(d+'/*/server/perf.folded')[0]):
        st,_,n=line.rstrip().rpartition(' '); n=int(n); tot+=n
        k=bucket(st); b[k]=b.get(k,0)+n
    us=lambda v: v/tot*4.0*1e6/rps[d]
    print(d, rps[d], f"total={us(tot):.0f}", {k:f'{us(v):.0f}' for k,v in sorted(b.items(),key=lambda x:-x[1])})
