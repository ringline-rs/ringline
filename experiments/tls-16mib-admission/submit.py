import random, subprocess, json, sys
C="01a23e97-0c6d-7088-8562-f507969fc5ec"
GIB=1<<30
cells=[]
for v in [16<<20]:
    cells += [("base",v,"2048","0"),("base2",v,"2048","0"),("s8192",v,"8192","0"),("piece",v,"2048","1052672")]
for v in [1<<20, 4<<20]:
    cells += [("base",v,"2048","0"),("piece",v,"2048","1052672")]
rng=random.Random(72)
arms=[]
for rep in range(4):
    order=cells[:]; rng.shuffle(order)
    if rep==0:
        lead=[c for c in order if c[1]==16<<20 and c[0] in ("base","s8192","piece")]
        order=lead+[c for c in order if c not in lead]
    for name,v,slots,piece in order:
        arms.append(dict(rep=rep,cell=name,value=v,slots=slots,piece=piece))
out=[]
for a in arms:
    label=f"r{a['rep']}-rl72{a['cell']}-ringline-tls-memory-{a['value']}"
    p=dict(runtime="ringline",tls="1",tier="memory",value=str(a['value']),keys=str(4*GIB//a['value']),
           hash_power="22",ram="48G",exp_tls_zc="65536",exp_tls_zc_registered="1",exp_tls_zc_pool_pages="huge",
           send_slots=a['slots'],send_piece=a['piece'],bins="bins-rl72b.tgz",rack="rack-rl72.tgz",label=label)
    cmd=["systemslab","submit","rack/arm.toml","--context",C,"--name","cachebench-arm"]
    for k,vv in p.items(): cmd+=["-p",f"{k}={vv}"]
    r=subprocess.run(cmd,capture_output=True,text=True,cwd="/tmp/bakeoff-rl72/cachebench")
    eid=r.stdout.strip().split("/")[-1]
    print(eid,label,flush=True); out.append(dict(id=eid,label=label,**a))
    if r.returncode: print(r.stderr); sys.exit(1)
json.dump(out,open("/tmp/rl72/arms-rl72.json","w"),indent=1)
