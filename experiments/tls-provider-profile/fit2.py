"""Worker system µs/req regressed on copied runs/req and provider, with a
fixed offset per (study, rep) block. fit2.py tsv[...] [--all]
[--drop=prefix,prefix]; profile/stat arms are dropped unless --all, and
arms whose label starts with a --drop prefix are dropped."""
import numpy as np, re, sys
rows=[]
allarms = "--all" in sys.argv
drop = [p for a in sys.argv if a.startswith("--drop=") for p in a[7:].split(",") if p]
for path in [a for a in sys.argv[1:] if not a.startswith("--")]:
    for line in open(path):
        f=line.rstrip("\n").split("\t")
        if f[0].startswith("r") and "1048576" in f[0] and len(f)>15 and len(f[1])==36:
            if any(f[0].startswith(p) for p in drop): continue
            if not allarms and re.search(r"rl7\d\w+?[PS]-", f[0]): continue
            m=re.match(r"r(\d)-rl(\d\d)", f[0])
            rows.append((m.group(2)+"r"+m.group(1), f[3], float(f[9]), float(f[15])))
blocks=sorted({r[0] for r in rows})
def fit(cols):
    X=np.array([[c(r) for c in cols]+[1.0 if r[0]==b else 0.0 for b in blocks] for r in rows]); y=np.array([r[2] for r in rows])
    b=np.linalg.lstsq(X,y,rcond=None)[0]; res=y-X@b; dof=len(y)-X.shape[1]
    se=np.sqrt(np.diag(res@res/dof*np.linalg.pinv(X.T@X)))
    return b,se,len(y),dof
aws=lambda r:1.0 if r[1]=="aws-lc-rs" else 0.0
b,se,n,dof=fit([aws]); print(f"n={n} blocks={len(blocks)} provider only: aws-lc-rs {b[0]:+.1f} ± {se[0]:.1f} µs/req (dof {dof})")
b,se,n,dof=fit([lambda r:r[3], aws]); print(f"with copied runs: copied {b[0]:.0f} ± {se[0]:.0f} µs per run/req; aws-lc-rs {b[1]:+.1f} ± {se[1]:.1f} µs/req (dof {dof})")
