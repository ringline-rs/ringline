import numpy as np, sys
rows=[]
for path in sys.argv[1:]:
    for line in open(path):
        f=line.rstrip("\n").split("\t")
        if f[0].startswith("r") and "1048576" in f[0] and len(f)>15 and len(f[1])==36:
            rows.append((f[0],f[3],float(f[9]),float(f[15])))
def fit(s, cols):
    X=np.array([[c(r) for c in cols] for r in s]); y=np.array([r[2] for r in s])
    b,res,_,_=np.linalg.lstsq(X,y,rcond=None)
    resid=y-X@b; dof=len(y)-len(cols); s2=resid@resid/dof
    se=np.sqrt(np.diag(s2*np.linalg.inv(X.T@X)))
    return b,se,len(y)
for name,s in (("unprofiled", [r for r in rows if "P-" not in r[0] and "S-" not in r[0]]), ("all", rows)):
    b,se,n=fit(s,[lambda r:r[3], lambda r:1.0 if r[1]=="aws-lc-rs" else 0.0, lambda r:1.0])
    print(name, "n",n, "copied coef %.0f±%.0f  aws-lc-rs term %.1f±%.1f  const %.1f±%.1f"%(b[0],se[0],b[1],se[1],b[2],se[2]))
    b,se,n=fit(s,[lambda r:1.0 if r[1]=="aws-lc-rs" else 0.0, lambda r:1.0])
    print(name, "provider only: aws-lc-rs %.1f±%.1f"%(b[0],se[0]))
