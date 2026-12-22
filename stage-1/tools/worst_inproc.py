import sys,time,random
sys.path.insert(0,sys.argv[1])
import planner
rng=random.Random(1)
P=30
rel={f"p{i}":[(1,j,0) for j in range(100)] for i in range(P)}
deps={f"d{i:03}":{"criticality":rng.randint(1,5),"windows":frozenset(range(7)),
  "packages":{p:(1,rng.randrange(100),0) for p in rel}} for i in range(300)}
adv={}
for k in range(600):
    p=f"p{k%P}"
    rs=[(( 1,2*i,0),(1,2*i+1,0)) for i in range(10)]
    adv[f"a{k:03}"]={"package":p,"ranges":rs,"severity":rng.randint(0,100),"likelihood":rng.randint(0,1000),"published_day":0,"exploited_day":rng.choice([None,5])}
op={}
for d,dep in deps.items():
    for a,x in adv.items():
        v=dep["packages"][x["package"]]
        if any(lo<=v<hi for lo,hi in x["ranges"]): op[(d,a)]=0
print(len(op),"open")
t=time.perf_counter(); out=planner.choose_upgrades(10,1000,deps,rel,adv,op); print(len(out),"upgrades %.3fs"%(time.perf_counter()-t)); import hashlib; print(hashlib.md5(repr(sorted(out)).encode()).hexdigest())
