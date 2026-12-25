# usage: fuzz.py <seed> <seconds>; mutated samples through both kernels
import subprocess,json,os,random,sys,time,threading,collections
from state import *
D=W+'/fz2'; os.makedirs(D,exist_ok=True)
seed=int(sys.argv[1]); secs=float(sys.argv[2]); R=random.Random(seed)
class Q(P):
 def one(s,f):
  g=['Forge.goal']; t=threading.Timer(20,s.p.kill); t.start()
  try:
   l=s.ask({'cmd':'check','id':'x','kproof':f,'allowed_axioms':AX,'roots':g} if s.k=='sieve' else {'id':'x','kproof':f,'roots':g})
  except OSError: l=''
  t.cancel()
  return json.loads(l) if l.strip() else None
pool=['good','plain','two_full','use_h','em','funext','d1','d2','meta_isrec','up_propext']
pool=[n for n in pool if n in names]; data={n:open(W+'/s2/'+n+'.kproof','rb').read() for n in pool}
def mut(b):
 b=bytearray(b)
 for _ in range(R.choice([1,1,1,2,3])):
  i=R.randrange(5,len(b)); c=R.random()
  if c<.35: b[i]=(b[i]+R.choice([1,-1,2,-2]))&255
  elif c<.55: b[i]=R.randrange(256)
  elif c<.7: b[i]=R.randrange(12)
  elif c<.8: b[i:i+1]=bytes([b[i]|128,0])
  elif c<.87: b.insert(i,R.randrange(256))
  elif c<.94: del b[i]
  else:
   j=R.randrange(5,len(b)); b[i],b[j]=b[j],b[i]
 return bytes(b)
f=D+'/m%d.kproof'%seed; f2=W+'/s2/zy_fuzz%d.kproof'%seed
def mk(k):
 p=P.__new__(Q); Q.__init__(p,k); return p
S=mk('sieve'); L=mk('replay'); C=collections.Counter(); t0=time.time(); n=0; saved=collections.Counter()
while time.time()-t0<secs:
 b=mut(data[R.choice(pool)]); open(f2,'wb').write(b); n+=1
 r=[]
 for k in ('sieve','replay'):
  p=S if k=='sieve' else L; x=p.one(f2)
  if x is None:
   p.p.kill(); p=mk(k)
   if k=='sieve': S=p
   else: L=p
   r.append(('DEAD',None,None))
  else: r.append((x.get('outcome'),x.get('decls',x.get('declarations')),tuple(sorted(x.get('used_axioms') or x.get('axioms') or []))))
 key=(r[0][0],r[1][0]); C[key]+=1
 acc=[y[0] in('accepted','ok','ACCEPTED') for y in r]
 flag='DEAD' in key or acc[0]!=acc[1] or (all(acc) and r[0][2]!=r[1][2])
 if flag and saved[key]<6:
  saved[key]+=1; g=D+'/s%d_%d.kproof'%(seed,n); open(g,'wb').write(b); print(n,r,b.hex(),flush=True)
print('total',n,dict(C),flush=True); os.remove(f2)