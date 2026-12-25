# usage: state.py <sieve|replay> <rounds>; compares every answer of one resident process with a fresh one
import subprocess,json,os,random,sys,time,threading
import tempfile,shutil,atexit
HERE=os.path.dirname(os.path.abspath(__file__))
FL=os.environ['PMEV_SIEVE']; RP=os.environ['PMEV_REPLAY']; LEAN=os.environ['PMEV_LEAN_HOME']
LP=os.path.join(LEAN,'lib','lean').replace('\\','/'); AX=['propext','Classical.choice','Quot.sound']
env=dict(os.environ,LEAN_ABORT_ON_PANIC='1',LEAN_PATH=LP); env['PATH']=os.path.join(LEAN,'bin')+os.pathsep+env['PATH']
W=tempfile.mkdtemp(prefix='pmev-review-').replace('\\','/'); atexit.register(shutil.rmtree,W,True); os.mkdir(W+'/s2')
for f in os.listdir(HERE+'/samples'):
 if f not in ('numroot.kproof.bin','strroot.kproof.bin','rich.kproof.bin'): shutil.copy(HERE+'/samples/'+f,W+'/s2/'+f[:-4])
names=sorted(f[:-7] for f in os.listdir(W+'/s2') if f.endswith('.kproof'))
class P:
 def __init__(s,k):
  s.k=k
  cmd=[FL,'--olean','Init','--lean-path',LP,'--allowed-axioms',','.join(AX),'--verify-builtins','-j','2','--serve-kproof','--kproof-root',W+'/s2'] if k=='sieve' else [RP,'Init']
  s.p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,text=True,encoding='utf-8')
  if k=='sieve': s.ask({'cmd':'ping','id':'p'})
  else: s.p.stdout.readline()
 def ask(s,m):
  s.p.stdin.write(json.dumps(m)+'\n'); s.p.stdin.flush(); return s.p.stdout.readline()
 def check(s,n):
  f=W+'/s2/'+n+'.kproof'; g=['Forge.goal']
  r=json.loads(s.ask({'cmd':'check','id':n,'kproof':f,'allowed_axioms':AX,'roots':g} if s.k=='sieve' else {'id':n,'kproof':f,'roots':g}) or '{}')
  return json.dumps([r.get(k) for k in ('outcome','decls','declarations','used_axioms','axioms','disallowed_axioms','taint_reasons','kind','error')])
 def close(s): s.p.stdin.close(); s.p.wait()
def norm(x): return x
def run(k,rounds,seed):
  ref={}
  for n in names:
    p=P(k); ref[n]=p.check(n); p.close()
    print(k,n,ref[n][:230])
  rnd=random.Random(seed); p=P(k); prev=None; bad=0; pairs=set()
  order=[]
  for i in range(rounds): order+=rnd.sample(names,len(names))
  for a in names:
    for b in names: order+=[a,b]
  for n in order:
    r=p.check(n)
    if r!=ref[n]: bad+=1; print('DIFF',k,'after',prev,n,r[:300],'| fresh',ref[n][:300]) if bad<10 else None
    prev=n
  p.close(); print(k,'requests',len(order),'diffs',bad)
if __name__=='__main__': run(sys.argv[1],int(sys.argv[2]),7)