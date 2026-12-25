# usage: chain.py; long chains, deep names and levels, numeric name components
import subprocess,json,os,time,sys
from state import *
D=W+'/ch'; os.makedirs(D,exist_ok=True)
def v(n):
 o=bytearray()
 while True:
  b=n&127; n>>=7; o.append(b|(128 if n else 0))
  if not n: return bytes(o)
def st(s): b=s.encode(); return v(len(b))+b
class M:
 def __init__(s): s.n=[];s.e=[];s.d=[];s.lv=[b'\x01'+v(0)]
 def name(s,p,x): s.n.append(b'\x01'+v(p)+st(x)); return len(s.n)
 def num(s,p,i): s.n.append(b'\x02'+v(p)+v(i)); return len(s.n)
 def ex(s,b): s.e.append(b); return len(s.e)-1
 def const(s,n,ls=()): return s.ex(b'\x02'+v(n)+v(len(ls))+b''.join(v(l) for l in ls))
 def app(s,*a):
  f=a[0]
  for x in a[1:]: f=s.ex(b'\x03'+v(f)+v(x))
  return f
 def thm(s,n,t,x): s.d.append(b'\x00'+v(n)+v(0)+v(t)+v(x)+v(1)+v(n))
 def defn(s,n,t,x,h): s.d.append(b'\x01'+v(n)+v(0)+v(t)+v(x)+b'\x02'+v(h)+b'\x01'+v(1)+v(n))
 def out(s,f): open(D+'/'+f+'.kproof','wb').write(b'KPRF\x01'+v(len(s.n)+1)+b''.join(s.n)+v(len(s.lv)+1)+b''.join(s.lv)+v(len(s.e))+b''.join(s.e)+v(0)+v(0)+v(len(s.d))+b''.join(s.d))
def start():
 m=M(); m.Eq=m.name(0,'Eq'); m.refl=m.name(m.Eq,'refl'); m.Nat=m.name(0,'Nat'); m.succ=m.name(m.Nat,'succ'); m.zero=m.name(m.Nat,'zero'); m.F=m.name(0,'Forge')
 m.eq=m.const(m.Eq,[1]); m.rf=m.const(m.refl,[1]); m.nat=m.const(m.Nat); m.one=m.ex(b'\x07'+v(1)); m.t=m.app(m.eq,m.nat,m.one,m.one); m.p=m.app(m.rf,m.nat,m.one); return m
def thmchain(k,rev):
 m=start(); p=m.p; ds=[]
 for i in range(k):
  n=m.name(m.F,'t%d'%i); m.thm(n,m.t,p); p=m.const(n)
 m.thm(m.name(m.F,'goal'),m.t,p)
 if rev: m.d.reverse()
 m.out('thm%d%s'%(k,'r' if rev else ''))
def defchain(k,succ,ref=False):
 m=start(); s=m.const(m.succ); x=m.ex(b'\x07'+v(0))
 for i in range(k):
  n=m.name(m.F,'d%d'%i); m.defn(n,m.nat,m.app(s,x) if succ else x,i+1 if ref else 1); x=m.const(n)
 l=m.ex(b'\x07'+v(k if succ else 0)); m.thm(m.name(m.F,'goal'),m.app(m.eq,m.nat,x,l),m.app(m.rf,m.nat,l)); m.out(('succ' if succ else 'def')+str(k)+('h' if ref else ''))
for k in (1000,5000,20000,100000): thmchain(k,False)
thmchain(20000,True)
for k in (5000,100000): defchain(k,False,True); defchain(k,True,True)
m=start(); n=m.num(m.F,1); m.thm(n,m.t,m.p); m.out('numroot')
m=start(); n=m.name(m.F,'1'); m.thm(n,m.t,m.p); m.out('strroot')
m=start(); n=m.name(m.F,'goal'); L=0
for i in range(25000): m.lv.append(b'\x01'+v(len(m.lv)))
m.ex(b'\x01'+v(len(m.lv))); m.thm(n,m.t,m.p); m.out('deeplevel')
m=start(); q=m.F
for i in range(25000): q=m.num(q,1)
m.thm(m.name(m.F,'goal'),m.t,m.p); m.out('deepname')
EXE=RP
for f in sorted(os.listdir(D)):
 s=f[:-7]; root='Forge.1' if 'root' in s else 'Forge.goal'
 for k in ('replay','sieve'):
  cmd=[EXE,'Init'] if k=='replay' else [FL,'--olean','Init','--lean-path',LP,'--allowed-axioms',','.join(AX),'--verify-builtins','-j','2','--serve-kproof','--kproof-root',D]
  p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,text=True)
  if k=='replay': p.stdout.readline()
  else: p.stdin.write('{"cmd":"ping","id":"p"}\n'); p.stdin.flush(); p.stdout.readline()
  import threading; T=threading.Timer(40,p.kill); T.start(); t=time.time()
  p.stdin.write(json.dumps({'cmd':'check','id':s,'kproof':D+'/'+f,'allowed_axioms':AX,'roots':[root]} if k=='sieve' else {'id':s,'kproof':D+'/'+f,'roots':[root]})+'\n'); p.stdin.flush(); l=p.stdout.readline(); T.cancel()
  r=json.loads(l) if l else {}; dt=round(time.time()-t,2)
  if not l: p.wait()
  print(s,k,r.get('outcome','NO ANSWER exit=%s'%p.returncode),r.get('kind'),(r.get('error') or '')[:120],dt,flush=True); p.kill()