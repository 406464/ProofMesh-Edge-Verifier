# usage: gen.py <directory>; deep and big-literal files (1k to 100k levels, 1.3 MB)
import sys
# minimal kproof writer: theorem Forge.goal : 1=1
W=sys.argv[1]+'/'
def v(n):
    o=bytearray()
    while True:
        b=n&127; n>>=7
        o.append(b|(128 if n else 0))
        if not n: return bytes(o)
def st(s): b=s.encode(); return v(len(b))+b
def build(extra):
    # names 0 anon,1 Eq,2 Eq.refl,3 Nat,4 Forge,5 goal,6 id
    names=[b'\x01'+v(0)+st('Eq'),b'\x01'+v(1)+st('refl'),b'\x01'+v(0)+st('Nat'),b'\x01'+v(0)+st('Forge'),b'\x01'+v(4)+st('goal'),b'\x01'+v(0)+st('id')]
    lv=[b'\x01'+v(0)]
    ex=[b'\x02'+v(1)+v(1)+v(1), b'\x02'+v(3)+v(0), b'\x07'+v(1), b'\x03'+v(0)+v(1), b'\x03'+v(3)+v(2), b'\x03'+v(4)+v(2),
        b'\x02'+v(2)+v(1)+v(1), b'\x03'+v(6)+v(1), b'\x03'+v(7)+v(2)]  # 5 type, 8 proof
    last=extra(ex,8)
    b=b'KPRF\x01'+v(len(names)+1)+b''.join(names)+v(len(lv)+1)+b''.join(lv)+v(len(ex))+b''.join(ex)
    return b+v(0)+v(0)+v(1)+b'\x00'+v(5)+v(0)+v(5)+v(last)+v(1)+v(5)
def deep(n):
    def f(ex,p):
        ex.append(b'\x02'+v(6)+v(1)+v(0)); ex.append(b'\x03'+v(len(ex)-1)+v(5)); g=len(ex)-1
        for _ in range(n): ex.append(b'\x03'+v(g)+v(p)); p=len(ex)-1
        return p
    return f
def big(n):
    def f(ex,p):
        for i in range(n):
            ex.append(b'\x07'+b'\xff'*65534+b'\x01'); k=len(ex)-1
            ex.append(b'\x04'+v(0)+v(1)+v(p)+b'\x00'); ex.append(b'\x03'+v(len(ex)-1)+v(k)); p=len(ex)-1
        return p
    return f
for n,name in ((1000,'deep1k'),(10000,'deep10k'),(100000,'deep100k')): open(W+name+'.kproof','wb').write(build(deep(n)))
open(W+'big20.kproof','wb').write(build(big(20)))
open(W+'plain.kproof','wb').write(build(lambda ex,p:p))
open(W+'deep30k.kproof','wb').write(build(deep(30000)))
