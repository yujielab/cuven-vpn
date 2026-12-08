import os,sys,time,glob,json
out=open(sys.argv[1],'w'); HZ=os.sysconf('SC_CLK_TCK')
def cores():
    d={}
    for l in open('/proc/stat'):
        if l.startswith('cpu') and l[3].isdigit():
            f=l.split(); v=list(map(int,f[1:9])); d[f[0]]=(sum(v)-v[3]-v[4], sum(v))
    return d
def procs():
    d={}
    for p in glob.glob('/proc/[0-9]*'):
        try:
            cmd=open(p+'/cmdline','rb').read().split(b'\0')
            name=os.path.basename(cmd[0].decode('utf8','replace')) if cmd and cmd[0] else ''
            if name not in ('hysteria','cuven-wg-relay','speedrows.test'): continue
            env=open(p+'/environ','rb').read(); role=''
            i=env.find(b'FIELDLAB_SPEED_ROLE=')
            if i>=0: role=env[i:].split(b'\0')[0].split(b'=')[1].decode()
            key=name+('['+role+']' if role else '')+((' '+cmd[1].decode()) if name=='hysteria' and len(cmd)>1 else '')
            s=open(p+'/stat').read(); f=s[s.rindex(')')+2:].split()
            mx=0
            d[key]=d.get(key,0)+int(f[11])+int(f[12])
        except Exception: pass
    return d
pc,pp,t0=cores(),procs(),time.time()
while True:
    time.sleep(1.0)
    c,p,now=cores(),procs(),time.time(); dt=now-t0
    core={k:round(100*(c[k][0]-pc[k][0])/max(1,c[k][1]-pc[k][1]),1) for k in c if k in pc}
    pr={k:round(100*(p[k]-pp.get(k,p[k]))/HZ/dt,1) for k in p}
    out.write(json.dumps({'t':round(now,2),'core':core,'proc':pr})+'\n'); out.flush()
    pc,pp,t0=c,p,now
