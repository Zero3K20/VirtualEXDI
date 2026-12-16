"""Local read-only integration test for a compiled GdbProbe executable.
Usage: python mock_rsp.py /path/to/GdbProbe[.exe]
"""
import socket, subprocess, sys, threading

def packet(data):
    return b'$'+data+b'#'+('%02x'%(sum(data)&255)).encode()

def serve(listener, errors):
    try:
        with listener.accept()[0] as s:
            s.settimeout(10)
            def byte():
                b=s.recv(1)
                if not b: raise EOFError
                return b
            while True:
                try: b=byte()
                except EOFError: break
                if b in (b'+',b'-'): continue
                assert b==b'$', b
                cmd=b''
                while (b:=byte())!=b'#': cmd+=b
                chk=byte()+byte()
                assert int(chk,16)==sum(cmd)&255
                if cmd.startswith(b'qSupported'): reply=b'PacketSize=4000'
                elif cmd==b'?': reply=b'T05thread:1;'
                elif cmd==b'g':
                    values=list(range(16));values[8]=0x80401234
                    reply=b''.join(v.to_bytes(4,'little').hex().encode() for v in values)
                elif cmd.startswith(b'm'):
                    a,n=map(lambda x:int(x,16),cmd[1:].split(b','));reply=bytes((a+i)&255 for i in range(n)).hex().encode()
                else: reply=b''
                s.sendall(b'+'+packet(reply))
    except Exception as e: errors.append(e)

if __name__=='__main__':
    if len(sys.argv)!=2: raise SystemExit(__doc__)
    errors=[]
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(10)
        t=threading.Thread(target=serve,args=(listener,errors),daemon=True);t.start()
        p=subprocess.run([sys.argv[1],str(listener.getsockname()[1]),'x86'],capture_output=True,text=True,timeout=15)
        t.join(12);print(p.stdout,end='');print(p.stderr,end='')
        assert not errors and not t.is_alive() and p.returncode==0 and 'eip = 0x80401234' in p.stdout and '34 35 36 37' in p.stdout, (errors,p.returncode)
        print('PASS: actual TCP loopback mock integration')
