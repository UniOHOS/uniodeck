"""Link against this checkout's locked Cargo artifacts without changing its bin selection."""
import json,pathlib,sys,subprocess,os
here=pathlib.Path(__file__).resolve().parent
out=pathlib.Path(sys.argv[1]).resolve()
out.mkdir(mode=0o700, exist_ok=True)
deps={}
with (out/'cargo.jsonl').open('w') as log:
    subprocess.run(['cargo','build','--offline','--locked',f'-j{os.cpu_count() or 4}','-p','uniodeck-daemon','--lib','--message-format=json'],cwd=here,stdout=log,check=True)
for line in (out/'cargo.jsonl').read_text().splitlines():
    a=json.loads(line)
    if a['reason']=='compiler-artifact':
        for f in a['filenames']:
            if f.endswith('.rlib'): deps[a['target']['name']]=f
def link(src,name):
    args=['rustc','--edition=2024','-L','dependency='+str(pathlib.Path(deps['uniodeck_core']).parent)]
    for k in 'anyhow axum blake2 sha2 hex serde serde_json uuid uniodeck_core uniodeck_proto uniodeck_daemon'.split():
        args+=['--extern',k+'='+deps[k]]
    subprocess.run(args+[str(src),'-o',str(out/name)],check=True)
link(here/'main.rs','uniodeck-managed-read')
if len(sys.argv)==3 and sys.argv[2]=='--isolation':
    import shutil
    link(here/'tests/managed_read_process.rs','managed_read_process')
    tree=out/'isolated'
    tree.mkdir()
    for name in ['main.rs','wire.rs','transport.rs']:
        shutil.copyfile(here/name,tree/name)
    subprocess.run([out/'managed_read_process','enroll'],cwd=out,check=True)
    link(tree/'main.rs','isolated-read')
