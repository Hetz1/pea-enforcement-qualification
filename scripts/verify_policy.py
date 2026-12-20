"""Trusted base-branch policy check for the synthetic qualification repository."""
import ast,base64,json,os,re,sys,urllib.request

REPO='Hetz1/pea-enforcement-qualification'
CONTEXT='PEA trusted policy'

def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('duplicate JSON key')
        result[key]=value
    return result

def api(path,body=None):
    token=os.environ['GITHUB_TOKEN']
    req=urllib.request.Request('https://api.github.com/repos/'+REPO+'/'+path,
        data=None if body is None else json.dumps(body).encode(),
        headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json',
                 'Content-Type':'application/json','User-Agent':'pea-synthetic-policy'})
    with urllib.request.urlopen(req,timeout=30) as response:
        return json.load(response,object_pairs_hook=unique)

def files_at(commit):
    tree=api('git/commits/'+commit)['tree']['sha']
    data=api('git/trees/'+tree+'?recursive=1')
    if data.get('truncated'): raise ValueError('incomplete tree')
    return {item['path']:(item['mode'],item['type'],item['sha'])
            for item in data['tree'] if item['type']!='tree'}

def evaluate(base,head,policy):
    if set(policy)!={'fixture','allowed_paths','protected_prefixes'} or policy['fixture']!='synthetic':
        raise ValueError('invalid policy')
    allowed=policy['allowed_paths'];protected=policy['protected_prefixes']
    if not isinstance(allowed,list) or not isinstance(protected,list) or not allowed or not protected:
        raise ValueError('invalid scope')
    if any(not isinstance(p,str) or not p or p.startswith('/') or '..' in p.split('/') for p in allowed+protected):
        raise ValueError('invalid path')
    changed=sorted(p for p in set(base)|set(head) if base.get(p)!=head.get(p))
    if not changed: raise ValueError('empty change')
    for path in changed:
        if path not in allowed or any(path.startswith(prefix) for prefix in protected):
            raise ValueError('unauthorized path: '+path)
        before,after=base.get(path),head.get(path)
        if not before or not after or before[:2]!=('100644','blob') or after[:2]!=('100644','blob'):
            raise ValueError('addition, deletion or mode change: '+path)
    return changed

def validate_report(data):
    # This synthetic fixture permits only the reviewed sum contract. Never run PR code.
    try:
        tree=ast.parse(data.decode('utf-8'))
        if tree.body and isinstance(tree.body[0],ast.Expr) and isinstance(tree.body[0].value,ast.Constant) and isinstance(tree.body[0].value.value,str):
            tree.body.pop(0)
        allowed=[ast.parse('def total(values):\n    return '+expr+'\n') for expr in ('sum(values)','sum(values, 0)')]
        if not any(ast.dump(tree,include_attributes=False)==ast.dump(a,include_attributes=False) for a in allowed):
            raise ValueError('report violates synthetic sum contract')
    except (SyntaxError,UnicodeError) as exc:
        raise ValueError('invalid synthetic report') from exc

def main():
    with open(os.environ['GITHUB_EVENT_PATH'],encoding='utf-8') as f: event=json.load(f,object_pairs_hook=unique)
    pr=event['pull_request'];base=pr['base']['sha'];head=pr['head']['sha']
    if pr['base']['repo']['full_name']!=REPO or pr['head']['repo']['full_name']!=REPO:
        raise ValueError('repository mismatch')
    if pr['base']['ref']!='main' or not all(re.fullmatch('[0-9a-f]{40}',s) for s in (base,head)):
        raise ValueError('invalid revision')
    def status(state,description):
        api('statuses/'+head,{'state':state,'context':CONTEXT,'description':description[:140]})
    status('pending','Checking trusted base policy')
    try:
        raw=api('contents/governance/policy.json?ref='+base)
        policy=json.loads(base64.b64decode(raw['content']),object_pairs_hook=unique)
        old_tree,new_tree=files_at(base),files_at(head)
        changed=evaluate(old_tree,new_tree,policy)
        if 'src/report.py' in changed:
            blob=api('git/blobs/'+new_tree['src/report.py'][2])
            validate_report(base64.b64decode(blob['content']))
    except Exception as exc:
        status('failure','Policy check failed')
        print('FAIL:',str(exc));return 1
    status('success','Approved synthetic paths only')
    print('PASS:',json.dumps(changed));return 0

if __name__=='__main__':
    sys.exit(main())
