import json,sys,yaml
sys.path.insert(0,'/home/user/SecOpsTM')
from threat_analysis.core.accepted_risks import compute_threat_key
d=json.load(open(sys.argv[1])); out=[]; seen=set()
def walk(o):
    if isinstance(o,dict):
        if 'stride_category' in o and 'target' in o and 'description' in o:
            k=compute_threat_key(o)
            if k not in seen: seen.add(k); out.append({'threat_key':k,'decision':'accepted','rationale':'matrix test','reviewer':'test'})
        for v in o.values(): walk(v)
    elif isinstance(o,list):
        for v in o: walk(v)
walk(d); yaml.safe_dump(out,open(sys.argv[2],'w')); print(len(out),'accepted')
