import csv, sys
eps=[]
with open(sys.argv[1]) as f:
    for row in csv.DictReader(f):
        eps.append({'s':row['scenario'],'start':float(row['start_ts']),'end':float(row['end_ts']),'det':False})
eps.sort(key=lambda e:e['start'])
notices=[]
with open('/tmp/notices.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=3 and p[1]=='Thesis::SSH_Bruteforce':
            notices.append((float(p[0]),p[2]))
for ts,msg in sorted(notices):
    hit=next((e for e in eps if e['start']<=ts<=e['end']+120),None)
    if hit: hit['det']=True
TP=sum(1 for e in eps if e['det']); FN=len(eps)-TP
rec=TP/(TP+FN) if TP+FN else 0
print(f"  TP={TP} FN={FN} recall={rec:.3f}")
miss=[e['s'] for e in eps if not e['det']]
if miss: print(f"  missed: {miss}")
