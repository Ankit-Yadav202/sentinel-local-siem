import json,random
from datetime import timedelta
from django.utils import timezone
from django.conf import settings
from django.core.management.base import BaseCommand
class Command(BaseCommand):
    help='Create labelled synthetic baseline and attack JSONL files; no traffic or attacks are sent.'
    def handle(self,*args,**opts):
        root=settings.BASE_DIR/'runtime';root.mkdir(exist_ok=True)
        now=timezone.now().replace(second=0,microsecond=0)-timedelta(minutes=2)
        normal=[]
        for minute in range(60):
            for second in range(4+minute%5):
                normal.append({'timestamp':(now-timedelta(minutes=65-minute)+timedelta(seconds=second)).isoformat(),
                   'log_type':'authentication','src_ip':'203.0.113.10','host':'lab-host','user':'demo-user',
                   'status':'success','message':'Synthetic normal login','bytes':100,'simulation':True})
        attack=[]
        for second in range(30):
            attack.append({'timestamp':(now+timedelta(seconds=second)).isoformat(),'log_type':'authentication',
              'src_ip':'203.0.113.10','host':'lab-host','user':'demo-user','status':'failure',
              'message':'Failed password for demo-user (synthetic demo)','simulation':True})
        attack.append({**attack[-1],'timestamp':(now+timedelta(seconds=31)).isoformat(),'status':'success','message':'Synthetic login success after failures'})
        for name,events in [('demo_normal.jsonl',normal),('demo_attack.jsonl',attack)]:
            p=root/name;p.write_text(''.join(json.dumps(e)+'\n' for e in events));self.stdout.write(str(p))
