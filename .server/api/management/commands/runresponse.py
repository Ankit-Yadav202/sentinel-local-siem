"""Independent delivery, AI and execution lanes; inference cannot block collection."""
import signal
import threading
from django.core.management.base import BaseCommand
from api import response_bridge as bridge, control
from api.worker_lock import worker_lock


class Command(BaseCommand):
    help='Run an alert delivery, local AI, or response execution worker'

    def add_arguments(self,p):
        p.add_argument('--lane',choices=['deliver','ai','execute'],required=True)
        p.add_argument('--once',action='store_true')
        p.add_argument('--live',action='store_true',help='Explicitly enable live adapters in the executor only')

    def handle(self,*args,**opts):
        stop=threading.Event(); lane=opts['lane']
        signal.signal(signal.SIGINT,lambda *_:stop.set());signal.signal(signal.SIGTERM,lambda *_:stop.set())
        with worker_lock('response-'+lane):
            rs=bridge.system(); detail={'text':'starting'}
            def beat():
                while not stop.is_set():
                    try: control.heartbeat(rs.db,lane,'running',detail['text'])
                    except Exception: pass
                    stop.wait(2)
            thread=threading.Thread(target=beat,daemon=True);thread.start()
            try:
                while not stop.is_set():
                    rs=bridge.system();state=control.read(rs.db)
                    try:
                        with bridge.principal(rs,'service-'+lane,'admin') as actor:
                            if lane=='deliver': detail['text']=f'delivered {bridge.deliver_pending(rs)} alert(s)'
                            elif lane=='ai':
                                if state['ai_enabled']:
                                    detail['text']='Analyzing alert queue';result=rs.process_one(actor)
                                    if result: bridge.save_report(rs,result['alert_id'])
                                    detail['text']='Waiting for alerts'
                                else: detail['text']='AI disconnected; queued alerts retained'
                            else:
                                ids=bridge.execute_ready(rs,actor,allow_live=opts['live'])
                                detail['text']=f"completed {len(ids)} action(s); live adapters {'enabled' if opts['live'] else 'disabled'}"
                    except Exception as exc:
                        detail['text']=f'{type(exc).__name__}: worker cycle failed; retrying read/claim only'
                        self.stderr.write(detail['text'])
                        if opts['once']: raise
                    if opts['once']: break
                    stop.wait(.8)
            finally:
                stop.set();thread.join(timeout=3);control.heartbeat(rs.db,lane,'stopped',detail['text'])
