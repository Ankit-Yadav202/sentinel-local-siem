"""JSON-backed collector/detector worker. Collection and AI use separate processes."""
import queue
import signal
import threading
import time
from django.core.management.base import BaseCommand
from django.conf import settings
from api.worker_lock import worker_lock
from api import telemetry, control, response_bridge
from collector.pipeline import CollectorPipeline
from collector.config import load_config
from app.errors import ConflictError
from api.telemetry import InvalidTelemetryEvent


class Command(BaseCommand):
    help='Run local collection, normalization and detection into JSON storage'

    def add_arguments(self,p):
        p.add_argument('--no-collect',action='store_true')
        p.add_argument('--once',action='store_true')

    def handle(self,*args,**opts):
        stop=threading.Event();signal.signal(signal.SIGINT,lambda *_:stop.set());signal.signal(signal.SIGTERM,lambda *_:stop.set())
        with worker_lock('detector'):
            rs=response_bridge.system();engine=telemetry.SecurityPipeline();collector=None;thread=None;last=0
            def emit(event,source):
                # Permanent schema failures are quarantined once; transient store contention
                # applies backpressure so source offsets are not advanced prematurely.
                delay=0.25
                while not stop.is_set():
                    try:
                        telemetry.enqueue_many([event],source)
                        return
                    except InvalidTelemetryEvent as exc:
                        telemetry.reject_invalid_event(event,source,exc)
                        return
                    except (ConflictError, OSError, TimeoutError):
                        stop.wait(delay)
                        delay=min(5.0,delay*2)
                raise RuntimeError('Collector stopped before event acknowledgement')
            try:
                while not stop.is_set():
                    enabled=telemetry.store().read()['engine'].get('enabled',True)
                    if enabled and not collector and not opts['no_collect'] and not opts['once']:
                        cfg=load_config(str(settings.IDS_DIR/'config.yml'))
                        cfg['output']['normalized_path']=str(settings.LOCAL_DATA/'collector'/'normalized.jsonl')
                        cfg['output']['checkpoint_path']=str(settings.LOCAL_DATA/'collector'/'checkpoints.json')
                        collector=CollectorPipeline(cfg,emit);thread=threading.Thread(target=collector.run,daemon=True);thread.start()
                    if not enabled and collector:
                        collector.stop();thread.join(timeout=5);collector=None;thread=None
                    if enabled:
                        engine.drain();engine.flush()
                    if time.monotonic()-last>=3:
                        sources=collector.status() if collector else {}
                        skipped=collector.skipped_sources if collector else []
                        control.heartbeat(rs.db,'detector','running','collection/detection active' if enabled else 'paused')
                        with telemetry.store().edit() as data:
                            data['engine'].update({'rules_loaded':len(engine.rules)+len(engine.sigma.rules),'custom_rules':len(engine.rules),
                                'sigma_rules':len(engine.sigma.rules),'anomaly':engine.anomaly.status,'baseline_id':engine.anomaly.model_id,'heartbeat':time.time()})
                            data['sources']={'active':sources,'unavailable':skipped}
                        last=time.monotonic()
                    if opts['once']:break
                    stop.wait(.5)
            finally:
                stop.set()
                if collector:collector.stop()
                if thread:thread.join(timeout=5)
                control.heartbeat(rs.db,'detector','stopped')
