"""Train and validate the frozen anomaly baseline in local JSON."""
import json
import os
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from collector.normalize import normalize_event
from engine.anomaly import AnomalyDetector, build_training


class Command(BaseCommand):
    help = 'Fit a frozen baseline from analyst-reviewed, known-normal JSONL telemetry.'

    def add_arguments(self, parser):
        parser.add_argument('jsonl')
        parser.add_argument('--confirm-clean', action='store_true')
        parser.add_argument('--demo', action='store_true', help='Baseline is synthetic and may score only simulation telemetry')

    def handle(self, *args, **opts):
        if not opts['confirm_clean']:
            raise CommandError('Review baseline data, then pass --confirm-clean')
        events = []
        try:
            with open(opts['jsonl'], encoding='utf-8') as stream:
                for number, line in enumerate(stream, 1):
                    if not line.strip():
                        continue
                    item = json.loads(line)
                    if 'timestamp' not in item:
                        raise CommandError(f'Line {number}: every baseline event needs a timestamp')
                    if bool(item.get('simulation')) != opts['demo']:
                        raise CommandError(f'Line {number}: simulation flag does not match --demo')
                    normalized = normalize_event(item, log_type=item.get('log_type', 'application'), source='baseline', parser='json')
                    if normalized:
                        events.append(normalized)
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise CommandError(f'Baseline file was not accepted: {exc}') from exc
        rows = build_training(events)
        if len(rows) < 30:
            raise CommandError('Need at least 30 distinct source/host/service/minute windows')
        path = settings.ANOMALY_BASELINE
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix('.tmp')
        temp.write_text(json.dumps({'rows': rows, 'simulation': opts['demo'],
                                    'features': ['events', 'failures', 'distinct_ports', 'distinct_users', 'bytes']}), encoding='utf-8')
        AnomalyDetector(temp, None)  # Validate before replacing the current baseline.
        os.replace(temp, path)
        self.stdout.write(f'Saved {len(rows)} baseline windows to {path}. Restart the detector to load it.')
