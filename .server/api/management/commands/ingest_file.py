"""Queue JSON or JSONL telemetry through the same validator as the API."""
import json
from django.core.management.base import BaseCommand, CommandError
from api.telemetry import enqueue_many


class Command(BaseCommand):
    help = 'Queue a local JSON/JSONL file for the detector worker.'

    def add_arguments(self, parser):
        parser.add_argument('path')

    def handle(self, *args, **opts):
        try:
            with open(opts['path'], encoding='utf-8') as stream:
                text = stream.read()
            try:
                value = json.loads(text)
                events = value if isinstance(value, list) else [value]
            except json.JSONDecodeError:
                events = [json.loads(line) for line in text.splitlines() if line.strip()]
            if not events:
                raise CommandError('The input file contains no JSON events')
            total = {'accepted': 0, 'duplicates': 0, 'ids': []}
            for start in range(0, len(events), 500):
                result = enqueue_many(events[start:start + 500], source='file_import')
                total['accepted'] += result['accepted']
                total['duplicates'] += result['duplicates']
                total['ids'].extend(result['ids'])
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise CommandError(f'File was not accepted: {exc}') from exc
        self.stdout.write(json.dumps({k: v for k, v in total.items() if k != 'ids'}))
