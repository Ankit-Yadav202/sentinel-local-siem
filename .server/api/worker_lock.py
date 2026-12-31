from contextlib import contextmanager
import os
from django.conf import settings
from django.core.management.base import CommandError


@contextmanager
def worker_lock(name):
    folder=settings.BASE_DIR/'runtime'; folder.mkdir(mode=0o700,exist_ok=True)
    with (folder/(name+'.lock')).open('a+b') as stream:
        try:
            if os.name=='nt':
                import msvcrt
                stream.seek(0);stream.write(b'0');stream.flush();stream.seek(0);msvcrt.locking(stream.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc: raise CommandError(f'A {name} worker is already running') from exc
        yield
