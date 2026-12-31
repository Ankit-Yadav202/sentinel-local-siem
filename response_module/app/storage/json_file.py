"""Locked JSON snapshots with atomic replacement and explicit corruption handling.

Supported on local Windows/Linux filesystems. Never put the store on a network
share or a cloud-synchronised folder. Readers participate in the same lock.
"""
import contextlib
import copy
import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from app.errors import ConflictError, ValidationError

_locks = {}
_guard = threading.Lock()
_local = threading.local()
MAX_BYTES = 128 * 1024 * 1024


def encoded(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def _sync_directory(path):
    if os.name != 'nt':
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)


def atomic_bytes(path, content):
    path = Path(path)
    if path.is_symlink(): raise ValidationError('Refusing a symlink storage target')
    fd, temporary = tempfile.mkstemp(prefix=path.name+'.tmp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextlib.contextmanager
def file_lock(path, timeout=30):
    key = str(Path(path).resolve())
    with _guard: thread_lock = _locks.setdefault(key, threading.RLock())
    if not thread_lock.acquire(timeout=timeout): raise ConflictError('JSON store busy; retry shortly')
    held = getattr(_local, 'held', {})
    _local.held = held
    if key in held:
        held[key] += 1
        try: yield
        finally: held[key] -= 1; thread_lock.release()
        return
    stream = None
    try:
        lock_path = Path(key)
        lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if lock_path.is_symlink(): raise ValidationError('Storage lock cannot be a symlink')
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        stream = os.fdopen(fd, 'r+b', buffering=0)
        if os.fstat(fd).st_size == 0: stream.write(b'0')
        deadline = time.monotonic() + timeout
        while True:
            try:
                if os.name == 'nt':
                    import msvcrt
                    stream.seek(0); msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except (BlockingIOError, OSError) as exc:
                if time.monotonic() >= deadline: raise ConflictError('JSON store is locked by another process') from exc
                time.sleep(.025)
        held[key] = 1
        try: yield
        finally:
            del held[key]
            if os.name == 'nt':
                stream.seek(0); msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else: fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        if stream: stream.close()
        thread_lock.release()


class JsonFile:
    def __init__(self, path, initial):
        self.path = Path(path).resolve()
        self.lock_path = self.path.with_suffix('.lock')
        self.initial = initial
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with file_lock(self.lock_path):
            if not self.path.exists(): self._write(copy.deepcopy(initial), 0, backup=False)

    def _load(self):
        if self.path.is_symlink() or self.path.stat().st_size > MAX_BYTES:
            raise ValidationError('Unsafe or oversized JSON store')
        try:
            raw = self.path.read_bytes()
            obj = json.loads(raw)
            if set(obj) != {'format','revision','sha256','data'} or obj['format'] != 'local-siem-json-v1': raise ValueError()
            if type(obj['revision']) is not int or obj['revision'] < 0: raise ValueError()
            if hashlib.sha256(encoded(obj['data'])).hexdigest() != obj['sha256']: raise ValueError()
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
            raise ValidationError(f'JSON integrity check failed for {self.path.name}; stop workers and restore a verified backup. Automatic fallback is disabled to prevent replay.') from exc
        return obj

    def _write(self, data, revision, backup=True):
        payload = encoded(data)
        envelope = encoded({'format':'local-siem-json-v1','revision':revision,'sha256':hashlib.sha256(payload).hexdigest(),'data':data})
        if len(envelope) > MAX_BYTES: raise ValidationError('JSON store reached 128 MiB; archive records before continuing')
        if backup and self.path.exists(): atomic_bytes(self.path.with_suffix('.previous.json'), self.path.read_bytes())
        atomic_bytes(self.path, envelope + b'\n')

    def read(self):
        with file_lock(self.lock_path): return self._load()['data']

    @contextlib.contextmanager
    def edit(self):
        with file_lock(self.lock_path):
            obj = self._load()
            before = encoded(obj['data'])
            yield obj['data']
            if encoded(obj['data']) != before: self._write(obj['data'], obj['revision']+1)

    def backup(self, destination):
        target = Path(destination).resolve()
        if target.exists(): raise ConflictError('Backup destination already exists')
        target.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self.lock_path):
            self._load()
            # Exclusive creation: never overwrite an existing backup.
            with target.open('xb') as stream:
                stream.write(self.path.read_bytes()); stream.flush(); os.fsync(stream.fileno())
        return str(target)
