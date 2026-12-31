"""Loopback Django HTTP layer; all application persistence is local JSON."""
from pathlib import Path
import os
import secrets
import sys

BASE_DIR=Path(__file__).resolve().parent.parent
PROJECT_DIR=BASE_DIR.parent
IDS_DIR=BASE_DIR/'ids_realtime_integrated'
sys.path.insert(0,str(IDS_DIR))
sys.path.insert(0,str(PROJECT_DIR/'response_module'))
LOCAL_DATA=Path(os.environ.get('SIEM_DATA_DIR',str(PROJECT_DIR/'data'))).resolve()
LOCAL_DATA.mkdir(parents=True,exist_ok=True,mode=0o700)
secret_path=LOCAL_DATA/'server-secret.txt'
if not secret_path.exists():
    try:
        fd=os.open(secret_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as stream:stream.write(secrets.token_urlsafe(64))
    except FileExistsError:pass
SECRET_KEY=secret_path.read_text().strip()
DEBUG=False
ALLOWED_HOSTS=['localhost','127.0.0.1','[::1]']
INSTALLED_APPS=['api']
MIDDLEWARE=['api.security_middleware.LocalOnlyMiddleware','django.middleware.security.SecurityMiddleware',
            'django.middleware.common.CommonMiddleware','django.middleware.csrf.CsrfViewMiddleware',
            'django.middleware.clickjacking.XFrameOptionsMiddleware']
ROOT_URLCONF='siem_server.urls'
WSGI_APPLICATION='siem_server.wsgi.application'
DATABASES={'default':{'ENGINE':'django.db.backends.dummy'}}
USE_TZ=True
TIME_ZONE='UTC'
LANGUAGE_CODE='en-us'
APPEND_SLASH=False
CSRF_FAILURE_VIEW='api.web_views.csrf_failure'
CSRF_COOKIE_SAMESITE='Strict'
CSRF_TRUSTED_ORIGINS=['http://localhost:5173','http://127.0.0.1:5173']
DATA_UPLOAD_MAX_MEMORY_SIZE=1024*1024
SECURE_CONTENT_TYPE_NOSNIFF=True
X_FRAME_OPTIONS='DENY'
RESPONSE_ROOT=Path(os.environ.get('SIEM_RESPONSE_ROOT',str(PROJECT_DIR/'response_module'))).resolve()
LOG_LIMIT=int(os.environ.get('SIEM_LOG_LIMIT','25000'))
ANOMALY_BASELINE=LOCAL_DATA/'baseline.json'
INGEST_TOKEN=os.environ.get('SIEM_INGEST_TOKEN','')
