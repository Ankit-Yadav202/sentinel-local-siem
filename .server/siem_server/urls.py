from pathlib import Path
from django.conf import settings
from django.urls import path,include,re_path
from django.http import HttpResponse,JsonResponse
from django.views.static import serve

DIST=settings.PROJECT_DIR/'.client'/'dist'
def index(request):
    target=DIST/'index.html'
    if not target.is_file():return JsonResponse({'error':'Frontend build missing. Run npm --prefix .client run build'},status=503)
    return HttpResponse(target.read_text(),content_type='text/html')

urlpatterns=[path('api/',include('api.urls')),
    re_path(r'^assets/(?P<path>.*)$',serve,{'document_root':str(DIST/'assets')}),
    re_path(r'^(?P<path>favicon\.svg|icons\.svg)$',serve,{'document_root':str(DIST)}),
    re_path(r'^(?!api/|assets/).*$',index)]
