import ipaddress
from django.http import JsonResponse


class LocalOnlyMiddleware:
    def __init__(self, get_response): self.get_response=get_response

    def __call__(self, request):
        try:
            if not ipaddress.ip_address(request.META.get('REMOTE_ADDR','')).is_loopback: raise ValueError()
        except ValueError:
            return JsonResponse({'error':'This SIEM accepts local-host connections only'},status=403)
        response=self.get_response(request)
        response['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response['Referrer-Policy']='no-referrer'
        if request.path.startswith('/api/'):
            response['Cache-Control']='no-store'
        return response
