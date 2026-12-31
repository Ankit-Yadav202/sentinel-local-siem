from django.urls import path
from api import web_views as v

urlpatterns=[
 path('auth/me',v.me),path('auth/login',v.login),path('auth/logout',v.logout),path('overview',v.overview),path('health',v.overview),
 path('logs',v.logs),path('ingest',v.ingest),path('alerts',v.alerts),path('alerts/submit',v.submit_alert),path('alerts/<str:alert_id>',v.alert_detail),
 path('incidents',v.incidents),path('incidents/<str:incident_id>',v.incident_detail),path('controls',v.controls),path('catalogue',v.catalogue),
 path('actions',v.actions),path('actions/<str:action_id>/<str:operation>',v.action_operation),path('approvals',v.approvals),path('approvals/<str:approval_id>',v.approve),
 path('analyses',v.analyses),path('reports',v.reports),path('reports/<str:report_id>',v.report_detail),path('notifications',v.notifications),
 path('notifications/<str:notification_id>/ack',v.acknowledge),path('audit',v.audit),path('operators',v.operators),path('operators/<str:username>/access',v.operator_access),
 path('diagnostics',v.diagnostics),path('ids/<str:operation>',v.engine_control)]
