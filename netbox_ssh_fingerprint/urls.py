from django.urls import include, path

from utilities.urls import get_model_urls

from . import views

urlpatterns = [
    path('host-keys/', include(get_model_urls('netbox_ssh_fingerprint', 'hostkey', detail=False))),
    path('host-keys/<int:pk>/', include(get_model_urls('netbox_ssh_fingerprint', 'hostkey'))),
    path('known-hosts/', views.KnownHostsView.as_view(), name='known_hosts'),
    path('sshfp/', views.SSHFPView.as_view(), name='sshfp'),
    path('report/', views.ReportView.as_view(), name='report'),
    path('duplicates/', views.DuplicatesView.as_view(), name='duplicates'),
    path('scan/', views.AdhocScanView.as_view(), name='adhoc_scan'),
    path('scan-runs/', views.ScanRunsView.as_view(), name='scan_runs'),
    path('report/<str:model>/<str:kind>/', views.HostReportListView.as_view(), name='report_hosts'),
    path('report/<str:model>/<str:kind>/fetch/', views.BulkFetchView.as_view(), name='report_hosts_fetch'),
    path('fetch/<str:model>/<int:pk>/', views.FetchView.as_view(), name='fetch'),
    path('approve/<str:model>/<int:pk>/', views.ApproveHostView.as_view(), name='approve_host'),
    path('replace/<str:model>/<int:pk>/', views.ReplaceHardwareView.as_view(), name='replace_hardware'),
    path('metrics/', views.metrics_view, name='metrics'),
]
