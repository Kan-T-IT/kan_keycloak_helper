"""URL routes for the Keycloak helper endpoints."""

from django.urls import path, re_path

from .views import keycloak_geoserver_proxy, keycloak_token_view, logout_view

urlpatterns = [
    path('token/', keycloak_token_view, name='keycloak_token'),
    re_path(r'^token$', keycloak_token_view, name='keycloak_token_noslash'),
    path('logout/', logout_view, name='custom_logout'),
    re_path(r'^geoserver/(?P<downstream_path>.*)$', keycloak_geoserver_proxy, name='keycloak_geoserver_proxy'),
]
