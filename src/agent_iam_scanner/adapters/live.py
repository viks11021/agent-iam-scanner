"""Builds authenticated read-only HTTP clients for the live collectors.

The cloud SDKs are optional extras: `pip install "agent-iam-scanner[gcp]"` or
`[azure]`. Credentials come from the usual places: Application Default
Credentials for GCP (`gcloud auth application-default login`), and
DefaultAzureCredential for Azure (`az login`, a managed identity, or
environment variables).
"""

from __future__ import annotations

from .http import RequestsHttp

GCP_SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only"]


class MissingExtra(RuntimeError):
    pass


def gcp_http() -> RequestsHttp:
    try:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
    except ImportError as exc:
        raise MissingExtra(
            'GCP support needs extra packages: pip install "agent-iam-scanner[gcp]"'
        ) from exc
    credentials, _ = google.auth.default(scopes=GCP_SCOPES)
    return RequestsHttp(AuthorizedSession(credentials))


def azure_http() -> RequestsHttp:
    try:
        import requests
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:
        raise MissingExtra(
            'Azure support needs extra packages: pip install "agent-iam-scanner[azure]"'
        ) from exc
    from .azure import token_scope

    credential = DefaultAzureCredential()

    def headers_for(url: str) -> dict[str, str]:
        token = credential.get_token(token_scope(url)).token
        return {"Authorization": f"Bearer {token}", "OData-Version": "4.0"}

    return RequestsHttp(requests.Session(), headers_for)
