from . import cookies, cors, disclosure, exposed, headers, methods, tls
from .authz import ALL as AUTHZ

ALL = [headers.SecurityHeaders, headers.MissingHsts, cors.CorsReflect,
       cors.CorsNullOrigin, cookies.CookieFlags, tls.TlsAudit,
       exposed.ExposedArtifacts, methods.DangerousMethods, disclosure.InfoDisclosure]
